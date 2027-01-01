cmake_minimum_required(VERSION 3.22)

project(ocelot
    VERSION 2.2.0
    LANGUAGES C CXX
)

option(OCELOT_BUILD_SHARED "Build shared library libocelot.so with 80-export OCELOT_2.0/OCELOT_2.1 version script" ON)
if(DEFINED PROJECT_IS_TOP_LEVEL AND NOT PROJECT_IS_TOP_LEVEL)
    set(_ocelot_default_tests OFF)
else()
    set(_ocelot_default_tests ON)
endif()
option(OCELOT_BUILD_TESTS "Build C99 ABI & C++20 unit/differential test suite" ${_ocelot_default_tests})
option(OCELOT_BUILD_SYNC_SHOOTOUT "Build algebraic sync benchmark harness" OFF)
option(OCELOT_BUILD_BENCH "Build native OCELOT01 JSONL benchmark adapter (requires OpenSSL libcrypto)" OFF)
option(OCELOT_BUILD_FUZZERS "Build Clang libFuzzer wire and API harness" OFF)
option(OCELOT_ENABLE_PGO "Enable Profile-Guided Optimization (OFF by default per AGENTS.md)" OFF)
option(OCELOT_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" ON)
option(OCELOT_ANDROID_16K_PAGES "Align ELF LOAD segments to >= 16 KiB for Android 15+" OFF)
if(ANDROID OR CMAKE_SYSTEM_NAME STREQUAL "Android")
    set(OCELOT_ANDROID_16K_PAGES ON)
endif()

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
if((CMAKE_SYSTEM_PROCESSOR MATCHES "wasm" OR EMSCRIPTEN) AND NOT OCELOT_BUILD_SHARED)
    set(CMAKE_POSITION_INDEPENDENT_CODE OFF)
else()
    set(CMAKE_POSITION_INDEPENDENT_CODE ON)
endif()
set(CMAKE_INTERPROCEDURAL_OPTIMIZATION OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Normalize cross-compile / Apple / 32-bit container target architectures before per-ISA flag & TU selection
if(APPLE)
    if(CMAKE_OSX_ARCHITECTURES)
        list(LENGTH CMAKE_OSX_ARCHITECTURES _ocelot_osx_arch_len)
        if(_ocelot_osx_arch_len EQUAL 1)
            list(GET CMAKE_OSX_ARCHITECTURES 0 _ocelot_osx_arch0)
            if(_ocelot_osx_arch0 MATCHES "^(arm64|arm64e|aarch64)$")
                set(CMAKE_SYSTEM_PROCESSOR "arm64")
            elseif(_ocelot_osx_arch0 MATCHES "^(x86_64|AMD64)$")
                set(CMAKE_SYSTEM_PROCESSOR "x86_64")
            endif()
            unset(_ocelot_osx_arch0)
        else()
            message(WARNING "ocelot: multi-architecture Apple build selects scalar kernels only; build per-arch and merge with lipo")
            set(CMAKE_SYSTEM_PROCESSOR "universal")
        endif()
        unset(_ocelot_osx_arch_len)
    elseif(NOT CMAKE_SYSTEM_PROCESSOR AND CMAKE_SYSTEM_NAME MATCHES "^(iOS|tvOS|watchOS|visionOS)$")
        set(CMAKE_SYSTEM_PROCESSOR "arm64")
    endif()
endif()
if(DEFINED CMAKE_SIZEOF_VOID_P AND CMAKE_SIZEOF_VOID_P EQUAL 4)
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64|arm64e|ARM64)$")
        set(CMAKE_SYSTEM_PROCESSOR "armv7l")
    elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64)$")
        set(CMAKE_SYSTEM_PROCESSOR "i686")
    endif()
endif()

set(OCELOT_COMMON_CXX_FLAGS "")
set(OCELOT_BASELINE_ISA_FLAGS "")
set(OCELOT_ELF_PAGE_LINK_FLAGS "")
if(ANDROID OR CMAKE_SYSTEM_NAME STREQUAL "Android")
    if(OCELOT_ANDROID_16K_PAGES)
        list(APPEND OCELOT_ELF_PAGE_LINK_FLAGS "LINKER:-z,max-page-size=16384")
    endif()
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64|arm64e|ARM64)$")
        # 64 KiB (0x10000) is an exact multiple of 4 KiB (Pi 3/4), 16 KiB (Pi 5 kernel_2712),
        # AND 64 KiB (Grace/Neoverse-V2/RHEL 64K kernels), even with -DOCELOT_ANDROID_16K_PAGES=ON.
        list(APPEND OCELOT_ELF_PAGE_LINK_FLAGS "LINKER:-z,max-page-size=65536")
    elseif(OCELOT_ANDROID_16K_PAGES)
        list(APPEND OCELOT_ELF_PAGE_LINK_FLAGS "LINKER:-z,max-page-size=16384")
    endif()
endif()

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    list(APPEND OCELOT_COMMON_CXX_FLAGS
        -Wall
        -Wextra
        -Wpedantic
        -Wvla
        -fno-exceptions
        -fno-rtti
        -fno-lto
        -fvisibility=hidden
        -fvisibility-inlines-hidden
        -fstack-usage
    )
    if(OCELOT_WARNINGS_AS_ERRORS)
        list(APPEND OCELOT_COMMON_CXX_FLAGS -Werror)
    endif()

    # Baseline TUs MUST NEVER emit VEX/EVEX/SIMD/BMI/Crypto/SIMD128 instructions.
    # Check EMSCRIPTEN/wasm FIRST because Emscripten leaves CMAKE_SYSTEM_PROCESSOR at host x86_64/arm64.
    if(EMSCRIPTEN OR CMAKE_SYSTEM_PROCESSOR MATCHES "wasm")
        list(APPEND OCELOT_BASELINE_ISA_FLAGS -mno-simd128 -mno-relaxed-simd)
    elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64)$")
        list(APPEND OCELOT_BASELINE_ISA_FLAGS
            -mno-mmx -mno-sse -mno-sse2 -mno-ssse3 -mno-sse4.1 -mno-sse4.2 -mno-avx -mno-avx2
            -mno-avx512f -mno-pclmul -mno-aes -mno-gfni -mno-vpclmulqdq -mno-vaes
            -mno-bmi -mno-bmi2 -mno-lzcnt -mno-popcnt -mno-fma -mno-f16c -mno-movbe -mno-adx
        )
    elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64|arm64e|ARM64)$")
        # Darwin Clang otherwise inherits apple-m1 ISA features even with -march=armv8-a.
        # Keep Apple scheduling independent of the per-object instruction set.
        if(APPLE)
            list(APPEND OCELOT_COMMON_CXX_FLAGS -mcpu=generic -mtune=apple-m1)
        elseif(ANDROID OR WIN32)
            # Keep x29 reserved for stack unwinding and the NEON spill audit.
            list(APPEND OCELOT_COMMON_CXX_FLAGS -fno-omit-frame-pointer -mno-omit-leaf-frame-pointer)
        endif()
        list(APPEND OCELOT_BASELINE_ISA_FLAGS -march=armv8-a+nosimd+nocrypto -mgeneral-regs-only)
        if(NOT APPLE)
            list(APPEND OCELOT_COMMON_CXX_FLAGS -mno-outline-atomics)
        endif()
    endif()
endif()

# Core & scalar object library (compiled strictly with baseline ISA flags!)
set(OCELOT_CORE_SOURCES
    src/core/ocelot_dispatch.cpp
    src/core/ocelot_api.cpp
    src/core/ocelot_wire.cpp
    src/core/ocelot_slab_builder.cpp
    src/core/ocelot_peel_decoder.cpp
    src/core/ocelot_pinsketch.cpp
    src/core/ocelot_sync_prp.cpp
    src/core/ocelot_sync_arena.cpp
    src/core/ocelot_sync_ingest.cpp
    src/core/ocelot_sync_wire.cpp
    src/core/ocelot_sync_bch.cpp
    src/core/ocelot_sync_plane1.cpp
    src/core/ocelot_sync_plane2.cpp
    src/core/ocelot_sync_m4ri.cpp
    src/core/ocelot_sync_commit.cpp
    src/core/ocelot_sync_api.cpp
    src/core/ocelot_kv.cpp
    src/core/ocelot_page.cpp
    src/kernels/ocelot_kernels_scalar.cpp
)

add_library(ocelot_core_obj OBJECT ${OCELOT_CORE_SOURCES})
target_include_directories(ocelot_core_obj PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)
target_compile_definitions(ocelot_core_obj PRIVATE OCELOT_BUILDING OCELOT_DLL)
target_compile_options(ocelot_core_obj PRIVATE ${OCELOT_COMMON_CXX_FLAGS} ${OCELOT_BASELINE_ISA_FLAGS})

set(OCELOT_OBJ_TARGETS $<TARGET_OBJECTS:ocelot_core_obj>)
set(OCELOT_FUZZ_SIMD_OBJ_TARGETS "")
set(OCELOT_DISPATCH_DEFS "")

# Helper macro: add isolated per-TU SIMD object library (and matching fuzzer object when enabled) [P2-22, R4-P2-06]
macro(ocelot_try_add_simd_tu _name _src_rel _def_name)
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/${_src_rel}")
        add_library(${_name} OBJECT "${_src_rel}")
        target_include_directories(${_name} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/include")
        target_compile_definitions(${_name} PRIVATE OCELOT_BUILDING OCELOT_DLL)
        target_compile_options(${_name} PRIVATE ${OCELOT_COMMON_CXX_FLAGS} ${ARGN})
        list(APPEND OCELOT_OBJ_TARGETS $<TARGET_OBJECTS:${_name}>)
        list(APPEND OCELOT_DISPATCH_DEFS "${_def_name}=1")
        if(OCELOT_BUILD_FUZZERS AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/fuzz/fuzz_ocelot_wire_and_api.cpp")
            add_library(${_name}_fuzz OBJECT "${_src_rel}")
            target_include_directories(${_name}_fuzz PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/include")
            target_compile_definitions(${_name}_fuzz PRIVATE OCELOT_STATIC)
            target_compile_options(${_name}_fuzz PRIVATE ${OCELOT_COMMON_CXX_FLAGS} -fsanitize=fuzzer-no-link ${ARGN})
            list(APPEND OCELOT_FUZZ_SIMD_OBJ_TARGETS $<TARGET_OBJECTS:${_name}_fuzz>)
        endif()
    endif()
endmacro()

if(EMSCRIPTEN OR CMAKE_SYSTEM_PROCESSOR MATCHES "wasm")
    option(OCELOT_ENABLE_WASM_SIMD128 "Enable WebAssembly SIMD128 kernel TU on wasm targets" ON)
    option(OCELOT_WASM_RELAXED_SIMD "Use opt-in Relaxed SIMD swizzles in the WASM SIMD128 kernel TU" OFF)
    option(OCELOT_ENABLE_WASM_RELAXED_SIMD "Alias for OCELOT_WASM_RELAXED_SIMD" OFF)
    if(CMAKE_CXX_FLAGS MATCHES "(^|[ \t])-mno-simd128([ \t]|$)")
        set(OCELOT_ENABLE_WASM_SIMD128 OFF)
    endif()
    if(OCELOT_ENABLE_WASM_SIMD128)
        set(_ocelot_wasm_simd_flags -msimd128)
        if(OCELOT_WASM_RELAXED_SIMD OR OCELOT_ENABLE_WASM_RELAXED_SIMD)
            list(APPEND _ocelot_wasm_simd_flags -mrelaxed-simd)
        else()
            list(APPEND _ocelot_wasm_simd_flags -mno-relaxed-simd)
        endif()
        ocelot_try_add_simd_tu(ocelot_k_wasm_simd128
            src/kernels/ocelot_kernels_wasm_simd128.cpp OCELOT_HAS_KERNEL_WASM_SIMD128
            ${_ocelot_wasm_simd_flags})
    endif()
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64)$" AND CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    ocelot_try_add_simd_tu(ocelot_k_ssse3
        src/kernels/ocelot_kernels_ssse3.cpp OCELOT_HAS_KERNEL_SSSE3
        -mno-sse4.1 -mno-sse4.2 -mno-popcnt -mno-lzcnt -mssse3 -mpclmul -mno-avx -mno-avx2 -mno-avx512f -mno-aes -mno-gfni -mno-bmi -mno-bmi2)

    ocelot_try_add_simd_tu(ocelot_k_sync_ssse3
        src/kernels/ocelot_sync_ssse3.cpp OCELOT_HAS_KERNEL_SYNC_SSSE3
        -mssse3 -mno-pclmul -mno-aes -mno-sse4.1 -mno-sse4.2 -mno-avx -mno-avx2 -mno-avx512f
        -mno-gfni -mno-vaes -mno-vpclmulqdq -mno-bmi -mno-bmi2 -mno-lzcnt -mno-popcnt)

    ocelot_try_add_simd_tu(ocelot_k_avx2
        src/kernels/ocelot_kernels_avx2.cpp OCELOT_HAS_KERNEL_AVX2
        -mavx2 -mpclmul -maes -mbmi -mbmi2 -mlzcnt -mpopcnt -mno-avx512f -mno-gfni -mno-vpclmulqdq -mno-vaes)

    ocelot_try_add_simd_tu(ocelot_k_avx2_gfni
        src/kernels/ocelot_kernels_avx2_gfni.cpp OCELOT_HAS_KERNEL_AVX2_GFNI
        -mavx2 -mpclmul -maes -mbmi -mbmi2 -mlzcnt -mpopcnt -mgfni -mvpclmulqdq -mvaes -mno-avx512f)

    ocelot_try_add_simd_tu(ocelot_k_avx512
        src/kernels/ocelot_kernels_avx512.cpp OCELOT_HAS_KERNEL_AVX512
        -mavx512f -mavx512bw -mavx512vl -mavx512dq -mpclmul -mvpclmulqdq -maes -mbmi -mbmi2 -mlzcnt -mpopcnt -mno-gfni -mno-vaes)

    ocelot_try_add_simd_tu(ocelot_k_avx512_gfni_vaes
        src/kernels/ocelot_kernels_avx512_gfni_vaes.cpp OCELOT_HAS_KERNEL_AVX512_GFNI_VAES
        -mavx512f -mavx512bw -mavx512vl -mavx512dq -mpclmul -mvpclmulqdq -maes -mvaes -mgfni -mbmi -mbmi2 -mlzcnt -mpopcnt)
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64|arm64e|ARM64)$" AND CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    # Baseline ARMv8.0-A NEON: STRICTLY +simd+nocrypto (0 PMULL64, 0 AESE, 0 SHA3, 0 SVE!)
    ocelot_try_add_simd_tu(ocelot_k_neon_v80
        src/kernels/ocelot_kernels_neon_v80.cpp OCELOT_HAS_KERNEL_NEON_V80
        -march=armv8-a+simd+nocrypto)

    # Runtime-gated ARMv8 Crypto (FEAT_PMULL + FEAT_AES)
    ocelot_try_add_simd_tu(ocelot_k_neon_pmull
        src/kernels/ocelot_kernels_neon_pmull.cpp OCELOT_HAS_KERNEL_NEON_PMULL
        -march=armv8-a+simd+crypto)
endif()

if(OCELOT_DISPATCH_DEFS)
    target_compile_definitions(ocelot_core_obj PRIVATE ${OCELOT_DISPATCH_DEFS})
endif()

set(OCELOT_NEEDS_POSIX_THREADS OFF)
if(NOT WIN32 AND NOT CMAKE_SYSTEM_NAME STREQUAL "Windows" AND NOT CMAKE_SYSTEM_PROCESSOR MATCHES "wasm" AND NOT EMSCRIPTEN)
    find_package(Threads REQUIRED)
    set(OCELOT_NEEDS_POSIX_THREADS ON)
endif()

# ARMv6 32-bit Raspberry Pi OS lowers 64-bit __atomic_* to libatomic; probe with built-in try_compile
set(OCELOT_ATOMIC_LIB "")
if(DEFINED CMAKE_SIZEOF_VOID_P AND CMAKE_SIZEOF_VOID_P EQUAL 4 AND OCELOT_NEEDS_POSIX_THREADS AND NOT ANDROID)
    set(_ocelot_atomic_probe "${CMAKE_CURRENT_BINARY_DIR}/CMakeFiles/ocelot_atomic64_probe.cpp")
    file(WRITE "${_ocelot_atomic_probe}"
        "#include <stdint.h>\nstatic uint64_t v;\nint main(int c, char**) {\n"
        "    uint64_t e = 1u;\n"
        "    (void)__atomic_compare_exchange_n(&v, &e, (uint64_t)c, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);\n"
        "    return (int)(__atomic_fetch_add(&v, 1ULL, __ATOMIC_RELAXED) + __atomic_load_n(&v, __ATOMIC_ACQUIRE));\n}\n")
    try_compile(OCELOT_HAVE_INLINE_ATOMIC64 "${CMAKE_CURRENT_BINARY_DIR}/CMakeFiles" "${_ocelot_atomic_probe}")
    if(NOT OCELOT_HAVE_INLINE_ATOMIC64)
        set(OCELOT_ATOMIC_LIB atomic)
    endif()
endif()

# Static library target (`libocelot_static.a` / `ocelot::ocelot`)
add_library(ocelot STATIC ${OCELOT_OBJ_TARGETS})
add_library(ocelot::ocelot ALIAS ocelot)
set_target_properties(ocelot PROPERTIES OUTPUT_NAME ocelot_static)
target_include_directories(ocelot PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)
target_compile_definitions(ocelot PUBLIC OCELOT_STATIC)
if(WIN32 OR CMAKE_SYSTEM_NAME STREQUAL "Windows")
    target_link_libraries(ocelot PUBLIC bcrypt)
elseif(OCELOT_NEEDS_POSIX_THREADS)
    target_link_libraries(ocelot PUBLIC Threads::Threads)
endif()
if(OCELOT_ATOMIC_LIB)
    target_link_libraries(ocelot PUBLIC ${OCELOT_ATOMIC_LIB})
endif()

# Shared library target (`libocelot.so` / `ocelot::ocelot_shared` with 80-export OCELOT_2.0 + OCELOT_2.1 map)
if(OCELOT_BUILD_SHARED)
    add_library(ocelot_shared SHARED ${OCELOT_OBJ_TARGETS})
    add_library(ocelot::ocelot_shared ALIAS ocelot_shared)
    set_target_properties(ocelot_shared PROPERTIES
        OUTPUT_NAME ocelot
        VERSION ${PROJECT_VERSION}
        SOVERSION 2
        CXX_VISIBILITY_PRESET hidden
        VISIBILITY_INLINES_HIDDEN YES
    )
    target_include_directories(ocelot_shared PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
    )
    if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        target_link_options(ocelot_shared PRIVATE -fno-lto)
    endif()
    if(OCELOT_ELF_PAGE_LINK_FLAGS)
        target_link_options(ocelot_shared PRIVATE ${OCELOT_ELF_PAGE_LINK_FLAGS})
    endif()
    if(APPLE)
        set(OCELOT_MACHO_EXPORT_LIST "${CMAKE_CURRENT_SOURCE_DIR}/cmake/ocelot.exports")
        target_link_options(ocelot_shared PRIVATE "LINKER:-exported_symbols_list,${OCELOT_MACHO_EXPORT_LIST}")
        set_property(TARGET ocelot_shared APPEND PROPERTY LINK_DEPENDS "${OCELOT_MACHO_EXPORT_LIST}")
    elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux" OR ANDROID OR CMAKE_SYSTEM_NAME STREQUAL "Android")
        set(OCELOT_VERSION_SCRIPT "${CMAKE_CURRENT_SOURCE_DIR}/cmake/ocelot.map")
        target_link_options(ocelot_shared PRIVATE
            "LINKER:--version-script=${OCELOT_VERSION_SCRIPT}"
            "LINKER:--no-undefined-version"
        )
        if(NOT "${CMAKE_CXX_FLAGS} ${CMAKE_SHARED_LINKER_FLAGS}" MATCHES "fsanitize")
            target_link_options(ocelot_shared PRIVATE "LINKER:-z,defs")
        endif()
        set_property(TARGET ocelot_shared APPEND PROPERTY LINK_DEPENDS "${OCELOT_VERSION_SCRIPT}")
    endif()
    if(WIN32 OR CMAKE_SYSTEM_NAME STREQUAL "Windows")
        target_link_libraries(ocelot_shared PRIVATE bcrypt)
    elseif(OCELOT_NEEDS_POSIX_THREADS)
        target_link_libraries(ocelot_shared PRIVATE Threads::Threads)
    endif()
    if(OCELOT_ATOMIC_LIB)
        target_link_libraries(ocelot_shared PRIVATE ${OCELOT_ATOMIC_LIB})
    endif()
endif()

if(OCELOT_BUILD_TESTS)
    enable_testing()

    add_executable(test_c99_abi tests/test_c99_abi.c)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(test_c99_abi PRIVATE -Wall -Wextra -Wpedantic -Werror)
    endif()
    if(TARGET ocelot_shared)
        target_link_libraries(test_c99_abi PRIVATE ocelot::ocelot_shared)
    else()
        target_link_libraries(test_c99_abi PRIVATE ocelot::ocelot)
    endif()
    if(OCELOT_ELF_PAGE_LINK_FLAGS)
        target_link_options(test_c99_abi PRIVATE ${OCELOT_ELF_PAGE_LINK_FLAGS})
    endif()
    add_test(NAME test_c99_abi COMMAND test_c99_abi)

    if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND TARGET ocelot_k_neon_v80 AND TARGET ocelot_k_neon_pmull)
        # Test the real resolver with synthetic auxv words in separate processes.
        add_executable(test_arm64_dispatch tests/test_arm64_dispatch.c)
        target_link_libraries(test_arm64_dispatch PRIVATE ocelot::ocelot)
        target_link_options(test_arm64_dispatch PRIVATE "LINKER:--wrap=getauxval")
        if(OCELOT_ELF_PAGE_LINK_FLAGS)
            target_link_options(test_arm64_dispatch PRIVATE ${OCELOT_ELF_PAGE_LINK_FLAGS})
        endif()
        foreach(_cpu IN ITEMS pi34 pi5 aes_only pmull_only no_simd)
            add_test(NAME test_arm64_dispatch_${_cpu} COMMAND test_arm64_dispatch ${_cpu})
            set_tests_properties(test_arm64_dispatch_${_cpu} PROPERTIES
                ENVIRONMENT "OCELOT_FORCE_ISA=;OCELOT_FORCE_ARM64_SUBTIER=")
        endforeach()
    endif()

    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_cpp20_api.cpp")
        add_executable(test_cpp20_api tests/test_cpp20_api.cpp)
        target_compile_options(test_cpp20_api PRIVATE ${OCELOT_COMMON_CXX_FLAGS})
        set(_cpp20_libs "")
        if(TARGET ocelot_shared)
            list(APPEND _cpp20_libs ocelot::ocelot_shared)
        else()
            list(APPEND _cpp20_libs ocelot::ocelot)
        endif()
        if(OCELOT_NEEDS_POSIX_THREADS)
            find_package(Threads REQUIRED)
            list(APPEND _cpp20_libs Threads::Threads)
        endif()
        target_link_libraries(test_cpp20_api PRIVATE ${_cpp20_libs})
        if(EMSCRIPTEN)
            target_link_options(test_cpp20_api PRIVATE -sALLOW_MEMORY_GROWTH=1)
        endif()
        if(OCELOT_ELF_PAGE_LINK_FLAGS)
            target_link_options(test_cpp20_api PRIVATE ${OCELOT_ELF_PAGE_LINK_FLAGS})
        endif()
        add_test(NAME test_cpp20_api COMMAND test_cpp20_api)
    endif()

    foreach(_c_demo IN ITEMS reconcile_demo sync_rateless_demo)
        if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/examples/${_c_demo}.c")
            add_executable(${_c_demo} "examples/${_c_demo}.c")
            if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
                target_compile_options(${_c_demo} PRIVATE -Wall -Wextra -Wpedantic -Werror)
            endif()
            if(TARGET ocelot_shared)
                target_link_libraries(${_c_demo} PRIVATE ocelot::ocelot_shared)
            else()
                target_link_libraries(${_c_demo} PRIVATE ocelot::ocelot)
            endif()
            if(OCELOT_ELF_PAGE_LINK_FLAGS)
                target_link_options(${_c_demo} PRIVATE ${OCELOT_ELF_PAGE_LINK_FLAGS})
            endif()
            add_test(NAME ${_c_demo} COMMAND ${_c_demo})
        endif()
    endforeach()

    set(OCELOT_TEST_THREAD_LIBS "")
    if(OCELOT_NEEDS_POSIX_THREADS)
        find_package(Threads REQUIRED)
        set(OCELOT_TEST_THREAD_LIBS Threads::Threads)
    endif()
    foreach(_cxx_test IN ITEMS
        test_scalar_core
        test_simd_kats
        test_kit_experiments
        test_sync_gf48
        test_sync_wire
        test_sync_haar
        test_sync_grouped
        test_sync_mt
        test_sync_arena
        test_kv_sync
        test_page_sync
    )
        if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/${_cxx_test}.cpp")
            add_executable(${_cxx_test} "tests/${_cxx_test}.cpp")
            target_compile_options(${_cxx_test} PRIVATE ${OCELOT_COMMON_CXX_FLAGS})
            target_include_directories(${_cxx_test} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
            target_link_libraries(${_cxx_test} PRIVATE ocelot::ocelot ${OCELOT_TEST_THREAD_LIBS})
            if(_cxx_test STREQUAL "test_simd_kats" AND OCELOT_DISPATCH_DEFS)
                target_compile_definitions(${_cxx_test} PRIVATE ${OCELOT_DISPATCH_DEFS})
            endif()
            if(EMSCRIPTEN)
                target_link_options(${_cxx_test} PRIVATE -sALLOW_MEMORY_GROWTH=1)
            endif()
            if(OCELOT_ELF_PAGE_LINK_FLAGS)
                target_link_options(${_cxx_test} PRIVATE ${OCELOT_ELF_PAGE_LINK_FLAGS})
            endif()
            add_test(NAME ${_cxx_test} COMMAND ${_cxx_test})
        endif()
    endforeach()

    if(EMSCRIPTEN)
        foreach(_c_test IN ITEMS test_c99_abi reconcile_demo sync_rateless_demo)
            if(TARGET ${_c_test})
                target_link_options(${_c_test} PRIVATE -sALLOW_MEMORY_GROWTH=1)
            endif()
        endforeach()
    endif()

    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_adversarial_fuzz.cpp" AND NOT CMAKE_SYSTEM_PROCESSOR MATCHES "wasm" AND NOT EMSCRIPTEN)
        add_executable(test_adversarial_fuzz tests/test_adversarial_fuzz.cpp)
        target_compile_options(test_adversarial_fuzz PRIVATE ${OCELOT_COMMON_CXX_FLAGS})
        target_link_libraries(test_adversarial_fuzz PRIVATE ocelot::ocelot ${OCELOT_TEST_THREAD_LIBS})
        if(OCELOT_ELF_PAGE_LINK_FLAGS)
            target_link_options(test_adversarial_fuzz PRIVATE ${OCELOT_ELF_PAGE_LINK_FLAGS})
        endif()
        add_test(NAME test_adversarial_fuzz COMMAND test_adversarial_fuzz --threads 4 --scale-div 10)
    endif()
endif()

if(OCELOT_BUILD_BENCH AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/bench/adapters/bench_adapter_ocelot.cpp")
    find_package(OpenSSL REQUIRED)
    find_package(Threads REQUIRED)
    add_executable(ocelot-bench-ocelot bench/adapters/bench_adapter_ocelot.cpp)
    target_include_directories(ocelot-bench-ocelot PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/include"
        "${CMAKE_CURRENT_SOURCE_DIR}/bench/common"
    )
    if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(ocelot-bench-ocelot PRIVATE -Wall -Wextra -Werror)
    endif()
    target_link_libraries(ocelot-bench-ocelot PRIVATE ocelot::ocelot OpenSSL::Crypto Threads::Threads)
endif()

if(OCELOT_BUILD_SYNC_SHOOTOUT AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/bench/sync/bench_ocelot_sync.cpp")
    find_package(Threads REQUIRED)
    add_executable(bench_ocelot_sync bench/sync/bench_ocelot_sync.cpp)
    target_include_directories(bench_ocelot_sync PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/include"
        "${CMAKE_CURRENT_SOURCE_DIR}/bench/sync"
    )
    target_compile_options(bench_ocelot_sync PRIVATE ${OCELOT_COMMON_CXX_FLAGS})
    target_link_libraries(bench_ocelot_sync PRIVATE ocelot::ocelot Threads::Threads)
endif()

if(OCELOT_BUILD_FUZZERS AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/fuzz/fuzz_ocelot_wire_and_api.cpp")
    # Build isolated SanitizerCoverage-instrumented core & shared per-ISA SIMD objects strictly for fuzzing
    # so OCELOT_BUILD_FUZZERS=OFF production artifacts stay SHA-256 identical [P2-22, R4-P2-06]!
    add_library(ocelot_fuzz_core_obj OBJECT ${OCELOT_CORE_SOURCES})
    target_include_directories(ocelot_fuzz_core_obj PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/include")
    target_compile_definitions(ocelot_fuzz_core_obj PRIVATE OCELOT_STATIC ${OCELOT_DISPATCH_DEFS})
    target_compile_options(ocelot_fuzz_core_obj PRIVATE
        ${OCELOT_COMMON_CXX_FLAGS} ${OCELOT_BASELINE_ISA_FLAGS} -fsanitize=fuzzer-no-link)
    set(OCELOT_FUZZ_OBJ_TARGETS $<TARGET_OBJECTS:ocelot_fuzz_core_obj> ${OCELOT_FUZZ_SIMD_OBJ_TARGETS})

    add_executable(fuzz_ocelot_wire_and_api fuzz/fuzz_ocelot_wire_and_api.cpp ${OCELOT_FUZZ_OBJ_TARGETS})
    target_include_directories(fuzz_ocelot_wire_and_api PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/include")
    target_compile_definitions(fuzz_ocelot_wire_and_api PRIVATE OCELOT_STATIC)
    target_compile_options(fuzz_ocelot_wire_and_api PRIVATE ${OCELOT_COMMON_CXX_FLAGS} -fsanitize=fuzzer)
    target_link_options(fuzz_ocelot_wire_and_api PRIVATE -fsanitize=fuzzer)
    if(WIN32 OR CMAKE_SYSTEM_NAME STREQUAL "Windows")
        target_link_libraries(fuzz_ocelot_wire_and_api PRIVATE bcrypt)
    elseif(OCELOT_NEEDS_POSIX_THREADS)
        target_link_libraries(fuzz_ocelot_wire_and_api PRIVATE Threads::Threads)
    endif()

    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/fuzz/fuzz_ocelot_sync.cpp")
        add_executable(fuzz_ocelot_sync fuzz/fuzz_ocelot_sync.cpp ${OCELOT_FUZZ_OBJ_TARGETS})
        target_include_directories(fuzz_ocelot_sync PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/include")
        target_compile_definitions(fuzz_ocelot_sync PRIVATE OCELOT_STATIC)
        target_compile_options(fuzz_ocelot_sync PRIVATE ${OCELOT_COMMON_CXX_FLAGS} -fsanitize=fuzzer)
        target_link_options(fuzz_ocelot_sync PRIVATE -fsanitize=fuzzer)
        if(WIN32 OR CMAKE_SYSTEM_NAME STREQUAL "Windows")
            target_link_libraries(fuzz_ocelot_sync PRIVATE bcrypt)
        elseif(OCELOT_NEEDS_POSIX_THREADS)
            target_link_libraries(fuzz_ocelot_sync PRIVATE Threads::Threads)
        endif()
    endif()

    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/fuzz/fuzz_ocelot_kv_and_page.cpp")
        add_executable(fuzz_ocelot_kv_and_page fuzz/fuzz_ocelot_kv_and_page.cpp ${OCELOT_FUZZ_OBJ_TARGETS})
        target_include_directories(fuzz_ocelot_kv_and_page PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/include")
        target_compile_definitions(fuzz_ocelot_kv_and_page PRIVATE OCELOT_STATIC)
        target_compile_options(fuzz_ocelot_kv_and_page PRIVATE ${OCELOT_COMMON_CXX_FLAGS} -fsanitize=fuzzer)
        target_link_options(fuzz_ocelot_kv_and_page PRIVATE -fsanitize=fuzzer)
        if(WIN32 OR CMAKE_SYSTEM_NAME STREQUAL "Windows")
            target_link_libraries(fuzz_ocelot_kv_and_page PRIVATE bcrypt)
        elseif(OCELOT_NEEDS_POSIX_THREADS)
            target_link_libraries(fuzz_ocelot_kv_and_page PRIVATE Threads::Threads)
        endif()
    endif()
endif()

# Installation, pkg-config (ocelot.pc + ocelot_static.pc), and CMake package config [P2-08..10]
if(DEFINED CMAKE_INSTALL_INCLUDEDIR AND NOT "${CMAKE_INSTALL_INCLUDEDIR}" STREQUAL "")
    set(OCELOT_INSTALL_INCLUDEDIR "${CMAKE_INSTALL_INCLUDEDIR}")
else()
    set(OCELOT_INSTALL_INCLUDEDIR "include")
endif()
if(DEFINED CMAKE_INSTALL_LIBDIR AND NOT "${CMAKE_INSTALL_LIBDIR}" STREQUAL "")
    set(OCELOT_INSTALL_LIBDIR "${CMAKE_INSTALL_LIBDIR}")
else()
    set(OCELOT_INSTALL_LIBDIR "lib")
endif()

if("${OCELOT_INSTALL_LIBDIR}" MATCHES "^(/|[A-Za-z]:[\\\\/])")
    set(OCELOT_PC_PREFIX "${CMAKE_INSTALL_PREFIX}")
    set(OCELOT_PC_LIBDIR "${OCELOT_INSTALL_LIBDIR}")
else()
    file(RELATIVE_PATH OCELOT_PC_REL_PREFIX "/${OCELOT_INSTALL_LIBDIR}/pkgconfig" "/")
    set(OCELOT_PC_PREFIX "\${pcfiledir}/${OCELOT_PC_REL_PREFIX}")
    set(OCELOT_PC_LIBDIR "\${prefix}/${OCELOT_INSTALL_LIBDIR}")
endif()
if("${OCELOT_INSTALL_INCLUDEDIR}" MATCHES "^(/|[A-Za-z]:[\\\\/])")
    set(OCELOT_PC_INCLUDEDIR "${OCELOT_INSTALL_INCLUDEDIR}")
else()
    set(OCELOT_PC_INCLUDEDIR "\${prefix}/${OCELOT_INSTALL_INCLUDEDIR}")
endif()

set(OCELOT_INSTALL_TARGETS ocelot)
set(OCELOT_PC_LIBNAME "ocelot_static")
set(OCELOT_PC_EXTRA_CFLAGS " -DOCELOT_STATIC")
if(TARGET ocelot_shared)
    list(APPEND OCELOT_INSTALL_TARGETS ocelot_shared)
    set(OCELOT_PC_LIBNAME "ocelot")
    set(OCELOT_PC_EXTRA_CFLAGS "")
endif()

# Freestanding -fno-exceptions -fno-rtti objects require 0 C++ stdlib runtime libraries [P2-10]
if(WIN32 OR CMAKE_SYSTEM_NAME STREQUAL "Windows")
    set(OCELOT_PC_LIBS_PRIVATE "-lbcrypt")
elseif(OCELOT_NEEDS_POSIX_THREADS)
    if(DEFINED CMAKE_THREAD_LIBS_INIT)
        set(OCELOT_PC_LIBS_PRIVATE "${CMAKE_THREAD_LIBS_INIT}")
    elseif(CMAKE_USE_PTHREADS_INIT)
        set(OCELOT_PC_LIBS_PRIVATE "-pthread")
    else()
        set(OCELOT_PC_LIBS_PRIVATE "")
    endif()
else()
    set(OCELOT_PC_LIBS_PRIVATE "")
endif()
if(OCELOT_ATOMIC_LIB)
    if(OCELOT_PC_LIBS_PRIVATE)
        set(OCELOT_PC_LIBS_PRIVATE "${OCELOT_PC_LIBS_PRIVATE} -l${OCELOT_ATOMIC_LIB}")
    else()
        set(OCELOT_PC_LIBS_PRIVATE "-l${OCELOT_ATOMIC_LIB}")
    endif()
endif()

if(NOT TARGET ocelot_shared AND OCELOT_PC_LIBS_PRIVATE)
    string(APPEND OCELOT_PC_LIBNAME " ${OCELOT_PC_LIBS_PRIVATE}")
endif()

install(TARGETS ${OCELOT_INSTALL_TARGETS}
    EXPORT ocelotTargets
    ARCHIVE DESTINATION "${OCELOT_INSTALL_LIBDIR}"
    LIBRARY DESTINATION "${OCELOT_INSTALL_LIBDIR}"
    RUNTIME DESTINATION "bin"
)

install(FILES
    "${CMAKE_CURRENT_SOURCE_DIR}/include/ocelot.h"
    "${CMAKE_CURRENT_SOURCE_DIR}/include/module.modulemap"
    DESTINATION "${OCELOT_INSTALL_INCLUDEDIR}"
)
install(FILES
    "${CMAKE_CURRENT_SOURCE_DIR}/include/ocelot/ocelot.h"
    "${CMAKE_CURRENT_SOURCE_DIR}/include/ocelot/ocelot.hpp"
    DESTINATION "${OCELOT_INSTALL_INCLUDEDIR}/ocelot"
)
install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/include/ocelot.hpp"
    DESTINATION "${OCELOT_INSTALL_INCLUDEDIR}"
)

configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/ocelot.pc.in"
    "${CMAKE_CURRENT_BINARY_DIR}/ocelot.pc"
    @ONLY
)
configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/ocelot_static.pc.in"
    "${CMAKE_CURRENT_BINARY_DIR}/ocelot_static.pc"
    @ONLY
)
configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/ocelotConfig.cmake.in"
    "${CMAKE_CURRENT_BINARY_DIR}/ocelotConfig.cmake"
    @ONLY
)
configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/ocelotConfigVersion.cmake.in"
    "${CMAKE_CURRENT_BINARY_DIR}/ocelotConfigVersion.cmake"
    @ONLY
)

install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/ocelot.pc"
    "${CMAKE_CURRENT_BINARY_DIR}/ocelot_static.pc"
    DESTINATION "${OCELOT_INSTALL_LIBDIR}/pkgconfig"
)
install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/ocelotConfig.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/ocelotConfigVersion.cmake"
    DESTINATION "${OCELOT_INSTALL_LIBDIR}/cmake/ocelot"
)
install(EXPORT ocelotTargets
    FILE ocelotTargets.cmake
    NAMESPACE ocelot::
    DESTINATION "${OCELOT_INSTALL_LIBDIR}/cmake/ocelot"
)

# The extension flags belong only to the leaf. Keep the capability probe in the caller.
option(OCELOT_SVE2 "Build optional Linux AArch64 SVE2 kernels" OFF)
if(OCELOT_SVE2 AND CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64)$")
    add_library(ocelot_sve2 OBJECT src/ocelot_sve2.cpp)
    set_target_properties(ocelot_sve2 PROPERTIES POSITION_INDEPENDENT_CODE ON)
    target_compile_options(ocelot_sve2 PRIVATE -march=armv8-a+sve2+sha3+sve2-aes+sve2-bitperm
        -msve-vector-bits=scalable -fstack-usage -fvisibility=hidden -fno-exceptions -fno-rtti -fno-lto)
    if(TARGET ocelot_k_neon_pmull)
        target_compile_definitions(ocelot_k_neon_pmull PRIVATE OCELOT_SVE2=1)
    endif()
    target_sources(ocelot PRIVATE $<TARGET_OBJECTS:ocelot_sve2>)
    if(TARGET ocelot_shared)
        target_sources(ocelot_shared PRIVATE $<TARGET_OBJECTS:ocelot_sve2>)
    endif()
endif()
