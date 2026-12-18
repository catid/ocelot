cmake_minimum_required(VERSION 3.22)

project(ocelot
    VERSION 1.0.1
    LANGUAGES C CXX
)

option(OCELOT_BUILD_SHARED "Build shared library libocelot.so with OCELOT_1.0 version script" ON)
option(OCELOT_BUILD_TESTS "Build C99 ABI & C++20 unit/differential test suite" ON)
option(OCELOT_BUILD_BENCH "Build native OCELOT01 JSONL benchmark adapter (requires OpenSSL libcrypto)" OFF)
option(OCELOT_BUILD_FUZZERS "Build Clang libFuzzer wire and API harness" OFF)
option(OCELOT_ENABLE_PGO "Enable Profile-Guided Optimization (OFF by default per AGENTS.md)" OFF)
option(OCELOT_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" ON)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(CMAKE_INTERPROCEDURAL_OPTIMIZATION OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

set(OCELOT_COMMON_CXX_FLAGS "")
set(OCELOT_BASELINE_ISA_FLAGS "")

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

    # Baseline TUs MUST NEVER emit VEX/EVEX/SIMD/BMI/Crypto instructions
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64)$")
        list(APPEND OCELOT_BASELINE_ISA_FLAGS
            -mno-mmx -mno-sse -mno-sse2 -mno-ssse3 -mno-sse4.1 -mno-sse4.2 -mno-avx -mno-avx2
            -mno-avx512f -mno-pclmul -mno-aes -mno-gfni -mno-vpclmulqdq -mno-vaes
            -mno-bmi -mno-bmi2 -mno-lzcnt -mno-popcnt -mno-fma -mno-f16c -mno-movbe -mno-adx
        )
    elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64)$")
        list(APPEND OCELOT_BASELINE_ISA_FLAGS -march=armv8-a+nosimd+nocrypto -mgeneral-regs-only)
    endif()
endif()

# Core & scalar object library (compiled strictly with baseline ISA flags!)
set(OCELOT_CORE_SOURCES
    src/core/ocelot_dispatch.cpp
    src/core/ocelot_api.cpp
    src/kernels/ocelot_kernels_scalar.cpp
)

foreach(_opt_core IN ITEMS
    src/core/ocelot_wire.cpp
    src/core/ocelot_slab_builder.cpp
    src/core/ocelot_peel_decoder.cpp
    src/core/ocelot_pinsketch.cpp
)
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/${_opt_core}")
        list(APPEND OCELOT_CORE_SOURCES "${_opt_core}")
    endif()
endforeach()

add_library(ocelot_core_obj OBJECT ${OCELOT_CORE_SOURCES})
target_include_directories(ocelot_core_obj PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)
target_compile_definitions(ocelot_core_obj PRIVATE OCELOT_BUILDING OCELOT_DLL)
target_compile_options(ocelot_core_obj PRIVATE ${OCELOT_COMMON_CXX_FLAGS} ${OCELOT_BASELINE_ISA_FLAGS})

set(OCELOT_OBJ_TARGETS $<TARGET_OBJECTS:ocelot_core_obj>)
set(OCELOT_DISPATCH_DEFS "")

# Helper macro: add isolated per-TU SIMD object library automatically when source file exists
macro(ocelot_try_add_simd_tu _name _src_rel _def_name)
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/${_src_rel}")
        add_library(${_name} OBJECT "${_src_rel}")
        target_include_directories(${_name} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/include")
        target_compile_definitions(${_name} PRIVATE OCELOT_BUILDING OCELOT_DLL)
        target_compile_options(${_name} PRIVATE ${OCELOT_COMMON_CXX_FLAGS} ${ARGN})
        list(APPEND OCELOT_OBJ_TARGETS $<TARGET_OBJECTS:${_name}>)
        list(APPEND OCELOT_DISPATCH_DEFS "${_def_name}=1")
    endif()
endmacro()

if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64)$")
    ocelot_try_add_simd_tu(ocelot_k_ssse3
        src/kernels/ocelot_kernels_ssse3.cpp OCELOT_HAS_KERNEL_SSSE3
        -mssse3 -mpclmul -mno-avx -mno-avx2 -mno-avx512f -mno-aes -mno-gfni -mno-bmi -mno-bmi2)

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
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64)$")
    # Baseline ARMv8.0-A NEON: STRICTLY +simd+nocrypto (0 PMULL64, 0 AESE, 0 SHA3, 0 SVE!)
    ocelot_try_add_simd_tu(ocelot_k_neon_v80
        src/kernels/ocelot_kernels_neon_v80.cpp OCELOT_HAS_KERNEL_NEON_V80
        -march=armv8-a+simd+nocrypto)

    # Runtime-gated ARMv8 Crypto (FEAT_PMULL + FEAT_AES)
    ocelot_try_add_simd_tu(ocelot_k_neon_pmull
        src/kernels/ocelot_kernels_neon_pmull.cpp OCELOT_HAS_KERNEL_NEON_PMULL
        -march=armv8-a+simd+crypto)
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "wasm" OR EMSCRIPTEN)
    option(OCELOT_ENABLE_WASM_SIMD128 "Enable WebAssembly SIMD128 kernel TU on wasm targets" ON)
    if(OCELOT_ENABLE_WASM_SIMD128)
        ocelot_try_add_simd_tu(ocelot_k_wasm_simd128
            src/kernels/ocelot_kernels_wasm_simd128.cpp OCELOT_HAS_KERNEL_WASM_SIMD128
            -msimd128)
    endif()
endif()

if(OCELOT_DISPATCH_DEFS)
    target_compile_definitions(ocelot_core_obj PRIVATE ${OCELOT_DISPATCH_DEFS})
endif()

set(OCELOT_NEEDS_POSIX_THREADS OFF)
if(NOT WIN32 AND NOT CMAKE_SYSTEM_NAME STREQUAL "Windows" AND NOT CMAKE_SYSTEM_PROCESSOR MATCHES "wasm" AND NOT EMSCRIPTEN)
    find_package(Threads REQUIRED)
    set(OCELOT_NEEDS_POSIX_THREADS ON)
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

# Shared library target (`libocelot.so` / `ocelot::ocelot_shared` with frozen 31-export OCELOT_1.0 map)
if(OCELOT_BUILD_SHARED)
    add_library(ocelot_shared SHARED ${OCELOT_OBJ_TARGETS})
    add_library(ocelot::ocelot_shared ALIAS ocelot_shared)
    set_target_properties(ocelot_shared PROPERTIES
        OUTPUT_NAME ocelot
        VERSION ${PROJECT_VERSION}
        SOVERSION ${PROJECT_VERSION_MAJOR}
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
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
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
    add_test(NAME test_c99_abi COMMAND test_c99_abi)

    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/examples/reconcile_demo.c")
        add_executable(reconcile_demo examples/reconcile_demo.c)
        if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
            target_compile_options(reconcile_demo PRIVATE -Wall -Wextra -Wpedantic -Werror)
        endif()
        if(TARGET ocelot_shared)
            target_link_libraries(reconcile_demo PRIVATE ocelot::ocelot_shared)
        else()
            target_link_libraries(reconcile_demo PRIVATE ocelot::ocelot)
        endif()
        add_test(NAME reconcile_demo COMMAND reconcile_demo)
    endif()

    find_package(Threads REQUIRED)
    foreach(_cxx_test IN ITEMS
        test_scalar_core
        test_simd_kats
    )
        if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/${_cxx_test}.cpp")
            add_executable(${_cxx_test} "tests/${_cxx_test}.cpp")
            target_compile_options(${_cxx_test} PRIVATE ${OCELOT_COMMON_CXX_FLAGS})
            target_include_directories(${_cxx_test} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
            target_link_libraries(${_cxx_test} PRIVATE ocelot::ocelot Threads::Threads)
            add_test(NAME ${_cxx_test} COMMAND ${_cxx_test})
        endif()
    endforeach()

    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/test_adversarial_fuzz.cpp")
        add_executable(test_adversarial_fuzz tests/test_adversarial_fuzz.cpp)
        target_compile_options(test_adversarial_fuzz PRIVATE ${OCELOT_COMMON_CXX_FLAGS})
        target_link_libraries(test_adversarial_fuzz PRIVATE ocelot::ocelot Threads::Threads)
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

if(OCELOT_BUILD_FUZZERS AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/fuzz/fuzz_ocelot_wire_and_api.cpp")
    # Build isolated SanitizerCoverage-instrumented core & per-ISA SIMD objects strictly for fuzzing
    # so OCELOT_BUILD_FUZZERS=OFF production artifacts stay SHA-256 identical [P2-22]!
    add_library(ocelot_fuzz_core_obj OBJECT ${OCELOT_CORE_SOURCES})
    target_include_directories(ocelot_fuzz_core_obj PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/include")
    target_compile_definitions(ocelot_fuzz_core_obj PRIVATE OCELOT_STATIC ${OCELOT_DISPATCH_DEFS})
    target_compile_options(ocelot_fuzz_core_obj PRIVATE
        ${OCELOT_COMMON_CXX_FLAGS} ${OCELOT_BASELINE_ISA_FLAGS} -fsanitize=fuzzer-no-link)
    set(OCELOT_FUZZ_OBJ_TARGETS $<TARGET_OBJECTS:ocelot_fuzz_core_obj>)

    if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64)$")
        add_library(ocelot_fuzz_k_ssse3 OBJECT src/kernels/ocelot_kernels_ssse3.cpp)
        target_include_directories(ocelot_fuzz_k_ssse3 PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/include")
        target_compile_options(ocelot_fuzz_k_ssse3 PRIVATE ${OCELOT_COMMON_CXX_FLAGS} -fsanitize=fuzzer-no-link
            -mssse3 -mpclmul -mno-avx -mno-avx2 -mno-avx512f -mno-aes -mno-gfni -mno-bmi -mno-bmi2)

        add_library(ocelot_fuzz_k_avx2 OBJECT src/kernels/ocelot_kernels_avx2.cpp)
        target_include_directories(ocelot_fuzz_k_avx2 PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/include")
        target_compile_options(ocelot_fuzz_k_avx2 PRIVATE ${OCELOT_COMMON_CXX_FLAGS} -fsanitize=fuzzer-no-link
            -mavx2 -mpclmul -maes -mbmi -mbmi2 -mlzcnt -mpopcnt -mno-avx512f -mno-gfni -mno-vpclmulqdq -mno-vaes)

        add_library(ocelot_fuzz_k_avx2_gfni OBJECT src/kernels/ocelot_kernels_avx2_gfni.cpp)
        target_include_directories(ocelot_fuzz_k_avx2_gfni PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/include")
        target_compile_options(ocelot_fuzz_k_avx2_gfni PRIVATE ${OCELOT_COMMON_CXX_FLAGS} -fsanitize=fuzzer-no-link
            -mavx2 -mpclmul -maes -mbmi -mbmi2 -mlzcnt -mpopcnt -mgfni -mvpclmulqdq -mvaes -mno-avx512f)

        add_library(ocelot_fuzz_k_avx512 OBJECT src/kernels/ocelot_kernels_avx512.cpp)
        target_include_directories(ocelot_fuzz_k_avx512 PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/include")
        target_compile_options(ocelot_fuzz_k_avx512 PRIVATE ${OCELOT_COMMON_CXX_FLAGS} -fsanitize=fuzzer-no-link
            -mavx512f -mavx512bw -mavx512vl -mavx512dq -mpclmul -mvpclmulqdq -maes -mbmi -mbmi2 -mlzcnt -mpopcnt -mno-gfni -mno-vaes)

        add_library(ocelot_fuzz_k_avx512_gfni_vaes OBJECT src/kernels/ocelot_kernels_avx512_gfni_vaes.cpp)
        target_include_directories(ocelot_fuzz_k_avx512_gfni_vaes PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/include")
        target_compile_options(ocelot_fuzz_k_avx512_gfni_vaes PRIVATE ${OCELOT_COMMON_CXX_FLAGS} -fsanitize=fuzzer-no-link
            -mavx512f -mavx512bw -mavx512vl -mavx512dq -mpclmul -mvpclmulqdq -maes -mvaes -mgfni -mbmi -mbmi2 -mlzcnt -mpopcnt)

        list(APPEND OCELOT_FUZZ_OBJ_TARGETS
            $<TARGET_OBJECTS:ocelot_fuzz_k_ssse3>
            $<TARGET_OBJECTS:ocelot_fuzz_k_avx2>
            $<TARGET_OBJECTS:ocelot_fuzz_k_avx2_gfni>
            $<TARGET_OBJECTS:ocelot_fuzz_k_avx512>
            $<TARGET_OBJECTS:ocelot_fuzz_k_avx512_gfni_vaes>)
    elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64)$")
        add_library(ocelot_fuzz_k_neon_v80 OBJECT src/kernels/ocelot_kernels_neon_v80.cpp)
        target_include_directories(ocelot_fuzz_k_neon_v80 PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/include")
        target_compile_options(ocelot_fuzz_k_neon_v80 PRIVATE ${OCELOT_COMMON_CXX_FLAGS} -fsanitize=fuzzer-no-link
            -march=armv8-a+simd+nocrypto)

        add_library(ocelot_fuzz_k_neon_pmull OBJECT src/kernels/ocelot_kernels_neon_pmull.cpp)
        target_include_directories(ocelot_fuzz_k_neon_pmull PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/include")
        target_compile_options(ocelot_fuzz_k_neon_pmull PRIVATE ${OCELOT_COMMON_CXX_FLAGS} -fsanitize=fuzzer-no-link
            -march=armv8-a+simd+crypto)

        list(APPEND OCELOT_FUZZ_OBJ_TARGETS
            $<TARGET_OBJECTS:ocelot_fuzz_k_neon_v80>
            $<TARGET_OBJECTS:ocelot_fuzz_k_neon_pmull>)
    endif()

    add_executable(fuzz_ocelot_wire_and_api fuzz/fuzz_ocelot_wire_and_api.cpp ${OCELOT_FUZZ_OBJ_TARGETS})
    target_include_directories(fuzz_ocelot_wire_and_api PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/include")
    target_compile_definitions(fuzz_ocelot_wire_and_api PRIVATE OCELOT_STATIC)
    target_compile_options(fuzz_ocelot_wire_and_api PRIVATE ${OCELOT_COMMON_CXX_FLAGS} -fsanitize=fuzzer)
    target_link_options(fuzz_ocelot_wire_and_api PRIVATE -fsanitize=fuzzer)
    if(OCELOT_NEEDS_POSIX_THREADS)
        target_link_libraries(fuzz_ocelot_wire_and_api PRIVATE Threads::Threads)
    endif()
endif()

# Installation, pkg-config (ocelot.pc + ocelot_static.pc), and CMake package config [P2-08..10]
set(OCELOT_INSTALL_INCLUDEDIR "include")
if(DEFINED CMAKE_INSTALL_LIBDIR AND NOT "${CMAKE_INSTALL_LIBDIR}" STREQUAL "")
    set(OCELOT_INSTALL_LIBDIR "${CMAKE_INSTALL_LIBDIR}")
else()
    set(OCELOT_INSTALL_LIBDIR "lib")
endif()

file(RELATIVE_PATH OCELOT_PC_REL_PREFIX "/${OCELOT_INSTALL_LIBDIR}/pkgconfig" "/")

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
    if(DEFINED CMAKE_THREAD_LIBS_INIT AND NOT "${CMAKE_THREAD_LIBS_INIT}" STREQUAL "")
        set(OCELOT_PC_LIBS_PRIVATE "${CMAKE_THREAD_LIBS_INIT}")
    elseif(CMAKE_HAVE_PTHREADS_CREATE OR CMAKE_USE_PTHREADS_INIT)
        set(OCELOT_PC_LIBS_PRIVATE "-pthread")
    else()
        set(OCELOT_PC_LIBS_PRIVATE "")
    endif()
else()
    set(OCELOT_PC_LIBS_PRIVATE "")
endif()

install(TARGETS ${OCELOT_INSTALL_TARGETS}
    EXPORT ocelotTargets
    ARCHIVE DESTINATION "${OCELOT_INSTALL_LIBDIR}"
    LIBRARY DESTINATION "${OCELOT_INSTALL_LIBDIR}"
    RUNTIME DESTINATION "bin"
)

install(FILES "${CMAKE_CURRENT_SOURCE_DIR}/include/ocelot.h"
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
