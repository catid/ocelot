# Freestanding / WASI single-threaded wasm32 CMake toolchain for Ocelot
set(CMAKE_SYSTEM_NAME Generic)
set(CMAKE_SYSTEM_VERSION 1)
set(CMAKE_SYSTEM_PROCESSOR wasm32)
set(CMAKE_CROSSCOMPILING TRUE)

if(NOT DEFINED WASI_SYSROOT)
    if(DEFINED ENV{WASI_SYSROOT} AND EXISTS "$ENV{WASI_SYSROOT}")
        set(WASI_SYSROOT "$ENV{WASI_SYSROOT}")
    elseif(EXISTS "/opt/wasi-sdk/share/wasi-sysroot")
        set(WASI_SYSROOT "/opt/wasi-sdk/share/wasi-sysroot")
    elseif(EXISTS "/usr/share/wasi-sysroot")
        set(WASI_SYSROOT "/usr/share/wasi-sysroot")
    endif()
endif()

if(DEFINED WASI_SYSROOT AND EXISTS "${WASI_SYSROOT}")
    set(CMAKE_SYSROOT "${WASI_SYSROOT}")
endif()

if(NOT DEFINED CLANG_RESOURCE_DIR)
    if(DEFINED ENV{CLANG_RESOURCE_DIR} AND EXISTS "$ENV{CLANG_RESOURCE_DIR}")
        set(CLANG_RESOURCE_DIR "$ENV{CLANG_RESOURCE_DIR}")
    endif()
endif()

find_program(OCELOT_WASM_CLANG NAMES clang-20 clang-19 clang-18 clang REQUIRED)
find_program(OCELOT_WASM_CLANGXX NAMES clang++-20 clang++-19 clang++-18 clang++ REQUIRED)
find_program(OCELOT_WASM_AR NAMES llvm-ar-20 llvm-ar-19 llvm-ar-18 llvm-ar REQUIRED)
find_program(OCELOT_WASM_RANLIB NAMES llvm-ranlib-20 llvm-ranlib-19 llvm-ranlib-18 llvm-ranlib REQUIRED)

set(CMAKE_C_COMPILER "${OCELOT_WASM_CLANG}")
set(CMAKE_CXX_COMPILER "${OCELOT_WASM_CLANGXX}")
set(CMAKE_AR "${OCELOT_WASM_AR}")
set(CMAKE_RANLIB "${OCELOT_WASM_RANLIB}")

set(CMAKE_C_COMPILER_TARGET "wasm32-wasi")
set(CMAKE_CXX_COMPILER_TARGET "wasm32-wasi")

set(_ocelot_wasm_common "-fno-pic -ffunction-sections -fdata-sections")
if(DEFINED CLANG_RESOURCE_DIR AND EXISTS "${CLANG_RESOURCE_DIR}")
    string(APPEND _ocelot_wasm_common " -resource-dir=${CLANG_RESOURCE_DIR}")
endif()

set(CMAKE_C_FLAGS_INIT "${_ocelot_wasm_common}")
set(CMAKE_CXX_FLAGS_INIT "${_ocelot_wasm_common}")
set(CMAKE_EXE_LINKER_FLAGS_INIT "-Wl,--gc-sections")

set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)
set(CMAKE_POSITION_INDEPENDENT_CODE OFF)
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)

list(APPEND CMAKE_TRY_COMPILE_PLATFORM_VARIABLES WASI_SDK_PREFIX WASI_SYSROOT CLANG_RESOURCE_DIR)
