# Ocelot Minimal iOS / iOS-Simulator CMake Toolchain
# Copyright (c) 2026 Christopher A. Taylor.  All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
#
# Supported -DPLATFORM=<value>:
#   OS64            - iPhoneOS device (arm64)
#   SIMULATORARM64  - iPhoneSimulator on Apple Silicon (arm64)
#   SIMULATOR64     - iPhoneSimulator on Intel (x86_64)
#
# Optional:
#   -DDEPLOYMENT_TARGET=14.0 (default: 14.0)

if(NOT DEFINED PLATFORM OR "${PLATFORM}" STREQUAL "")
    set(PLATFORM "OS64")
endif()

if(NOT DEFINED DEPLOYMENT_TARGET OR "${DEPLOYMENT_TARGET}" STREQUAL "")
    set(DEPLOYMENT_TARGET "14.0")
endif()

set(CMAKE_SYSTEM_NAME iOS)
set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)

if(PLATFORM STREQUAL "OS64")
    set(_OCELOT_IOS_SDK "iphoneos")
    set(_OCELOT_IOS_ARCH "arm64")
    set(_OCELOT_IOS_TRIPLE "arm64-apple-ios${DEPLOYMENT_TARGET}")
elseif(PLATFORM STREQUAL "SIMULATORARM64")
    set(_OCELOT_IOS_SDK "iphonesimulator")
    set(_OCELOT_IOS_ARCH "arm64")
    set(_OCELOT_IOS_TRIPLE "arm64-apple-ios${DEPLOYMENT_TARGET}-simulator")
elseif(PLATFORM STREQUAL "SIMULATOR64")
    set(_OCELOT_IOS_SDK "iphonesimulator")
    set(_OCELOT_IOS_ARCH "x86_64")
    set(_OCELOT_IOS_TRIPLE "x86_64-apple-ios${DEPLOYMENT_TARGET}-simulator")
else()
    message(FATAL_ERROR "Unsupported PLATFORM='${PLATFORM}'. Expected OS64, SIMULATORARM64, or SIMULATOR64.")
endif()

set(CMAKE_SYSTEM_PROCESSOR "${_OCELOT_IOS_ARCH}")
set(CMAKE_OSX_ARCHITECTURES "${_OCELOT_IOS_ARCH}" CACHE STRING "Target iOS architecture" FORCE)
set(CMAKE_OSX_DEPLOYMENT_TARGET "${DEPLOYMENT_TARGET}" CACHE STRING "Minimum iOS deployment version" FORCE)

if(CMAKE_HOST_APPLE)
    execute_process(
        COMMAND xcrun --sdk "${_OCELOT_IOS_SDK}" --show-sdk-path
        OUTPUT_VARIABLE _OCELOT_SDK_PATH
        OUTPUT_STRIP_TRAILING_WHITESPACE
        RESULT_VARIABLE _OCELOT_SDK_RC
    )
    if(_OCELOT_SDK_RC EQUAL 0 AND EXISTS "${_OCELOT_SDK_PATH}")
        set(CMAKE_OSX_SYSROOT "${_OCELOT_SDK_PATH}" CACHE PATH "iOS SDK sysroot" FORCE)
    else()
        set(CMAKE_OSX_SYSROOT "${_OCELOT_IOS_SDK}" CACHE STRING "iOS SDK name" FORCE)
    endif()

    if(NOT CMAKE_C_COMPILER)
        execute_process(
            COMMAND xcrun --sdk "${_OCELOT_IOS_SDK}" --find clang
            OUTPUT_VARIABLE _OCELOT_CLANG
            OUTPUT_STRIP_TRAILING_WHITESPACE
        )
        if(_OCELOT_CLANG)
            set(CMAKE_C_COMPILER "${_OCELOT_CLANG}" CACHE FILEPATH "iOS C compiler")
        endif()
    endif()

    if(NOT CMAKE_CXX_COMPILER)
        execute_process(
            COMMAND xcrun --sdk "${_OCELOT_IOS_SDK}" --find clang++
            OUTPUT_VARIABLE _OCELOT_CLANGXX
            OUTPUT_STRIP_TRAILING_WHITESPACE
        )
        if(_OCELOT_CLANGXX)
            set(CMAKE_CXX_COMPILER "${_OCELOT_CLANGXX}" CACHE FILEPATH "iOS C++ compiler")
        endif()
    endif()
else()
    set(CMAKE_OSX_SYSROOT "${_OCELOT_IOS_SDK}" CACHE STRING "iOS SDK name" FORCE)
endif()

set(CMAKE_C_FLAGS_INIT "-target ${_OCELOT_IOS_TRIPLE}")
set(CMAKE_CXX_FLAGS_INIT "-target ${_OCELOT_IOS_TRIPLE}")

set(CMAKE_MACOSX_BUNDLE OFF CACHE BOOL "Disable app bundles for library/CLI targets" FORCE)
set(CMAKE_XCODE_ATTRIBUTE_CODE_SIGNING_REQUIRED "NO" CACHE STRING "" FORCE)
set(CMAKE_XCODE_ATTRIBUTE_CODE_SIGNING_ALLOWED "NO" CACHE STRING "" FORCE)
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)

list(APPEND CMAKE_TRY_COMPILE_PLATFORM_VARIABLES PLATFORM DEPLOYMENT_TARGET)
