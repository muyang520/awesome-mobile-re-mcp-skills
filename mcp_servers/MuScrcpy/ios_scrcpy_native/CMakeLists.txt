cmake_minimum_required(VERSION 3.16)
if(APPLE)
    project(ios-scrcpy LANGUAGES C OBJC)
else()
    project(ios-scrcpy LANGUAGES C)
endif()

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

find_package(PkgConfig QUIET)

# 1. Locate SDL2 (works on Windows vcpkg/MSYS2, Linux apt/dnf/pacman, macOS Homebrew)
find_package(SDL2 CONFIG QUIET)
if(TARGET SDL2::SDL2)
    set(SDL2_TARGET SDL2::SDL2)
elseif(PkgConfig_FOUND)
    pkg_check_modules(SDL2 REQUIRED IMPORTED_TARGET sdl2)
    set(SDL2_TARGET PkgConfig::SDL2)
else()
    find_path(SDL2_INC NAMES SDL.h PATH_SUFFIXES SDL2)
    find_library(SDL2_LIB NAMES SDL2)
    if(NOT SDL2_INC OR NOT SDL2_LIB)
        message(FATAL_ERROR "SDL2 not found. Install SDL2 (Windows: vcpkg/MSYS2, Linux: libsdl2-dev, macOS: brew install sdl2).")
    endif()
    add_library(SDL2_MANUAL INTERFACE)
    target_include_directories(SDL2_MANUAL INTERFACE "${SDL2_INC}")
    target_link_libraries(SDL2_MANUAL INTERFACE "${SDL2_LIB}")
    set(SDL2_TARGET SDL2_MANUAL)
endif()

if(APPLE)
    # macOS uses Apple native VideoToolbox (hardware GPU H.264) + CoreMediaIO (unjailbroken USB watch)
    # -> ZERO FFmpeg dependency on macOS!
    add_executable(ios-scrcpy
        src/main.c
        src/net.c
        src/video_mac.m
        src/input_queue.c
    )
    set_source_files_properties(src/video_mac.m PROPERTIES COMPILE_FLAGS "-fobjc-arc")
    target_link_libraries(ios-scrcpy PRIVATE
        ${SDL2_TARGET}
        m
        "-framework VideoToolbox"
        "-framework CoreMedia"
        "-framework CoreVideo"
        "-framework CoreMediaIO"
        "-framework AVFoundation"
        "-framework Foundation"
    )
    target_compile_options(ios-scrcpy PRIVATE -Wall -Wextra)
    set_target_properties(ios-scrcpy PROPERTIES
        BUILD_RPATH "@loader_path"
        INSTALL_RPATH "@loader_path"
        BUILD_WITH_INSTALL_RPATH TRUE
    )
else()
    # Windows & Linux use FFmpeg libavcodec + libavutil for H.264 decoding
    if(PkgConfig_FOUND)
        pkg_check_modules(FFMPEG QUIET IMPORTED_TARGET libavcodec libavutil)
    endif()

    if(TARGET PkgConfig::FFMPEG)
        set(FFMPEG_TARGET PkgConfig::FFMPEG)
    else()
        find_path(AVCODEC_INC NAMES libavcodec/avcodec.h HINTS "$ENV{FFMPEG_ROOT}/include")
        find_library(AVCODEC_LIB NAMES avcodec libavcodec HINTS "$ENV{FFMPEG_ROOT}/lib")
        find_library(AVUTIL_LIB NAMES avutil libavutil HINTS "$ENV{FFMPEG_ROOT}/lib")
        if(NOT AVCODEC_INC OR NOT AVCODEC_LIB OR NOT AVUTIL_LIB)
            message(FATAL_ERROR "FFmpeg (libavcodec, libavutil) not found. Install FFmpeg dev packages or set FFMPEG_ROOT.")
        endif()
        add_library(FFMPEG_MANUAL INTERFACE)
        target_include_directories(FFMPEG_MANUAL INTERFACE "${AVCODEC_INC}")
        target_link_libraries(FFMPEG_MANUAL INTERFACE "${AVCODEC_LIB}" "${AVUTIL_LIB}")
        set(FFMPEG_TARGET FFMPEG_MANUAL)
    endif()

    add_executable(ios-scrcpy
        src/main.c
        src/net.c
        src/video.c
        src/input_queue.c
    )
    target_link_libraries(ios-scrcpy PRIVATE ${SDL2_TARGET} ${FFMPEG_TARGET})

    if(WIN32)
        target_link_libraries(ios-scrcpy PRIVATE ws2_32)
        if(MSVC)
            target_compile_options(ios-scrcpy PRIVATE /W4 /utf-8 /D_CRT_SECURE_NO_WARNINGS)
        else()
            target_compile_options(ios-scrcpy PRIVATE -Wall -Wextra)
        endif()
    else()
        target_link_libraries(ios-scrcpy PRIVATE m)
        target_compile_options(ios-scrcpy PRIVATE -Wall -Wextra)
        set_target_properties(ios-scrcpy PROPERTIES
            BUILD_RPATH "$ORIGIN"
            INSTALL_RPATH "$ORIGIN"
            BUILD_WITH_INSTALL_RPATH TRUE
        )
    endif()
endif()
