cmake_minimum_required(VERSION 3.20)
project(SentinelAI_Engine VERSION 4.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(MSVC)
    set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} /std:c++latest")
    set(CMAKE_CXX_FLAGS_RELEASE "${CMAKE_CXX_FLAGS_RELEASE} /O2 /GL /DNDEBUG")
    set(CMAKE_CXX_FLAGS_DEBUG "${CMAKE_CXX_FLAGS_DEBUG} /Zi /DEBUG:FULL /Od /DDEBUG")
    set(CMAKE_SHARED_LINKER_FLAGS_RELEASE "${CMAKE_SHARED_LINKER_FLAGS_RELEASE} /LTCG")
    add_compile_options(/MP /W4 /utf-8 /permissive-)
    add_compile_definitions(_UNICODE UNICODE _CRT_SECURE_NO_WARNINGS WIN32_LEAN_AND_MEAN)
endif()

if(WIN32)
    add_compile_definitions(NOMINMAX WIN32_LEAN_AND_MEAN)
endif()

include_directories(${CMAKE_CURRENT_SOURCE_DIR})

set(CORE_SOURCES
    CommonTypes.h

    utils/Logger.h
    utils/Logger.cpp
    utils/HashCalculator.h
    utils/HashCalculator.cpp
    utils/FileUtils.h
    utils/FileUtils.cpp
    utils/CryptoUtils.h
    utils/CryptoUtils.cpp

    engine/SignatureScanner.h
    engine/SignatureScanner.cpp
    engine/ThreatDetector.h
    engine/ThreatDetector.cpp
    engine/ScanEngine.h
    engine/ScanEngine.cpp

    memory/MemoryScanner.h
    memory/MemoryScanner.cpp

    network/NetworkMonitor.h
    network/NetworkMonitor.cpp

    registry/RegistryScanner.h
    registry/RegistryScanner.cpp

    realtime/RealtimeMonitor.h
    realtime/RealtimeMonitor.cpp
)

add_library(SentinelEngine STATIC ${CORE_SOURCES})

target_link_libraries(SentinelEngine
    ws2_32
    iphlpapi
    advapi32
    shlwapi
    psapi
    dbghelp
)

add_executable(SentinelEngine_Test tests/EngineTests.cpp)
target_link_libraries(SentinelEngine_Test SentinelEngine)

add_executable(SentinelCLI cli/main.cpp)
target_link_libraries(SentinelCLI SentinelEngine)

if(CMAKE_BUILD_TYPE STREQUAL "Release")
    target_compile_definitions(SentinelEngine PRIVATE NDEBUG)
    target_compile_definitions(SentinelEngine_Test PRIVATE NDEBUG)
    target_compile_definitions(SentinelCLI PRIVATE NDEBUG)
else()
    target_compile_definitions(SentinelEngine PRIVATE DEBUG)
    target_compile_definitions(SentinelEngine_Test PRIVATE DEBUG)
    target_compile_definitions(SentinelCLI PRIVATE DEBUG)
endif()

install(TARGETS SentinelEngine SentinelEngine_Test SentinelCLI
    RUNTIME DESTINATION bin
    LIBRARY DESTINATION lib
    ARCHIVE DESTINATION lib
)

install(DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/ DESTINATION include/SentinelEngine
    FILES_MATCHING PATTERN "*.h"
)
