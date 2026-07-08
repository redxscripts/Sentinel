cmake_minimum_required(VERSION 3.20)
project(SENTINEL-AI VERSION 4.0.0 LANGUAGES CXX C)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)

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

set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)

add_subdirectory(Core)

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/RustMemory" AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/RustMemory/Cargo.toml")
    message(STATUS "Rust memory scanner found - add_subdirectory if building with Rust")
endif()

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/UI" AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/UI/SENTINEL-AI.csproj")
    message(STATUS "WinUI 3 frontend found - build separately with dotnet CLI")
endif()

enable_testing()
add_test(NAME EngineTests COMMAND SentinelEngine_Test)
add_test(NAME QuickScan COMMAND SentinelCLI --quick)
