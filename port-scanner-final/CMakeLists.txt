cmake_minimum_required(VERSION 3.16)
project(port_scanner LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

find_package(Boost REQUIRED)

add_executable(scanner
    src/main.cpp
    src/PortScanner.cpp
)

target_include_directories(scanner PRIVATE
    ${Boost_INCLUDE_DIRS}
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)

if(WIN32)
    target_link_libraries(scanner PRIVATE ws2_32 mswsock)
endif()

if(UNIX)
    find_package(Threads REQUIRED)
    target_link_libraries(scanner PRIVATE Threads::Threads)
endif()
