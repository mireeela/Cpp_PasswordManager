cmake_minimum_required(VERSION 3.14)
project(main VERSION 0.1.0)

find_package(unofficial-sodium CONFIG REQUIRED)

add_executable(main main.cpp)

target_link_libraries(main PRIVATE unofficial-sodium::sodium)