cmake_minimum_required(VERSION 3.10)
project(argus_realip CXX)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(argus_realip STATIC src/realip.cpp src/resolver.cpp)
target_include_directories(argus_realip PUBLIC include)

add_executable(argus_realip_conformance conformance.cpp)
target_link_libraries(argus_realip_conformance PRIVATE argus_realip)

enable_testing()
add_test(NAME vectors COMMAND argus_realip_conformance ${ARGUS_VECTOR})
