cmake_minimum_required(VERSION 3.20)
project(private_join_and_compute LANGUAGES CXX)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()
# Match the Linux benchmark builds, including the SEAL target below.
add_compile_options(-march=native)

# The bootstrap script installs the paper's libOTe configuration here.
list(APPEND CMAKE_PREFIX_PATH "${CMAKE_CURRENT_SOURCE_DIR}/build/deps/install")
find_package(libOTe 2.2.0 EXACT CONFIG REQUIRED
    COMPONENTS boost circuits silentot silent_vole sse avx bitpolymul mrr)

include(FetchContent)
foreach(option SEAL_BUILD_DEPS SEAL_USE_MSGSL SEAL_USE_ZLIB SEAL_USE_ZSTD
               SEAL_BUILD_EXAMPLES SEAL_BUILD_TESTS SEAL_BUILD_BENCH)
    set(${option} OFF CACHE BOOL "" FORCE)
endforeach()
FetchContent_Declare(seal
    GIT_REPOSITORY https://github.com/microsoft/SEAL.git
    GIT_TAG 119dc32e135cb89c1062076a69310d4413ebc824
    GIT_SUBMODULES "")
FetchContent_MakeAvailable(seal)

add_library(pjc_protocol STATIC
    baseline/ot_inner_product.cpp
    volePSI/GMW/Circuit.cpp
    volePSI/GMW/Gmw.cpp
    volePSI/GMW/SilentTripleGen.cpp
    pjc/inner_product.cpp
    volePSI/RsCpsi.cpp
    volePSI/RsOpprf.cpp
    volePSI/RsOprf.cpp
    volePSI/SimpleIndex.cpp)
target_compile_features(pjc_protocol PUBLIC cxx_std_20)
target_include_directories(pjc_protocol PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(pjc_protocol PUBLIC oc::libOTe SEAL::seal)

add_executable(pjc
    bench/main.cpp
    bench/ot.cpp
    bench/af_cpsi.cpp)
target_link_libraries(pjc PRIVATE pjc_protocol)

include(CTest)
if(BUILD_TESTING)
    add_test(NAME modular COMMAND pjc modular -n 1024)
    add_test(NAME integer COMMAND pjc integer -n 1024 -identical -maxPayload)
    add_test(NAME ot_modular COMMAND pjc ot-modular -n 1024)
    add_test(NAME ot_integer COMMAND pjc ot-integer -n 1024 -identical -maxPayload -stages)
    set_tests_properties(ot_integer PROPERTIES PASS_REGULAR_EXPRESSION "Plaintext reference check passed")
endif()
