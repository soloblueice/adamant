cmake_minimum_required(VERSION 3.16)
project(adamant VERSION 1.0.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

option(ADAMANT_BUILD_TESTS "Build unit and integration test suites" ON)
option(ADAMANT_BUILD_EXAMPLES "Build standalone example demos" ON)

add_library(adamant STATIC
    src/common/zeroize.c
    src/common/randombytes.c
    src/common/sha256.c
    src/common/sha512.c
    src/common/fips202.c
    src/mlkem/reduce.c
    src/mlkem/ntt.c
    src/mlkem/poly.c
    src/mlkem/indcpa.c
    src/mlkem/kem.c
    src/mldsa/mldsa_ntt.c
    src/mldsa/mldsa_packing.c
    src/mldsa/mldsa.c
    src/fndsa/fndsa.c
    src/slhdsa/slhdsa.c
    src/aigis/aigis.c
    src/lac/lac.c
    src/scloudplus/scloudplus.c
    src/hbs/bds.c
    src/hbs/lmots_lms.c
    src/hbs/xmss.c
    src/hbs/hbs_api.c
    src/hbs/hbs_persist.c
)

target_include_directories(adamant
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
)

if(WIN32)
    target_link_libraries(adamant PUBLIC advapi32)
endif()

if(MSVC)
    target_compile_options(adamant PRIVATE /W4)
else()
    target_compile_options(adamant PRIVATE -Wall -Wextra -Werror)
endif()

if(ADAMANT_BUILD_TESTS)
    enable_testing()
    foreach(t test_pqccore test_hbs_matrix test_acvp_lms test_mldsa test_fndsa test_slhdsa test_aigis test_lac test_scloudplus)
        add_executable(${t} tests/${t}.c)
        target_link_libraries(${t} PRIVATE adamant)
        add_test(NAME ${t} COMMAND ${t})
    endforeach()
endif()

if(ADAMANT_BUILD_EXAMPLES)
    foreach(ex demo_mlkem demo_hbs_bds demo_hbs_nvsram_frng)
        add_executable(${ex} examples/${ex}.c)
        target_link_libraries(${ex} PRIVATE adamant)
    endforeach()
endif()
