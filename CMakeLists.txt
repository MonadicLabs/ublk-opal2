cmake_minimum_required(VERSION 3.22)
project(ublk-opal2 C)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

# ------------------------------------------------------------------ #
# Build options                                                        #
# ------------------------------------------------------------------ #

option(ENABLE_ENCRYPT    "Enable AES-256-XTS backing store encryption" OFF)
option(ENABLE_FUZZ       "Build libFuzzer harness"                      OFF)
option(ENABLE_SANITIZERS "Enable ASan + UBSan"                          OFF)

set(BACKING_DEFAULT "file" CACHE STRING "Default backing type (file, ram, null)")
set_property(CACHE BACKING_DEFAULT PROPERTY STRINGS file ram null)

# ------------------------------------------------------------------ #
# Global compiler / linker flags                                       #
# ------------------------------------------------------------------ #

add_compile_options(-Wall -Wextra -Werror)

if(ENABLE_SANITIZERS)
    add_compile_options(-fsanitize=address,undefined)
    add_link_options(-fsanitize=address,undefined)
endif()

# ------------------------------------------------------------------ #
# Find dependencies                                                    #
# ------------------------------------------------------------------ #

find_package(PkgConfig REQUIRED)

pkg_check_modules(GCRYPT REQUIRED libgcrypt)
pkg_check_modules(CBOR   REQUIRED libcbor)
pkg_check_modules(FUSE3  fuse3)

if(FUSE3_FOUND)
    message(STATUS "libfuse3 found: building the CUSE NVMe frontend")
else()
    message(STATUS "libfuse3 not found: CUSE NVMe frontend disabled")
endif()

# Third-party submodules: ublksrv and liburing
# Include paths for the submodule headers
set(UBLKSRV_INCLUDE_DIR ${CMAKE_CURRENT_SOURCE_DIR}/third_party/ublksrv/include)
set(UBLKSRV_TARGETS_INCLUDE_DIR ${CMAKE_CURRENT_SOURCE_DIR}/third_party/ublksrv/targets/include)
set(LIBURING_INCLUDE_DIR ${CMAKE_CURRENT_SOURCE_DIR}/third_party/liburing/src/include)

# Pre-built liburing library
set(LIBURING_LIBRARY ${CMAKE_CURRENT_SOURCE_DIR}/third_party/liburing/src/liburing.a)

# ------------------------------------------------------------------ #
# Backing store sources (shared between main binary and tests)         #
# ------------------------------------------------------------------ #

set(BACKING_SOURCES
    src/backing/file.c
    src/backing/ram.c
    src/backing/null.c
)

# ------------------------------------------------------------------ #
# OPAL2 engine sources (shared between main binary and fuzz target)   #
# ------------------------------------------------------------------ #

set(OPAL2_SOURCES
    src/opal2/engine.c
    src/opal2/discovery.c
    src/opal2/session.c
    src/opal2/admin_sp.c
    src/opal2/locking_sp.c
    src/opal2/crypto.c
    src/opal2/state.c
)

# ------------------------------------------------------------------ #
# Main executable                                                      #
# ------------------------------------------------------------------ #

add_executable(ublk-opal2
    src/main.c
    src/ublk_handler.c
    src/ublk_json_stubs.c
    src/nvme_passthrough.c
    src/nvme_emul.c
    src/nvme_cuse.c
    src/shadow_mbr.c
    ${OPAL2_SOURCES}
    ${BACKING_SOURCES}
)

target_include_directories(ublk-opal2
    PRIVATE
        src
        ${GCRYPT_INCLUDE_DIRS}
        ${CBOR_INCLUDE_DIRS}
        ${UBLKSRV_INCLUDE_DIR}
        ${UBLKSRV_TARGETS_INCLUDE_DIR}
        ${LIBURING_INCLUDE_DIR}
        ${FUSE3_INCLUDE_DIRS}
)

target_link_libraries(ublk-opal2
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/third_party/ublksrv/lib/.libs/libublksrv_la-ublksrv.o
        ${CMAKE_CURRENT_SOURCE_DIR}/third_party/ublksrv/lib/.libs/libublksrv_la-ublksrv_aio.o
        ${CMAKE_CURRENT_SOURCE_DIR}/third_party/ublksrv/lib/.libs/libublksrv_la-ublksrv_batch.o
        ${CMAKE_CURRENT_SOURCE_DIR}/third_party/ublksrv/lib/.libs/libublksrv_la-ublksrv_cmd.o
        ${CMAKE_CURRENT_SOURCE_DIR}/third_party/ublksrv/lib/.libs/libublksrv_la-utils.o
        ${LIBURING_LIBRARY}
        ${GCRYPT_LIBRARIES}
        ${CBOR_LIBRARIES}
        pthread
)

target_compile_definitions(ublk-opal2
    PRIVATE
        BACKING_DEFAULT="${BACKING_DEFAULT}"
        $<$<BOOL:${ENABLE_ENCRYPT}>:ENABLE_ENCRYPT=1>
        $<$<BOOL:${FUSE3_FOUND}>:HAVE_CUSE=1>
)

if(FUSE3_FOUND)
    target_link_libraries(ublk-opal2 PRIVATE ${FUSE3_LIBRARIES})
endif()

# ------------------------------------------------------------------ #
# Unit tests                                                           #
# ------------------------------------------------------------------ #

enable_testing()

add_executable(test_shadow_mbr
    tests/unit/test_shadow_mbr.c
    src/shadow_mbr.c
    ${BACKING_SOURCES}
    src/opal2/state.c
    src/opal2/crypto.c
)

target_include_directories(test_shadow_mbr
    PRIVATE
        src
        ${GCRYPT_INCLUDE_DIRS}
        ${CBOR_INCLUDE_DIRS}
)

target_link_libraries(test_shadow_mbr
    PRIVATE
        ${GCRYPT_LIBRARIES}
        ${CBOR_LIBRARIES}
)

add_test(NAME unit_shadow_mbr COMMAND test_shadow_mbr)
set_tests_properties(unit_shadow_mbr PROPERTIES LABELS "unit")

# ------------------------------------------------------------------ #
# OPAL2 engine unit tests                                              #
# ------------------------------------------------------------------ #

add_executable(test_opal2_engine
    tests/unit/test_opal2_engine.c
    ${OPAL2_SOURCES}
    src/nvme_emul.c
    src/nvme_passthrough.c
    src/backing/ram.c
    src/backing/null.c
)

target_include_directories(test_opal2_engine
    PRIVATE
        src
        ${GCRYPT_INCLUDE_DIRS}
        ${CBOR_INCLUDE_DIRS}
)

target_link_libraries(test_opal2_engine
    PRIVATE
        ${GCRYPT_LIBRARIES}
        ${CBOR_LIBRARIES}
)

add_test(NAME unit_opal2_engine COMMAND test_opal2_engine)
set_tests_properties(unit_opal2_engine PROPERTIES LABELS "unit")

# ------------------------------------------------------------------ #
# Fuzz target (requires -DENABLE_FUZZ=ON)                             #
# ------------------------------------------------------------------ #

if(ENABLE_FUZZ)
    add_executable(fuzz_opal_payload
        tests/fuzz/fuzz_opal_payload.c
        ${OPAL2_SOURCES}
        src/backing/ram.c
        src/backing/null.c
    )

    target_include_directories(fuzz_opal_payload
        PRIVATE
            src
            ${GCRYPT_INCLUDE_DIRS}
            ${CBOR_INCLUDE_DIRS}
    )

    target_link_libraries(fuzz_opal_payload
        PRIVATE
            ${GCRYPT_LIBRARIES}
            ${CBOR_LIBRARIES}
    )

    # libFuzzer requires these flags on both compile and link steps.
    # Note: do NOT add -fsanitize=fuzzer to the main binary.
    target_compile_options(fuzz_opal_payload PRIVATE -fsanitize=fuzzer,address)
    target_link_options(fuzz_opal_payload    PRIVATE -fsanitize=fuzzer,address)
endif()

# ------------------------------------------------------------------ #
# clang-format target                                                  #
# ------------------------------------------------------------------ #

find_program(CLANG_FORMAT clang-format)
if(CLANG_FORMAT)
    file(GLOB_RECURSE ALL_C_SOURCES
        src/*.c
        src/*.h
        tests/unit/*.c
        tests/fuzz/*.c
    )
    add_custom_target(fmt
        COMMAND ${CLANG_FORMAT} -i ${ALL_C_SOURCES}
        COMMENT "Formatting source files with clang-format"
        VERBATIM
    )
endif()
