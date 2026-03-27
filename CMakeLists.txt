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
    src/nvme_passthrough.c
    src/shadow_mbr.c
    ${OPAL2_SOURCES}
    ${BACKING_SOURCES}
)

target_include_directories(ublk-opal2
    PRIVATE
        src
        ${GCRYPT_INCLUDE_DIRS}
        ${CBOR_INCLUDE_DIRS}
)

target_link_libraries(ublk-opal2
    PRIVATE
        ublksrv
        ${GCRYPT_LIBRARIES}
        ${CBOR_LIBRARIES}
        pthread
)

target_compile_definitions(ublk-opal2
    PRIVATE
        BACKING_DEFAULT="${BACKING_DEFAULT}"
        $<$<BOOL:${ENABLE_ENCRYPT}>:ENABLE_ENCRYPT=1>
)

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
