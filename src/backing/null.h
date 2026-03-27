/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * null.h — Null (discard) storage for ublk-opal2
 *
 * Reads always return zeros; writes are silently discarded.  Used with
 * --backing-null for performance benchmarking of the ublk/OPAL2 path
 * without any I/O overhead, and as a convenient stand-in during fuzzing
 * (ENABLE_FUZZ builds, see CMakeLists.txt).
 */
#pragma once

#include "backing.h"
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * backing_null_create — create a null backing store of @size bytes.
 *
 * @size: reported capacity in bytes (no memory is actually allocated
 *        for data storage)
 *
 * Returns a heap-allocated backing_store_t on success, or NULL on
 * failure.  The caller must eventually call bs_close().
 */
backing_store_t *backing_null_create(uint64_t size);

#ifdef __cplusplus
}
#endif
