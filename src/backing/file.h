/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * file.h — File-backed storage for ublk-opal2
 *
 * Backed by a regular file on the host filesystem.  Used for both the
 * primary data image (/tmp/disk.img) and the shadow MBR store
 * (/tmp/disk.img.mbr).  Uses pread/pwrite for thread-safe I/O across
 * multiple ublk queue threads without additional locking.
 */
#pragma once

#include "backing.h"
#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * backing_file_open — open (or create) a file-backed store.
 *
 * @path:   filesystem path to the backing file
 * @size:   desired capacity in bytes
 * @create: if true, create the file and extend it to @size via
 *          posix_fallocate(3); if false, open an existing file and
 *          derive capacity from fstat(2) — @size is ignored
 *
 * Returns a heap-allocated backing_store_t on success, or NULL on
 * failure (errno is set).  The caller must eventually call bs_close().
 */
backing_store_t *backing_file_open(const char *path, uint64_t size, bool create);

#ifdef __cplusplus
}
#endif
