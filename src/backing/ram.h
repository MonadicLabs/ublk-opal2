/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * ram.h — RAM-backed (volatile) storage for ublk-opal2
 *
 * Backed by an anonymous shared mmap region.  All data is lost when the
 * daemon exits.  Used in unit tests (tests/unit/) and optionally as the
 * primary backing when --backing-ram is passed on the command line.
 *
 * The shadow MBR store may also be RAM-backed during testing so that no
 * files are created on the host filesystem.
 */
#pragma once

#include "backing.h"
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * backing_ram_create — allocate a RAM-backed store of @size bytes.
 *
 * @size: capacity in bytes; must be > 0
 *
 * Returns a heap-allocated backing_store_t on success, or NULL on
 * failure (errno is set).  The backing memory is zeroed on creation
 * (MAP_ANONYMOUS guarantees this on Linux).
 *
 * The caller must eventually call bs_close(), which unmaps the region.
 */
backing_store_t *backing_ram_create(uint64_t size);

#ifdef __cplusplus
}
#endif
