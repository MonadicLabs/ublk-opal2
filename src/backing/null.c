/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * null.c — Null (discard) storage implementation for ublk-opal2
 *
 * read  → fills the caller's buffer with zeros (memset)
 * write → validates bounds, then discards the data silently
 * flush → no-op, always succeeds
 * close → frees the backing_store_t and its private struct
 *
 * This backend is deliberately minimal.  No private data beyond the
 * capacity stored in backing_store_t itself is required.
 */

#include "null.h"

#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------------ */
/* vtable implementations                                              */
/* ------------------------------------------------------------------ */

static int null_read(backing_store_t *bs, uint64_t offset, void *buf, size_t len)
{
    if (len == 0)
        return 0;
    if (offset + len > bs->capacity)
        return -ERANGE;

    memset(buf, 0, len);
    return 0;
}

static int null_write(backing_store_t *bs, uint64_t offset, const void *buf, size_t len)
{
    (void)buf;

    if (len == 0)
        return 0;
    if (offset + len > bs->capacity)
        return -ERANGE;

    /* Data is intentionally discarded. */
    return 0;
}

static int null_flush(backing_store_t *bs)
{
    (void)bs;
    return 0;
}

static void null_close(backing_store_t *bs)
{
    /* priv is NULL for the null backend — nothing extra to free. */
    free(bs);
}

/* ------------------------------------------------------------------ */
/* Constructor                                                          */
/* ------------------------------------------------------------------ */

backing_store_t *backing_null_create(uint64_t size)
{
    if (size == 0) {
        errno = EINVAL;
        return NULL;
    }

    backing_store_t *bs = calloc(1, sizeof(*bs));
    if (!bs)
        return NULL;

    bs->read     = null_read;
    bs->write    = null_write;
    bs->flush    = null_flush;
    bs->close    = null_close;
    bs->capacity = size;
    bs->priv     = NULL;   /* no private state needed */
    return bs;
}
