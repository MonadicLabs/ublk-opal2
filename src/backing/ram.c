/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * ram.c — RAM-backed (volatile) storage implementation for ublk-opal2
 *
 * Uses MAP_ANONYMOUS|MAP_SHARED so that multiple ublk queue threads
 * (one per CPU, see CLAUDE.md §Architecture) all see the same memory.
 * MAP_SHARED (vs MAP_PRIVATE) is chosen so that a future fork()-based
 * model would work correctly; it has no practical cost for anonymous maps.
 *
 * flush() is a no-op: there is nothing to sync since there is no
 * backing file.  read/write do bounds checking and memcpy.
 */

#define _GNU_SOURCE

#include "ram.h"

#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

/* ------------------------------------------------------------------ */
/* Private state                                                        */
/* ------------------------------------------------------------------ */

typedef struct {
    void   *mem;   /* mmap base pointer                */
    size_t  size;  /* length passed to mmap (== capacity) */
} ram_priv_t;

/* ------------------------------------------------------------------ */
/* vtable implementations                                              */
/* ------------------------------------------------------------------ */

static int ram_read(backing_store_t *bs, uint64_t offset, void *buf, size_t len)
{
    ram_priv_t *p = (ram_priv_t *)bs->priv;

    if (len == 0)
        return 0;
    if (offset + len > bs->capacity)
        return -ERANGE;

    memcpy(buf, (uint8_t *)p->mem + offset, len);
    return 0;
}

static int ram_write(backing_store_t *bs, uint64_t offset, const void *buf, size_t len)
{
    ram_priv_t *p = (ram_priv_t *)bs->priv;

    if (len == 0)
        return 0;
    if (offset + len > bs->capacity)
        return -ERANGE;

    memcpy((uint8_t *)p->mem + offset, buf, len);
    return 0;
}

/* flush is a no-op for volatile RAM storage */
static int ram_flush(backing_store_t *bs)
{
    (void)bs;
    return 0;
}

static void ram_close(backing_store_t *bs)
{
    ram_priv_t *p = (ram_priv_t *)bs->priv;
    if (p->mem && p->mem != MAP_FAILED)
        munmap(p->mem, p->size);
    free(p);
    free(bs);
}

/* ------------------------------------------------------------------ */
/* Constructor                                                          */
/* ------------------------------------------------------------------ */

backing_store_t *backing_ram_create(uint64_t size)
{
    if (size == 0) {
        errno = EINVAL;
        return NULL;
    }

    backing_store_t *bs = calloc(1, sizeof(*bs));
    if (!bs)
        return NULL;

    ram_priv_t *p = calloc(1, sizeof(*p));
    if (!p)
        goto err_bs;

    /*
     * MAP_ANONYMOUS|MAP_SHARED gives us a zero-initialised region
     * shared across threads in the same process.  No file descriptor
     * is required (pass -1).
     */
    p->mem  = mmap(NULL, (size_t)size, PROT_READ | PROT_WRITE,
                   MAP_ANONYMOUS | MAP_SHARED, -1, 0);
    if (p->mem == MAP_FAILED)
        goto err_priv;

    p->size = (size_t)size;

    bs->read     = ram_read;
    bs->write    = ram_write;
    bs->flush    = ram_flush;
    bs->close    = ram_close;
    bs->capacity = size;
    bs->priv     = p;
    return bs;

err_priv:
    free(p);
err_bs:
    free(bs);
    return NULL;
}
