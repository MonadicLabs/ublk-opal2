/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * backing.h — Backing store abstraction for ublk-opal2
 *
 * All storage subsystems (file, RAM, null) implement this interface.
 * The shadow MBR store and the real data store are both backing_store_t
 * instances — the shadow_mbr layer selects between them at read time.
 *
 * Thread safety: individual implementations are responsible for their own
 * locking if accessed from multiple ublk queue threads.  The file backend
 * uses pread/pwrite which are inherently thread-safe on Linux.  The RAM
 * backend uses a single mmap region — concurrent writes to disjoint regions
 * are safe; callers must serialise overlapping writes themselves.
 */
#pragma once

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------ */
/* Backing store vtable                                                 */
/* ------------------------------------------------------------------ */

typedef struct backing_store {
    /**
     * read — read @len bytes from @offset into @buf.
     *
     * Returns 0 on success, -errno on failure.
     * Partial reads are treated as errors; the implementation must loop
     * internally until all bytes are delivered or an error occurs.
     */
    int (*read)(struct backing_store *bs, uint64_t offset, void *buf, size_t len);

    /**
     * write — write @len bytes from @buf to @offset.
     *
     * Returns 0 on success, -errno on failure.
     * As with read, partial writes are retried internally.
     */
    int (*write)(struct backing_store *bs, uint64_t offset, const void *buf, size_t len);

    /**
     * flush — durably commit all previous writes.
     *
     * Returns 0 on success, -errno on failure.
     * For RAM and null backends this is a no-op that always returns 0.
     * For the file backend this calls fdatasync(2).
     *
     * The OPAL2 state machine calls flush after every MBRDone / locking
     * state transition to guarantee power-loss safety (CLAUDE.md §Shadow MBR).
     */
    int (*flush)(struct backing_store *bs);

    /**
     * close — release all resources.
     *
     * After this call the pointer is invalid and must not be used.
     */
    void (*close)(struct backing_store *bs);

    /** Total capacity of this store in bytes. */
    uint64_t capacity;

    /** Implementation-private data (fd, mmap pointer, etc.). */
    void *priv;
} backing_store_t;

/* ------------------------------------------------------------------ */
/* Convenience wrappers                                                 */
/* ------------------------------------------------------------------ */

static inline int bs_read(backing_store_t *bs, uint64_t offset, void *buf, size_t len)
{
    return bs->read(bs, offset, buf, len);
}

static inline int bs_write(backing_store_t *bs, uint64_t offset, const void *buf, size_t len)
{
    return bs->write(bs, offset, buf, len);
}

static inline int bs_flush(backing_store_t *bs)
{
    return bs->flush(bs);
}

static inline void bs_close(backing_store_t *bs)
{
    bs->close(bs);
}

#ifdef __cplusplus
}
#endif
