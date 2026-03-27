/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * file.c — File-backed storage implementation for ublk-opal2
 *
 * Uses pread(2)/pwrite(2) for thread-safe positional I/O, fdatasync(2)
 * for durable flush, and posix_fallocate(3) for pre-allocation on
 * create to avoid fragmentation (important for the shadow MBR store).
 *
 * Architecture ref: CLAUDE.md §"Storage layout"
 *   /tmp/disk.img        ← real data  (backing_file_open, create=true)
 *   /tmp/disk.img.mbr    ← shadow MBR (backing_file_open, create=true)
 */

/* _POSIX_C_SOURCE for pread/pwrite/fdatasync, _GNU_SOURCE for O_NOATIME */
#define _GNU_SOURCE

#include "file.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* ------------------------------------------------------------------ */
/* Private state                                                        */
/* ------------------------------------------------------------------ */

typedef struct {
    int fd;
} file_priv_t;

/* ------------------------------------------------------------------ */
/* vtable implementations                                              */
/* ------------------------------------------------------------------ */

static int file_read(backing_store_t *bs, uint64_t offset, void *buf, size_t len)
{
    file_priv_t *p = (file_priv_t *)bs->priv;
    uint8_t *dst = (uint8_t *)buf;
    size_t remaining = len;

    if (offset + len > bs->capacity)
        return -ERANGE;

    while (remaining > 0) {
        ssize_t n = pread(p->fd, dst, remaining, (off_t)(offset + (len - remaining)));
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -errno;
        }
        if (n == 0) {
            /* Sparse region — treat as zero-fill (posix_fallocate ensures
             * the file is allocated, but defensive against truncation). */
            memset(dst, 0, remaining);
            break;
        }
        dst += n;
        remaining -= (size_t)n;
    }
    return 0;
}

static int file_write(backing_store_t *bs, uint64_t offset, const void *buf, size_t len)
{
    file_priv_t *p = (file_priv_t *)bs->priv;
    const uint8_t *src = (const uint8_t *)buf;
    size_t remaining = len;

    if (offset + len > bs->capacity)
        return -ERANGE;

    while (remaining > 0) {
        ssize_t n = pwrite(p->fd, src, remaining, (off_t)(offset + (len - remaining)));
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -errno;
        }
        if (n == 0)
            return -EIO;
        src += n;
        remaining -= (size_t)n;
    }
    return 0;
}

/*
 * file_flush — fdatasync to guarantee writes survive a power loss.
 *
 * Called after every OPAL2 state-mutating operation (MBRDone flip,
 * locking range change) per CLAUDE.md §"MBRDone auto-reset on lock".
 */
static int file_flush(backing_store_t *bs)
{
    file_priv_t *p = (file_priv_t *)bs->priv;
    if (fdatasync(p->fd) != 0)
        return -errno;
    return 0;
}

static void file_close(backing_store_t *bs)
{
    file_priv_t *p = (file_priv_t *)bs->priv;
    if (p->fd >= 0)
        close(p->fd);
    free(p);
    free(bs);
}

/* ------------------------------------------------------------------ */
/* Constructor                                                          */
/* ------------------------------------------------------------------ */

backing_store_t *backing_file_open(const char *path, uint64_t size, bool create)
{
    if (!path)
        return NULL;

    backing_store_t *bs = calloc(1, sizeof(*bs));
    if (!bs)
        return NULL;

    file_priv_t *p = calloc(1, sizeof(*p));
    if (!p)
        goto err_bs;

    p->fd = -1;

    if (create) {
        /*
         * Create or truncate the file, then pre-allocate space with
         * posix_fallocate to avoid fragmentation and to ensure that
         * later writes never fail with ENOSPC.  This matches the
         * CLAUDE.md note that ".mbr file is pre-allocated at daemon start
         * (fallocate) to avoid fragmentation".
         */
        int flags = O_RDWR | O_CREAT | O_CLOEXEC;
#ifdef O_NOATIME
        flags |= O_NOATIME;
#endif
        p->fd = open(path, flags, 0600);
        if (p->fd < 0)
            goto err_priv;

        int rc = posix_fallocate(p->fd, 0, (off_t)size);
        if (rc != 0) {
            errno = rc;
            goto err_fd;
        }

        bs->capacity = size;
    } else {
        int flags = O_RDWR | O_CLOEXEC;
#ifdef O_NOATIME
        flags |= O_NOATIME;
#endif
        p->fd = open(path, flags, 0);
        if (p->fd < 0)
            goto err_priv;

        struct stat st;
        if (fstat(p->fd, &st) != 0)
            goto err_fd;

        if (!S_ISREG(st.st_mode)) {
            errno = EINVAL;
            goto err_fd;
        }

        bs->capacity = (uint64_t)st.st_size;
    }

    bs->read  = file_read;
    bs->write = file_write;
    bs->flush = file_flush;
    bs->close = file_close;
    bs->priv  = p;
    return bs;

err_fd:
    close(p->fd);
err_priv:
    free(p);
err_bs:
    free(bs);
    return NULL;
}
