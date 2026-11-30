/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * ublk_handler.c — ublksrv I/O frontend for ublk-opal2
 *
 * Creates a ublk block device backed by the real store and services block
 * READ / WRITE / FLUSH / DISCARD operations.  READs go through the shadow
 * MBR remap layer (shadow_mbr_read); WRITEs always target the real store.
 *
 * This module implements the current libublksrv target API:
 *   - one pthread per hardware queue, each running ublksrv_process_io()
 *   - a ublksrv_tgt_type with init_tgt / handle_io_async callbacks
 *
 * Note on NVMe passthrough: a ublk device carries block I/O only, not NVMe
 * Admin commands.  The OPAL2 engine is therefore driven through the engine
 * API (see nvme_passthrough.c); exposing it to sedutil requires a transport
 * that supports Security Send/Receive (e.g. an NVMe target), not ublk.
 */

#define _GNU_SOURCE

#include "ublk_handler.h"
#include "shadow_mbr.h"

#include <errno.h>
#include <inttypes.h>
#include <grp.h>
#include <pthread.h>
#include <pwd.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include <ublksrv.h>
#include <ublk_cmd.h>

/* ------------------------------------------------------------------ */
/* Global state                                                         */
/* ------------------------------------------------------------------ */

static ublk_handler_ctx_t        *g_hctx;
static struct ublksrv_ctrl_dev   *g_ctrl_dev;
static volatile sig_atomic_t      g_stop;

/* ------------------------------------------------------------------ */
/* Queue threads                                                        */
/* ------------------------------------------------------------------ */

typedef struct {
    const struct ublksrv_dev *dev;
    int                       qid;
    pthread_t                 thread;
} queue_info_t;

/* ------------------------------------------------------------------ */
/* I/O handlers                                                         */
/* ------------------------------------------------------------------ */

static void *io_buf(const struct ublk_io_data *data)
{
    /* ublk provides a per-tag buffer in our address space. */
    return (void *)(uintptr_t)data->iod->addr;
}

static void complete(const struct ublksrv_queue *q, int tag, int rc)
{
    ublksrv_complete_io(q, (unsigned)tag, rc);
}

static void handle_read(const struct ublksrv_queue *q,
                        const struct ublk_io_data *data)
{
    const struct ublksrv_io_desc *iod = data->iod;
    uint32_t nr = iod->nr_sectors;
    int rc = shadow_mbr_read(g_hctx->shadow_mbr, g_hctx->state,
                             iod->start_sector, nr, io_buf(data),
                             g_hctx->block_size);
    if (g_hctx->verbose)
        fprintf(stderr, "[ublk] READ  lba=%" PRIu64 " n=%" PRIu32 "\n",
                (uint64_t)iod->start_sector, nr);
    complete(q, data->tag, rc == 0 ? (int)(nr * g_hctx->block_size) : -EIO);
}

static void handle_write(const struct ublksrv_queue *q,
                         const struct ublk_io_data *data)
{
    const struct ublksrv_io_desc *iod = data->iod;
    uint32_t nr = iod->nr_sectors;
    int rc = shadow_mbr_write(g_hctx->shadow_mbr, iod->start_sector, nr,
                              io_buf(data), g_hctx->block_size);
    if (g_hctx->verbose)
        fprintf(stderr, "[ublk] WRITE lba=%" PRIu64 " n=%" PRIu32 "\n",
                (uint64_t)iod->start_sector, nr);
    complete(q, data->tag, rc == 0 ? (int)(nr * g_hctx->block_size) : -EIO);
}

static void handle_flush(const struct ublksrv_queue *q,
                         const struct ublk_io_data *data)
{
    int rc = bs_flush(g_hctx->shadow_mbr->real);
    complete(q, data->tag, rc == 0 ? 0 : -EIO);
}

/*
 * Zero a sector range in the real store.  Used for DISCARD and
 * WRITE_ZEROES; chunked through a small stack buffer (no heap in hot path).
 */
static void handle_zero_range(const struct ublksrv_queue *q,
                              const struct ublk_io_data *data)
{
    const struct ublksrv_io_desc *iod = data->iod;
    uint64_t off = (uint64_t)iod->start_sector * g_hctx->block_size;
    size_t   len = (size_t)iod->nr_sectors * g_hctx->block_size;
    uint8_t  zeros[4096];
    int      rc = 0;

    memset(zeros, 0, sizeof(zeros));
    while (len > 0) {
        size_t n = len < sizeof(zeros) ? len : sizeof(zeros);
        if (bs_write(g_hctx->shadow_mbr->real, off, zeros, n) != 0) {
            rc = -EIO;
            break;
        }
        off += n;
        len -= n;
    }
    complete(q, data->tag, rc);
}

static int opal_handle_io_async(const struct ublksrv_queue *q,
                                const struct ublk_io_data *data)
{
    switch (ublksrv_get_op(data->iod)) {
    case UBLK_IO_OP_READ:
        handle_read(q, data);
        break;
    case UBLK_IO_OP_WRITE:
        handle_write(q, data);
        break;
    case UBLK_IO_OP_FLUSH:
        handle_flush(q, data);
        break;
    case UBLK_IO_OP_DISCARD:
    case UBLK_IO_OP_WRITE_ZEROES:
        handle_zero_range(q, data);
        break;
    default:
        if (g_hctx->verbose)
            fprintf(stderr, "[ublk] unsupported op 0x%x tag=%d\n",
                    ublksrv_get_op(data->iod), data->tag);
        complete(q, data->tag, -EOPNOTSUPP);
        break;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Target descriptor                                                    */
/* ------------------------------------------------------------------ */

static int opal_init_tgt(struct ublksrv_dev *dev, int type, int argc,
                         char *argv[])
{
    (void)type;
    (void)argc;
    (void)argv;

    const struct ublksrv_ctrl_dev *cdev = ublksrv_get_ctrl_dev(dev);
    const struct ublksrv_ctrl_dev_info *info = ublksrv_ctrl_get_dev_info(cdev);

    dev->tgt.dev_size       = g_hctx->num_blocks * g_hctx->block_size;
    dev->tgt.tgt_ring_depth = info->queue_depth;
    dev->tgt.nr_fds         = 0;

    return 0;
}

static struct ublksrv_tgt_type opal_tgt_type = {
    .name            = "ublk-opal2",
    .init_tgt        = opal_init_tgt,
    .handle_io_async = opal_handle_io_async,
};

/* ------------------------------------------------------------------ */
/* Device setup / teardown                                              */
/* ------------------------------------------------------------------ */

static void *queue_thread(void *arg)
{
    queue_info_t *qi = arg;
    const struct ublksrv_queue *q;

    q = ublksrv_queue_init(qi->dev, (unsigned short)qi->qid, NULL);
    if (!q) {
        fprintf(stderr, "[ublk] queue %d init failed\n", qi->qid);
        return NULL;
    }

    if (g_hctx->verbose)
        fprintf(stderr, "[ublk] queue %d started\n", qi->qid);

    while (!g_stop) {
        if (ublksrv_process_io(q) < 0)
            break;
    }

    ublksrv_queue_deinit(q);
    return NULL;
}

/*
 * Drop to "nobody" after the ublk device has been created and started.
 * The state file is chowned first so the engine can keep persisting OPAL
 * state after privileges are gone.
 */
static int drop_privileges(const char *state_path)
{
    struct passwd *pw = getpwnam("nobody");
    if (!pw) {
        fprintf(stderr, "[ublk] getpwnam(\"nobody\") failed: %s\n",
                strerror(errno));
        return -1;
    }

    if (state_path && state_path[0])
        (void)chown(state_path, pw->pw_uid, pw->pw_gid);

    if (setgroups(0, NULL) != 0 || setgid(pw->pw_gid) != 0 ||
        setuid(pw->pw_uid) != 0) {
        fprintf(stderr, "[ublk] privilege drop failed: %s\n", strerror(errno));
        return -1;
    }

    fprintf(stderr, "[ublk] dropped privileges to nobody (uid=%d gid=%d)\n",
            (int)pw->pw_uid, (int)pw->pw_gid);
    return 0;
}

static void stop_handler(int signo)
{
    (void)signo;
    g_stop = 1;
    if (g_ctrl_dev)
        ublksrv_ctrl_stop_dev(g_ctrl_dev);
}

int ublk_handler_run(ublk_handler_ctx_t *ctx,
                     int                 queues,
                     int                 depth,
                     const char         *state_path)
{
    if (ctx == NULL || queues < 1 || depth < 1)
        return -1;

    g_hctx = ctx;
    g_stop = 0;

    /* ublksrv keeps its pid file here; create it if missing. */
    (void)mkdir("/run/ublksrvd", 0755);

    const uint32_t max_io_buf = 256U * 1024U; /* 256 KiB per request */

    struct ublksrv_dev_data data = {
        .dev_id           = -1,
        .max_io_buf_bytes = max_io_buf,
        .nr_hw_queues     = (unsigned short)queues,
        .queue_depth      = (unsigned short)depth,
        .tgt_type         = "ublk-opal2",
        .tgt_ops          = &opal_tgt_type,
        .run_dir          = ublksrv_get_pid_dir(),
        .flags            = UBLK_F_NEED_GET_DATA,
    };

    struct ublksrv_ctrl_dev *ctrl = ublksrv_ctrl_init(&data);
    if (!ctrl) {
        fprintf(stderr, "[ublk] ublksrv_ctrl_init failed\n");
        return -1;
    }
    g_ctrl_dev = ctrl;

    if (ublksrv_ctrl_add_dev(ctrl) < 0) {
        fprintf(stderr, "[ublk] ublksrv_ctrl_add_dev failed\n");
        ublksrv_ctrl_deinit(ctrl);
        g_ctrl_dev = NULL;
        return -1;
    }

    const struct ublksrv_dev *dev = ublksrv_dev_init(ctrl);
    if (!dev) {
        fprintf(stderr, "[ublk] ublksrv_dev_init failed\n");
        ublksrv_ctrl_del_dev(ctrl);
        ublksrv_ctrl_deinit(ctrl);
        g_ctrl_dev = NULL;
        return -1;
    }

    /* Publish block geometry to the kernel. */
    {
        struct ublk_params p = {
            .types = UBLK_PARAM_TYPE_BASIC,
            .basic = {
                .logical_bs_shift  = 9,   /* 512 */
                .physical_bs_shift = 12,  /* 4 KiB */
                .io_opt_shift      = 12,
                .io_min_shift      = 9,
                .max_sectors       = max_io_buf >> 9,
                .dev_sectors       = dev->tgt.dev_size >> 9,
            },
        };
        if (ublksrv_ctrl_set_params(ctrl, &p) != 0)
            fprintf(stderr, "[ublk] set_params failed (continuing)\n");
    }

    signal(SIGTERM, stop_handler);
    signal(SIGINT,  stop_handler);

    queue_info_t *qi = calloc((size_t)queues, sizeof(*qi));
    if (!qi) {
        ublksrv_dev_deinit(dev);
        ublksrv_ctrl_del_dev(ctrl);
        ublksrv_ctrl_deinit(ctrl);
        g_ctrl_dev = NULL;
        return -1;
    }

    for (int i = 0; i < queues; i++) {
        qi[i].dev = dev;
        qi[i].qid = i;
        if (pthread_create(&qi[i].thread, NULL, queue_thread, &qi[i]) != 0) {
            fprintf(stderr, "[ublk] pthread_create(%d) failed\n", i);
            g_stop = 1;
            for (int j = 0; j < i; j++)
                pthread_join(qi[j].thread, NULL);
            free(qi);
            ublksrv_dev_deinit(dev);
            ublksrv_ctrl_del_dev(ctrl);
            ublksrv_ctrl_deinit(ctrl);
            g_ctrl_dev = NULL;
            return -1;
        }
    }

    if (ublksrv_ctrl_start_dev(ctrl, getpid()) < 0) {
        fprintf(stderr, "[ublk] ublksrv_ctrl_start_dev failed\n");
        g_stop = 1;
        for (int i = 0; i < queues; i++)
            pthread_join(qi[i].thread, NULL);
        free(qi);
        ublksrv_dev_deinit(dev);
        ublksrv_ctrl_del_dev(ctrl);
        ublksrv_ctrl_deinit(ctrl);
        g_ctrl_dev = NULL;
        return -1;
    }

    fprintf(stderr,
            "[ublk] device /dev/ublkb%d started "
            "(queues=%d depth=%d blocks=%" PRIu64 " bs=%" PRIu32 ")\n",
            ublksrv_ctrl_get_dev_info(ctrl)->dev_id, queues, depth,
            ctx->num_blocks, ctx->block_size);

    /* Optionally expose the namespace under the emulated controller name, so
     * tools that use /dev/<cuse>n1 (e.g. PBA dd/mount) hit the ublk store. */
    if (ctx->namespace_link && ctx->namespace_link[0]) {
        char target[64];
        snprintf(target, sizeof(target), "/dev/ublkb%d",
                 ublksrv_ctrl_get_dev_info(ctrl)->dev_id);
        (void)unlink(ctx->namespace_link);
        if (symlink(target, ctx->namespace_link) != 0)
            fprintf(stderr, "[ublk] warning: cannot link %s -> %s: %s\n",
                    ctx->namespace_link, target, strerror(errno));
        else
            fprintf(stderr, "[ublk] namespace link %s -> %s\n",
                    ctx->namespace_link, target);
    }

    if (ctx->drop_privs && drop_privileges(state_path) != 0)
        fprintf(stderr, "[ublk] warning: continuing without privilege drop\n");

    /* Block until a stop signal asks the queues to wind down. */
    for (int i = 0; i < queues; i++)
        pthread_join(qi[i].thread, NULL);

    if (ctx->namespace_link && ctx->namespace_link[0])
        (void)unlink(ctx->namespace_link);

    ublksrv_ctrl_stop_dev(ctrl);
    ublksrv_dev_deinit(dev);
    ublksrv_ctrl_del_dev(ctrl);
    ublksrv_ctrl_deinit(ctrl);
    g_ctrl_dev = NULL;
    free(qi);

    fprintf(stderr, "[ublk] device stopped\n");
    return 0;
}
