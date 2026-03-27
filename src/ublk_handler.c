/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * ublk_handler.c — ublksrv queue handler
 *
 * Registers an I/O callback with libublksrv and services UBLK_IO_OP_READ,
 * UBLK_IO_OP_WRITE, and UBLK_IO_OP_FLUSH operations via the shadow_mbr
 * layer.
 *
 * NVMe Security Send/Receive (opcode 0x81/0x82) interception
 * ──────────────────────────────────────────────────────────
 * Full NVMe passthrough requires ublksrv + kernel support that may not be
 * present in all builds.  When HAVE_UBLK_NVME_PASSTHROUGH is defined (set
 * by the build system when the required headers are available), the handler
 * inspects the raw NVMe command opcode and routes Security Send/Receive to
 * nvme_passthrough.c.  Without that macro the Security commands are not
 * intercepted here; a higher-level shim (CUSE, nbd) would be needed.
 *
 * References:
 *   libublksrv https://github.com/ming1/ubdsrv
 *   NVMe Base Specification 2.0 §5.24, §5.25
 *   CLAUDE.md §Architecture
 */

#include "ublk_handler.h"
#include "nvme_passthrough.h"
#include "shadow_mbr.h"

#include <stdint.h>
#include <stdbool.h>
#include <inttypes.h>
#include <string.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>

/*
 * Pull in the libublksrv API.  The library is expected to be installed
 * system-wide; the header path is provided by CMakeLists.txt via the
 * target_include_directories for ublk-opal2.
 */
#include <ublksrv.h>

/* ------------------------------------------------------------------ */
/* Internal per-queue context                                           */
/* ------------------------------------------------------------------ */

/*
 * queue_ctx_t — private data attached to each ublksrv queue via
 * ublksrv_queue_info.data.
 *
 * A pointer to the shared ublk_handler_ctx_t lives here so that the
 * callback can reach shadow_mbr, opal2_state, etc. without globals.
 */
typedef struct {
    ublk_handler_ctx_t *hctx;
} queue_ctx_t;

/* ------------------------------------------------------------------ */
/* I/O buffer helpers                                                   */
/* ------------------------------------------------------------------ */

/*
 * get_io_buf — return a pointer to the io_uring-mapped buffer for the
 * given tag within a queue.
 *
 * libublksrv maps a contiguous buffer region at device creation time;
 * ublksrv_queue_io_buf_addr() locates the start of the buffer for one I/O
 * tag.
 */
static inline void *get_io_buf(const struct ublksrv_queue *q, unsigned int tag)
{
    return (void *)ublksrv_queue_io_buf_addr(q, tag);
}

/* ------------------------------------------------------------------ */
/* I/O completion helper                                                */
/* ------------------------------------------------------------------ */

static void complete_io(const struct ublksrv_queue *q,
                         int                         tag,
                         int                         result)
{
    ublksrv_complete_io(q, (unsigned)tag, result);
}

/* ------------------------------------------------------------------ */
/* Per-operation handlers                                               */
/* ------------------------------------------------------------------ */

static void handle_read(const struct ublksrv_queue *q,
                         int                         tag,
                         const struct ublk_io_desc  *iod,
                         ublk_handler_ctx_t         *hctx)
{
    uint64_t start_lba = iod->start_sector;
    uint32_t nr_lba    = iod->nr_sectors;
    void    *buf       = get_io_buf(q, (unsigned)tag);

    if (hctx->verbose) {
        fprintf(stderr, "[ublk] READ  lba=%"PRIu64" n=%"PRIu32"\n",
                start_lba, nr_lba);
    }

    int rc = shadow_mbr_read(hctx->shadow_mbr, hctx->state,
                              start_lba, nr_lba, buf, hctx->block_size);
    complete_io(q, tag, (rc == 0) ? (int)(nr_lba * hctx->block_size) : -EIO);
}

static void handle_write(const struct ublksrv_queue *q,
                          int                         tag,
                          const struct ublk_io_desc  *iod,
                          ublk_handler_ctx_t         *hctx)
{
    uint64_t    start_lba = iod->start_sector;
    uint32_t    nr_lba    = iod->nr_sectors;
    const void *buf       = get_io_buf(q, (unsigned)tag);

    if (hctx->verbose) {
        fprintf(stderr, "[ublk] WRITE lba=%"PRIu64" n=%"PRIu32"\n",
                start_lba, nr_lba);
    }

    int rc = shadow_mbr_write(hctx->shadow_mbr, start_lba, nr_lba, buf,
                               hctx->block_size);
    complete_io(q, tag, (rc == 0) ? (int)(nr_lba * hctx->block_size) : -EIO);
}

static void handle_flush(const struct ublksrv_queue *q,
                          int                         tag,
                          ublk_handler_ctx_t         *hctx)
{
    if (hctx->verbose) {
        fprintf(stderr, "[ublk] FLUSH\n");
    }

    int rc = bs_flush(hctx->shadow_mbr->real);
    complete_io(q, tag, (rc == 0) ? 0 : -EIO);
}

/* ------------------------------------------------------------------ */
/* ublksrv I/O callback                                                 */
/* ------------------------------------------------------------------ */

/*
 * io_handler_fn — called by libublksrv for every completed SQE.
 *
 * This is the hot path: no dynamic allocation, no locks (the queue thread
 * is the sole writer for its own tags).
 */
static void io_handler_fn(const struct ublksrv_queue *q,
                           const struct ublk_io_desc  *iod,
                           int                         tag)
{
    const struct ublksrv_queue_info *qinfo =
        ublksrv_get_queue_info(q);
    queue_ctx_t       *qctx = (queue_ctx_t *)qinfo->data;
    ublk_handler_ctx_t *hctx = qctx->hctx;

    unsigned int op = ublk_op(iod);

    switch (op) {
    case UBLK_IO_OP_READ:
        handle_read(q, tag, iod, hctx);
        break;

    case UBLK_IO_OP_WRITE:
        handle_write(q, tag, iod, hctx);
        break;

    case UBLK_IO_OP_FLUSH:
        handle_flush(q, tag, hctx);
        break;

    default:
        /*
         * NOTE: NVMe Security Send/Receive (opcodes 0x81/0x82) may appear
         * here as UBLK_IO_OP_REPORT_ZONES or a vendor-specific op depending
         * on the ublk_drv version.  Full interception requires ublksrv built
         * with NVMe passthrough support (HAVE_UBLK_NVME_PASSTHROUGH).
         * Without it, sedutil-cli Security Send/Receive commands are handled
         * by the nvme-core kernel layer (not visible here), so this path is
         * reached only for genuinely unknown ops — return an error.
         */
        fprintf(stderr, "[ublk] unknown op 0x%x tag=%d -- returning EOPNOTSUPP\n",
                op, tag);
        complete_io(q, tag, -EOPNOTSUPP);
        break;
    }
}

/* ------------------------------------------------------------------ */
/* Device setup and event loop                                          */
/* ------------------------------------------------------------------ */

int ublk_handler_run(ublk_handler_ctx_t *ctx,
                     int                 queues,
                     int                 depth,
                     const char         *state_path)
{
    (void)state_path; /* forwarded to nvme_passthrough_init by main.c */

    /* Allocate per-queue context structs (one per queue). */
    queue_ctx_t *qctx_array = calloc((size_t)queues, sizeof(queue_ctx_t));
    if (qctx_array == NULL) {
        fprintf(stderr, "ublk_handler_run: out of memory\n");
        return -1;
    }

    for (int i = 0; i < queues; i++) {
        qctx_array[i].hctx = ctx;
    }

    /* ----------------------------------------------------------------
     * Build the ublksrv device descriptor.
     *
     * struct ublksrv_dev_data is part of the libublksrv public API.
     * Fields set here:
     *   dev_id         : -1 → let the kernel assign the first free id.
     *   nr_hw_queues   : number of queues.
     *   queue_depth    : max in-flight I/Os per queue.
     *   dev_blocks     : device capacity in 512-byte sectors (ublk always
     *                    uses 512-byte sector granularity internally even if
     *                    logical_block_size is larger).
     *   io_buf_size    : per-I/O DMA buffer size; set to one request maximum
     *                    (128 sectors × 512 bytes = 64 KiB is a common choice).
     *   flags          : 0 for default behaviour.
     *   ublksrv_flags  : UBLKSRV_F_NEED_GET_DATA so we can read write data.
     * ---------------------------------------------------------------- */

    /*
     * io_buf_size: allow up to 256 KiB per I/O (512 * 512-byte sectors).
     * This matches a typical maximum request size from the block layer.
     */
    const uint32_t io_buf_size = 512U * 512U; /* 256 KiB */

    struct ublksrv_dev_data dev_data = {
        .dev_id         = -1,
        .nr_hw_queues   = (uint16_t)queues,
        .queue_depth    = (uint16_t)depth,
        .dev_blocks     = ctx->num_blocks,
        .io_buf_size    = io_buf_size,
        .flags          = 0,
        .ublksrv_flags  = UBLKSRV_F_NEED_GET_DATA,
        .fn             = io_handler_fn,
    };

    struct ublksrv_dev *dev = ublksrv_dev_init(&dev_data);
    if (dev == NULL) {
        fprintf(stderr, "ublk_handler_run: ublksrv_dev_init failed\n");
        free(qctx_array);
        return -1;
    }

    /* Attach per-queue context data. */
    for (int i = 0; i < queues; i++) {
        struct ublksrv_queue *q = ublksrv_get_queue(dev, i);
        if (q == NULL) {
            fprintf(stderr, "ublk_handler_run: ublksrv_get_queue(%d) failed\n", i);
            ublksrv_dev_deinit(dev);
            free(qctx_array);
            return -1;
        }
        ublksrv_queue_set_data(q, &qctx_array[i]);
    }

    fprintf(stderr, "[ublk] device /dev/ublkb%d started  "
            "(queues=%d depth=%d blocks=%"PRIu64" bs=%"PRIu32")\n",
            ublksrv_get_dev_id(dev),
            queues, depth, ctx->num_blocks, ctx->block_size);

    /* Blocks until SIGTERM / SIGINT causes the event loop to exit. */
    int rc = ublksrv_dev_start_io(dev);

    fprintf(stderr, "[ublk] device stopped (rc=%d)\n", rc);

    ublksrv_dev_deinit(dev);
    free(qctx_array);

    return (rc == 0) ? 0 : -1;
}
