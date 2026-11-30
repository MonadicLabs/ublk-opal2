/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * ublk_handler.h — ublksrv queue handler for ublk-opal2
 *
 * Wraps the libublksrv callback API to service block I/O and NVMe
 * Security Send/Receive commands issued to the emulated device.
 *
 * Architecture overview
 * ─────────────────────
 * libublksrv creates one thread per ublk queue.  Each thread runs an
 * io_uring event loop and calls the registered I/O handler for every
 * completed SQE.  This module registers that handler and dispatches:
 *
 *   UBLK_IO_OP_READ  → shadow_mbr_read()
 *   UBLK_IO_OP_WRITE → shadow_mbr_write()
 *   UBLK_IO_OP_FLUSH → bs_flush() on the real backing store
 *
 * NVMe Security Send/Receive interception
 * ────────────────────────────────────────
 * sedutil-cli issues ioctl(NVME_IOCTL_IO_CMD) on /dev/ngN (the NVMe
 * generic character device created by ublk_drv alongside /dev/ublkbN).
 * The kernel passes these as user-defined I/O operations through the
 * ublksrv mechanism.  The exact op codes depend on the kernel version and
 * the ublksrv build; they are handled as UBLK_IO_OP_REPORT_ZONES or via
 * dedicated passthrough support depending on availability.
 *
 * NOTE: Full NVMe passthrough support (Security Send/Receive routing)
 * requires ublksrv built with CONFIG_UBLK_HAVE_NVMe_PASSTHROUGH and a
 * kernel ≥ 6.5.  On older kernels the ioctl is handled at the nvme-core
 * level before reaching the ublk character device, and a shim such as
 * a FUSE/CUSE layer or nbd may be needed instead.
 *
 * References:
 *   libublksrv https://github.com/ming1/ubdsrv
 *   CLAUDE.md §Architecture
 */
#pragma once

#include <stdint.h>
#include <stdbool.h>

#include "opal2/opal2_types.h"
#include "backing/backing.h"
#include "shadow_mbr.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------ */
/* Handler context                                                      */
/* ------------------------------------------------------------------ */

/*
 * ublk_handler_ctx_t — all context needed by the queue callback.
 *
 * The caller (main.c) owns every pointer; the handler never frees them.
 */
typedef struct {
    opal2_state_t *state;       /* live OPAL2 state (for remap decisions) */
    shadow_mbr_t  *shadow_mbr;  /* LBA remap context                      */
    uint32_t       block_size;  /* bytes per sector (typically 512)        */
    uint64_t       num_blocks;  /* total device capacity in blocks         */
    bool           verbose;     /* log each I/O to stderr                  */
    bool           drop_privs;  /* drop to nobody after device setup       */
    const char    *namespace_link; /* optional /dev/nvmeNn1 symlink target  */
} ublk_handler_ctx_t;

/* ------------------------------------------------------------------ */
/* Device lifecycle                                                     */
/* ------------------------------------------------------------------ */

/*
 * ublk_handler_run — create the ublk device and run the I/O event loop.
 *
 * Initialises the ublksrv device with the geometry from ctx, registers the
 * queue handler, and calls ublksrv_dev_start_io() which blocks until the
 * device is stopped (by SIGTERM / SIGINT caught externally).
 *
 * ctx        : handler context; must remain valid for the lifetime of
 *              the call.
 * queues     : number of ublk queues to create (≥ 1).
 * depth      : queue depth — maximum concurrent in-flight I/Os per queue.
 * state_path : filesystem path for OPAL2 state persistence; forwarded to
 *              nvme_passthrough_init() (which was already called by main.c).
 *
 * Returns 0 on clean shutdown, -1 on fatal error.
 *
 * NOTE: This function calls nvme_passthrough_init() internally if NVMe
 * passthrough support is available in the linked ublksrv build.  If the
 * caller has already called nvme_passthrough_init(), the second call is
 * harmless (the engine is recreated in-place).
 */
int ublk_handler_run(ublk_handler_ctx_t *ctx,
                     int                 queues,
                     int                 depth,
                     const char         *state_path);

#ifdef __cplusplus
}
#endif
