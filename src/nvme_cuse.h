/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * nvme_cuse.h — emulated NVMe controller node via CUSE
 *
 * Presents a character device /dev/<name> (e.g. /dev/nvme0) whose Admin
 * ioctls are served by nvme_emul.c.  This is the transport sedutil-cli uses
 * for OPAL: it opens the controller node and issues NVME_IOCTL_ADMIN_CMD
 * (Identify + Security Send/Receive).  Namespace data I/O is served by the
 * ublk block device; a namespace symlink can point /dev/<name>n1 at it.
 */
#pragma once

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * nvme_cuse_start — create the CUSE device and start its event loop thread.
 *
 * devname : device name, must match sedutil's nvme[0-9][0-9]? pattern
 *           (e.g. "nvme0").  The node appears as /dev/<devname>.
 * verbose : log each translated command.
 *
 * Returns 0 on success, -1 if CUSE is unavailable or setup failed.
 */
int nvme_cuse_start(const char *devname, bool verbose);

/*
 * nvme_cuse_stop — stop the event loop and tear down the device.
 * Safe to call when the frontend was never started.
 */
void nvme_cuse_stop(void);

#ifdef __cplusplus
}
#endif
