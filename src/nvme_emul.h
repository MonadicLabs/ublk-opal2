/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * nvme_emul.h — NVMe Admin command translation for the emulated controller
 *
 * The ublk device carries block I/O; sedutil, however, talks to an NVMe
 * controller node (/dev/nvmeN) using NVME_IOCTL_ADMIN_CMD.  This module
 * translates the subset of Admin commands needed by OPAL tooling:
 *
 *   Identify (CNS=1)      -> controller identity (serial/model/firmware)
 *   Security Send  (0x81) -> OPAL2 engine IF-SEND
 *   Security Receive (0x82)-> OPAL2 engine IF-RECV / Level 0 Discovery
 *
 * The transport (CUSE) lives in nvme_cuse.c so that this translation is
 * testable without FUSE or root privileges.
 */
#pragma once

#include <stdint.h>
#include <stddef.h>

#include <sys/ioctl.h>
#include <linux/nvme_ioctl.h>

#ifdef __cplusplus
extern "C" {
#endif

/* NVMe Admin opcodes used by sedutil. */
#define NVME_EMUL_ADMIN_IDENTIFY   0x06
#define NVME_EMUL_SECURITY_SEND    0x81
#define NVME_EMUL_SECURITY_RECV    0x82

/*
 * nvme_emul_admin — execute one translated Admin command.
 *
 * cmd        : the host-supplied nvme_admin_cmd (opcode/cdw/data_len/addr).
 * data       : host data buffer (payload for Send, destination for
 *              Receive/Identify).  The caller transfers it to/from the
 *              host before/after this call.
 * data_cap   : capacity of data.
 * data_used  : set to the number of bytes written to data (0 for Send).
 *
 * Returns 0 on success or a negative errno value.
 */
int nvme_emul_admin(const struct nvme_admin_cmd *cmd,
                    uint8_t *data, size_t data_cap,
                    size_t *data_used);

/*
 * nvme_emul_identify — fill a 4096-byte Identify Controller structure.
 * Exposed for unit tests.
 */
void nvme_emul_identify(uint8_t *ctrl, size_t len);

#ifdef __cplusplus
}
#endif
