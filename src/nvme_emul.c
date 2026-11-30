/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * nvme_emul.c — NVMe Admin command translation (see nvme_emul.h)
 *
 * NVMe base spec 2.0 §5.1 (Identify), §5.24 (Security Send),
 * §5.25 (Security Receive); TCG SIIS v1.08 §3.3.
 */

#include "nvme_emul.h"
#include "nvme_passthrough.h"
#include "opal2/opal2_types.h"

#include <errno.h>
#include <stdint.h>
#include <string.h>

/* Field offsets in the 4096-byte Identify Controller data structure. */
#define ID_CTRL_SN_OFF   4    /* Serial Number,   20 bytes */
#define ID_CTRL_MN_OFF   24   /* Model Number,    40 bytes */
#define ID_CTRL_FR_OFF   64   /* Firmware Rev,     8 bytes */

void nvme_emul_identify(uint8_t *ctrl, size_t len)
{
    if (!ctrl || len < 4096)
        return;

    memset(ctrl, 0, 4096);
    /* ASCII space-padded fields, as real controllers return them. */
    memcpy(ctrl + ID_CTRL_SN_OFF, "UBLKOPAL2SERIAL00001", 20);
    memcpy(ctrl + ID_CTRL_MN_OFF, "ublk-opal2 Virtual NVMe OPAL2 SSD       ", 40);
    memcpy(ctrl + ID_CTRL_FR_OFF, "1.0     ", 8);
}

int nvme_emul_admin(const struct nvme_admin_cmd *cmd,
                    uint8_t *data, size_t data_cap,
                    size_t *data_used)
{
    if (!cmd || !data_used)
        return -EINVAL;

    *data_used = 0;

    switch (cmd->opcode) {
    case NVME_EMUL_ADMIN_IDENTIFY: {
        if (!data || data_cap < 4096)
            return -EINVAL;
        nvme_emul_identify(data, data_cap);
        *data_used = 4096;
        return 0;
    }

    case NVME_EMUL_SECURITY_SEND: {
        uint8_t  secp = (uint8_t)((cmd->cdw10 >> 24) & 0xFF);
        uint16_t spsp = (uint16_t)((cmd->cdw10 >> 8) & 0xFFFF);
        size_t   len  = cmd->data_len ? cmd->data_len : cmd->cdw11;

        if (!data || len > data_cap)
            return -EINVAL;
        (void)nvme_security_send(secp, spsp, data, len);
        *data_used = 0;
        return 0;
    }

    case NVME_EMUL_SECURITY_RECV: {
        uint8_t  secp = (uint8_t)((cmd->cdw10 >> 24) & 0xFF);
        uint16_t spsp = (uint16_t)((cmd->cdw10 >> 8) & 0xFFFF);
        size_t   len  = cmd->data_len ? cmd->data_len : cmd->cdw11;

        if (!data && len > 0)
            return -EINVAL;
        if (len > data_cap)
            return -EINVAL;

        size_t n = nvme_security_recv(secp, spsp, data, len);
        if (n < len && data)
            memset(data + n, 0, len - n);
        *data_used = len;
        return 0;
    }

    default:
        return -EOPNOTSUPP;
    }
}
