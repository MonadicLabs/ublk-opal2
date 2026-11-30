/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * nvme_passthrough.c — NVMe Security Send/Receive command handling
 *
 * Translates NVMe Security Send (0x81) and Security Receive (0x82) commands
 * into OPAL2 engine IF-SEND / IF-RECV calls.
 *
 * A single global engine instance is used; it is initialised by
 * nvme_passthrough_init() and torn down by nvme_passthrough_destroy().
 *
 * References:
 *   NVMe Base Specification 2.0 §5.24, §5.25
 *   TCG Storage Interface Interactions Specification v1.08 §3.3
 */

#include "nvme_passthrough.h"

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include "opal2/engine.h"
#include "opal2/opal2_types.h"

/* ------------------------------------------------------------------ */
/* Module-private state                                                 */
/* ------------------------------------------------------------------ */

/* Singleton engine handle; set by nvme_passthrough_init(). */
static opal2_engine_t *g_engine = NULL;

/* ------------------------------------------------------------------ */
/* Lifecycle                                                            */
/* ------------------------------------------------------------------ */

opal2_engine_t *nvme_passthrough_init(opal2_state_t *state,
                                       const char    *state_path,
                                       bool           verbose,
                                       bool           debug_tokens)
{
    if (g_engine != NULL) {
        /* Already initialised — destroy the old one first. */
        opal2_engine_destroy(g_engine);
        g_engine = NULL;
    }

    g_engine = opal2_engine_init(state, state_path, verbose, debug_tokens);
    if (g_engine == NULL) {
        fprintf(stderr, "nvme_passthrough_init: opal2_engine_init failed\n");
    }

    return g_engine;
}

void nvme_passthrough_destroy(void)
{
    if (g_engine != NULL) {
        opal2_engine_destroy(g_engine);
        g_engine = NULL;
    }
}

/* ------------------------------------------------------------------ */
/* Command handlers                                                     */
/* ------------------------------------------------------------------ */

/*
 * nvme_security_send — NVMe Security Send (opcode 0x81).
 *
 * Delegates to opal2_engine_if_send().  The OPAL2 engine stores the
 * resulting response internally for retrieval via the subsequent
 * Security Receive (nvme_security_recv).
 *
 * NVMe Base Specification 2.0 §5.24
 */
int nvme_security_send(uint8_t        secp,
                       uint16_t       spsp,
                       const uint8_t *data,
                       size_t         len)
{
    if (g_engine == NULL) {
        fprintf(stderr, "nvme_security_send: engine not initialised\n");
        return -1;
    }

    opal2_status_t rc = opal2_engine_if_send(g_engine, secp, spsp, data, len);
    if (rc != OPAL2_OK) {
        /*
         * Even on engine error we return 0 here: the error is encoded in
         * the response ComPacket that the host will retrieve via IF-RECV.
         * The NVMe command itself completed successfully from the transport
         * layer's perspective.
         */
        return 0;
    }

    return 0;
}

/*
 * nvme_security_recv — NVMe Security Receive (opcode 0x82).
 *
 * Delegates to opal2_engine_if_recv() for normal TCG traffic
 * (secp == OPAL2_PROTOCOL_ID) or opal2_engine_if_recv_level0()
 * for Level 0 Discovery (secp == OPAL2_PROTOCOL_DISC).
 *
 * NVMe Base Specification 2.0 §5.25
 */
size_t nvme_security_recv(uint8_t  secp,
                           uint16_t spsp,
                           uint8_t *buf,
                           size_t   al)
{
    if (g_engine == NULL) {
        fprintf(stderr, "nvme_security_recv: engine not initialised\n");
        /* Return zeros to avoid undefined buf contents. */
        if (al > 0) {
            memset(buf, 0, al);
        }
        return 0;
    }

    if (secp == OPAL2_PROTOCOL_DISC ||
        (secp == OPAL2_PROTOCOL_ID && spsp == 0x0001)) {
        /* Level 0 Discovery — does not require a prior IF-SEND.
         * sedutil requests it via Security Receive with Protocol 0x01 and
         * SP-specific 0x0001, so accept both encodings. */
        return opal2_engine_if_recv_level0(g_engine, buf, al);
    }

    /* Normal TCG session traffic (secp == OPAL2_PROTOCOL_ID). */
    return opal2_engine_if_recv(g_engine, secp, spsp, buf, al);
}
