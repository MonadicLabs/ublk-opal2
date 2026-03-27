/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * nvme_passthrough.h — NVMe Security Send/Receive command handling
 *
 * sedutil-cli on Linux issues TCG payloads via:
 *   ioctl(fd, NVME_IOCTL_IO_CMD, ...)
 * using NVMe Security Send (opcode 0x81) and Security Receive (0x82).
 *
 * This module translates those raw NVMe commands into calls on the OPAL2
 * engine (opal2_engine_if_send / opal2_engine_if_recv) and maintains the
 * single global engine instance used by ublk_handler.c.
 *
 * References:
 *   NVMe Base Specification 2.0 §5.24 (Security Send), §5.25 (Security Recv)
 *   TCG Storage Interface Interactions Specification v1.08 §3.3
 *   CLAUDE.md §sedutil-cli compatibility notes
 */
#pragma once

#include <stdint.h>
#include <stddef.h>

#include "opal2/opal2_types.h"
#include "opal2/engine.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------ */
/* NVMe Security Send/Receive opcode values                            */
/* ------------------------------------------------------------------ */

#define NVME_CMD_SECURITY_SEND    0x81U
#define NVME_CMD_SECURITY_RECV    0x82U

/* ------------------------------------------------------------------ */
/* Module lifecycle                                                     */
/* ------------------------------------------------------------------ */

/*
 * nvme_passthrough_init — initialise the passthrough layer.
 *
 * Creates the OPAL2 engine instance and binds it to the shared state.
 * Must be called before any nvme_security_send / nvme_security_recv call.
 *
 * state      : pointer to the fully-initialised opal2_state_t (shared with
 *              the caller — the engine does NOT take ownership).
 * state_path : filesystem path for persistent state saves; passed through
 *              to opal2_engine_init().
 * verbose    : enable OPAL2 session trace on stderr.
 * debug_tokens: dump raw TCG token streams to stderr.
 *
 * Returns the created engine handle on success, NULL on failure.
 * The handle is also stored internally so that nvme_security_send /
 * nvme_security_recv can use it without the caller passing it each time.
 */
opal2_engine_t *nvme_passthrough_init(opal2_state_t *state,
                                       const char    *state_path,
                                       bool           verbose,
                                       bool           debug_tokens);

/*
 * nvme_passthrough_destroy — release engine resources.
 *
 * Calls opal2_engine_destroy() on the internally held engine handle.
 * Safe to call even if nvme_passthrough_init() was never called or failed.
 */
void nvme_passthrough_destroy(void);

/* ------------------------------------------------------------------ */
/* Command handlers                                                     */
/* ------------------------------------------------------------------ */

/*
 * nvme_security_send — handle a Security Send command (NVMe opcode 0x81).
 *
 * secp : Security Protocol byte
 *          0x01 — TCG (all OPAL traffic)
 *          0x02 — TCG2 / Level 0 Discovery
 * spsp : Security Protocol Specific (ComID, host-supplied)
 * data : payload buffer from the host
 * len  : byte count of data
 *
 * Delegates to opal2_engine_if_send().
 * Returns 0 on success, -1 on error.
 *
 * NVMe Base Specification 2.0 §5.24
 */
int nvme_security_send(uint8_t        secp,
                       uint16_t       spsp,
                       const uint8_t *data,
                       size_t         len);

/*
 * nvme_security_recv — handle a Security Receive command (NVMe opcode 0x82).
 *
 * secp : Security Protocol byte (echo from the preceding IF-SEND)
 * spsp : Security Protocol Specific
 * buf  : destination buffer; filled with the engine response
 * al   : allocation length (maximum bytes to write into buf)
 *
 * Returns the number of bytes actually written to buf.
 *
 * NVMe Base Specification 2.0 §5.25
 */
size_t nvme_security_recv(uint8_t  secp,
                           uint16_t spsp,
                           uint8_t *buf,
                           size_t   al);

#ifdef __cplusplus
}
#endif
