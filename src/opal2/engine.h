/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * engine.h — Top-level OPAL2 session dispatcher
 *
 * Receives raw IF-SEND payloads, dispatches to Admin SP, Locking SP, or
 * Session Manager as appropriate, and builds IF-RECV responses.
 *
 * References:
 *   TCG Storage Interface Interactions Specification v1.08
 *   TCG OPAL SSC 2.01 §3.3
 */
#pragma once

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#include "opal2_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------ */
/* Engine context                                                       */
/* ------------------------------------------------------------------ */

/*
 * opal2_engine_t — opaque handle allocated by opal2_engine_init().
 *
 * Holds a reference to the shared opal2_state_t and the path used for
 * opal2_state_save() after mutating IF-SEND operations.
 */
typedef struct opal2_engine opal2_engine_t;

/* ------------------------------------------------------------------ */
/* Lifecycle                                                            */
/* ------------------------------------------------------------------ */

/*
 * opal2_engine_init — create and return a new engine instance.
 *
 * state       : shared OPAL2 state; the engine holds a pointer (not a copy).
 * state_path  : path passed to opal2_state_save() after mutations.
 * verbose     : if true, print session trace to stderr.
 * debug_tokens: if true, dump raw token streams to stderr.
 *
 * Returns a heap-allocated handle on success, NULL on allocation failure.
 * The caller must eventually call opal2_engine_destroy().
 */
opal2_engine_t *opal2_engine_init(opal2_state_t *state,
                                   const char    *state_path,
                                   bool           verbose,
                                   bool           debug_tokens);

/*
 * opal2_engine_destroy — release all resources held by the engine.
 *
 * After this call *eng is invalid.
 */
void opal2_engine_destroy(opal2_engine_t *eng);

/* ------------------------------------------------------------------ */
/* IF-SEND / IF-RECV dispatch                                           */
/* ------------------------------------------------------------------ */

/*
 * opal2_engine_if_send — process an inbound IF-SEND payload.
 *
 * secp      : Security Protocol byte (0x01 = TCG, 0x02 = Discovery)
 * spsp      : Security Protocol Specific (ComID, usually OPAL2_COMID)
 * data      : raw payload bytes from the host
 * len       : byte count of data
 *
 * The engine parses the ComPacket framing, dispatches the method call
 * to the appropriate SP handler, and stores the response internally for
 * retrieval via opal2_engine_if_recv().
 *
 * Returns OPAL2_OK on success.  On error the stored response is an
 * appropriate TCG error ComPacket (method status != SUCCESS).
 *
 * TCG Storage Interface Interactions Specification v1.08 §3.3.6
 */
opal2_status_t opal2_engine_if_send(opal2_engine_t *eng,
                                     uint8_t         secp,
                                     uint16_t        spsp,
                                     const uint8_t  *data,
                                     size_t          len);

/*
 * opal2_engine_if_recv — copy the pending response into buf.
 *
 * secp : Security Protocol byte (echo from IF-SEND)
 * spsp : Security Protocol Specific (echo from IF-SEND)
 * buf  : destination buffer
 * al   : allocation length (maximum bytes to copy)
 *
 * Returns the number of bytes written to buf (may be less than the
 * stored response length if al is too small — the host is expected to
 * re-issue with a larger allocation in that case, per the spec).
 *
 * If no response is pending (IF-RECV before IF-SEND, or double IF-RECV),
 * returns 0 and fills buf with zeros up to al bytes.
 *
 * TCG Storage Interface Interactions Specification v1.08 §3.3.7
 */
size_t opal2_engine_if_recv(opal2_engine_t *eng,
                             uint8_t         secp,
                             uint16_t        spsp,
                             uint8_t        *buf,
                             size_t          al);

/*
 * opal2_engine_if_recv_level0 — build a Level 0 Discovery response.
 *
 * Called when secp == 0x02 (OPAL2_PROTOCOL_DISC).  Builds the discovery
 * blob directly into buf without requiring a prior IF-SEND.
 *
 * Returns the number of bytes written.
 *
 * TCG Storage Architecture Core Spec v2.01 §3.3.6.1
 */
size_t opal2_engine_if_recv_level0(opal2_engine_t *eng,
                                    uint8_t        *buf,
                                    size_t          al);

#ifdef __cplusplus
}
#endif
