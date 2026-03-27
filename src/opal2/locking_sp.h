/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * locking_sp.h — Locking SP method dispatcher
 *
 * Handles all method calls directed to the Locking SP: Authenticate,
 * Get/Set on the LockingRange table, Get/Set MBRControl, MBR DataStore
 * writes, PIN management, Erase, and RevertSP.
 *
 * The shadow MBR write path uses a callback so that the caller (engine.c)
 * can route raw PBA image bytes to the shadow backing store without this
 * module having a direct dependency on the backing store implementation.
 *
 * References:
 *   TCG Storage Architecture Core Specification v2.01   §5.4, §6.3
 *   TCG Storage Security Subsystem Class: OPAL v2.01    §4.3, §4.4
 */
#pragma once

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#include "opal2_types.h"
#include "session.h"

/* ------------------------------------------------------------------ */
/* Shadow MBR write callback                                            */
/* ------------------------------------------------------------------ */

/*
 * shadow_write_fn — prototype for the shadow MBR write callback.
 *
 * Called by locking_sp.c when the host writes data to the MBR DataStore
 * table via IF-SEND (e.g. sedutil-cli --loadpbaimage).
 *
 * Parameters:
 *   offset : byte offset within the shadow MBR store
 *   data   : pointer to the data bytes to write
 *   len    : number of bytes to write
 *   ctx    : opaque context pointer supplied to locking_sp_set_shadow_write()
 *
 * Returns 0 on success, -1 on error.
 */
typedef int (*shadow_write_fn)(uint64_t offset, const uint8_t *data,
                                size_t len, void *ctx);

/*
 * locking_sp_set_shadow_write — register the shadow MBR write callback.
 *
 * Must be called during engine initialisation, before any IF-SEND
 * that could trigger a MBR DataStore write.
 */
void locking_sp_set_shadow_write(shadow_write_fn fn, void *ctx);

/* ------------------------------------------------------------------ */
/* Public API                                                           */
/* ------------------------------------------------------------------ */

/*
 * locking_sp_dispatch — dispatch a method call within a Locking SP session.
 *
 * Parameters:
 *   state          : mutable TPer state (may be modified on success)
 *   session        : the active session (authenticated flag checked)
 *   invocation_uid : 8-byte UID of the object the method is called on
 *   method_uid     : 8-byte UID of the method being invoked
 *   r              : token reader positioned at the opening START_LIST of
 *                    the method's parameter list
 *   state_path     : filesystem path for opal2_state_save() calls
 *   out_buf        : output buffer for the SubPacket payload response
 *   out_cap        : capacity of out_buf in bytes
 *   out_len        : filled with bytes written on success
 *
 * Returns:
 *   OPAL2_OK                   — method executed; out_len set
 *   OPAL2_ERROR_AUTH           — Authenticate failed (wrong PIN)
 *   OPAL2_ERROR_NOT_AUTHORIZED — caller not authenticated
 *   OPAL2_ERROR_INVALID_METHOD — unknown method/invocation UID combo
 *   OPAL2_ERROR_INVALID_PARAM  — bad parameter encoding
 *   OPAL2_ERROR_IO             — state file could not be saved
 *
 * TCG Storage Security Subsystem Class: OPAL v2.01  §4.3
 */
opal2_status_t locking_sp_dispatch(opal2_state_t       *state,
                                    opal2_session_t     *session,
                                    const uint8_t        invocation_uid[8],
                                    const uint8_t        method_uid[8],
                                    tcg_reader_t        *r,
                                    const char          *state_path,
                                    uint8_t             *out_buf,
                                    size_t               out_cap,
                                    size_t              *out_len);
