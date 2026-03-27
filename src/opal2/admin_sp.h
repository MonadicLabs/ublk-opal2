/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * admin_sp.h — Admin SP method dispatcher
 *
 * Handles all method calls directed to the Admin SP within an established
 * TCG session.  The Admin SP owns device lifecycle management (Activate,
 * Revert), SID/MSID PIN management, and the initial Authenticate authority.
 *
 * References:
 *   TCG Storage Architecture Core Specification v2.01  §5.3
 *   TCG Storage Security Subsystem Class: OPAL v2.01   §3.3
 */
#pragma once

#include <stdint.h>
#include <stddef.h>

#include "opal2_types.h"
#include "session.h"

/* ------------------------------------------------------------------ */
/* Public API                                                           */
/* ------------------------------------------------------------------ */

/*
 * admin_sp_dispatch — dispatch a method call within an Admin SP session.
 *
 * Called by the engine after it has parsed the ComPacket headers and
 * CALL token, identified the session as Admin SP, and extracted the
 * invocation and method UIDs.
 *
 * Parameters:
 *   state          : mutable TPer state (may be modified on success)
 *   session        : the active session (authenticated flag may be set)
 *   invocation_uid : 8-byte UID of the object the method is called on
 *   method_uid     : 8-byte UID of the method being invoked
 *   r              : token reader positioned at the opening START_LIST of
 *                    the method's parameter list (just past the CALL token)
 *   state_path     : filesystem path for opal2_state_save() calls
 *   out_buf        : output buffer for the SubPacket payload response
 *   out_cap        : capacity of out_buf in bytes
 *   out_len        : filled with bytes written to out_buf on success
 *
 * Returns:
 *   OPAL2_OK                 — method executed; out_len set
 *   OPAL2_ERROR_AUTH         — Authenticate failed (wrong PIN)
 *   OPAL2_ERROR_NOT_AUTHORIZED — caller not authenticated
 *   OPAL2_ERROR_INVALID_METHOD — unknown method/invocation UID combo
 *   OPAL2_ERROR_INVALID_PARAM  — bad parameter encoding
 *   OPAL2_ERROR_IO             — state file could not be saved
 *   OPAL2_ERROR_STATE          — invalid lifecycle transition
 *
 * TCG Storage Architecture Core Specification v2.01  §5.3
 */
opal2_status_t admin_sp_dispatch(opal2_state_t       *state,
                                  opal2_session_t     *session,
                                  const uint8_t        invocation_uid[8],
                                  const uint8_t        method_uid[8],
                                  tcg_reader_t        *r,
                                  const char          *state_path,
                                  uint8_t             *out_buf,
                                  size_t               out_cap,
                                  size_t              *out_len);
