/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * state.h — OPAL2 persistent state load / save (CBOR-encoded)
 *
 * The OPAL2 engine state is kept entirely in a single opal2_state_t struct.
 * This module serialises/deserialises that struct to/from a CBOR file
 * (default: <backing-image>.opal2state) and provides factory-default
 * initialisation for fresh devices.
 *
 * Atomic saves use a write-then-rename strategy so a crash mid-write
 * never leaves a corrupt state file.
 *
 * References:
 *   TCG OPAL SSC 2.01  §3.1.3  (TPer persistent data)
 *   CBOR  RFC 8949
 *   libcbor  https://libcbor.readthedocs.io/
 */
#pragma once

#include <stdint.h>

#include "opal2_types.h"

/* ------------------------------------------------------------------ */
/* Factory initialisation                                               */
/* ------------------------------------------------------------------ */

/*
 * opal2_state_init — populate *state with factory defaults.
 *
 * Generates fresh random MSID and PSID values.  The PSID (hex) is printed
 * to stderr so it can be recorded on a physical label — it is the only
 * recovery mechanism for a locked drive (PSID Revert).
 *
 * disk_size_bytes    : total capacity of the backing store.
 * logical_block_size : sector size in bytes (typically 512).
 * mbr_size_bytes     : shadow MBR region size (≤ 128 MiB per OPAL2 spec).
 */
void opal2_state_init(opal2_state_t *state,
                      uint64_t       disk_size_bytes,
                      uint32_t       logical_block_size,
                      uint32_t       mbr_size_bytes);

/* ------------------------------------------------------------------ */
/* Persistence                                                          */
/* ------------------------------------------------------------------ */

/*
 * opal2_state_load — load state from a CBOR file at *path*.
 *
 * If the file does not exist, opal2_state_init() is called with the
 * supplied geometry parameters and OPAL2_OK is returned — this is the
 * normal first-boot path.
 *
 * Returns:
 *   OPAL2_OK         — state loaded (or freshly initialised) successfully.
 *   OPAL2_ERROR_STATE — file exists but is corrupt / unrecognisable.
 *   OPAL2_ERROR_NOMEM — memory allocation failure during CBOR decode.
 *   OPAL2_ERROR_IO    — file read error.
 */
opal2_status_t opal2_state_load(opal2_state_t *state,
                                 const char    *path,
                                 uint64_t       disk_size_bytes,
                                 uint32_t       logical_block_size,
                                 uint32_t       mbr_size_bytes);

/*
 * opal2_state_save — atomically persist *state* to *path*.
 *
 * Writes to a temporary file (path + ".tmp") and renames it over *path*
 * so that the on-disk state is never in a partially-written condition.
 *
 * This function must be called (and must return OPAL2_OK) before
 * acknowledging any IF-SEND that mutates persistent state (e.g. Set PIN,
 * Set MBRDone, Activate, Revert).
 *
 * Returns:
 *   OPAL2_OK          — state written and renamed successfully.
 *   OPAL2_ERROR_NOMEM — CBOR tree allocation failure.
 *   OPAL2_ERROR_IO    — write or rename error.
 */
opal2_status_t opal2_state_save(const opal2_state_t *state,
                                 const char          *path);
