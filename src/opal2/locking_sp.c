/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * locking_sp.c — Locking SP method implementations
 *
 * Implements: Authenticate, Get/Set LockingRange, Get/Set MBRControl,
 * MBR DataStore write, PIN management (BandMaster0, Admin1),
 * Erase (cryptographic), GenKey, RevertSP.
 *
 * Critical invariant (TCG OPAL SSC 2.01 §4.3.6.2):
 *   Any Set that causes ReadLocked=true OR WriteLocked=true MUST reset
 *   MBRDone=false before committing state.
 *
 * References:
 *   TCG Storage Architecture Core Specification v2.01   §5.4, §6.3
 *   TCG Storage Security Subsystem Class: OPAL v2.01    §4.3, §4.4
 */

#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#include "locking_sp.h"
#include "opal2_types.h"
#include "session.h"
#include "state.h"
#include "crypto.h"

/* ------------------------------------------------------------------ */
/* Shadow write callback (module-level singleton)                      */
/* ------------------------------------------------------------------ */

static shadow_write_fn  g_shadow_write_fn  = NULL;
static void            *g_shadow_write_ctx = NULL;

void locking_sp_set_shadow_write(shadow_write_fn fn, void *ctx)
{
    g_shadow_write_fn  = fn;
    g_shadow_write_ctx = ctx;
}

/* ------------------------------------------------------------------ */
/* UID constants                                                        */
/* ------------------------------------------------------------------ */

static const uint8_t uid_thissp[8]         = UID_THISSP;
static const uint8_t uid_locking_global[8] = UID_LOCKING_GLOBAL;
static const uint8_t uid_mbrcontrol[8]     = UID_MBRCONTROL;
static const uint8_t uid_mbr[8]            = UID_MBR;
static const uint8_t uid_admin1_cpin[8]    = UID_ADMIN1_C_PIN;
static const uint8_t uid_bm0_cpin[8]       = UID_BM0_C_PIN;
static const uint8_t uid_erasem_cpin[8]    = UID_ERASEM_C_PIN;
static const uint8_t uid_admin1[8]         = UID_ADMIN1;
static const uint8_t uid_locking_sp[8]     = UID_LOCKING_SP;

static const uint8_t uid_m_authenticate[8] = UID_M_AUTHENTICATE;
static const uint8_t uid_m_get[8]          = UID_M_GET;
static const uint8_t uid_m_set[8]          = UID_M_SET;
static const uint8_t uid_m_erase[8]        = UID_M_ERASE;
static const uint8_t uid_m_revertsp[8]     = UID_M_REVERTSP;
static const uint8_t uid_m_genkey[8]       = UID_M_GENKEY;

/* Locking table column indices (TCG OPAL SSC 2.01 Table 62) */
#define COL_LOCKING_RANGE_START          3
#define COL_LOCKING_RANGE_LENGTH         4
#define COL_LOCKING_READ_LOCK_ENABLED    5
#define COL_LOCKING_WRITE_LOCK_ENABLED   6
#define COL_LOCKING_READ_LOCKED          7
#define COL_LOCKING_WRITE_LOCKED         8

/* MBRControl table column indices */
#define COL_MBR_ENABLE  1
#define COL_MBR_DONE    2

/* C_PIN table column */
#define COL_PIN_PIN  3

/* MBR DataStore row offset column */
#define COL_MBR_STARTROW  1

/* ------------------------------------------------------------------ */
/* Response helpers                                                     */
/* ------------------------------------------------------------------ */

static size_t write_error_response(uint8_t *out_buf, size_t out_cap,
                                   uint8_t status_code)
{
    tcg_writer_t w;
    tcg_writer_init(&w, out_buf, out_cap);
    tcg_write_eod(&w, status_code);
    return tcg_writer_size(&w);
}

static size_t write_ok_response(uint8_t *out_buf, size_t out_cap)
{
    tcg_writer_t w;
    tcg_writer_init(&w, out_buf, out_cap);
    tcg_write_start_list(&w);
    tcg_write_end_list(&w);
    tcg_write_eod(&w, METHOD_STATUS_SUCCESS);
    return tcg_writer_size(&w);
}

/* ------------------------------------------------------------------ */
/* Token parsing helpers                                                */
/* ------------------------------------------------------------------ */

/*
 * parse_named_uint — scan START_LIST...END_LIST for a named integer.
 * r must be AFTER the opening START_LIST.
 */
static bool parse_named_uint(tcg_reader_t *r, uint64_t target_col,
                              uint64_t *out)
{
    while (true) {
        uint8_t b = tcg_reader_peek(r);
        if (b == TCG_TOK_END_LIST || b == TCG_TOK_EMPTY_ATOM)
            break;
        if (b == TCG_TOK_START_NAME) {
            tcg_reader_get_byte(r);
            tcg_token_t nametok, valtok;
            if (!tcg_read_token(r, &nametok)) return false;
            if (!tcg_read_token(r, &valtok))  return false;
            if (tcg_reader_peek(r) == TCG_TOK_END_NAME)
                tcg_reader_get_byte(r);
            if (nametok.is_uint && nametok.uint_val == target_col
                && valtok.is_uint) {
                *out = valtok.uint_val;
                return true;
            }
        } else {
            tcg_token_t tmp;
            if (!tcg_read_token(r, &tmp)) break;
        }
    }
    return false;
}

static bool parse_named_bytes(tcg_reader_t *r, uint64_t target_col,
                               const uint8_t **data_out, size_t *len_out)
{
    while (true) {
        uint8_t b = tcg_reader_peek(r);
        if (b == TCG_TOK_END_LIST || b == TCG_TOK_EMPTY_ATOM)
            break;
        if (b == TCG_TOK_START_NAME) {
            tcg_reader_get_byte(r);
            tcg_token_t nametok, valtok;
            if (!tcg_read_token(r, &nametok)) return false;
            if (!tcg_read_token(r, &valtok))  return false;
            if (tcg_reader_peek(r) == TCG_TOK_END_NAME)
                tcg_reader_get_byte(r);
            if (nametok.is_uint && nametok.uint_val == target_col
                && valtok.is_bytes) {
                *data_out = valtok.bytes_val;
                *len_out  = valtok.bytes_len;
                return true;
            }
        } else {
            tcg_token_t tmp;
            if (!tcg_read_token(r, &tmp)) break;
        }
    }
    return false;
}

/* ------------------------------------------------------------------ */
/* Method: Authenticate                                                 */
/* ------------------------------------------------------------------ */

/*
 * handle_authenticate — verify BandMaster0, Admin1, or EraseMaster PIN.
 *
 * TCG OPAL SSC 2.01  §4.3.5 / TCG Core v2.01  §5.3.5
 */
static opal2_status_t handle_authenticate(opal2_state_t   *state,
                                           opal2_session_t *session,
                                           tcg_reader_t    *r,
                                           uint8_t         *out_buf,
                                           size_t           out_cap,
                                           size_t          *out_len)
{
    if (tcg_reader_peek(r) != TCG_TOK_START_LIST) {
        *out_len = write_error_response(out_buf, out_cap,
                                        METHOD_STATUS_INVALID_PARAMETER);
        return OPAL2_ERROR_INVALID_PARAM;
    }
    tcg_reader_get_byte(r);

    tcg_token_t auth_tok;
    if (!tcg_read_token(r, &auth_tok) || !auth_tok.is_bytes
        || auth_tok.bytes_len != 8) {
        *out_len = write_error_response(out_buf, out_cap,
                                        METHOD_STATUS_INVALID_PARAMETER);
        return OPAL2_ERROR_INVALID_PARAM;
    }
    const uint8_t *auth_uid = auth_tok.bytes_val;

    const uint8_t *challenge     = NULL;
    size_t         challenge_len = 0;

    if (tcg_reader_peek(r) == TCG_TOK_START_NAME) {
        tcg_reader_get_byte(r);
        tcg_token_t nametok, valtok;
        tcg_read_token(r, &nametok);
        if (tcg_read_token(r, &valtok) && valtok.is_bytes) {
            challenge     = valtok.bytes_val;
            challenge_len = valtok.bytes_len;
        }
        if (tcg_reader_peek(r) == TCG_TOK_END_NAME)
            tcg_reader_get_byte(r);
    }

    /* Map authority UID → expected hash */
    static const uint8_t uid_bm0[8]    = UID_BM0_C_PIN;
    static const uint8_t uid_erasem[8] = UID_ERASEM_C_PIN;

    const uint8_t *expected_hash = NULL;
    if (memcmp(auth_uid, uid_admin1,      8) == 0
        || memcmp(auth_uid, uid_admin1_cpin, 8) == 0
        || memcmp(auth_uid, uid_locking_sp,  8) == 0) {
        expected_hash = state->admin1_hash;
    } else if (memcmp(auth_uid, uid_bm0,      8) == 0
               || memcmp(auth_uid, uid_bm0_cpin, 8) == 0) {
        expected_hash = state->bm0_hash;
    } else if (memcmp(auth_uid, uid_erasem,      8) == 0
               || memcmp(auth_uid, uid_erasem_cpin, 8) == 0) {
        expected_hash = state->erase_hash;
    }

    if (!expected_hash) {
        *out_len = write_error_response(out_buf, out_cap,
                                        METHOD_STATUS_NOT_AUTHORIZED);
        return OPAL2_ERROR_NOT_AUTHORIZED;
    }

    if (!challenge || !opal2_verify_pin(challenge, challenge_len,
                                        expected_hash)) {
        *out_len = write_error_response(out_buf, out_cap,
                                        METHOD_STATUS_NOT_AUTHORIZED);
        return OPAL2_ERROR_AUTH;
    }

    session->authenticated = true;

    tcg_writer_t w;
    tcg_writer_init(&w, out_buf, out_cap);
    tcg_write_start_list(&w);
    tcg_write_uint(&w, 0x01);
    tcg_write_end_list(&w);
    tcg_write_eod(&w, METHOD_STATUS_SUCCESS);
    *out_len = tcg_writer_size(&w);
    return OPAL2_OK;
}

/* ------------------------------------------------------------------ */
/* Method: Get (LockingRange Global)                                    */
/* ------------------------------------------------------------------ */

/*
 * handle_get_locking_range — return current locking range attributes.
 *
 * TCG OPAL SSC 2.01  §4.3.3 / TCG Core v2.01  §6.3.4
 */
static size_t handle_get_locking_range(const opal2_state_t *state,
                                        uint8_t             *out_buf,
                                        size_t               out_cap)
{
    const opal2_locking_range_t *gr = &state->ranges[0];

    tcg_writer_t w;
    tcg_writer_init(&w, out_buf, out_cap);

    tcg_write_start_list(&w);
    tcg_write_start_list(&w);

#define NAMED_UINT(col, val) \
    do { \
        tcg_write_start_name(&w); \
        tcg_write_uint(&w, (uint64_t)(col)); \
        tcg_write_uint(&w, (uint64_t)(val)); \
        tcg_write_end_name(&w); \
    } while (0)

    NAMED_UINT(COL_LOCKING_RANGE_START,        gr->range_start)
    NAMED_UINT(COL_LOCKING_RANGE_LENGTH,       gr->range_length)
    NAMED_UINT(COL_LOCKING_READ_LOCK_ENABLED,  gr->read_lock_enabled  ? 1 : 0)
    NAMED_UINT(COL_LOCKING_WRITE_LOCK_ENABLED, gr->write_lock_enabled ? 1 : 0)
    NAMED_UINT(COL_LOCKING_READ_LOCKED,        gr->read_locked        ? 1 : 0)
    NAMED_UINT(COL_LOCKING_WRITE_LOCKED,       gr->write_locked       ? 1 : 0)

#undef NAMED_UINT

    tcg_write_end_list(&w);
    tcg_write_end_list(&w);
    tcg_write_eod(&w, METHOD_STATUS_SUCCESS);

    return tcg_writer_size(&w);
}

/* ------------------------------------------------------------------ */
/* Method: Set (LockingRange Global)                                    */
/* ------------------------------------------------------------------ */

/*
 * handle_set_locking_range — update locking range attributes.
 *
 * IMPORTANT (TCG OPAL SSC 2.01 §4.3.6.2):
 *   If ReadLocked transitions to true OR WriteLocked transitions to true,
 *   MBRDone MUST be reset to false.
 *
 * TCG OPAL SSC 2.01  §4.3.4 / TCG Core v2.01  §6.3.5
 */
static opal2_status_t handle_set_locking_range(opal2_state_t   *state,
                                                opal2_session_t *session,
                                                tcg_reader_t    *r,
                                                const char      *state_path,
                                                uint8_t         *out_buf,
                                                size_t           out_cap,
                                                size_t          *out_len)
{
    if (!session->authenticated) {
        *out_len = write_error_response(out_buf, out_cap,
                                        METHOD_STATUS_NOT_AUTHORIZED);
        return OPAL2_ERROR_NOT_AUTHORIZED;
    }

    opal2_locking_range_t *gr = &state->ranges[0];
    bool old_read_locked  = gr->read_locked;
    bool old_write_locked = gr->write_locked;

    /* Skip Where list */
    if (tcg_reader_peek(r) == TCG_TOK_START_LIST) {
        tcg_reader_get_byte(r);
        tcg_skip_to_end_list(r);
    }

    if (tcg_reader_peek(r) != TCG_TOK_START_LIST) {
        *out_len = write_error_response(out_buf, out_cap,
                                        METHOD_STATUS_INVALID_PARAMETER);
        return OPAL2_ERROR_INVALID_PARAM;
    }
    tcg_reader_get_byte(r);

    bool locking_changed = false;
    while (tcg_reader_peek(r) != TCG_TOK_END_LIST
           && tcg_reader_peek(r) != TCG_TOK_EMPTY_ATOM) {

        if (tcg_reader_peek(r) != TCG_TOK_START_NAME) break;
        tcg_reader_get_byte(r);

        tcg_token_t nametok, valtok;
        if (!tcg_read_token(r, &nametok) || !tcg_read_token(r, &valtok)) break;
        if (tcg_reader_peek(r) == TCG_TOK_END_NAME)
            tcg_reader_get_byte(r);

        if (!nametok.is_uint || !valtok.is_uint) continue;

        switch ((int)nametok.uint_val) {
        case COL_LOCKING_READ_LOCK_ENABLED:
            gr->read_lock_enabled = (valtok.uint_val != 0);
            locking_changed = true;
            break;
        case COL_LOCKING_WRITE_LOCK_ENABLED:
            gr->write_lock_enabled = (valtok.uint_val != 0);
            locking_changed = true;
            break;
        case COL_LOCKING_READ_LOCKED:
            gr->read_locked = (valtok.uint_val != 0);
            locking_changed = true;
            break;
        case COL_LOCKING_WRITE_LOCKED:
            gr->write_locked = (valtok.uint_val != 0);
            locking_changed = true;
            break;
        default:
            break;
        }
    }

    if (!locking_changed) {
        *out_len = write_ok_response(out_buf, out_cap);
        return OPAL2_OK;
    }

    /*
     * TCG OPAL SSC 2.01 §4.3.6.2 — MBRDone auto-reset on lock.
     * If either ReadLocked or WriteLocked transitions from false to true,
     * reset MBRDone to false so the PBA runs on next boot.
     */
    if ((!old_read_locked  && gr->read_locked) ||
        (!old_write_locked && gr->write_locked)) {
        state->mbr_done = false;
    }

    opal2_status_t st = opal2_state_save(state, state_path);
    if (st != OPAL2_OK) {
        *out_len = write_error_response(out_buf, out_cap,
                                        METHOD_STATUS_TPER_MALFUNCTION);
        return st;
    }

    *out_len = write_ok_response(out_buf, out_cap);
    return OPAL2_OK;
}

/* ------------------------------------------------------------------ */
/* Method: Get (MBRControl)                                             */
/* ------------------------------------------------------------------ */

/*
 * handle_get_mbrcontrol — return MBREnable and MBRDone.
 *
 * TCG OPAL SSC 2.01  §4.4.2
 */
static size_t handle_get_mbrcontrol(const opal2_state_t *state,
                                     uint8_t             *out_buf,
                                     size_t               out_cap)
{
    tcg_writer_t w;
    tcg_writer_init(&w, out_buf, out_cap);

    tcg_write_start_list(&w);
    tcg_write_start_list(&w);

    tcg_write_start_name(&w);
    tcg_write_uint(&w, COL_MBR_ENABLE);
    tcg_write_uint(&w, state->mbr_enable ? 1 : 0);
    tcg_write_end_name(&w);

    tcg_write_start_name(&w);
    tcg_write_uint(&w, COL_MBR_DONE);
    tcg_write_uint(&w, state->mbr_done ? 1 : 0);
    tcg_write_end_name(&w);

    tcg_write_end_list(&w);
    tcg_write_end_list(&w);
    tcg_write_eod(&w, METHOD_STATUS_SUCCESS);

    return tcg_writer_size(&w);
}

/* ------------------------------------------------------------------ */
/* Method: Set (MBRControl)                                             */
/* ------------------------------------------------------------------ */

/*
 * handle_set_mbrcontrol — update MBREnable and/or MBRDone.
 *
 * TCG OPAL SSC 2.01  §4.4.3
 */
static opal2_status_t handle_set_mbrcontrol(opal2_state_t   *state,
                                              opal2_session_t *session,
                                              tcg_reader_t    *r,
                                              const char      *state_path,
                                              uint8_t         *out_buf,
                                              size_t           out_cap,
                                              size_t          *out_len)
{
    if (!session->authenticated) {
        *out_len = write_error_response(out_buf, out_cap,
                                        METHOD_STATUS_NOT_AUTHORIZED);
        return OPAL2_ERROR_NOT_AUTHORIZED;
    }

    /* Skip Where */
    if (tcg_reader_peek(r) == TCG_TOK_START_LIST) {
        tcg_reader_get_byte(r);
        tcg_skip_to_end_list(r);
    }

    if (tcg_reader_peek(r) != TCG_TOK_START_LIST) {
        *out_len = write_error_response(out_buf, out_cap,
                                        METHOD_STATUS_INVALID_PARAMETER);
        return OPAL2_ERROR_INVALID_PARAM;
    }
    tcg_reader_get_byte(r);

    while (tcg_reader_peek(r) != TCG_TOK_END_LIST
           && tcg_reader_peek(r) != TCG_TOK_EMPTY_ATOM) {
        if (tcg_reader_peek(r) != TCG_TOK_START_NAME) break;
        tcg_reader_get_byte(r);

        tcg_token_t nametok, valtok;
        if (!tcg_read_token(r, &nametok) || !tcg_read_token(r, &valtok)) break;
        if (tcg_reader_peek(r) == TCG_TOK_END_NAME)
            tcg_reader_get_byte(r);

        if (!nametok.is_uint || !valtok.is_uint) continue;

        switch ((int)nametok.uint_val) {
        case COL_MBR_ENABLE:
            state->mbr_enable = (valtok.uint_val != 0);
            break;
        case COL_MBR_DONE:
            state->mbr_done = (valtok.uint_val != 0);
            break;
        default:
            break;
        }
    }

    opal2_status_t st = opal2_state_save(state, state_path);
    if (st != OPAL2_OK) {
        *out_len = write_error_response(out_buf, out_cap,
                                        METHOD_STATUS_TPER_MALFUNCTION);
        return st;
    }

    *out_len = write_ok_response(out_buf, out_cap);
    return OPAL2_OK;
}

/* ------------------------------------------------------------------ */
/* Method: Set (MBR DataStore — shadow MBR write)                      */
/* ------------------------------------------------------------------ */

/*
 * handle_mbr_write — write a PBA chunk into the shadow MBR backing store.
 *
 * sedutil-cli --loadpbaimage issues Set calls with:
 *   [Where: startRow=<offset>] [Values: 1=<data>]
 *
 * Each "row" in the MBR table is one byte, so startRow == byte offset.
 *
 * TCG OPAL SSC 2.01  §4.4.4 / TCG Core v2.01  §6.3.5
 */
static opal2_status_t handle_mbr_write(opal2_state_t   *state,
                                        opal2_session_t *session,
                                        tcg_reader_t    *r,
                                        uint8_t         *out_buf,
                                        size_t           out_cap,
                                        size_t          *out_len)
{
    if (!session->authenticated) {
        *out_len = write_error_response(out_buf, out_cap,
                                        METHOD_STATUS_NOT_AUTHORIZED);
        return OPAL2_ERROR_NOT_AUTHORIZED;
    }

    uint64_t start_row = 0;

    /* Where list: scan for startRow (column 1) */
    if (tcg_reader_peek(r) == TCG_TOK_START_LIST) {
        tcg_reader_get_byte(r);

        /* Save position and scan for startRow */
        size_t saved_pos = r->pos;
        parse_named_uint(r, COL_MBR_STARTROW, &start_row);

        /* Restore and skip to end of Where list */
        r->pos = saved_pos;
        tcg_skip_to_end_list(r);
    }

    /* Values list */
    if (tcg_reader_peek(r) != TCG_TOK_START_LIST) {
        *out_len = write_error_response(out_buf, out_cap,
                                        METHOD_STATUS_INVALID_PARAMETER);
        return OPAL2_ERROR_INVALID_PARAM;
    }
    tcg_reader_get_byte(r);

    const uint8_t *data     = NULL;
    size_t         data_len = 0;

    /* Try column 1 (MBR data column) */
    if (!parse_named_bytes(r, 1, &data, &data_len)) {
        /* Fallback: raw bytes token */
        uint8_t b = tcg_reader_peek(r);
        if (b != TCG_TOK_END_LIST && b != TCG_TOK_EMPTY_ATOM) {
            tcg_token_t tok;
            if (tcg_read_token(r, &tok) && tok.is_bytes) {
                data     = tok.bytes_val;
                data_len = tok.bytes_len;
            }
        }
    }

    if (data && data_len > 0) {
        if (start_row + data_len > state->mbr_size_bytes) {
            *out_len = write_error_response(out_buf, out_cap,
                                            METHOD_STATUS_INSUFFICIENT_SPACE);
            return OPAL2_ERROR_INSUFFICIENT_SPACE;
        }

        if (g_shadow_write_fn) {
            int rc = g_shadow_write_fn(start_row, data, data_len,
                                       g_shadow_write_ctx);
            if (rc != 0) {
                *out_len = write_error_response(out_buf, out_cap,
                                                METHOD_STATUS_TPER_MALFUNCTION);
                return OPAL2_ERROR_IO;
            }
        }
    }

    *out_len = write_ok_response(out_buf, out_cap);
    return OPAL2_OK;
}

/* ------------------------------------------------------------------ */
/* Method: Get C_PIN                                                    */
/* ------------------------------------------------------------------ */

static size_t handle_get_pin(uint8_t *out_buf, size_t out_cap)
{
    tcg_writer_t w;
    tcg_writer_init(&w, out_buf, out_cap);
    tcg_write_start_list(&w);
    tcg_write_start_list(&w);
    tcg_write_start_name(&w);
    tcg_write_uint(&w, COL_PIN_PIN);
    tcg_write_bytes(&w, NULL, 0);
    tcg_write_end_name(&w);
    tcg_write_end_list(&w);
    tcg_write_end_list(&w);
    tcg_write_eod(&w, METHOD_STATUS_SUCCESS);
    return tcg_writer_size(&w);
}

/* ------------------------------------------------------------------ */
/* Method: Set C_PIN (BandMaster0, Admin1, EraseMaster)                */
/* ------------------------------------------------------------------ */

static opal2_status_t handle_set_pin(opal2_state_t       *state,
                                      opal2_session_t     *session,
                                      const uint8_t        invocation_uid[8],
                                      tcg_reader_t        *r,
                                      const char          *state_path,
                                      uint8_t             *out_buf,
                                      size_t               out_cap,
                                      size_t              *out_len)
{
    if (!session->authenticated) {
        *out_len = write_error_response(out_buf, out_cap,
                                        METHOD_STATUS_NOT_AUTHORIZED);
        return OPAL2_ERROR_NOT_AUTHORIZED;
    }

    /* Skip Where */
    if (tcg_reader_peek(r) == TCG_TOK_START_LIST) {
        tcg_reader_get_byte(r);
        tcg_skip_to_end_list(r);
    }

    if (tcg_reader_peek(r) != TCG_TOK_START_LIST) {
        *out_len = write_error_response(out_buf, out_cap,
                                        METHOD_STATUS_INVALID_PARAMETER);
        return OPAL2_ERROR_INVALID_PARAM;
    }
    tcg_reader_get_byte(r);

    const uint8_t *new_pin     = NULL;
    size_t         new_pin_len = 0;
    if (!parse_named_bytes(r, COL_PIN_PIN, &new_pin, &new_pin_len)) {
        *out_len = write_error_response(out_buf, out_cap,
                                        METHOD_STATUS_INVALID_PARAMETER);
        return OPAL2_ERROR_INVALID_PARAM;
    }
    if (new_pin_len > OPAL2_PIN_MAX_LEN) {
        *out_len = write_error_response(out_buf, out_cap,
                                        METHOD_STATUS_INVALID_PARAMETER);
        return OPAL2_ERROR_INVALID_PARAM;
    }

    uint8_t *target_hash = NULL;
    if (memcmp(invocation_uid, uid_bm0_cpin,    8) == 0)
        target_hash = state->bm0_hash;
    else if (memcmp(invocation_uid, uid_admin1_cpin, 8) == 0)
        target_hash = state->admin1_hash;
    else if (memcmp(invocation_uid, uid_erasem_cpin, 8) == 0)
        target_hash = state->erase_hash;

    if (!target_hash) {
        *out_len = write_error_response(out_buf, out_cap,
                                        METHOD_STATUS_INVALID_PARAMETER);
        return OPAL2_ERROR_INVALID_METHOD;
    }

    opal2_hash_pin(new_pin, new_pin_len, target_hash);

    opal2_status_t st = opal2_state_save(state, state_path);
    if (st != OPAL2_OK) {
        *out_len = write_error_response(out_buf, out_cap,
                                        METHOD_STATUS_TPER_MALFUNCTION);
        return st;
    }

    *out_len = write_ok_response(out_buf, out_cap);
    return OPAL2_OK;
}

/* ------------------------------------------------------------------ */
/* Method: Erase                                                        */
/* ------------------------------------------------------------------ */

/*
 * handle_erase — cryptographic erase: regenerate Global Range MEK.
 *
 * TCG OPAL SSC 2.01  §4.3.5.3
 */
static opal2_status_t handle_erase(opal2_state_t   *state,
                                    opal2_session_t *session,
                                    const char      *state_path,
                                    uint8_t         *out_buf,
                                    size_t           out_cap,
                                    size_t          *out_len)
{
    if (!session->authenticated) {
        *out_len = write_error_response(out_buf, out_cap,
                                        METHOD_STATUS_NOT_AUTHORIZED);
        return OPAL2_ERROR_NOT_AUTHORIZED;
    }

    opal2_gen_mek(state->ranges[0].mek);
    state->ranges[0].mek_valid    = true;
    state->ranges[0].read_locked  = false;
    state->ranges[0].write_locked = false;

    opal2_status_t st = opal2_state_save(state, state_path);
    if (st != OPAL2_OK) {
        *out_len = write_error_response(out_buf, out_cap,
                                        METHOD_STATUS_TPER_MALFUNCTION);
        return st;
    }

    *out_len = write_ok_response(out_buf, out_cap);
    return OPAL2_OK;
}

/* ------------------------------------------------------------------ */
/* Method: GenKey                                                       */
/* ------------------------------------------------------------------ */

static opal2_status_t handle_genkey(opal2_state_t   *state,
                                     opal2_session_t *session,
                                     const char      *state_path,
                                     uint8_t         *out_buf,
                                     size_t           out_cap,
                                     size_t          *out_len)
{
    /* GenKey regenerates the MEK, equivalent to an erase */
    return handle_erase(state, session, state_path, out_buf, out_cap, out_len);
}

/* ------------------------------------------------------------------ */
/* Method: RevertSP                                                     */
/* ------------------------------------------------------------------ */

/*
 * handle_revertsp — factory reset the Locking SP.
 *
 * Clears locking ranges, PIN hashes, MEK, and MBR state.
 * Lifecycle regresses to Manufactured.
 *
 * TCG OPAL SSC 2.01  §4.3.5.5 / TCG Core v2.01  §5.3.7
 */
static opal2_status_t handle_revertsp(opal2_state_t   *state,
                                       opal2_session_t *session,
                                       const char      *state_path,
                                       uint8_t         *out_buf,
                                       size_t           out_cap,
                                       size_t          *out_len)
{
    if (!session->authenticated) {
        *out_len = write_error_response(out_buf, out_cap,
                                        METHOD_STATUS_NOT_AUTHORIZED);
        return OPAL2_ERROR_NOT_AUTHORIZED;
    }

    for (int i = 0; i < OPAL2_MAX_RANGES; i++)
        memset(&state->ranges[i], 0, sizeof(state->ranges[i]));

    memset(state->admin1_hash, 0, OPAL2_PIN_HASH_LEN);
    memset(state->bm0_hash,    0, OPAL2_PIN_HASH_LEN);
    memset(state->erase_hash,  0, OPAL2_PIN_HASH_LEN);

    state->mbr_enable = false;
    state->mbr_done   = false;
    state->lifecycle  = LIFECYCLE_MANUFACTURED;

    opal2_status_t st = opal2_state_save(state, state_path);
    if (st != OPAL2_OK) {
        *out_len = write_error_response(out_buf, out_cap,
                                        METHOD_STATUS_TPER_MALFUNCTION);
        return st;
    }

    *out_len = write_ok_response(out_buf, out_cap);
    return OPAL2_OK;
}

/* ------------------------------------------------------------------ */
/* Public dispatcher                                                    */
/* ------------------------------------------------------------------ */

opal2_status_t locking_sp_dispatch(opal2_state_t       *state,
                                    opal2_session_t     *session,
                                    const uint8_t        invocation_uid[8],
                                    const uint8_t        method_uid[8],
                                    tcg_reader_t        *r,
                                    const char          *state_path,
                                    uint8_t             *out_buf,
                                    size_t               out_cap,
                                    size_t              *out_len)
{
    /* ---- Locking SP / ThisSP (RevertSP, Authenticate) ------------- */
    if (memcmp(invocation_uid, uid_thissp,     8) == 0
        || memcmp(invocation_uid, uid_locking_sp, 8) == 0) {

        if (memcmp(method_uid, uid_m_revertsp, 8) == 0)
            return handle_revertsp(state, session, state_path,
                                   out_buf, out_cap, out_len);
        if (memcmp(method_uid, uid_m_authenticate, 8) == 0)
            return handle_authenticate(state, session, r,
                                       out_buf, out_cap, out_len);

        *out_len = write_error_response(out_buf, out_cap,
                                        METHOD_STATUS_INVALID_FUNCTION);
        return OPAL2_ERROR_INVALID_METHOD;
    }

    /* ---- Global Locking Range ------------------------------------- */
    if (memcmp(invocation_uid, uid_locking_global, 8) == 0) {

        if (memcmp(method_uid, uid_m_get, 8) == 0) {
            *out_len = handle_get_locking_range(state, out_buf, out_cap);
            return OPAL2_OK;
        }
        if (memcmp(method_uid, uid_m_set, 8) == 0)
            return handle_set_locking_range(state, session, r, state_path,
                                            out_buf, out_cap, out_len);
        if (memcmp(method_uid, uid_m_erase, 8) == 0)
            return handle_erase(state, session, state_path,
                                out_buf, out_cap, out_len);
        if (memcmp(method_uid, uid_m_genkey, 8) == 0)
            return handle_genkey(state, session, state_path,
                                 out_buf, out_cap, out_len);

        *out_len = write_error_response(out_buf, out_cap,
                                        METHOD_STATUS_INVALID_FUNCTION);
        return OPAL2_ERROR_INVALID_METHOD;
    }

    /* ---- MBRControl ----------------------------------------------- */
    if (memcmp(invocation_uid, uid_mbrcontrol, 8) == 0) {

        if (memcmp(method_uid, uid_m_get, 8) == 0) {
            *out_len = handle_get_mbrcontrol(state, out_buf, out_cap);
            return OPAL2_OK;
        }
        if (memcmp(method_uid, uid_m_set, 8) == 0)
            return handle_set_mbrcontrol(state, session, r, state_path,
                                         out_buf, out_cap, out_len);

        *out_len = write_error_response(out_buf, out_cap,
                                        METHOD_STATUS_INVALID_FUNCTION);
        return OPAL2_ERROR_INVALID_METHOD;
    }

    /* ---- MBR DataStore (shadow MBR write) ------------------------- */
    if (memcmp(invocation_uid, uid_mbr, 8) == 0) {

        if (memcmp(method_uid, uid_m_set, 8) == 0)
            return handle_mbr_write(state, session, r,
                                    out_buf, out_cap, out_len);

        *out_len = write_error_response(out_buf, out_cap,
                                        METHOD_STATUS_INVALID_FUNCTION);
        return OPAL2_ERROR_INVALID_METHOD;
    }

    /* ---- C_PIN rows ----------------------------------------------- */
    if (memcmp(invocation_uid, uid_bm0_cpin,    8) == 0
        || memcmp(invocation_uid, uid_admin1_cpin, 8) == 0
        || memcmp(invocation_uid, uid_erasem_cpin, 8) == 0) {

        if (memcmp(method_uid, uid_m_get, 8) == 0) {
            *out_len = handle_get_pin(out_buf, out_cap);
            return OPAL2_OK;
        }
        if (memcmp(method_uid, uid_m_set, 8) == 0)
            return handle_set_pin(state, session, invocation_uid, r,
                                  state_path, out_buf, out_cap, out_len);

        *out_len = write_error_response(out_buf, out_cap,
                                        METHOD_STATUS_INVALID_FUNCTION);
        return OPAL2_ERROR_INVALID_METHOD;
    }

    /* ---- Admin1 authority (Authenticate) -------------------------- */
    if (memcmp(invocation_uid, uid_admin1, 8) == 0) {

        if (memcmp(method_uid, uid_m_authenticate, 8) == 0)
            return handle_authenticate(state, session, r,
                                       out_buf, out_cap, out_len);

        *out_len = write_error_response(out_buf, out_cap,
                                        METHOD_STATUS_INVALID_FUNCTION);
        return OPAL2_ERROR_INVALID_METHOD;
    }

    /* Unknown */
    *out_len = write_error_response(out_buf, out_cap,
                                    METHOD_STATUS_INVALID_PARAMETER);
    return OPAL2_ERROR_INVALID_METHOD;
}
