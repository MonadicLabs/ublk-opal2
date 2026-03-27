/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * admin_sp.c — Admin SP method implementations
 *
 * Handles: Properties, Activate, Revert, Get/Set C_PIN_SID,
 *          Get C_PIN_MSID, Authenticate.
 *
 * All OPAL2 engine functions are pure (no I/O) except where state_path
 * is used to call opal2_state_save().  State mutation always goes through
 * opal2_state_save() before the response is built.
 *
 * References:
 *   TCG Storage Architecture Core Specification v2.01   §5.3, §6.1
 *   TCG Storage Security Subsystem Class: OPAL v2.01    §3.3
 */

#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#include "admin_sp.h"
#include "opal2_types.h"
#include "session.h"
#include "state.h"
#include "crypto.h"

/* ------------------------------------------------------------------ */
/* UID constants                                                        */
/* ------------------------------------------------------------------ */

static const uint8_t uid_thissp[8]       = UID_THISSP;
static const uint8_t uid_c_pin_sid[8]    = UID_C_PIN_SID;
static const uint8_t uid_c_pin_msid[8]   = UID_C_PIN_MSID;
static const uint8_t uid_admin1[8]       = UID_ADMIN1;
static const uint8_t uid_admin_sp[8]     = UID_ADMIN_SP;
static const uint8_t uid_sm[8]           = UID_SM;

static const uint8_t uid_m_properties[8]   = UID_M_PROPERTIES;
static const uint8_t uid_m_activate[8]     = UID_M_ACTIVATE;
static const uint8_t uid_m_revert[8]       = UID_M_REVERT;
static const uint8_t uid_m_get[8]          = UID_M_GET;
static const uint8_t uid_m_set[8]          = UID_M_SET;
static const uint8_t uid_m_authenticate[8] = UID_M_AUTHENTICATE;

/* C_PIN table: column 3 = PIN value */
#define COL_PIN_PIN  3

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
 * find_named_uint — scan START_LIST...END_LIST for a named integer.
 *
 * r must be positioned AFTER the opening START_LIST.  Scans the token
 * stream looking for START_NAME <target_col> <uint> END_NAME triples.
 * Returns true and sets *out if found.
 *
 * Does NOT consume the END_LIST on return.
 */
static bool find_named_uint(tcg_reader_t *r, uint64_t target_col,
                             uint64_t *out)
{
    while (true) {
        uint8_t b = tcg_reader_peek(r);
        if (b == TCG_TOK_END_LIST || b == TCG_TOK_EMPTY_ATOM)
            break;

        if (b == TCG_TOK_START_NAME) {
            tcg_reader_get_byte(r);  /* consume START_NAME */
            tcg_token_t name_tok, val_tok;
            if (!tcg_read_token(r, &name_tok)) return false;
            if (!tcg_read_token(r, &val_tok))  return false;
            if (tcg_reader_peek(r) == TCG_TOK_END_NAME)
                tcg_reader_get_byte(r);
            if (name_tok.is_uint && name_tok.uint_val == target_col
                && val_tok.is_uint) {
                *out = val_tok.uint_val;
                return true;
            }
        } else {
            tcg_token_t tmp;
            if (!tcg_read_token(r, &tmp)) break;
        }
    }
    return false;
}

/*
 * find_named_bytes — scan START_LIST...END_LIST for a named byte string.
 */
static bool find_named_bytes(tcg_reader_t *r, uint64_t target_col,
                              const uint8_t **data_out, size_t *len_out)
{
    while (true) {
        uint8_t b = tcg_reader_peek(r);
        if (b == TCG_TOK_END_LIST || b == TCG_TOK_EMPTY_ATOM)
            break;

        if (b == TCG_TOK_START_NAME) {
            tcg_reader_get_byte(r);
            tcg_token_t name_tok, val_tok;
            if (!tcg_read_token(r, &name_tok)) return false;
            if (!tcg_read_token(r, &val_tok))  return false;
            if (tcg_reader_peek(r) == TCG_TOK_END_NAME)
                tcg_reader_get_byte(r);
            if (name_tok.is_uint && name_tok.uint_val == target_col
                && val_tok.is_bytes) {
                *data_out = val_tok.bytes_val;
                *len_out  = val_tok.bytes_len;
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
/* Method: Properties                                                   */
/* ------------------------------------------------------------------ */

/*
 * handle_properties — respond to SmUID.Properties.
 *
 * Returns the TPer property list.
 *
 * TCG Core v2.01  §5.2.2
 */
static size_t handle_properties(uint8_t *out_buf, size_t out_cap)
{
    tcg_writer_t w;
    tcg_writer_init(&w, out_buf, out_cap);

    /* result START_LIST */
    tcg_write_start_list(&w);

    /* TPer properties as name-index 0 */
    tcg_write_start_name(&w);
    tcg_write_uint(&w, 0);
    tcg_write_start_list(&w);

#define PROP(name_str, val) \
    do { \
        tcg_write_start_name(&w); \
        tcg_write_bytes(&w, (const uint8_t *)(name_str), sizeof(name_str) - 1); \
        tcg_write_uint(&w, (val)); \
        tcg_write_end_name(&w); \
    } while (0)

    PROP("MaxPackets",               1)
    PROP("MaxSubpackets",            1)
    PROP("MaxMethods",               1)
    PROP("MaxPacketSize",            65534)
    PROP("MaxIndTokenSize",          65534)
    PROP("MaxAggTokenSize",          65534)
    PROP("MaxComPacketSize",         65536)
    PROP("MaxResponseComPacketSize", 65536)
    PROP("MaxTransactions",          0)

#undef PROP

    tcg_write_end_list(&w);
    tcg_write_end_name(&w);

    tcg_write_end_list(&w);
    tcg_write_eod(&w, METHOD_STATUS_SUCCESS);

    return tcg_writer_size(&w);
}

/* ------------------------------------------------------------------ */
/* Method: Activate                                                     */
/* ------------------------------------------------------------------ */

/*
 * handle_activate — transition lifecycle Manufactured-Inactive → Locking SP Active.
 *
 * Sets Admin1 PIN = MSID PIN so sedutil can log in with the factory password.
 *
 * TCG OPAL SSC 2.01  §3.3.7.4
 */
static opal2_status_t handle_activate(opal2_state_t   *state,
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

    if (state->lifecycle != LIFECYCLE_MANUFACTURED_INACTIVE) {
        *out_len = write_error_response(out_buf, out_cap,
                                        METHOD_STATUS_SP_FAILED);
        return OPAL2_ERROR_STATE;
    }

    state->lifecycle = LIFECYCLE_LOCKING_SP_ACTIVE;

    /* Admin1 and BandMaster0 default to MSID PIN */
    memcpy(state->admin1_hash, state->msid_hash, OPAL2_PIN_HASH_LEN);
    memcpy(state->bm0_hash,    state->msid_hash, OPAL2_PIN_HASH_LEN);

    /* Generate Global Range MEK if not already valid */
    if (!state->ranges[0].mek_valid) {
        opal2_gen_mek(state->ranges[0].mek);
        state->ranges[0].mek_valid    = true;
        state->ranges[0].active       = true;
        state->ranges[0].range_start  = 0;
        state->ranges[0].range_length = 0; /* whole disk */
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
/* Method: Revert                                                       */
/* ------------------------------------------------------------------ */

/*
 * handle_revert — factory reset.
 *
 * Generates a new random MSID, resets lifecycle, wipes MEK, resets PINs.
 *
 * TCG OPAL SSC 2.01  §3.3.7.3 / TCG Core v2.01  §5.3.7
 */
static opal2_status_t handle_revert(opal2_state_t   *state,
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

    /* New random MSID */
    opal2_random_bytes(state->msid_raw, OPAL2_PIN_MAX_LEN);
    state->msid_raw_len = OPAL2_PIN_MAX_LEN;
    opal2_hash_pin(state->msid_raw, state->msid_raw_len, state->msid_hash);

    /* SID = new MSID */
    memcpy(state->sid_hash, state->msid_hash, OPAL2_PIN_HASH_LEN);

    /* Reset lifecycle */
    state->lifecycle = LIFECYCLE_MANUFACTURED_INACTIVE;

    /* Wipe all locking ranges */
    for (int i = 0; i < OPAL2_MAX_RANGES; i++)
        memset(&state->ranges[i], 0, sizeof(state->ranges[i]));

    /* Reset MBR */
    state->mbr_enable = false;
    state->mbr_done   = false;

    /* Reset Locking SP PINs */
    memset(state->admin1_hash, 0, OPAL2_PIN_HASH_LEN);
    memset(state->bm0_hash,    0, OPAL2_PIN_HASH_LEN);
    memset(state->erase_hash,  0, OPAL2_PIN_HASH_LEN);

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
/* Method: Get C_PIN                                                    */
/* ------------------------------------------------------------------ */

/*
 * handle_get_pin — respond to Get on a C_PIN table row.
 *
 * For C_PIN_SID:  return an empty bytes atom (PIN is never revealed).
 * For C_PIN_MSID: return msid_raw plaintext so sedutil can read it.
 *
 * TCG Core v2.01  §6.1.4
 */
static size_t handle_get_pin(const opal2_state_t *state,
                              bool                 is_msid,
                              uint8_t             *out_buf,
                              size_t               out_cap)
{
    tcg_writer_t w;
    tcg_writer_init(&w, out_buf, out_cap);

    tcg_write_start_list(&w);
    tcg_write_start_list(&w);
    tcg_write_start_name(&w);
    tcg_write_uint(&w, COL_PIN_PIN);
    if (is_msid)
        tcg_write_bytes(&w, state->msid_raw, state->msid_raw_len);
    else
        tcg_write_bytes(&w, NULL, 0);
    tcg_write_end_name(&w);
    tcg_write_end_list(&w);
    tcg_write_end_list(&w);
    tcg_write_eod(&w, METHOD_STATUS_SUCCESS);

    return tcg_writer_size(&w);
}

/* ------------------------------------------------------------------ */
/* Method: Set C_PIN_SID                                                */
/* ------------------------------------------------------------------ */

/*
 * handle_set_pin_sid — update the SID PIN.
 *
 * Param layout:
 *   [Where]  [Values: START_NAME 3 <new_pin> END_NAME]
 *
 * TCG Core v2.01  §6.1.5 / TCG OPAL SSC 2.01  §3.3.7.1
 */
static opal2_status_t handle_set_pin_sid(opal2_state_t   *state,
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

    /* Skip optional Where list */
    if (tcg_reader_peek(r) == TCG_TOK_START_LIST) {
        tcg_reader_get_byte(r);
        tcg_skip_to_end_list(r);
    }

    /* Values list */
    if (tcg_reader_peek(r) != TCG_TOK_START_LIST) {
        *out_len = write_error_response(out_buf, out_cap,
                                        METHOD_STATUS_INVALID_PARAMETER);
        return OPAL2_ERROR_INVALID_PARAM;
    }
    tcg_reader_get_byte(r);

    const uint8_t *new_pin     = NULL;
    size_t         new_pin_len = 0;
    if (!find_named_bytes(r, COL_PIN_PIN, &new_pin, &new_pin_len)) {
        *out_len = write_error_response(out_buf, out_cap,
                                        METHOD_STATUS_INVALID_PARAMETER);
        return OPAL2_ERROR_INVALID_PARAM;
    }

    if (new_pin_len > OPAL2_PIN_MAX_LEN) {
        *out_len = write_error_response(out_buf, out_cap,
                                        METHOD_STATUS_INVALID_PARAMETER);
        return OPAL2_ERROR_INVALID_PARAM;
    }

    opal2_hash_pin(new_pin, new_pin_len, state->sid_hash);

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
/* Method: Authenticate                                                 */
/* ------------------------------------------------------------------ */

/*
 * handle_authenticate — verify SID or MSID PIN.
 *
 * Accepted authorities:
 *   UID_ADMIN_SP / UID_ADMIN1 / UID_C_PIN_SID  → check sid_hash
 *   UID_C_PIN_MSID                              → check msid_hash
 *
 * TCG Core v2.01  §5.3.5 / TCG OPAL SSC 2.01  §3.3.7.5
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
    tcg_reader_get_byte(r);  /* consume START_LIST */

    /* Authority UID (8-byte byte string) */
    tcg_token_t auth_tok;
    if (!tcg_read_token(r, &auth_tok) || !auth_tok.is_bytes
        || auth_tok.bytes_len != 8) {
        *out_len = write_error_response(out_buf, out_cap,
                                        METHOD_STATUS_INVALID_PARAMETER);
        return OPAL2_ERROR_INVALID_PARAM;
    }
    const uint8_t *auth_uid = auth_tok.bytes_val;

    /* Optional Challenge parameter */
    const uint8_t *challenge     = NULL;
    size_t         challenge_len = 0;

    if (tcg_reader_peek(r) == TCG_TOK_START_NAME) {
        tcg_reader_get_byte(r);
        tcg_token_t name_tok, val_tok;
        tcg_read_token(r, &name_tok);  /* "Challenge" string or column index */
        if (tcg_read_token(r, &val_tok) && val_tok.is_bytes) {
            challenge     = val_tok.bytes_val;
            challenge_len = val_tok.bytes_len;
        }
        if (tcg_reader_peek(r) == TCG_TOK_END_NAME)
            tcg_reader_get_byte(r);
    }

    /* Map authority UID to expected hash */
    static const uint8_t uid_sid[8]  = UID_C_PIN_SID;
    static const uint8_t uid_msid[8] = UID_C_PIN_MSID;

    const uint8_t *expected_hash = NULL;
    if (memcmp(auth_uid, uid_admin_sp, 8) == 0
        || memcmp(auth_uid, uid_admin1,  8) == 0
        || memcmp(auth_uid, uid_sid,     8) == 0) {
        expected_hash = state->sid_hash;
    } else if (memcmp(auth_uid, uid_msid, 8) == 0) {
        expected_hash = state->msid_hash;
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
    tcg_write_uint(&w, 0x01);  /* TRUE */
    tcg_write_end_list(&w);
    tcg_write_eod(&w, METHOD_STATUS_SUCCESS);
    *out_len = tcg_writer_size(&w);
    return OPAL2_OK;
}

/* ------------------------------------------------------------------ */
/* Public dispatcher                                                    */
/* ------------------------------------------------------------------ */

opal2_status_t admin_sp_dispatch(opal2_state_t       *state,
                                  opal2_session_t     *session,
                                  const uint8_t        invocation_uid[8],
                                  const uint8_t        method_uid[8],
                                  tcg_reader_t        *r,
                                  const char          *state_path,
                                  uint8_t             *out_buf,
                                  size_t               out_cap,
                                  size_t              *out_len)
{
    /* Suppress unused-variable warnings for UIDs used only in other modules */
    (void)uid_sm;

    /* ---- SmUID pre-session calls ---------------------------------- */
    if (memcmp(invocation_uid, uid_sm, 8) == 0) {
        if (memcmp(method_uid, uid_m_properties, 8) == 0) {
            *out_len = handle_properties(out_buf, out_cap);
            return OPAL2_OK;
        }
        *out_len = write_error_response(out_buf, out_cap,
                                        METHOD_STATUS_INVALID_FUNCTION);
        return OPAL2_ERROR_INVALID_METHOD;
    }

    /* ---- ThisSP --------------------------------------------------- */
    if (memcmp(invocation_uid, uid_thissp, 8) == 0) {
        if (memcmp(method_uid, uid_m_activate, 8) == 0)
            return handle_activate(state, session, state_path,
                                   out_buf, out_cap, out_len);
        if (memcmp(method_uid, uid_m_revert, 8) == 0)
            return handle_revert(state, session, state_path,
                                 out_buf, out_cap, out_len);
        *out_len = write_error_response(out_buf, out_cap,
                                        METHOD_STATUS_INVALID_FUNCTION);
        return OPAL2_ERROR_INVALID_METHOD;
    }

    /* ---- C_PIN_SID ------------------------------------------------ */
    if (memcmp(invocation_uid, uid_c_pin_sid, 8) == 0) {
        if (memcmp(method_uid, uid_m_get, 8) == 0) {
            *out_len = handle_get_pin(state, false, out_buf, out_cap);
            return OPAL2_OK;
        }
        if (memcmp(method_uid, uid_m_set, 8) == 0)
            return handle_set_pin_sid(state, session, r, state_path,
                                      out_buf, out_cap, out_len);
        *out_len = write_error_response(out_buf, out_cap,
                                        METHOD_STATUS_INVALID_FUNCTION);
        return OPAL2_ERROR_INVALID_METHOD;
    }

    /* ---- C_PIN_MSID ----------------------------------------------- */
    if (memcmp(invocation_uid, uid_c_pin_msid, 8) == 0) {
        if (memcmp(method_uid, uid_m_get, 8) == 0) {
            *out_len = handle_get_pin(state, true, out_buf, out_cap);
            return OPAL2_OK;
        }
        *out_len = write_error_response(out_buf, out_cap,
                                        METHOD_STATUS_INVALID_FUNCTION);
        return OPAL2_ERROR_INVALID_METHOD;
    }

    /* ---- Admin SP authority / Admin1 (Authenticate) --------------- */
    if (memcmp(invocation_uid, uid_admin_sp, 8) == 0
        || memcmp(invocation_uid, uid_admin1,   8) == 0) {
        if (memcmp(method_uid, uid_m_authenticate, 8) == 0)
            return handle_authenticate(state, session, r,
                                       out_buf, out_cap, out_len);
        *out_len = write_error_response(out_buf, out_cap,
                                        METHOD_STATUS_INVALID_FUNCTION);
        return OPAL2_ERROR_INVALID_METHOD;
    }

    /* Unknown invocation UID */
    *out_len = write_error_response(out_buf, out_cap,
                                    METHOD_STATUS_INVALID_PARAMETER);
    return OPAL2_ERROR_INVALID_METHOD;
}
