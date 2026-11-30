/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * engine.c — Top-level OPAL2 IF-SEND / IF-RECV dispatcher
 *
 * Receives raw IF-SEND payloads (ComPacket), parses the TCG token
 * stream, dispatches to Admin SP, Locking SP, or Session Manager
 * handlers, and builds IF-RECV responses.
 *
 * References:
 *   TCG Storage Interface Interactions Specification v1.08 §3.3
 *   TCG Core v2.01 §3.2, §3.3, §5.1, §5.2
 *   TCG OPAL SSC 2.01 §3.3
 */

#include "engine.h"

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

#include "opal2/state.h"
#include "opal2/session.h"
#include "opal2/admin_sp.h"
#include "opal2/locking_sp.h"
#include "opal2/discovery.h"
#include "opal2/crypto.h"
#include "opal2/opal2_types.h"

#include <pthread.h>

/* ------------------------------------------------------------------ */
/* Engine struct definition                                           */
/* ------------------------------------------------------------------ */

struct opal2_engine {
    opal2_state_t *state;
    const char    *state_path;
    bool           verbose;
    bool           debug_tokens;
    size_t         pending_len;
    uint8_t        pending_secp;
    uint16_t       pending_spsp;
    uint8_t        pending_resp[OPAL2_MAX_COMPACKET];
    pthread_mutex_t lock;
};

/* ------------------------------------------------------------------ */
/* Internal helpers                                                   */
/* ------------------------------------------------------------------ */

static inline uint32_t be32(const uint8_t *p)
{
    return (uint32_t)((uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 |
                       (uint32_t)p[2] <<  8 |             p[3]);
}

/* ------------------------------------------------------------------ */
/* Internal: write a TCG error EOD response                          */
/* ------------------------------------------------------------------ */

static size_t write_error_response(uint8_t *out_buf, size_t out_cap,
                                        uint8_t status_code)
{
    tcg_writer_t w;
    tcg_writer_init(&w, out_buf, out_cap);
    tcg_write_eod(&w, status_code);
    return tcg_writer_size(&w);
}

/* ------------------------------------------------------------------ */
/* Internal: extract HSN/TSN/seq from ComPacket                   */
/* ------------------------------------------------------------------ */

static void extract_packet_info(const uint8_t *data, size_t len,
                                uint32_t *hsn, uint32_t *tsn, uint32_t *seq)
{
    *hsn = 0; *tsn = 0; *seq = 0;
    if (len < COMPACKET_HDR_SIZE + PACKET_HDR_SIZE)
        return;
    const opal2_packet_t *pkt =
        (const opal2_packet_t *)(data + COMPACKET_HDR_SIZE);
    *tsn = be32((const uint8_t *)&pkt->tsn);
    *hsn = be32((const uint8_t *)&pkt->hsn);
    *seq = be32((const uint8_t *)&pkt->seq_number);
}

/* ------------------------------------------------------------------ */
/* Internal: route a method call to the appropriate SP dispatcher */
/* ------------------------------------------------------------------ */

static opal2_status_t engine_dispatch(opal2_engine_t *eng,
                                         const uint8_t        invocation_uid[8],
                                         const uint8_t        method_uid[8],
                                         tcg_reader_t         *r,
                                         uint32_t              hsn,
                                         uint32_t              tsn,
                                         uint8_t              *out_buf,
                                         size_t                out_cap,
                                         size_t               *out_len)
{
    opal2_session_t *sess = NULL;
    if (tsn != 0 || hsn != 0)
        sess = session_find(hsn, tsn);

    /* ---- SmUID pre-session calls ----------------------------------- */
    if (memcmp(invocation_uid, UID_SM, 8) == 0) {
        if (memcmp(method_uid, UID_M_PROPERTIES, 8) == 0) {
            return admin_sp_dispatch(eng->state, sess,
                                        invocation_uid, method_uid, r,
                                        eng->state_path,
                                        out_buf, out_cap, out_len);
        }
        if (memcmp(method_uid, UID_M_STARTSESSION, 8) == 0) {
            return sm_handle_start_session(r, eng->state, hsn,
                                              out_buf, out_cap, out_len);
        }
        *out_len = write_error_response(out_buf, out_cap,
                                        METHOD_STATUS_INVALID_FUNCTION);
        return OPAL2_ERROR_INVALID_METHOD;
    }

    /* ---- C_PIN_SID / C_PIN_MSID (pre-session) --------------------- */
    if (memcmp(invocation_uid, UID_C_PIN_SID, 8) == 0 ||
        memcmp(invocation_uid, UID_C_PIN_MSID, 8) == 0) {
        return admin_sp_dispatch(eng->state, sess,
                                    invocation_uid, method_uid, r,
                                    eng->state_path,
                                    out_buf, out_cap, out_len);
    }

    /* ---- Admin SP authority (post-session) ------------------------- */
    if (memcmp(invocation_uid, UID_ADMIN_SP, 8) == 0 ||
        memcmp(invocation_uid, UID_ADMIN1, 8) == 0) {
        return admin_sp_dispatch(eng->state, sess,
                                    invocation_uid, method_uid, r,
                                    eng->state_path,
                                    out_buf, out_cap, out_len);
    }

    /* ---- Locking SP / ThisSP -------------------------------------- */
    if (memcmp(invocation_uid, UID_LOCKING_SP, 8) == 0 ||
        memcmp(invocation_uid, UID_THISSP, 8) == 0) {
        return locking_sp_dispatch(eng->state, sess,
                                      invocation_uid, method_uid, r,
                                      eng->state_path,
                                      out_buf, out_cap, out_len);
    }

    /* ---- Global Locking Range ------------------------------------- */
    if (memcmp(invocation_uid, UID_LOCKING_GLOBAL, 8) == 0) {
        return locking_sp_dispatch(eng->state, sess,
                                      invocation_uid, method_uid, r,
                                      eng->state_path,
                                      out_buf, out_cap, out_len);
    }

    /* ---- LockingInfo ---------------------------------------------- */
    if (memcmp(invocation_uid, UID_LOCKING_INFO, 8) == 0) {
        return locking_sp_dispatch(eng->state, sess,
                                      invocation_uid, method_uid, r,
                                      eng->state_path,
                                      out_buf, out_cap, out_len);
    }

    /* ---- MBRControl ----------------------------------------------- */
    if (memcmp(invocation_uid, UID_MBRCONTROL, 8) == 0) {
        return locking_sp_dispatch(eng->state, sess,
                                      invocation_uid, method_uid, r,
                                      eng->state_path,
                                      out_buf, out_cap, out_len);
    }

    /* ---- MBR DataStore (shadow MBR write) ------------------------- */
    if (memcmp(invocation_uid, UID_MBR, 8) == 0) {
        return locking_sp_dispatch(eng->state, sess,
                                      invocation_uid, method_uid, r,
                                      eng->state_path,
                                      out_buf, out_cap, out_len);
    }

    /* ---- C_PIN rows: BandMaster0, Admin1, EraseMaster ------------ */
    if (memcmp(invocation_uid, UID_BM0_C_PIN, 8) == 0 ||
        memcmp(invocation_uid, UID_ADMIN1_C_PIN, 8) == 0 ||
        memcmp(invocation_uid, UID_ERASEM_C_PIN, 8) == 0) {
        return locking_sp_dispatch(eng->state, sess,
                                      invocation_uid, method_uid, r,
                                      eng->state_path,
                                      out_buf, out_cap, out_len);
    }

    /* ---- Admin1 Authenticate (may arrive here as authority) ---- */
    if (memcmp(invocation_uid, UID_ADMIN1, 8) == 0 &&
        memcmp(method_uid, UID_M_AUTHENTICATE, 8) == 0) {
        return locking_sp_dispatch(eng->state, sess,
                                      invocation_uid, method_uid, r,
                                      eng->state_path,
                                      out_buf, out_cap, out_len);
    }

    /* Unknown invocation UID */
    *out_len = write_error_response(out_buf, out_cap,
                                    METHOD_STATUS_INVALID_PARAMETER);
    return OPAL2_ERROR_INVALID_METHOD;
}

/* ------------------------------------------------------------------ */
/* Public API                                                         */
/* ------------------------------------------------------------------ */

opal2_engine_t *opal2_engine_init(opal2_state_t *state,
                                    const char    *state_path,
                                    bool           verbose,
                                    bool           debug_tokens)
{
    opal2_engine_t *eng = calloc(1, sizeof(*eng));
    if (!eng) return NULL;

    eng->state = state;
    eng->state_path = state_path ? state_path : "";
    eng->verbose = verbose;
    eng->debug_tokens = debug_tokens;
    eng->pending_len = 0;
    eng->pending_secp = 0;
    eng->pending_spsp = 0;

    if (pthread_mutex_init(&eng->lock, NULL) != 0) {
        free(eng);
        return NULL;
    }

    return eng;
}

void opal2_engine_destroy(opal2_engine_t *eng)
{
    if (!eng) return;
    pthread_mutex_destroy(&eng->lock);
    free(eng);
}

opal2_status_t opal2_engine_if_send(opal2_engine_t *eng,
                                      uint8_t         secp,
                                      uint16_t        spsp,
                                      const uint8_t  *data,
                                      size_t          len)
{
    if (!eng || !data || len == 0)
        return OPAL2_ERROR_INVALID_PARAM;

    pthread_mutex_lock(&eng->lock);

    /* Level 0 Discovery: store protocol info, response built on recv */
    if (secp == OPAL2_PROTOCOL_DISC) {
        eng->pending_secp = secp;
        eng->pending_spsp = spsp;
        eng->pending_len = 0;
        pthread_mutex_unlock(&eng->lock);
        return OPAL2_OK;
    }

    /* TCG protocol: parse ComPacket */
    if (len < COMPACKET_HDR_SIZE) {
        pthread_mutex_unlock(&eng->lock);
        return OPAL2_ERROR_INVALID_PARAM;
    }

    /* Extract HSN/TSN/seq from Packet header */
    uint32_t hsn = 0, tsn = 0, seq = 0;
    extract_packet_info(data, len, &hsn, &tsn, &seq);

    /* Parse ComPacket to get SubPacket payload */
    size_t payload_len = 0;
    const uint8_t *payload = compacket_parse(data, len, &hsn, &tsn, &payload_len);
    if (!payload) {
        pthread_mutex_unlock(&eng->lock);
        return OPAL2_ERROR_INVALID_PARAM;
    }

    /* Parse the token stream: CALL token */
    tcg_reader_t r;
    tcg_reader_init(&r, payload, payload_len);

    /* EndSession: the host closes the session with a bare END_SESSION (0xFA)
     * token (TCG Core §5.2.4).  Release the slot and echo 0xFA in a ComPacket;
     * without this the session table fills up and later StartSessions fail. */
    if (tcg_reader_peek(&r) == TCG_TOK_END_SESSION) {
        uint8_t resp[16];
        size_t  resp_len = 0;
        (void)sm_handle_close_session(hsn, tsn, resp, sizeof(resp), &resp_len);
        if (resp_len == 0) {            /* unknown session: still answer with 0xFA */
            tcg_writer_t w;
            tcg_writer_init(&w, resp, sizeof(resp));
            tcg_write_end_session(&w);
            resp_len = tcg_writer_size(&w);
        }
        eng->pending_len = compacket_build(eng->pending_resp, sizeof(eng->pending_resp),
                                           tsn, hsn, seq + 1, resp, resp_len);
        eng->pending_secp = secp;
        eng->pending_spsp = spsp;
        pthread_mutex_unlock(&eng->lock);
        return eng->pending_len ? OPAL2_OK : OPAL2_ERROR_RESPONSE_TOO_LARGE;
    }

    tcg_token_t tok;
    if (!tcg_read_token(&r, &tok) || tok.type != TCG_TOK_CALL) {
        eng->pending_len = write_error_response(eng->pending_resp,
                                                   sizeof(eng->pending_resp),
                                                   METHOD_STATUS_INVALID_PARAMETER);
        eng->pending_secp = secp;
        eng->pending_spsp = spsp;
        pthread_mutex_unlock(&eng->lock);
        return OPAL2_OK;
    }

    /* Read invocation UID */
    if (!tcg_read_token(&r, &tok) || !tok.is_bytes || tok.bytes_len != 8) {
        eng->pending_len = write_error_response(eng->pending_resp,
                                                   sizeof(eng->pending_resp),
                                                   METHOD_STATUS_INVALID_PARAMETER);
        eng->pending_secp = secp;
        eng->pending_spsp = spsp;
        pthread_mutex_unlock(&eng->lock);
        return OPAL2_OK;
    }
    uint8_t invocation_uid[8];
    memcpy(invocation_uid, tok.bytes_val, 8);

    /* Read method UID */
    if (!tcg_read_token(&r, &tok) || !tok.is_bytes || tok.bytes_len != 8) {
        eng->pending_len = write_error_response(eng->pending_resp,
                                                   sizeof(eng->pending_resp),
                                                   METHOD_STATUS_INVALID_PARAMETER);
        eng->pending_secp = secp;
        eng->pending_spsp = spsp;
        pthread_mutex_unlock(&eng->lock);
        return OPAL2_OK;
    }
    uint8_t method_uid[8];
    memcpy(method_uid, tok.bytes_val, 8);

    /* Verify parameters list START_LIST (do NOT consume - dispatch functions expect it) */
    if (tcg_reader_peek(&r) != TCG_TOK_START_LIST) {
        eng->pending_len = write_error_response(eng->pending_resp,
                                                   sizeof(eng->pending_resp),
                                                   METHOD_STATUS_INVALID_PARAMETER);
        eng->pending_secp = secp;
        eng->pending_spsp = spsp;
        pthread_mutex_unlock(&eng->lock);
        return OPAL2_OK;
    }

    /* Dispatch to the appropriate SP handler */
    uint8_t resp[OPAL2_MAX_COMPACKET];
    size_t resp_len = 0;
    opal2_status_t st = engine_dispatch(eng, invocation_uid, method_uid,
                                               &r, hsn, tsn,
                                               resp, sizeof(resp), &resp_len);

    if (st != OPAL2_OK && resp_len == 0) {
        tcg_writer_t w;
        tcg_writer_init(&w, resp, sizeof(resp));
        tcg_write_eod(&w, METHOD_STATUS_UNKNOWN_ERROR);
        resp_len = tcg_writer_size(&w);
    }

    /* Build ComPacket response */
    eng->pending_len = compacket_build(eng->pending_resp, sizeof(eng->pending_resp),
                                             tsn, hsn, seq + 1,
                                             resp, resp_len);
    if (eng->pending_len == 0) {
        eng->pending_len = 0;
        pthread_mutex_unlock(&eng->lock);
        return OPAL2_ERROR_RESPONSE_TOO_LARGE;
    }

    eng->pending_secp = secp;
    eng->pending_spsp = spsp;

    pthread_mutex_unlock(&eng->lock);
    return OPAL2_OK;
}

size_t opal2_engine_if_recv(opal2_engine_t *eng,
                              uint8_t         secp,
                              uint16_t        spsp,
                              uint8_t        *buf,
                              size_t          al)
{
    (void)secp;
    (void)spsp;

    if (!eng || !buf || al == 0)
        return 0;

    pthread_mutex_lock(&eng->lock);

    if (eng->pending_len == 0) {
        pthread_mutex_unlock(&eng->lock);
        if (al > 0)
            memset(buf, 0, al);
        return 0;
    }

    size_t to_copy = eng->pending_len;
    if (to_copy > al)
        to_copy = al;
    memcpy(buf, eng->pending_resp, to_copy);

    if (al > to_copy)
        memset(buf + to_copy, 0, al - to_copy);

    eng->pending_len = 0;

    pthread_mutex_unlock(&eng->lock);
    return to_copy;
}

size_t opal2_engine_if_recv_level0(opal2_engine_t *eng,
                                     uint8_t        *buf,
                                     size_t          al)
{
    if (!eng || !buf || al < 48)
        return 0;

    pthread_mutex_lock(&eng->lock);
    size_t n = opal2_build_discovery0(eng->state, buf, al);
    pthread_mutex_unlock(&eng->lock);
    return n;
}