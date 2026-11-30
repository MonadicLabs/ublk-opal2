/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * session.c — TCG token codec, ComPacket framing, and session manager
 *
 * References:
 *   TCG Storage Architecture Core Specification v2.01 (TCG Core)
 *     §3.2   — Data encoding (atoms, lists, control tokens)
 *     §3.3.3 — IF-SEND / IF-RECV ComPacket framing
 *     §5.2   — Session Manager (SmUID) methods
 *   TCG Storage Security Subsystem Class: OPAL 2.01 (OPAL SSC)
 *     §3.3.7 — StartSession / SyncSession
 *
 * All on-wire multi-byte integers are big-endian.
 */

#include "session.h"
#include "opal2_types.h"

#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#include "crypto.h"

/* ================================================================== */
/* Internal helpers — big-endian I/O                                   */
/* ================================================================== */

static inline uint16_t be16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] << 8 | p[1]);
}

static inline uint32_t be32(const uint8_t *p)
{
    return (uint32_t)((uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 |
                      (uint32_t)p[2] <<  8 |             p[3]);
}

static inline void put_be16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v);
}

static inline void put_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >>  8);
    p[3] = (uint8_t)(v);
}

/* ================================================================== */
/* TCG reader                                                           */
/* ================================================================== */

void tcg_reader_init(tcg_reader_t *r, const uint8_t *data, size_t len)
{
    r->data = data;
    r->len  = len;
    r->pos  = 0;
}

bool tcg_reader_done(const tcg_reader_t *r)
{
    return r->pos >= r->len;
}

uint8_t tcg_reader_peek(const tcg_reader_t *r)
{
    if (r->pos >= r->len)
        return TCG_TOK_EMPTY_ATOM; /* 0xFF — benign sentinel */
    return r->data[r->pos];
}

uint8_t tcg_reader_get_byte(tcg_reader_t *r)
{
    if (r->pos >= r->len)
        return 0;
    return r->data[r->pos++];
}

/* ------------------------------------------------------------------ */
/* tcg_read_token                                                       */
/* ------------------------------------------------------------------ */

/*
 * TCG Core v2.01 §3.2.2 — Atom encoding summary
 *
 * Tiny atom   0b0xxxxxxx  (0x00–0x7F):
 *   0b00xxxxxx = tiny unsigned  (val = byte & 0x3F)
 *   0b01xxxxxx = tiny signed    (val = sign-extend byte[5:0])
 *
 * Short atom  0b10xxxxxx (0x80–0xBF):
 *   bits[3:0] = length (0–15 bytes follow)
 *   bit[5]    = byte-string (1) vs integer (0)
 *   bit[4]    = signed (1) vs unsigned (0) — only for integer atoms
 *
 * Medium atom 0b110xxxxx (0xC0–0xDF):
 *   bit[4]    = byte-string / integer
 *   bit[3]    = signed
 *   bits[1:0] of header byte + next byte = 11-bit length
 *
 * Long atom   0b111000xx (0xE0–0xE3):
 *   bit[1]    = byte-string / integer
 *   bit[0]    = signed
 *   next 3 bytes = 24-bit length
 *
 * Control     0xF0–0xFF
 */
bool tcg_read_token(tcg_reader_t *r, tcg_token_t *tok)
{
    if (tcg_reader_done(r))
        return false;

    memset(tok, 0, sizeof(*tok));

    uint8_t b = tcg_reader_get_byte(r);
    tok->type = b;

    /* ---- Tiny atom ---- */
    if ((b & 0x80) == 0) {
        /* bit 6 set → signed */
        if (b & 0x40) {
            tok->is_signed = true;
            /* sign-extend 6-bit value */
            if (b & 0x20)
                tok->int_val = (int64_t)(b | 0xFFFFFFFFFFFFFFC0ULL);
            else
                tok->int_val = (int64_t)(b & 0x3F);
        } else {
            tok->is_uint  = true;
            tok->uint_val = b & 0x3F;
        }
        return true;
    }

    /* ---- Short atom  0b10xxxxxx ---- */
    if ((b & 0xC0) == 0x80) {
        size_t   length    = b & 0x0F;
        /* TCG Core §3.2.2: bit5 = byte string, bit4 = signed.
         * (sedutil encodes byte strings as 0xA0|len and uints as 0x80|len.) */
        bool     is_bytes  = (b & 0x20) != 0;
        bool     is_signed = (b & 0x10) != 0;

        if (r->pos + length > r->len)
            return false; /* truncated */

        if (is_bytes) {
            tok->is_bytes  = true;
            tok->bytes_val = r->data + r->pos;
            tok->bytes_len = length;
        } else {
            /* integer: decode big-endian */
            uint64_t val = 0;
            for (size_t i = 0; i < length; i++)
                val = (val << 8) | r->data[r->pos + i];

            if (is_signed) {
                tok->is_signed = true;
                /* sign-extend if MSB of the atom bytes is set */
                if (length > 0 && (r->data[r->pos] & 0x80)) {
                    /* fill upper bits */
                    uint64_t mask = ~((uint64_t)0);
                    if (length < 8)
                        mask <<= (length * 8);
                    tok->int_val = (int64_t)(val | mask);
                } else {
                    tok->int_val = (int64_t)val;
                }
            } else {
                tok->is_uint  = true;
                tok->uint_val = val;
            }
        }
        r->pos += length;
        return true;
    }

    /* ---- Medium atom  0b110xxxxx ---- */
    if ((b & 0xE0) == 0xC0) {
        bool   is_bytes  = (b & 0x10) != 0;
        bool   is_signed = (b & 0x08) != 0;
        /* length = (b[1:0] << 8) | next_byte  →  11-bit value */
        if (tcg_reader_done(r))
            return false;
        uint16_t lo = tcg_reader_get_byte(r);
        size_t length = (size_t)((b & 0x03) << 8) | lo;

        if (r->pos + length > r->len)
            return false;

        if (is_bytes) {
            tok->is_bytes  = true;
            tok->bytes_val = r->data + r->pos;
            tok->bytes_len = length;
        } else {
            uint64_t val = 0;
            for (size_t i = 0; i < length; i++)
                val = (val << 8) | r->data[r->pos + i];

            if (is_signed) {
                tok->is_signed = true;
                if (length > 0 && (r->data[r->pos] & 0x80)) {
                    uint64_t mask = ~((uint64_t)0);
                    if (length < 8)
                        mask <<= (length * 8);
                    tok->int_val = (int64_t)(val | mask);
                } else {
                    tok->int_val = (int64_t)val;
                }
            } else {
                tok->is_uint  = true;
                tok->uint_val = val;
            }
        }
        r->pos += length;
        return true;
    }

    /* ---- Long atom  0b111000xx  (0xE0–0xE3) ---- */
    if ((b & 0xFC) == 0xE0) {
        bool is_bytes  = (b & 0x02) != 0;
        bool is_signed = (b & 0x01) != 0;

        if (r->pos + 3 > r->len)
            return false;

        size_t length = (size_t)r->data[r->pos]     << 16 |
                        (size_t)r->data[r->pos + 1] <<  8 |
                        (size_t)r->data[r->pos + 2];
        r->pos += 3;

        if (r->pos + length > r->len)
            return false;

        if (is_bytes) {
            tok->is_bytes  = true;
            tok->bytes_val = r->data + r->pos;
            tok->bytes_len = length;
        } else {
            uint64_t val = 0;
            size_t   decode = (length > 8) ? 8 : length;
            size_t   skip   = length - decode;
            r->pos += skip;   /* skip leading bytes beyond uint64 capacity */
            for (size_t i = 0; i < decode; i++)
                val = (val << 8) | r->data[r->pos + i];

            if (is_signed) {
                tok->is_signed = true;
                if (decode > 0 && (r->data[r->pos] & 0x80)) {
                    uint64_t mask = ~((uint64_t)0);
                    if (decode < 8)
                        mask <<= (decode * 8);
                    tok->int_val = (int64_t)(val | mask);
                } else {
                    tok->int_val = (int64_t)val;
                }
                r->pos += decode;
                /* r->pos already advanced past skipped + decode bytes */
                return true;
            } else {
                tok->is_uint  = true;
                tok->uint_val = val;
                r->pos += decode;
                return true;
            }
        }
        r->pos += length;
        return true;
    }

    /* ---- Control tokens  0xF0–0xFF ---- */
    /* tok->type is already set; no additional data bytes */
    return true;
}

/* ------------------------------------------------------------------ */
/* tcg_skip_to_end_list                                                 */
/* ------------------------------------------------------------------ */

bool tcg_skip_to_end_list(tcg_reader_t *r)
{
    /* TCG Core v2.01 §3.2.3 — lists may be nested */
    int depth = 1;
    while (depth > 0) {
        if (tcg_reader_done(r))
            return false;
        tcg_token_t tok;
        if (!tcg_read_token(r, &tok))
            return false;
        if (tok.type == TCG_TOK_START_LIST)
            depth++;
        else if (tok.type == TCG_TOK_END_LIST)
            depth--;
    }
    return true;
}

/* TCG Core v2.01 §5.1.3 — Set: locate the Values list */
bool tcg_enter_values_list(tcg_reader_t *r)
{
    while (!tcg_reader_done(r)) {
        uint8_t b = tcg_reader_peek(r);
        if (b == TCG_TOK_END_LIST)
            return false;

        if (b == TCG_TOK_START_LIST) {
            /* e.g. a Where wrapper: discard it */
            tcg_token_t tok;
            tcg_read_token(r, &tok);
            if (!tcg_skip_to_end_list(r))
                return false;
            continue;
        }

        if (b != TCG_TOK_START_NAME) {
            tcg_token_t tok;
            if (!tcg_read_token(r, &tok))
                return false;
            continue;
        }

        tcg_reader_get_byte(r); /* START_NAME */

        tcg_token_t key;
        if (!tcg_read_token(r, &key))
            return false;

        bool is_values =
            (key.is_uint && key.uint_val == 0x01) ||
            (key.is_bytes && key.bytes_len == 6 &&
             memcmp(key.bytes_val, "Values", 6) == 0);

        tcg_token_t val;
        if (!tcg_read_token(r, &val))
            return false;

        if (is_values && val.type == TCG_TOK_START_LIST) {
            /* Reader now points at the first named entry. */
            return true;
        }

        if (val.type == TCG_TOK_START_LIST) {
            if (!tcg_skip_to_end_list(r))
                return false;
        }

        if (tcg_reader_peek(r) == TCG_TOK_END_NAME)
            tcg_reader_get_byte(r);
    }
    return false;
}

/* ================================================================== */
/* TCG writer                                                           */
/* ================================================================== */

void tcg_writer_init(tcg_writer_t *w, uint8_t *buf, size_t cap)
{
    w->buf = buf;
    w->cap = cap;
    w->pos = 0;
}

size_t tcg_writer_size(const tcg_writer_t *w)
{
    return w->pos;
}

/* ------------------------------------------------------------------ */
/* Internal: append a raw byte                                          */
/* ------------------------------------------------------------------ */
static bool writer_put(tcg_writer_t *w, uint8_t b)
{
    if (w->pos >= w->cap)
        return false;
    w->buf[w->pos++] = b;
    return true;
}

static bool writer_put_bytes(tcg_writer_t *w, const uint8_t *data, size_t len)
{
    if (w->pos + len > w->cap)
        return false;
    memcpy(w->buf + w->pos, data, len);
    w->pos += len;
    return true;
}

/* ------------------------------------------------------------------ */
/* tcg_write_uint                                                       */
/* ------------------------------------------------------------------ */

/*
 * TCG Core v2.01 §3.2.2 — integer atom encoding
 *
 * Tiny unsigned atom: single byte 0b00vvvvvv for val 0..63
 * Short atom unsigned:
 *   header = 0x80 | length  (unsigned integer flag implicit — bit4=0, bit5=0)
 *   followed by `length` bytes big-endian
 */
bool tcg_write_uint(tcg_writer_t *w, uint64_t val)
{
    if (val <= 63) {
        /* tiny atom: bit7=0, bit6=0, bits[5:0]=val */
        return writer_put(w, (uint8_t)(val & 0x3F));
    }

    /* choose the shortest big-endian representation */
    uint8_t tmp[8];
    size_t  nbytes;

    if (val <= 0xFF) {
        nbytes   = 1;
        tmp[0]   = (uint8_t)val;
    } else if (val <= 0xFFFF) {
        nbytes   = 2;
        tmp[0]   = (uint8_t)(val >> 8);
        tmp[1]   = (uint8_t)(val);
    } else if (val <= 0xFFFFFFFFULL) {
        nbytes   = 4;
        tmp[0]   = (uint8_t)(val >> 24);
        tmp[1]   = (uint8_t)(val >> 16);
        tmp[2]   = (uint8_t)(val >>  8);
        tmp[3]   = (uint8_t)(val);
    } else {
        nbytes   = 8;
        tmp[0]   = (uint8_t)(val >> 56);
        tmp[1]   = (uint8_t)(val >> 48);
        tmp[2]   = (uint8_t)(val >> 40);
        tmp[3]   = (uint8_t)(val >> 32);
        tmp[4]   = (uint8_t)(val >> 24);
        tmp[5]   = (uint8_t)(val >> 16);
        tmp[6]   = (uint8_t)(val >>  8);
        tmp[7]   = (uint8_t)(val);
    }

    /*
     * Short atom unsigned integer header:
     *   0b10_0_0_LLLL  where LLLL = nbytes
     *   bit7=1, bit6=0 → short atom
     *   bit5=0         → unsigned
     *   bit4=0         → integer (not bytes)
     *   bits[3:0]      → length
     */
    if (!writer_put(w, (uint8_t)(0x80 | (nbytes & 0x0F))))
        return false;
    return writer_put_bytes(w, tmp, nbytes);
}

/* ------------------------------------------------------------------ */
/* tcg_write_bytes                                                      */
/* ------------------------------------------------------------------ */

/*
 * TCG Core v2.01 §3.2.2 — byte-string atom encoding
 *
 * Short  (len  < 16):   0xA0|len, data
 *   0b10_1_0_LLLL — bit5=1 → bytes
 * Medium (len  < 2048): 0xD0|(len>>8), len&0xFF, data
 *   0b110_1_0_HH, LL — bit4=1 → bytes
 * Long   (len >= 2048): 0xE2, 3-byte BE length, data
 *   0b11100010 — bit1=1 → bytes, bit0=0 → unsigned
 */
bool tcg_write_bytes(tcg_writer_t *w, const uint8_t *data, size_t len)
{
    if (len == 0)
        return tcg_write_empty(w);

    if (len < 16) {
        /* Short atom bytes: 0xA0 | len */
        if (!writer_put(w, (uint8_t)(0xA0 | (len & 0x0F))))
            return false;
        return writer_put_bytes(w, data, len);
    }

    if (len < 2048) {
        /* Medium atom bytes: 0b110_1_0_HH, LL
         *   base = 0xD0  (bit7=1, bit6=1, bit5=0 → medium; bit4=1 → bytes)
         *   bits[1:0] of header = len >> 8
         */
        uint8_t hdr_hi = (uint8_t)(0xD0 | ((len >> 8) & 0x03));
        uint8_t hdr_lo = (uint8_t)(len & 0xFF);
        if (!writer_put(w, hdr_hi))
            return false;
        if (!writer_put(w, hdr_lo))
            return false;
        return writer_put_bytes(w, data, len);
    }

    /* Long atom bytes: 0xE2, 3-byte BE length */
    if (!writer_put(w, 0xE2))
        return false;
    if (!writer_put(w, (uint8_t)((len >> 16) & 0xFF)))
        return false;
    if (!writer_put(w, (uint8_t)((len >>  8) & 0xFF)))
        return false;
    if (!writer_put(w, (uint8_t)(len & 0xFF)))
        return false;
    return writer_put_bytes(w, data, len);
}

/* ------------------------------------------------------------------ */
/* tcg_write_byte — convenience: emit a single unsigned byte as atom   */
/* ------------------------------------------------------------------ */
bool tcg_write_byte(tcg_writer_t *w, uint8_t b)
{
    return tcg_write_uint(w, (uint64_t)b);
}

/* ------------------------------------------------------------------ */
/* Control token emitters                                               */
/* ------------------------------------------------------------------ */

bool tcg_write_start_list(tcg_writer_t *w)
{
    return writer_put(w, TCG_TOK_START_LIST);   /* 0xF0 */
}

bool tcg_write_end_list(tcg_writer_t *w)
{
    return writer_put(w, TCG_TOK_END_LIST);     /* 0xF1 */
}

bool tcg_write_start_name(tcg_writer_t *w)
{
    return writer_put(w, TCG_TOK_START_NAME);   /* 0xF2 */
}

bool tcg_write_end_name(tcg_writer_t *w)
{
    return writer_put(w, TCG_TOK_END_NAME);     /* 0xF3 */
}

bool tcg_write_call(tcg_writer_t *w)
{
    return writer_put(w, TCG_TOK_CALL);         /* 0xF8 */
}

bool tcg_write_end_session(tcg_writer_t *w)
{
    return writer_put(w, TCG_TOK_END_SESSION);  /* 0xFA */
}

bool tcg_write_empty(tcg_writer_t *w)
{
    return writer_put(w, TCG_TOK_EMPTY_ATOM);   /* 0xFF */
}

/* ------------------------------------------------------------------ */
/* tcg_write_eod                                                        */
/* ------------------------------------------------------------------ */

/*
 * TCG Core v2.01 §5.1.4 — EndOfData status list encoding:
 *
 *   F9                  EndOfData token
 *   F0                  StartList
 *   <status>            tiny unsigned atom (0x00 = SUCCESS)
 *   00                  reserved (must be 0)
 *   00                  reserved (must be 0)
 *   F1                  EndList
 */
bool tcg_write_eod(tcg_writer_t *w, uint8_t status)
{
    if (!writer_put(w, TCG_TOK_END_OF_DATA))    /* 0xF9 */
        return false;
    if (!tcg_write_start_list(w))               /* 0xF0 */
        return false;
    if (!tcg_write_uint(w, status))             /* status code */
        return false;
    if (!tcg_write_uint(w, 0))                  /* reserved   */
        return false;
    if (!tcg_write_uint(w, 0))                  /* reserved   */
        return false;
    return tcg_write_end_list(w);               /* 0xF1 */
}

/* ================================================================== */
/* Session table                                                        */
/* ================================================================== */

opal2_session_t g_sessions[OPAL2_MAX_SESSIONS];

/*
 * session_init — zero the table at program start.
 * Called implicitly because g_sessions is a BSS global; explicit zeroing
 * is provided for completeness and testability.
 */
static void session_table_init(void) __attribute__((constructor));
static void session_table_init(void)
{
    memset(g_sessions, 0, sizeof(g_sessions));
}

/* ------------------------------------------------------------------ */

opal2_session_t *session_find(uint32_t hsn, uint32_t tsn)
{
    for (int i = 0; i < OPAL2_MAX_SESSIONS; i++) {
        if (g_sessions[i].active &&
            g_sessions[i].hsn == hsn &&
            g_sessions[i].tsn == tsn) {
            return &g_sessions[i];
        }
    }
    return NULL;
}

opal2_session_t *session_open(uint32_t hsn, const uint8_t sp_uid[8])
{
    /* Find a free slot */
    opal2_session_t *slot = NULL;
    for (int i = 0; i < OPAL2_MAX_SESSIONS; i++) {
        if (!g_sessions[i].active) {
            slot = &g_sessions[i];
            break;
        }
    }
    if (!slot)
        return NULL;

    /*
     * Assign a TSN.  TCG Core v2.01 §5.2.3: the TPer assigns a unique
     * non-zero TSN.  Use a simple monotonically-increasing counter encoded
     * in the upper 16 bits, slot index in the lower 16, so TSN is always
     * non-zero and unique across reuse.
     */
    static uint16_t tsn_gen = 0;
    tsn_gen++;
    if (tsn_gen == 0)
        tsn_gen = 1; /* skip zero */

    slot->active        = true;
    slot->tsn           = ((uint32_t)tsn_gen << 16) | (uint32_t)(slot - g_sessions + 1);
    slot->hsn           = hsn;
    slot->authenticated = false;
    slot->seq           = 0;
    memcpy(slot->sp_uid, sp_uid, 8);

    return slot;
}

void session_close(uint32_t tsn)
{
    for (int i = 0; i < OPAL2_MAX_SESSIONS; i++) {
        if (g_sessions[i].active && g_sessions[i].tsn == tsn) {
            memset(&g_sessions[i], 0, sizeof(g_sessions[i]));
            return;
        }
    }
}

void session_close_all(void)
{
    memset(g_sessions, 0, sizeof(g_sessions));
}

/* ================================================================== */
/* ComPacket / Packet / SubPacket framing                               */
/* ================================================================== */

/*
 * compacket_parse — TCG Core v2.01 §3.3.3
 *
 * Wire layout (all fields big-endian):
 *
 *   ComPacket header  (20 bytes):
 *     reserved[4]
 *     extended_comid  (2)
 *     comid           (2)
 *     outstanding_data(4)
 *     min_transfer    (4)
 *     length          (4)  ← bytes of Packet data that follow
 *
 *   Packet header  (24 bytes):
 *     tsn             (4)
 *     hsn             (4)
 *     seq_number      (4)
 *     reserved        (2)
 *     ack_type        (2)
 *     acknowledgment  (4)
 *     length          (4)  ← bytes of SubPacket data that follow
 *
 *   SubPacket header  (12 bytes):
 *     reserved[6]
 *     kind            (2)
 *     length          (4)  ← payload byte count
 *
 *   payload  (variable)
 */
const uint8_t *compacket_parse(const uint8_t *buf, size_t buf_len,
                                uint32_t *out_hsn, uint32_t *out_tsn,
                                size_t   *out_payload_len)
{
    if (buf_len < TOTAL_HDR_SIZE)
        return NULL;

    const opal2_compacket_t *cp = (const opal2_compacket_t *)buf;
    uint32_t cp_len = be32((const uint8_t *)&cp->length);

    /* Sanity: ComPacket length must fit in the buffer */
    if (cp_len > buf_len - COMPACKET_HDR_SIZE)
        return NULL;

    const opal2_packet_t *pkt =
        (const opal2_packet_t *)(buf + COMPACKET_HDR_SIZE);
    uint32_t pkt_len = be32((const uint8_t *)&pkt->length);

    if (pkt_len > cp_len - PACKET_HDR_SIZE)
        return NULL;

    const opal2_subpacket_t *sp =
        (const opal2_subpacket_t *)((const uint8_t *)pkt + PACKET_HDR_SIZE);
    uint32_t sp_len = be32((const uint8_t *)&sp->length);

    if (sp_len > pkt_len - SUBPACKET_HDR_SIZE)
        return NULL;

    *out_tsn         = be32((const uint8_t *)&pkt->tsn);
    *out_hsn         = be32((const uint8_t *)&pkt->hsn);
    *out_payload_len = sp_len;

    return (const uint8_t *)sp + SUBPACKET_HDR_SIZE;
}

/*
 * compacket_build — TCG Core v2.01 §3.3.3
 *
 * SubPacket payload is padded to a 4-byte boundary (zero fill).
 * All length fields are filled in after the payload is written.
 */
size_t compacket_build(uint8_t *out_buf, size_t out_cap,
                       uint32_t tsn, uint32_t hsn, uint32_t seq,
                       const uint8_t *payload, size_t payload_len)
{
    /* SubPacket payload is padded to 4-byte alignment */
    size_t padded = (payload_len + 3) & ~(size_t)3;
    size_t total  = TOTAL_HDR_SIZE + padded;

    if (total > out_cap || total > OPAL2_MAX_COMPACKET)
        return 0;

    memset(out_buf, 0, total);

    /* --- ComPacket header --- */
    opal2_compacket_t *cp = (opal2_compacket_t *)out_buf;
    /* ComID occupies the first two bytes after the reserved word, matching
     * the on-wire layout used by sedutil and TCG Core §3.3.3. */
    put_be16((uint8_t *)&cp->extended_comid, OPAL2_COMID);
    put_be16((uint8_t *)&cp->comid, 0);
    put_be32((uint8_t *)&cp->length,
             (uint32_t)(PACKET_HDR_SIZE + SUBPACKET_HDR_SIZE + padded));

    /* --- Packet header --- */
    opal2_packet_t *pkt =
        (opal2_packet_t *)(out_buf + COMPACKET_HDR_SIZE);
    put_be32((uint8_t *)&pkt->tsn,        tsn);
    put_be32((uint8_t *)&pkt->hsn,        hsn);
    put_be32((uint8_t *)&pkt->seq_number, seq);
    put_be32((uint8_t *)&pkt->length,
             (uint32_t)(SUBPACKET_HDR_SIZE + padded));

    /* --- SubPacket header --- */
    opal2_subpacket_t *sp =
        (opal2_subpacket_t *)(out_buf + COMPACKET_HDR_SIZE + PACKET_HDR_SIZE);
    /* kind = 0x0000 (Data) — already zero from memset */
    put_be32((uint8_t *)&sp->length, (uint32_t)payload_len);

    /* --- Payload --- */
    uint8_t *payload_dst = out_buf + TOTAL_HDR_SIZE;
    if (payload_len > 0)
        memcpy(payload_dst, payload, payload_len);
    /* pad bytes already zeroed */

    return total;
}

/* ================================================================== */
/* Session Manager (SmUID) handlers                                     */
/* ================================================================== */

/* UID constants for SP validation and response encoding */
static const uint8_t UID_SM_BYTES[8]          = UID_SM;
static const uint8_t UID_ADMIN_SP_BYTES[8]    = UID_ADMIN_SP;
static const uint8_t UID_LOCKING_SP_BYTES[8]  = UID_LOCKING_SP;
static const uint8_t UID_SID_BYTES[8]         = UID_SID;
static const uint8_t UID_PSID_BYTES[8]        = UID_PSID;
static const uint8_t UID_ADMIN1_BYTES[8]      = UID_ADMIN1;
static const uint8_t UID_BM0_BYTES[8]         = UID_BM0;
static const uint8_t UID_ERASEM_BYTES[8]      = UID_ERASEM;
static const uint8_t UID_CPIN_SID_BYTES[8]    = UID_C_PIN_SID;
static const uint8_t UID_CPIN_MSID_BYTES[8]   = UID_C_PIN_MSID;
static const uint8_t UID_CPIN_ADMIN1_BYTES[8] = UID_C_PIN_ADMIN1;
static const uint8_t UID_CPIN_BM0_BYTES[8]    = UID_C_PIN_BM0;
static const uint8_t UID_CPIN_ERASEM_BYTES[8] = UID_C_PIN_ERASEM;
static const uint8_t UID_M_STARTSESSION_BYTES[8] = UID_M_STARTSESSION;

/*
 * resolve_start_authority — map an SP + authority UID to the stored
 * credential that the host must present in the StartSession HostChallenge.
 *
 * Returns the credential pointer, or NULL if the authority is unknown.
 * *is_psid is set when the presented challenge is the clear-text PSID which
 * must be hashed before comparison.
 */
static const uint8_t *resolve_start_authority(const opal2_state_t *state,
                                               const uint8_t spid[8],
                                               const uint8_t auth[8],
                                               bool *is_psid)
{
    *is_psid = false;

    if (memcmp(spid, UID_ADMIN_SP_BYTES, 8) == 0) {
        if (memcmp(auth, UID_SID_BYTES, 8) == 0 ||
            memcmp(auth, UID_CPIN_SID_BYTES, 8) == 0 ||
            memcmp(auth, UID_ADMIN_SP_BYTES, 8) == 0)
            return state->sid_hash;
        if (memcmp(auth, UID_CPIN_MSID_BYTES, 8) == 0)
            return state->msid_hash;
        if (memcmp(auth, UID_PSID_BYTES, 8) == 0) {
            *is_psid = true;
            return state->psid_hash;
        }
        return NULL;
    }

    if (memcmp(spid, UID_LOCKING_SP_BYTES, 8) == 0) {
        if (memcmp(auth, UID_ADMIN1_BYTES, 8) == 0 ||
            memcmp(auth, UID_CPIN_ADMIN1_BYTES, 8) == 0 ||
            memcmp(auth, UID_LOCKING_SP_BYTES, 8) == 0)
            return state->admin1_hash;
        if (memcmp(auth, UID_BM0_BYTES, 8) == 0 ||
            memcmp(auth, UID_CPIN_BM0_BYTES, 8) == 0)
            return state->bm0_hash;
        if (memcmp(auth, UID_ERASEM_BYTES, 8) == 0 ||
            memcmp(auth, UID_CPIN_ERASEM_BYTES, 8) == 0)
            return state->erase_hash;
        return NULL;
    }

    return NULL;
}

/* ------------------------------------------------------------------ */
/* sm_handle_start_session                                              */
/* ------------------------------------------------------------------ */

/*
 * TCG Core v2.01 §5.2.3 — StartSession
 *
 * Inbound call token stream (reader is positioned after the CALL token
 * and the method UID, i.e. at the opening START_LIST of parameters):
 *
 *   F0                        StartList (method parameters)
 *     <HostSessionID>         uint32 — host-chosen session ID
 *     <SPID>                  bytes[8] — UID of the target SP
 *     <Write>                 uint (0=read-only, 1=read-write)
 *     [ F2 00 <HostChallenge> F3 ]  optional named HostChallenge
 *     [ F2 01 <HostExchAuth>  F3 ]  optional (ignored)
 *     ...
 *   F1                        EndList
 *
 * SyncSession response:
 *
 *   F8                        CALL
 *   <SmUID bytes[8]>
 *   <StartSession UID bytes[8]>
 *   F0
 *     <HostSessionID>
 *     <TperSessionID>
 *   F1
 *   F9                        EOD
 *   F0 00 00 00 F1            status [SUCCESS 0 0]
 */
opal2_status_t sm_handle_start_session(tcg_reader_t  *r,
                                        opal2_state_t *state,
                                        uint32_t       hsn,
                                        uint8_t       *out_buf,
                                        size_t         out_cap,
                                        size_t        *out_len)
{
    *out_len = 0;

    /* Expect START_LIST for the parameter list */
    tcg_token_t tok;
    if (!tcg_read_token(r, &tok) || tok.type != TCG_TOK_START_LIST)
        return OPAL2_ERROR_INVALID_PARAM;

    /* HostSessionID */
    if (!tcg_read_token(r, &tok) || !tok.is_uint)
        return OPAL2_ERROR_INVALID_PARAM;
    uint32_t host_session_id = (uint32_t)tok.uint_val;
    /* The passed-in hsn is what we extracted from the ComPacket Packet header;
     * the HostSessionID in the method call must match — but some implementations
     * set them identically.  We use the ComPacket HSN field as authoritative. */
    (void)host_session_id;

    /* SPID — 8-byte byte string identifying the target SP */
    if (!tcg_read_token(r, &tok) || !tok.is_bytes || tok.bytes_len != 8)
        return OPAL2_ERROR_INVALID_PARAM;
    uint8_t spid[8];
    memcpy(spid, tok.bytes_val, 8);

    /* Write flag */
    if (!tcg_read_token(r, &tok) || !tok.is_uint)
        return OPAL2_ERROR_INVALID_PARAM;
    /* uint write_flag = (uint)tok.uint_val; — not used currently */

    /* Optional named parameters: HostChallenge and HostSigningAuthority.
     * sedutil authenticates the authority directly in StartSession, so we
     * must verify the challenge here rather than requiring a separate
     * Authenticate method afterwards. */
    const uint8_t *challenge     = NULL;
    size_t         challenge_len = 0;
    uint8_t        sign_auth[8];
    bool           have_auth     = false;

    while (!tcg_reader_done(r)) {
        uint8_t next = tcg_reader_peek(r);
        if (next == TCG_TOK_END_LIST)
            break;
        if (next != TCG_TOK_START_NAME) {
            tcg_read_token(r, &tok);  /* unexpected — skip */
            continue;
        }

        tcg_reader_get_byte(r);       /* START_NAME */

        tcg_token_t key, val;
        if (!tcg_read_token(r, &key) || !tcg_read_token(r, &val))
            return OPAL2_ERROR_INVALID_PARAM;

        bool is_challenge =
            (key.is_uint && key.uint_val == 0x00) ||
            (key.is_bytes && key.bytes_len == 13 &&
             memcmp(key.bytes_val, "HostChallenge", 13) == 0);
        bool is_authority =
            (key.is_uint && key.uint_val == 0x03) ||
            (key.is_bytes && key.bytes_len == 20 &&
             memcmp(key.bytes_val, "HostSigningAuthority", 20) == 0);

        if (is_challenge && val.is_bytes) {
            challenge     = val.bytes_val;
            challenge_len = val.bytes_len;
        } else if (is_authority && val.is_bytes && val.bytes_len == 8) {
            memcpy(sign_auth, val.bytes_val, 8);
            have_auth = true;
        }

        if (val.type == TCG_TOK_START_LIST)
            tcg_skip_to_end_list(r);
        if (tcg_reader_peek(r) == TCG_TOK_END_NAME)
            tcg_reader_get_byte(r);
    }

    /* Consume the closing END_LIST */
    if (!tcg_read_token(r, &tok) || tok.type != TCG_TOK_END_LIST)
        return OPAL2_ERROR_INVALID_PARAM;

    /* Validate SPID — must be Admin SP or Locking SP */
    bool sp_valid = (memcmp(spid, UID_ADMIN_SP_BYTES,   8) == 0) ||
                    (memcmp(spid, UID_LOCKING_SP_BYTES,  8) == 0);

    if (!sp_valid)
        return OPAL2_ERROR_INVALID_SP;

    /* Locking SP only accessible if Locking SP is active */
    if (memcmp(spid, UID_LOCKING_SP_BYTES, 8) == 0 &&
        state->lifecycle != LIFECYCLE_LOCKING_SP_ACTIVE)
        return OPAL2_ERROR_SP_DISABLED;

    /* Verify the HostChallenge against the signing authority, if supplied. */
    bool start_authenticated = false;
    if (challenge != NULL && have_auth) {
        bool is_psid = false;
        const uint8_t *expected =
            resolve_start_authority(state, spid, sign_auth, &is_psid);

        bool ok = false;
        if (expected != NULL) {
            if (is_psid) {
                uint8_t h[OPAL2_PIN_HASH_LEN];
                opal2_hash_pin(challenge, challenge_len, h);
                ok = opal2_verify_pin(h, sizeof(h), expected);
            } else {
                ok = opal2_verify_pin(challenge, challenge_len, expected);
            }
        }

        if (!ok) {
            uint8_t ep[64];
            tcg_writer_t ew;
            tcg_writer_init(&ew, ep, sizeof(ep));
            tcg_write_eod(&ew, METHOD_STATUS_NOT_AUTHORIZED);
            size_t elen = tcg_writer_size(&ew);
            if (elen <= out_cap) {
                memcpy(out_buf, ep, elen);
                *out_len = elen; /* payload only; engine adds framing */
            }
            return OPAL2_ERROR_AUTH;
        }
        start_authenticated = true;
    }

    /* Open a session slot */
    opal2_session_t *sess = session_open(hsn, spid);
    if (!sess)
        return OPAL2_ERROR_NO_SESSIONS_AVL;
    sess->authenticated = start_authenticated;

    /* Build SyncSession payload */
    uint8_t payload[256];
    tcg_writer_t w;
    tcg_writer_init(&w, payload, sizeof(payload));

    /* CALL SmUID StartSession */
    tcg_write_call(&w);
    tcg_write_bytes(&w, UID_SM_BYTES, 8);
    tcg_write_bytes(&w, UID_M_STARTSESSION_BYTES, 8);

    /* Parameters: [HostSessionID, TperSessionID] */
    tcg_write_start_list(&w);
    tcg_write_uint(&w, (uint64_t)hsn);
    tcg_write_uint(&w, (uint64_t)sess->tsn);
    tcg_write_end_list(&w);

    /* EOD + status SUCCESS */
    tcg_write_eod(&w, METHOD_STATUS_SUCCESS);

    /* The engine adds ComPacket/Packet/SubPacket framing; emit payload only. */
    size_t payload_len = tcg_writer_size(&w);
    if (payload_len > out_cap) {
        session_close(sess->tsn);
        return OPAL2_ERROR_RESPONSE_TOO_LARGE;
    }
    memcpy(out_buf, payload, payload_len);
    *out_len = payload_len;
    return OPAL2_OK;
}

/* ------------------------------------------------------------------ */
/* sm_handle_properties                                                 */
/* ------------------------------------------------------------------ */

/*
 * TCG Core v2.01 §5.2.2 — Properties
 *
 * The host sends a Properties call (optionally with a HostProperties list).
 * We respond with TperProperties and HostProperties echo.
 *
 * Response payload:
 *
 *   F0                            StartList (results)
 *     F2 00                       Named: TperProperties
 *       F0
 *         F2 "MaxComPacketSize"  65536  F3
 *         F2 "MaxPacketSize"     65512  F3
 *         F2 "MaxIndTokenSize"   65487  F3
 *         F2 "MaxPackets"           1   F3
 *         F2 "MaxSubpackets"         1   F3
 *         F2 "MaxMethods"            1   F3
 *       F0
 *     F3
 *   F1
 *   F9 F0 00 00 00 F1
 *
 * Property names are encoded as byte-string atoms per TCG Core §5.2.2 Table 8.
 */

/* helper: write a named uint property */
static bool write_named_uint_prop(tcg_writer_t *w,
                                   const char   *name,
                                   uint64_t      val)
{
    if (!tcg_write_start_name(w))
        return false;
    if (!tcg_write_bytes(w, (const uint8_t *)name, strlen(name)))
        return false;
    if (!tcg_write_uint(w, val))
        return false;
    return tcg_write_end_name(w);
}

opal2_status_t sm_handle_properties(tcg_reader_t *r,
                                     uint32_t      hsn,
                                     uint8_t      *out_buf,
                                     size_t        out_cap,
                                     size_t       *out_len)
{
    (void)hsn;
    *out_len = 0;

    /* Skip optional host properties list — we don't negotiate */
    if (!tcg_reader_done(r)) {
        tcg_token_t tok;
        if (tcg_reader_peek(r) == TCG_TOK_START_LIST) {
            tcg_read_token(r, &tok);           /* consume START_LIST   */
            tcg_skip_to_end_list(r);           /* and everything in it */
        }
    }

    /* Build response payload */
    uint8_t payload[512];
    tcg_writer_t w;
    tcg_writer_init(&w, payload, sizeof(payload));

    /* Results list */
    tcg_write_start_list(&w);

    /* Named[0] = TperProperties */
    tcg_write_start_name(&w);
    tcg_write_uint(&w, 0); /* name key = 0 → TperProperties */
    tcg_write_start_list(&w);
    write_named_uint_prop(&w, "MaxComPacketSize", OPAL2_MAX_COMPACKET);
    write_named_uint_prop(&w, "MaxPacketSize",    OPAL2_MAX_COMPACKET - (uint64_t)COMPACKET_HDR_SIZE);
    write_named_uint_prop(&w, "MaxIndTokenSize",  OPAL2_MAX_COMPACKET - (uint64_t)TOTAL_HDR_SIZE);
    write_named_uint_prop(&w, "MaxPackets",       1);
    write_named_uint_prop(&w, "MaxSubpackets",    1);
    write_named_uint_prop(&w, "MaxMethods",       1);
    write_named_uint_prop(&w, "MaxSessions",      OPAL2_MAX_SESSIONS);
    write_named_uint_prop(&w, "MaxAuthentications", 2);
    write_named_uint_prop(&w, "MaxTransactionLimit", 1);
    tcg_write_end_list(&w);
    tcg_write_end_name(&w);

    tcg_write_end_list(&w); /* end results list */

    tcg_write_eod(&w, METHOD_STATUS_SUCCESS);

    size_t payload_len = tcg_writer_size(&w);
    if (payload_len > out_cap)
        return OPAL2_ERROR_RESPONSE_TOO_LARGE;

    memcpy(out_buf, payload, payload_len);
    *out_len = payload_len;
    return OPAL2_OK;
}

/* ------------------------------------------------------------------ */
/* sm_handle_close_session                                              */
/* ------------------------------------------------------------------ */

/*
 * TCG Core v2.01 §5.2.4 — CloseSession
 *
 * An END_SESSION (0xFA) token terminates a session.  The TPer echoes
 * the END_SESSION token back in a ComPacket with the same TSN/HSN.
 *
 * After sending the response, the session slot is released.
 */
opal2_status_t sm_handle_close_session(uint32_t  hsn,
                                        uint32_t  tsn,
                                        uint8_t  *out_buf,
                                        size_t    out_cap,
                                        size_t   *out_len)
{
    *out_len = 0;

    /* Find and validate the session */
    opal2_session_t *sess = session_find(hsn, tsn);
    if (!sess)
        return OPAL2_ERROR_NO_SESSION;

    /* Build response: a single END_SESSION token */
    uint8_t payload[8];
    tcg_writer_t w;
    tcg_writer_init(&w, payload, sizeof(payload));
    tcg_write_end_session(&w); /* 0xFA */

    session_close(tsn); /* release slot before building response */

    size_t payload_len = tcg_writer_size(&w);
    if (payload_len > out_cap)
        return OPAL2_ERROR_RESPONSE_TOO_LARGE;

    memcpy(out_buf, payload, payload_len);
    *out_len = payload_len;
    return OPAL2_OK;
}
