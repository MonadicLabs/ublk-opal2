/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * session.h — TCG token codec, ComPacket framing, and session manager
 *
 * Covers:
 *   - TCG Core v2.01 §3.2  — token encoding/decoding
 *   - TCG Core v2.01 §3.3  — ComPacket / Packet / SubPacket framing
 *   - TCG Core v2.01 §5.1  — Session Manager (SmUID) methods
 *   - TCG OPAL SSC 2.01    — session lifecycle constraints
 *
 * All multi-byte on-wire fields are big-endian per the TCG spec.
 */
#pragma once

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#include "opal2_types.h"

/* ================================================================== */
/* TCG Token reader                                                     */
/* ================================================================== */

typedef struct {
    const uint8_t *data;
    size_t         len;
    size_t         pos;
} tcg_reader_t;

/*
 * tcg_reader_init — initialise a reader over an existing byte buffer.
 *
 * The buffer is NOT copied; it must remain valid for the reader's lifetime.
 */
void    tcg_reader_init(tcg_reader_t *r, const uint8_t *data, size_t len);

/* tcg_reader_done — returns true when all bytes have been consumed */
bool    tcg_reader_done(const tcg_reader_t *r);

/* tcg_reader_peek — return the next byte without advancing pos.
 * Returns 0xFF (EMPTY_ATOM) if the reader is exhausted. */
uint8_t tcg_reader_peek(const tcg_reader_t *r);

/* tcg_reader_get_byte — consume and return the next byte.
 * Returns 0 if the reader is exhausted (check tcg_reader_done first). */
uint8_t tcg_reader_get_byte(tcg_reader_t *r);

/* ------------------------------------------------------------------ */
/* Token descriptor filled by tcg_read_token                           */
/* ------------------------------------------------------------------ */

typedef struct {
    uint8_t  type;          /* Leading byte / token class (TCG_TOK_*) */

    /* For atom tokens */
    bool     is_uint;       /* unsigned integer atom               */
    bool     is_signed;     /* signed integer atom                 */
    bool     is_bytes;      /* byte-string atom                    */

    uint64_t uint_val;      /* valid when is_uint  == true         */
    int64_t  int_val;       /* valid when is_signed == true        */

    /* valid when is_bytes == true; points INTO the original buffer */
    const uint8_t *bytes_val;
    size_t         bytes_len;
} tcg_token_t;

/*
 * tcg_read_token — consume the next token from the reader.
 *
 * Returns true and fills *tok on success.
 * Returns false on parse error or if the stream is exhausted.
 *
 * For tiny/short/medium/long unsigned atoms,  is_uint is set.
 * For signed atoms,                          is_signed is set.
 * For byte-string atoms,                     is_bytes is set.
 * For control tokens (START_LIST etc.) only  type is meaningful.
 *
 * TCG Core v2.01 §3.2.2
 */
bool tcg_read_token(tcg_reader_t *r, tcg_token_t *tok);

/*
 * tcg_skip_to_end_list — consume tokens until the matching END_LIST (0xF1).
 *
 * Call after reading a START_LIST token whose contents you wish to discard.
 * Handles nested lists correctly.  Returns false on parse error.
 *
 * TCG Core v2.01 §3.2.3
 */
bool tcg_skip_to_end_list(tcg_reader_t *r);

/*
 * tcg_enter_values_list — position a reader at the first entry of a Set
 * method's Values list.
 *
 * On entry the reader is just past the method's opening parameter START_LIST.
 * Locates the named VALUES parameter (key 0x01) and, if its value is a
 * START_LIST, consumes that list's opening token so the caller can iterate
 * the named column/value entries.  Handles the extra named Where wrapper
 * used by some hosts.  Returns false if no Values list is present.
 *
 * TCG Core v2.01 §5.1.3 (Set)
 */
bool tcg_enter_values_list(tcg_reader_t *r);

/* ================================================================== */
/* TCG Token writer                                                     */
/* ================================================================== */

typedef struct {
    uint8_t *buf;
    size_t   cap;
    size_t   pos;
} tcg_writer_t;

/*
 * tcg_writer_init — initialise a writer backed by an existing buffer.
 *
 * All writes fail gracefully (returning false) if the buffer would overflow.
 */
void   tcg_writer_init(tcg_writer_t *w, uint8_t *buf, size_t cap);

/* tcg_writer_size — bytes written so far */
size_t tcg_writer_size(const tcg_writer_t *w);

/*
 * Atom emitters — see implementation notes for encoding details.
 * All return true on success, false if the buffer is full.
 *
 * tcg_write_uint:
 *   val <=  63             → tiny unsigned atom  (1 byte)
 *   val <= 0xFF            → short atom unsigned (2 bytes)
 *   val <= 0xFFFF          → short atom unsigned (3 bytes)
 *   val <= 0xFFFFFFFF      → short atom unsigned (5 bytes)
 *   else                   → short atom unsigned (9 bytes)
 *
 * tcg_write_bytes:
 *   len ==  0              → empty atom    0xFF
 *   len <  16              → short atom bytes   0xA0|len, data
 *   len < 2048             → medium atom bytes  0xD0|(len>>8), len&0xFF, data
 *   len >= 2048            → long atom          0xE3, 3-byte BE len, data
 *
 * TCG Core v2.01 §3.2.2
 */
bool tcg_write_uint(tcg_writer_t *w, uint64_t val);
bool tcg_write_bytes(tcg_writer_t *w, const uint8_t *data, size_t len);
bool tcg_write_byte(tcg_writer_t *w, uint8_t b);

/* Control token emitters */
bool tcg_write_start_list(tcg_writer_t *w);   /* 0xF0 */
bool tcg_write_end_list(tcg_writer_t *w);     /* 0xF1 */
bool tcg_write_start_name(tcg_writer_t *w);   /* 0xF2 */
bool tcg_write_end_name(tcg_writer_t *w);     /* 0xF3 */
bool tcg_write_call(tcg_writer_t *w);         /* 0xF8 */
bool tcg_write_end_session(tcg_writer_t *w);  /* 0xFA */
bool tcg_write_empty(tcg_writer_t *w);        /* 0xFF */

/*
 * tcg_write_eod — emit EndOfData token followed by a 3-element status list.
 *
 *   0xF9                                  (END_OF_DATA)
 *   0xF0 <status> 0x00 0x00 0xF1          (status list)
 *
 * status should be one of the METHOD_STATUS_* constants.
 *
 * TCG Core v2.01 §5.1.4
 */
bool tcg_write_eod(tcg_writer_t *w, uint8_t status);

/* ================================================================== */
/* Session table                                                        */
/* ================================================================== */

#define OPAL2_MAX_SESSIONS 4

typedef struct {
    bool     active;
    uint32_t tsn;            /* Tper Session Number (our side)          */
    uint32_t hsn;            /* Host Session Number (their side)        */
    uint8_t  sp_uid[8];      /* SP this session is bound to             */
    bool     authenticated;  /* Has Authenticate succeeded?             */
    uint32_t seq;            /* Outgoing sequence number                */
} opal2_session_t;

/* Global session table — directly accessible by engine.c and SP modules */
extern opal2_session_t g_sessions[OPAL2_MAX_SESSIONS];

/*
 * session_find — look up an active session by its HSN+TSN pair.
 *
 * Returns a pointer into g_sessions, or NULL if not found.
 * TSN==0 && HSN==0 is the control session (SmUID calls before StartSession);
 * those do not appear in the table.
 */
opal2_session_t *session_find(uint32_t hsn, uint32_t tsn);

/*
 * session_open — allocate a new session slot.
 *
 * Assigns a unique TSN, copies sp_uid, clears authenticated flag.
 * Returns pointer to the new slot, or NULL if OPAL2_MAX_SESSIONS are active.
 */
opal2_session_t *session_open(uint32_t hsn, const uint8_t sp_uid[8]);

/*
 * session_close — mark the session with the given TSN as inactive.
 *
 * If no matching active session is found, this is a no-op.
 */
void session_close(uint32_t tsn);

/*
 * session_close_all — terminate every active session.
 *
 * Revert / RevertSP abort all sessions on the TPer, so the engine calls
 * this after a successful revert.
 */
void session_close_all(void);

/* ================================================================== */
/* ComPacket / Packet / SubPacket framing                               */
/* ================================================================== */

/*
 * compacket_parse — extract the SubPacket payload from an inbound ComPacket.
 *
 * buf / buf_len : raw IF-SEND buffer (starts with opal2_compacket_t).
 * out_hsn       : filled with the host session number from the Packet header.
 * out_tsn       : filled with the tper session number from the Packet header.
 * out_payload_len: filled with SubPacket payload byte count.
 *
 * Returns a pointer directly into buf at the start of the SubPacket payload,
 * or NULL on framing error (short buffer, mismatched lengths, etc.).
 *
 * TCG Core v2.01 §3.3.3
 */
const uint8_t *compacket_parse(const uint8_t *buf, size_t buf_len,
                                uint32_t *out_hsn, uint32_t *out_tsn,
                                size_t   *out_payload_len);

/*
 * compacket_build — serialise a response ComPacket into out_buf.
 *
 * tsn / hsn / seq : session numbers and sequence counter for Packet header.
 * payload / payload_len: SubPacket payload (the token stream).
 *
 * Returns the total number of bytes written (including all headers),
 * or 0 on error (buffer too small, payload too large).
 *
 * The SubPacket payload is padded to a 4-byte boundary per spec.
 *
 * TCG Core v2.01 §3.3.3
 */
size_t compacket_build(uint8_t *out_buf, size_t out_cap,
                       uint32_t tsn, uint32_t hsn, uint32_t seq,
                       const uint8_t *payload, size_t payload_len);

/* ================================================================== */
/* Session Manager (SmUID) method handlers                              */
/* ================================================================== */

/*
 * sm_handle_start_session — handle a StartSession method call.
 *
 * On entry, *r is positioned just after the method UID (i.e. at the
 * opening START_LIST of the call parameters).
 *
 * The handler:
 *   1. Parses HostSessionID, SPID, Write flag, and optional HostChallenge.
 *   2. Validates that the SPID identifies a known SP (Admin or Locking).
 *   3. Opens a session slot (assigns TSN).
 *   4. Encodes a SyncSession response into out_buf.
 *
 * The complete response is a ComPacket framed at tsn=new_tsn, hsn=hsn,
 * seq=0 with:
 *   CALL SmUID StartSession
 *     HostSessionID TperSessionID
 *   EOD [SUCCESS]
 *
 * Returns OPAL2_OK on success or an error code; *out_len is set to the
 * number of bytes written to out_buf.
 *
 * TCG Core v2.01 §5.2.3 / TCG OPAL SSC 2.01 §3.3.7.2
 */
opal2_status_t sm_handle_start_session(tcg_reader_t  *r,
                                        opal2_state_t *state,
                                        uint32_t       hsn,
                                        uint8_t       *out_buf,
                                        size_t         out_cap,
                                        size_t        *out_len);

/*
 * sm_handle_properties — handle a Properties method call on SmUID.
 *
 * Returns host/tper property lists.  The response is a bare payload
 * (no session framing — Properties is called before any session exists)
 * wrapped in a ComPacket with TSN=0, HSN=hsn, seq=0.
 *
 * TCG Core v2.01 §5.2.2
 */
opal2_status_t sm_handle_properties(tcg_reader_t *r,
                                     uint32_t      hsn,
                                     uint8_t      *out_buf,
                                     size_t        out_cap,
                                     size_t       *out_len);

/*
 * sm_handle_close_session — handle an END_SESSION (0xFA) token.
 *
 * Closes the session identified by hsn+tsn and emits an END_SESSION
 * echo response wrapped in a ComPacket.
 *
 * TCG Core v2.01 §5.2.4
 */
opal2_status_t sm_handle_close_session(uint32_t  hsn,
                                        uint32_t  tsn,
                                        uint8_t  *out_buf,
                                        size_t    out_cap,
                                        size_t   *out_len);
