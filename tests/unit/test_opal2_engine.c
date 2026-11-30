/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * test_opal2_engine.c — End-to-end unit tests for the OPAL2 engine.
 *
 * Drives the engine through the same ComPacket / token sequences that
 * sedutil-cli emits for the workflows used by the PBA and installer:
 *
 *   Level 0 Discovery, Properties, StartSession (with HostChallenge),
 *   Get C_PIN_MSID, Set C_PIN_SID, Locking SP Get/Activate,
 *   Locking Range Get/Set, MBRControl Get/Set, MBR DataStore write,
 *   lock -> MBRDone auto-reset, and PSID Revert.
 *
 * No ublk device is involved; IF-SEND / IF-RECV are called directly.
 */

#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <unistd.h>

#include "opal2/engine.h"
#include "opal2/session.h"
#include "opal2/state.h"
#include "opal2/crypto.h"
#include "opal2/discovery.h"
#include "opal2/locking_sp.h"
#include "opal2/opal2_types.h"
#include "nvme_passthrough.h"
#include "nvme_emul.h"

/* ================================================================== */
/* Minimal test framework                                               */
/* ================================================================== */

static int g_run, g_failed;

#define TEST(name) static void test_##name(void)
#define RUN(name)  do { g_run++; test_##name(); } while (0)

#define CHECK(cond) do {                                                    \
        if (!(cond)) {                                                      \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            g_failed++;                                                     \
        }                                                                   \
    } while (0)

#define CHECK_EQ(a, b) do {                                                 \
        long long _a = (long long)(a), _b = (long long)(b);                 \
        if (_a != _b) {                                                     \
            fprintf(stderr, "FAIL %s:%d: %s == %s (%lld != %lld)\n",        \
                    __FILE__, __LINE__, #a, #b, _a, _b);                    \
            g_failed++;                                                     \
        }                                                                   \
    } while (0)

/* ================================================================== */
/* Engine fixture                                                       */
/* ================================================================== */

#define DISK_BYTES  (64ULL * 1024 * 1024)
#define LBS         512u
#define MBR_BYTES   (4u * 1024 * 1024)

static opal2_state_t   g_state;
static opal2_engine_t *g_eng;
static char            g_state_path[128];

static uint8_t  g_resp[OPAL2_MAX_COMPACKET];
static size_t   g_resp_len;

static void engine_setup(void)
{
    memset(g_sessions, 0, sizeof(g_sessions));
    opal2_state_init(&g_state, DISK_BYTES, LBS, MBR_BYTES);
    g_eng = opal2_engine_init(&g_state, g_state_path, false, false);
    if (!g_eng) {
        fprintf(stderr, "FATAL: engine init failed\n");
        exit(1);
    }
    g_resp_len = 0;
}

static void engine_teardown(void)
{
    opal2_engine_destroy(g_eng);
    g_eng = NULL;
}

/* ================================================================== */
/* Frame construction helpers                                           */
/* ================================================================== */

typedef void (*param_fn)(tcg_writer_t *w, void *ctx);

static size_t build_call(uint8_t *out, size_t cap,
                         uint32_t hsn, uint32_t tsn,
                         const uint8_t inv[8], const uint8_t method[8],
                         param_fn fn, void *ctx)
{
    uint8_t payload[OPAL2_MAX_PAYLOAD];
    tcg_writer_t w;
    tcg_writer_init(&w, payload, sizeof(payload));

    tcg_write_call(&w);
    tcg_write_bytes(&w, inv, 8);
    tcg_write_bytes(&w, method, 8);
    if (fn)
        fn(&w, ctx);
    tcg_write_eod(&w, METHOD_STATUS_SUCCESS);

    return compacket_build(out, cap, tsn, hsn, 0, payload,
                           tcg_writer_size(&w));
}

static int exchange(const uint8_t *frame, size_t len)
{
    if (opal2_engine_if_send(g_eng, OPAL2_PROTOCOL_ID, OPAL2_COMID,
                             frame, len) != OPAL2_OK)
        return -1;

    g_resp_len = opal2_engine_if_recv(g_eng, OPAL2_PROTOCOL_ID, OPAL2_COMID,
                                      g_resp, sizeof(g_resp));
    return g_resp_len > 0 ? 0 : -1;
}

/* Reader over the response SubPacket payload. */
static const uint8_t *resp_payload(size_t *len)
{
    uint32_t hsn = 0, tsn = 0;
    return compacket_parse(g_resp, g_resp_len, &hsn, &tsn, len);
}

/* Return the method status from the trailing EndOfData status list, or -1. */
static int resp_status(void)
{
    size_t len = 0;
    const uint8_t *p = resp_payload(&len);
    if (!p)
        return -1;

    tcg_reader_t r;
    tcg_reader_init(&r, p, len);

    tcg_token_t tok;
    while (tcg_read_token(&r, &tok)) {
        if (tok.type == TCG_TOK_END_OF_DATA) {
            if (!tcg_read_token(&r, &tok) || tok.type != TCG_TOK_START_LIST)
                return -1;
            if (!tcg_read_token(&r, &tok) || !tok.is_uint)
                return -1;
            return (int)tok.uint_val;
        }
    }
    return -1;
}

/* Fetch token number idx from the response payload. */
static bool resp_token(size_t idx, tcg_token_t *out)
{
    size_t len = 0;
    const uint8_t *p = resp_payload(&len);
    if (!p)
        return false;

    tcg_reader_t r;
    tcg_reader_init(&r, p, len);
    for (size_t i = 0; i <= idx; i++) {
        if (!tcg_read_token(&r, out))
            return false;
    }
    return true;
}

static bool resp_uint(size_t idx, uint64_t *v)
{
    tcg_token_t t;
    if (!resp_token(idx, &t) || !t.is_uint)
        return false;
    *v = t.uint_val;
    return true;
}

static const uint8_t *resp_bytes(size_t idx, size_t *n)
{
    tcg_token_t t;
    if (!resp_token(idx, &t) || !t.is_bytes)
        return NULL;
    *n = t.bytes_len;
    return t.bytes_val;
}

/* ================================================================== */
/* Parameter callbacks                                                   */
/* ================================================================== */

struct session_args {
    uint32_t       hsn;
    const uint8_t *spid;
    const uint8_t *challenge;
    size_t         challenge_len;
    const uint8_t *auth;
};

static void p_start_session(tcg_writer_t *w, void *ctx)
{
    struct session_args *a = ctx;
    tcg_write_start_list(w);
    tcg_write_uint(w, a->hsn);
    tcg_write_bytes(w, a->spid, 8);
    tcg_write_uint(w, 1);
    if (a->challenge) {
        tcg_write_start_name(w);
        tcg_write_uint(w, 0x00);
        tcg_write_bytes(w, a->challenge, a->challenge_len);
        tcg_write_end_name(w);
        tcg_write_start_name(w);
        tcg_write_uint(w, 0x03);
        tcg_write_bytes(w, a->auth, 8);
        tcg_write_end_name(w);
    }
    tcg_write_end_list(w);
}

static void p_empty(tcg_writer_t *w, void *ctx)
{
    (void)ctx;
    tcg_write_start_list(w);
    tcg_write_end_list(w);
}

static void p_get_range(tcg_writer_t *w, void *ctx)
{
    uint16_t start = *(const uint16_t *)ctx;
    uint16_t end   = start;
    tcg_write_start_list(w);
    tcg_write_start_list(w);
    tcg_write_start_name(w);
    tcg_write_uint(w, 0x03); /* StartColumn */
    tcg_write_uint(w, start);
    tcg_write_end_name(w);
    tcg_write_start_name(w);
    tcg_write_uint(w, 0x04); /* EndColumn */
    tcg_write_uint(w, end);
    tcg_write_end_name(w);
    tcg_write_end_list(w);
    tcg_write_end_list(w);
}

struct kv {
    uint64_t col;
    bool     is_bytes;
    uint64_t uval;
    const uint8_t *bval;
    size_t   blen;
};

struct kv_list {
    struct kv items[8];
    size_t    n;
};

/* Emit Set params: STARTLIST STARTNAME VALUES STARTLIST ... ENDLIST ENDNAME ENDLIST */
static void p_set(tcg_writer_t *w, void *ctx)
{
    struct kv_list *l = ctx;
    tcg_write_start_list(w);
    tcg_write_start_name(w);
    tcg_write_uint(w, 0x01); /* Values */
    tcg_write_start_list(w);
    for (size_t i = 0; i < l->n; i++) {
        tcg_write_start_name(w);
        tcg_write_uint(w, l->items[i].col);
        if (l->items[i].is_bytes)
            tcg_write_bytes(w, l->items[i].bval, l->items[i].blen);
        else
            tcg_write_uint(w, l->items[i].uval);
        tcg_write_end_name(w);
    }
    tcg_write_end_list(w);
    tcg_write_end_name(w);
    tcg_write_end_list(w);
}

/* ================================================================== */
/* High-level operations                                                */
/* ================================================================== */

static int open_session(uint32_t hsn, const uint8_t spid[8],
                        const uint8_t *challenge, size_t clen,
                        const uint8_t auth[8], uint32_t *tsn_out)
{
    struct session_args a = {
        .hsn = hsn, .spid = spid, .challenge = challenge,
        .challenge_len = clen, .auth = auth,
    };
    uint8_t frame[2048];
    size_t n = build_call(frame, sizeof(frame), hsn, 0,
                          UID_SM, UID_M_STARTSESSION, p_start_session, &a);
    if (exchange(frame, n) != 0)
        return -1;
    if (resp_status() != METHOD_STATUS_SUCCESS)
        return -1;

    uint64_t h = 0, t = 0;
    if (!resp_uint(4, &h) || !resp_uint(5, &t))
        return -1;
    if (tsn_out)
        *tsn_out = (uint32_t)t;
    return 0;
}

static int do_call(uint32_t hsn, uint32_t tsn,
                   const uint8_t inv[8], const uint8_t method[8],
                   param_fn fn, void *ctx)
{
    uint8_t frame[OPAL2_MAX_COMPACKET];
    size_t n = build_call(frame, sizeof(frame), hsn, tsn, inv, method, fn, ctx);
    if (exchange(frame, n) != 0)
        return -1;
    return resp_status();
}

/* ================================================================== */
/* Discovery tests                                                      */
/* ================================================================== */

static const uint8_t *find_feature(const uint8_t *buf, size_t len,
                                   uint16_t code, uint8_t *body_len,
                                   uint8_t *ver_minor)
{
    size_t off = 48;
    while (off + 4 <= len) {
        uint16_t fc = (uint16_t)((buf[off] << 8) | buf[off + 1]);
        uint8_t  v  = buf[off + 2];
        uint8_t  bl = buf[off + 3];
        if (fc == code) {
            if (body_len)  *body_len  = bl;
            if (ver_minor) *ver_minor = v;
            return buf + off + 4;
        }
        off += 4 + bl;
    }
    return NULL;
}

TEST(discovery_descriptors)
{
    engine_setup();

    uint8_t d[512];
    size_t n = opal2_build_discovery0(&g_state, d, sizeof(d));
    CHECK(n > 100);

    /* Header: length_of_parameter_data == total - 4 */
    uint32_t plen = ((uint32_t)d[0] << 24) | ((uint32_t)d[1] << 16) |
                    ((uint32_t)d[2] << 8) | d[3];
    CHECK_EQ(plen, n - 4);

    uint8_t bl = 0, v = 0;
    const uint8_t *b;

    /* TPer: version 1, len 12, Sync=bit0, Streaming=bit5 */
    b = find_feature(d, n, DISC0_FEAT_TPER, &bl, &v);
    CHECK(b != NULL);
    CHECK_EQ(bl, 12);
    CHECK_EQ(v >> 4, 1);
    CHECK(b[0] & 0x01);
    CHECK(b[0] & 0x20);

    /* Locking: version 3, len 12, supported + media encryption always set */
    b = find_feature(d, n, DISC0_FEAT_LOCKING, &bl, &v);
    CHECK(b != NULL);
    CHECK_EQ(bl, 12);
    CHECK_EQ(v >> 4, 3);
    CHECK(b[0] & 0x01);            /* LockingSupported */
    CHECK(b[0] & 0x08);            /* MediaEncryption */
    CHECK(!(b[0] & 0x02));         /* LockingEnabled = 0 while inactive */

    /* Geometry: version 1, len 28, LBS at body offset 8 */
    b = find_feature(d, n, DISC0_FEAT_GEOMETRY, &bl, &v);
    CHECK(b != NULL);
    CHECK_EQ(bl, 28);
    CHECK_EQ(v >> 4, 1);
    uint32_t lbs = ((uint32_t)b[8] << 24) | ((uint32_t)b[9] << 16) |
                   ((uint32_t)b[10] << 8) | b[11];
    CHECK_EQ(lbs, LBS);

    /* Opal SSC V2: version 2.3, len 16, BaseComID 0x7FE9 */
    b = find_feature(d, n, DISC0_FEAT_OPAL_SSC2, &bl, &v);
    CHECK(b != NULL);
    CHECK_EQ(bl, 16);
    CHECK_EQ(v >> 4, 2);
    CHECK_EQ(v & 0x0F, 3);
    CHECK_EQ(b[0], 0x7F);
    CHECK_EQ(b[1], 0xE9);
    CHECK(((uint16_t)b[5] << 8 | b[6]) >= 4);   /* admin authorities */
    CHECK(((uint16_t)b[7] << 8 | b[8]) >= 8);   /* user authorities */

    /* Now reflect live state in the Locking descriptor. */
    g_state.lifecycle = LIFECYCLE_LOCKING_SP_ACTIVE;
    g_state.mbr_enable = true;
    g_state.mbr_done = true;
    g_state.ranges[0].read_locked = true;

    n = opal2_build_discovery0(&g_state, d, sizeof(d));
    b = find_feature(d, n, DISC0_FEAT_LOCKING, &bl, &v);
    CHECK(b != NULL);
    CHECK(b[0] & (1 << 1));  /* LockingEnabled */
    CHECK(b[0] & (1 << 2));  /* Locked */
    CHECK(b[0] & (1 << 4));  /* MBREnabled */
    CHECK(b[0] & (1 << 5));  /* MBRDone */
    CHECK(!(b[0] & (1 << 6))); /* MBR shadowing supported */

    engine_teardown();
}

TEST(token_codec_roundtrip)
{
    uint8_t buf[64];
    tcg_writer_t w;
    tcg_writer_init(&w, buf, sizeof(buf));
    tcg_write_uint(&w, 0);
    tcg_write_uint(&w, 63);
    tcg_write_uint(&w, 64);
    tcg_write_uint(&w, 0x1234);
    tcg_write_bytes(&w, (const uint8_t *)"hi", 2);

    tcg_reader_t r;
    tcg_reader_init(&r, buf, tcg_writer_size(&w));

    tcg_token_t t;
    CHECK(tcg_read_token(&r, &t) && t.is_uint && t.uint_val == 0);
    CHECK(tcg_read_token(&r, &t) && t.is_uint && t.uint_val == 63);
    CHECK(tcg_read_token(&r, &t) && t.is_uint && t.uint_val == 64);
    CHECK(tcg_read_token(&r, &t) && t.is_uint && t.uint_val == 0x1234);
    CHECK(tcg_read_token(&r, &t) && t.is_bytes && t.bytes_len == 2 &&
          memcmp(t.bytes_val, "hi", 2) == 0);
    CHECK(tcg_reader_done(&r));
}

TEST(properties)
{
    engine_setup();

    uint8_t frame[2048];
    size_t n = build_call(frame, sizeof(frame), 105, 0,
                          UID_SM, UID_M_PROPERTIES, p_empty, NULL);
    CHECK(exchange(frame, n) == 0);
    CHECK_EQ(resp_status(), METHOD_STATUS_SUCCESS);

    /* Response must contain the "MaxComPacketSize" property name. */
    size_t l = 0;
    const uint8_t *p = resp_payload(&l);
    bool found = false;
    if (p) {
        found = memmem(p, l, "MaxComPacketSize", 16) != NULL;
    }
    CHECK(found);

    engine_teardown();
}

/* ================================================================== */
/* Full PBA-style workflow                                              */
/* ================================================================== */

static uint8_t g_mbr_buf[4096];
static size_t  g_mbr_len;
static uint64_t g_mbr_off;

static int capture_mbr_write(uint64_t off, const uint8_t *data,
                             size_t len, void *ctx)
{
    (void)ctx;
    g_mbr_off = off;
    g_mbr_len = len;
    if (len > sizeof(g_mbr_buf))
        len = sizeof(g_mbr_buf);
    memcpy(g_mbr_buf, data, len);
    return 0;
}

static struct kv_list kv1(uint64_t col, uint64_t val)
{
    struct kv_list l;
    memset(&l, 0, sizeof(l));
    l.n = 1;
    l.items[0].col = col;
    l.items[0].uval = val;
    return l;
}

TEST(pba_full_flow)
{
    engine_setup();
    locking_sp_set_shadow_write(capture_mbr_write, NULL);

    const uint32_t HSN = 105;
    uint32_t tsn = 0;

    /* 1. Unauthenticated Admin SP session (sedutil getDefaultPassword). */
    CHECK_EQ(open_session(HSN, UID_ADMIN_SP, NULL, 0, NULL, &tsn), 0);

    /* 2. Get C_PIN_MSID.PIN. */
    {
        uint16_t col = 3;
        CHECK_EQ(do_call(HSN, tsn, UID_C_PIN_MSID, UID_M_GET,
                         p_get_range, &col), METHOD_STATUS_SUCCESS);
        size_t n = 0;
        const uint8_t *msid = resp_bytes(4, &n);
        CHECK(msid != NULL);
        CHECK_EQ(n, OPAL2_PIN_MAX_LEN);
        if (msid)
            CHECK(memcmp(msid, g_state.msid_raw, OPAL2_PIN_MAX_LEN) == 0);
    }
    session_close(tsn);

    /* 3. Take ownership: authenticate with MSID as SID, then set new SID. */
    CHECK_EQ(open_session(HSN, UID_ADMIN_SP, g_state.msid_raw,
                          OPAL2_PIN_MAX_LEN, UID_SID, &tsn), 0);

    uint8_t newcred[32];
    for (size_t i = 0; i < sizeof(newcred); i++)
        newcred[i] = (uint8_t)(0xA0 + i);

    {
        struct kv_list l;
        memset(&l, 0, sizeof(l));
        l.n = 1;
        l.items[0] = (struct kv){ .col = 3, .is_bytes = true,
                                  .bval = newcred, .blen = sizeof(newcred) };
        CHECK_EQ(do_call(HSN, tsn, UID_C_PIN_SID, UID_M_SET,
                         p_set, &l), METHOD_STATUS_SUCCESS);
    }
    session_close(tsn);

    /* 4. Re-open Admin SP with the new SID credential. */
    CHECK_EQ(open_session(HSN, UID_ADMIN_SP, newcred, sizeof(newcred),
                          UID_SID, &tsn), 0);

    /* 5. Get Locking SP LifeCycleState -> 8 (Manufactured-Inactive). */
    {
        uint16_t col = 6;
        CHECK_EQ(do_call(HSN, tsn, UID_LOCKING_SP, UID_M_GET,
                         p_get_range, &col), METHOD_STATUS_SUCCESS);
        uint64_t lc = 0;
        CHECK(resp_uint(4, &lc));
        CHECK_EQ(lc, 8);
        CHECK_EQ(resp_uint(3, &lc) ? lc : 0, 6);
    }

    /* 6. Activate the Locking SP (invoked on the Locking SP object). */
    CHECK_EQ(do_call(HSN, tsn, UID_LOCKING_SP, UID_M_ACTIVATE,
                     p_empty, NULL), METHOD_STATUS_SUCCESS);
    CHECK_EQ(g_state.lifecycle, LIFECYCLE_LOCKING_SP_ACTIVE);
    CHECK(memcmp(g_state.admin1_hash, newcred, 32) == 0);
    session_close(tsn);

    /* 7. Open a Locking SP session as Admin1 with the same credential. */
    uint32_t ltsn = 0;
    CHECK_EQ(open_session(HSN, UID_LOCKING_SP, newcred, sizeof(newcred),
                          UID_ADMIN1, &ltsn), 0);

    /* 8. Disable locking on Global Range (ReadLockEnabled/WriteLockEnabled). */
    {
        struct kv_list l;
        memset(&l, 0, sizeof(l));
        l.n = 2;
        l.items[0] = (struct kv){ .col = 5, .uval = 0 };
        l.items[1] = (struct kv){ .col = 6, .uval = 0 };
        CHECK_EQ(do_call(HSN, ltsn, UID_LOCKING_GLOBAL, UID_M_SET,
                         p_set, &l), METHOD_STATUS_SUCCESS);
    }

    /* 9. Set Global Range to ReadWrite (ReadLocked=WriteLocked=0). */
    {
        struct kv_list l;
        memset(&l, 0, sizeof(l));
        l.n = 2;
        l.items[0] = (struct kv){ .col = 7, .uval = 0 };
        l.items[1] = (struct kv){ .col = 8, .uval = 0 };
        CHECK_EQ(do_call(HSN, ltsn, UID_LOCKING_GLOBAL, UID_M_SET,
                         p_set, &l), METHOD_STATUS_SUCCESS);
    }

    /* 10. Enable and mark the MBR shadow done. */
    {
        struct kv_list l = kv1(2, 1); /* MBRDone */
        CHECK_EQ(do_call(HSN, ltsn, UID_MBRCONTROL, UID_M_SET,
                         p_set, &l), METHOD_STATUS_SUCCESS);
        l = kv1(1, 1);                /* MBREnable */
        CHECK_EQ(do_call(HSN, ltsn, UID_MBRCONTROL, UID_M_SET,
                         p_set, &l), METHOD_STATUS_SUCCESS);
        CHECK(g_state.mbr_done);
        CHECK(g_state.mbr_enable);
    }

    /* 11. Get Global Range: verify the token layout sedutil indexes into. */
    {
        uint16_t col = 3; /* request 3..8 */
        CHECK_EQ(do_call(HSN, ltsn, UID_LOCKING_GLOBAL, UID_M_GET,
                         p_get_range, &col), METHOD_STATUS_SUCCESS);
        uint64_t v = 0;
        CHECK(resp_uint(4, &v));  CHECK_EQ(v, 0);   /* RangeStart */
        CHECK(resp_uint(8, &v));  CHECK_EQ(v, 0);   /* RangeLength */
        CHECK(resp_uint(12, &v)); CHECK_EQ(v, 0);   /* ReadLockEnabled */
        CHECK(resp_uint(16, &v)); CHECK_EQ(v, 0);   /* WriteLockEnabled */
        CHECK(resp_uint(20, &v)); CHECK_EQ(v, 0);   /* ReadLocked */
        CHECK(resp_uint(24, &v)); CHECK_EQ(v, 0);   /* WriteLocked */
    }

    /* 12. Lock the range: MBRDone MUST auto-reset to false. */
    {
        struct kv_list l;
        memset(&l, 0, sizeof(l));
        l.n = 2;
        l.items[0] = (struct kv){ .col = 7, .uval = 1 };
        l.items[1] = (struct kv){ .col = 8, .uval = 1 };
        CHECK_EQ(do_call(HSN, ltsn, UID_LOCKING_GLOBAL, UID_M_SET,
                         p_set, &l), METHOD_STATUS_SUCCESS);
        CHECK(g_state.ranges[0].read_locked);
        CHECK(g_state.ranges[0].write_locked);
        CHECK(!g_state.mbr_done);
    }

    /* 13. LockingInfo MaxRanges (used by --listLockingRanges). */
    {
        uint16_t col = 4;
        CHECK_EQ(do_call(HSN, ltsn, UID_LOCKING_INFO, UID_M_GET,
                         p_get_range, &col), METHOD_STATUS_SUCCESS);
        uint64_t v = 0;
        CHECK(resp_uint(4, &v));
        CHECK_EQ(v, OPAL2_MAX_RANGES - 1);
    }

    /* 14. MBR DataStore write (--loadpbaimage), byte-table encoding. */
    {
        const uint8_t chunk[64] = { 0xBB };
        struct {
            uint64_t off;
            const uint8_t *data;
            size_t len;
        } m = { .off = 0x4000, .data = chunk, .len = sizeof(chunk) };

        /* Build the exact sedutil byte-table Set shape. */
        uint8_t payload[1024];
        tcg_writer_t w;
        tcg_writer_init(&w, payload, sizeof(payload));
        tcg_write_call(&w);
        tcg_write_bytes(&w, UID_MBR, 8);
        tcg_write_bytes(&w, UID_M_SET, 8);
        tcg_write_start_list(&w);
        tcg_write_start_name(&w);
        tcg_write_uint(&w, 0x00);
        tcg_write_uint(&w, m.off);
        tcg_write_end_name(&w);
        tcg_write_start_name(&w);
        tcg_write_uint(&w, 0x01);
        tcg_write_bytes(&w, m.data, m.len);
        tcg_write_end_name(&w);
        tcg_write_end_list(&w);
        tcg_write_eod(&w, METHOD_STATUS_SUCCESS);

        uint8_t frame[2048];
        size_t fn = compacket_build(frame, sizeof(frame), ltsn, HSN, 0,
                                    payload, tcg_writer_size(&w));
        CHECK(exchange(frame, fn) == 0);
        CHECK_EQ(resp_status(), METHOD_STATUS_SUCCESS);
        CHECK_EQ(g_mbr_off, m.off);
        CHECK_EQ(g_mbr_len, m.len);
        CHECK_EQ(g_mbr_buf[0], 0xBB);
    }

    /* 14b. Large chunk: exercises the long-atom byte-string encoding that
     * sedutil uses for most --loadpbaimage blocks (>= 2048 bytes). */
    {
        uint8_t chunk[3000];
        for (size_t i = 0; i < sizeof(chunk); i++)
            chunk[i] = (uint8_t)(i * 7 + 1);

        uint8_t payload[4096];
        tcg_writer_t w;
        tcg_writer_init(&w, payload, sizeof(payload));
        tcg_write_call(&w);
        tcg_write_bytes(&w, UID_MBR, 8);
        tcg_write_bytes(&w, UID_M_SET, 8);
        tcg_write_start_list(&w);
        tcg_write_start_name(&w);
        tcg_write_uint(&w, 0x00);
        tcg_write_uint(&w, 0x8000);
        tcg_write_end_name(&w);
        tcg_write_start_name(&w);
        tcg_write_uint(&w, 0x01);
        tcg_write_bytes(&w, chunk, sizeof(chunk));
        tcg_write_end_name(&w);
        tcg_write_end_list(&w);
        tcg_write_eod(&w, METHOD_STATUS_SUCCESS);

        uint8_t frame[OPAL2_MAX_COMPACKET];
        size_t fn = compacket_build(frame, sizeof(frame), ltsn, HSN, 0,
                                    payload, tcg_writer_size(&w));
        CHECK(exchange(frame, fn) == 0);
        CHECK_EQ(resp_status(), METHOD_STATUS_SUCCESS);
        CHECK_EQ(g_mbr_off, 0x8000);
        CHECK_EQ(g_mbr_len, sizeof(chunk));
        CHECK_EQ(g_mbr_buf[0], chunk[0]);
        CHECK_EQ(g_mbr_buf[sizeof(chunk) - 1], chunk[sizeof(chunk) - 1]);
    }

    session_close(ltsn);

    /* 15. Wrong credential must be rejected at StartSession. */
    {
        uint8_t bad[32] = { 0 };
        CHECK(open_session(HSN, UID_LOCKING_SP, bad, sizeof(bad),
                           UID_ADMIN1, &ltsn) != 0);
        CHECK_EQ(resp_status(), METHOD_STATUS_NOT_AUTHORIZED);
    }

    /* 16. PSID Revert on the Admin SP. */
    {
        static const char psid[] = "PSID-TEST-0123456789ABCDEF";
        opal2_hash_pin((const uint8_t *)psid, strlen(psid),
                       g_state.psid_hash);

        CHECK_EQ(open_session(HSN, UID_ADMIN_SP,
                              (const uint8_t *)psid, strlen(psid),
                              UID_PSID, &tsn), 0);
        CHECK_EQ(do_call(HSN, tsn, UID_ADMIN_SP, UID_M_REVERT,
                         p_empty, NULL), METHOD_STATUS_SUCCESS);
        CHECK_EQ(g_state.lifecycle, LIFECYCLE_MANUFACTURED_INACTIVE);
        CHECK(!g_state.mbr_enable);
        CHECK(!g_state.mbr_done);
        CHECK(memcmp(g_state.sid_hash, g_state.msid_hash, 32) == 0);
        session_close(tsn);
    }

    engine_teardown();
}

/* ================================================================== */
/* NVMe admin frontend translation                                      */
/* ================================================================== */

TEST(nvme_frontend)
{
    engine_setup();
    CHECK(nvme_passthrough_init(&g_state, g_state_path, false, false) != NULL);

    struct nvme_admin_cmd cmd;
    uint8_t buf[4096];
    size_t  used = 0;

    /* Identify Controller (CNS=1) as sedutil issues it. */
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode   = NVME_EMUL_ADMIN_IDENTIFY;
    cmd.cdw10    = 1;
    cmd.data_len = sizeof(buf);
    CHECK_EQ(nvme_emul_admin(&cmd, buf, sizeof(buf), &used), 0);
    CHECK_EQ(used, 4096);
    CHECK(memmem(buf + 4, 20, "UBLKOPAL2", 9) != NULL);

    /* Level 0 Discovery via Security Receive, sedutil encoding:
     * protocol 0x01, SP-specific 0x0001. */
    memset(&cmd, 0, sizeof(cmd));
    cmd.opcode   = NVME_EMUL_SECURITY_RECV;
    cmd.cdw10    = (0x01u << 24) | (0x0001u << 8);
    cmd.cdw11    = 2048;
    cmd.data_len = 2048;
    memset(buf, 0, sizeof(buf));
    CHECK_EQ(nvme_emul_admin(&cmd, buf, sizeof(buf), &used), 0);
    CHECK_EQ(used, 2048);

    uint8_t blen = 0, ver = 0;
    const uint8_t *feat =
        find_feature(buf, used, DISC0_FEAT_OPAL_SSC2, &blen, &ver);
    CHECK(feat != NULL);
    CHECK_EQ(blen, 16);

    /* Security Send/Receive round-trip: Properties via NVMe ioctl encoding. */
    {
        uint8_t frame[2048];
        size_t fn = build_call(frame, sizeof(frame), 0, 0,
                               UID_SM, UID_M_PROPERTIES, p_empty, NULL);

        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode   = NVME_EMUL_SECURITY_SEND;
        cmd.cdw10    = (0x01u << 24) | (OPAL2_COMID << 8);
        cmd.cdw11    = (uint32_t)fn;
        cmd.data_len = (uint32_t)fn;
        CHECK_EQ(nvme_emul_admin(&cmd, frame, fn, &used), 0);

        memset(&cmd, 0, sizeof(cmd));
        cmd.opcode   = NVME_EMUL_SECURITY_RECV;
        cmd.cdw10    = (0x01u << 24) | (OPAL2_COMID << 8);
        cmd.cdw11    = 2048;
        cmd.data_len = 2048;
        memset(buf, 0, sizeof(buf));
        CHECK_EQ(nvme_emul_admin(&cmd, buf, sizeof(buf), &used), 0);
        CHECK(used >= 56);

        memcpy(g_resp, buf, used);
        g_resp_len = used;
        CHECK_EQ(resp_status(), METHOD_STATUS_SUCCESS);
    }

    nvme_passthrough_destroy();
    engine_teardown();
}


/* ================================================================== */
/* Regressions found by running the real sedutil-cli against the engine  */
/* ================================================================== */

/* The host ends a session with a bare END_SESSION token. The engine must release the
 * slot (the other tests call session_close() directly, which hid that nothing ever did)
 * and answer with a framed ComPacket echoing 0xFA, otherwise sedutil prints
 * "EndSession Failed" and the session table eventually fills up. */
static int end_session_on_wire(uint32_t hsn, uint32_t tsn)
{
    uint8_t payload[8], frame[OPAL2_MAX_COMPACKET];
    tcg_writer_t w;
    tcg_writer_init(&w, payload, sizeof(payload));
    tcg_write_end_session(&w);
    size_t n = compacket_build(frame, sizeof(frame), tsn, hsn, 0, payload, tcg_writer_size(&w));
    return exchange(frame, n);
}

TEST(end_session_releases_slot_and_replies_framed)
{
    engine_setup();
    const uint32_t HSN = 300;
    uint32_t tsn = 0;

    CHECK_EQ(open_session(HSN, UID_ADMIN_SP, NULL, 0, NULL, &tsn), 0);
    CHECK(session_find(HSN, tsn) != NULL);

    CHECK_EQ(end_session_on_wire(HSN, tsn), 0);
    size_t plen = 0;
    const uint8_t *p = resp_payload(&plen);          /* NULL if the reply is not a valid ComPacket */
    CHECK(p != NULL);
    CHECK(p != NULL && plen >= 1 && p[0] == TCG_TOK_END_SESSION);
    CHECK(session_find(HSN, tsn) == NULL);

    /* More open/end cycles than there are slots: must never run out */
    for (int i = 0; i < OPAL2_MAX_SESSIONS * 3; i++) {
        CHECK_EQ(open_session(HSN + 1 + i, UID_ADMIN_SP, NULL, 0, NULL, &tsn), 0);
        CHECK_EQ(end_session_on_wire(HSN + 1 + i, tsn), 0);
    }
    engine_teardown();
}

/* Real drives report a printable MSID; hosts treat it as text. */
TEST(msid_is_printable)
{
    for (int i = 0; i < 50; i++) {
        engine_setup();
        for (int k = 0; k < g_state.msid_raw_len; k++) {
            uint8_t c = g_state.msid_raw[k];
            CHECK((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F'));
        }
        CHECK_EQ(g_state.msid_raw_len, OPAL2_PIN_MAX_LEN);
        engine_teardown();
    }
}

/* Method UIDs as defined by the TCG spec / used by sedutil (DtaLexicon.h). */
TEST(method_uids_match_the_spec)
{
    static const uint8_t activate[8] = {0, 0, 0, 0x06, 0, 0, 0x02, 0x03};
    static const uint8_t revert[8]   = {0, 0, 0, 0x06, 0, 0, 0x02, 0x02};
    static const uint8_t erase[8]    = {0, 0, 0, 0x06, 0, 0, 0x08, 0x03};
    CHECK(memcmp(UID_M_ACTIVATE, activate, 8) == 0);
    CHECK(memcmp(UID_M_REVERT, revert, 8) == 0);
    CHECK(memcmp(UID_M_ERASE, erase, 8) == 0);
}

/* ================================================================== */
/* main                                                                 */
/* ================================================================== */

int main(void)
{
    opal2_crypto_init();

    snprintf(g_state_path, sizeof(g_state_path),
             "/tmp/ublk-opal2-test-%ld.state", (long)getpid());

    printf("opal2 engine unit tests\n");
    printf("-----------------------\n");

    RUN(discovery_descriptors);
    RUN(token_codec_roundtrip);
    RUN(properties);
    RUN(pba_full_flow);
    RUN(nvme_frontend);
    RUN(end_session_releases_slot_and_replies_framed);
    RUN(msid_is_printable);
    RUN(method_uids_match_the_spec);

    unlink(g_state_path);
    char tmp[160];
    snprintf(tmp, sizeof(tmp), "%s.tmp", g_state_path);
    unlink(tmp);

    printf("\n%d tests run, %d failed.\n", g_run, g_failed);
    return g_failed ? 1 : 0;
}
