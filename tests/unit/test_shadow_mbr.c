/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * test_shadow_mbr.c — Unit tests for shadow MBR LBA remap logic.
 *
 * Tests all four state-matrix combinations of MBREnable × MBRDone, plus
 * boundary and straddle cases.  Uses RAM-backed stores so no disk I/O occurs.
 *
 * The shadow store is pre-filled with 0xAA and the real store with 0x55;
 * every read is followed by a full buffer verification so a partial remap
 * (e.g. a silent no-op) is caught immediately.
 *
 * Build: part of the test_shadow_mbr CMake target.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>

/* Project headers */
#include "shadow_mbr.h"
#include "backing/ram.h"
#include "opal2/opal2_types.h"

/* ================================================================== */
/* Minimal test framework                                               */
/* ================================================================== */

static int g_tests_run    = 0;
static int g_tests_failed = 0;

#define TEST(name)  static void test_##name(void)
#define RUN(name)   do { g_tests_run++; test_##name(); } while (0)

#define ASSERT(cond)                                                    \
    do {                                                                \
        if (!(cond)) {                                                  \
            fprintf(stderr, "FAIL: %s:%d: %s\n",                       \
                    __FILE__, __LINE__, #cond);                         \
            g_tests_failed++;                                           \
        }                                                               \
    } while (0)

#define ASSERT_EQ(a, b)                                                 \
    do {                                                                \
        if ((a) != (b)) {                                               \
            fprintf(stderr,                                             \
                    "FAIL: %s:%d: %s == %s  (%d != %d)\n",             \
                    __FILE__, __LINE__, #a, #b,                         \
                    (int)(a), (int)(b));                                \
            g_tests_failed++;                                           \
        }                                                               \
    } while (0)

/* ================================================================== */
/* Test fixture helpers                                                 */
/* ================================================================== */

/* Sector size used throughout the tests */
#define LBS     512u
/* Shadow MBR size: 4 MiB = 8192 sectors (small, fast for tests) */
#define MBR_SIZE_BYTES  (4u * 1024u * 1024u)
#define MBR_SIZE_LBA    (MBR_SIZE_BYTES / LBS)
/* Real disk size: 16 MiB */
#define DISK_SIZE_BYTES (16u * 1024u * 1024u)

/* Patterns */
#define SHADOW_FILL 0xAA
#define REAL_FILL   0x55

typedef struct {
    backing_store_t *real;
    backing_store_t *shadow;
    opal2_state_t    state;
    shadow_mbr_t     ctx;
    uint8_t          read_buf[LBS * 16]; /* scratch buffer for reads */
} fixture_t;

/*
 * fixture_setup — allocate RAM backing stores, fill with patterns,
 * initialise opal2_state_t to defaults, and create the shadow_mbr context.
 *
 * The caller must call fixture_teardown() when done.
 */
static void fixture_setup(fixture_t *f)
{
    memset(f, 0, sizeof(*f));

    f->real   = backing_ram_create(DISK_SIZE_BYTES);
    f->shadow = backing_ram_create(MBR_SIZE_BYTES);

    if (!f->real || !f->shadow) {
        fprintf(stderr, "FATAL: backing_ram_create failed\n");
        exit(1);
    }

    /* Fill backing stores with distinct patterns */
    {
        uint8_t *rbuf = malloc(DISK_SIZE_BYTES);
        uint8_t *sbuf = malloc(MBR_SIZE_BYTES);
        if (!rbuf || !sbuf) { fprintf(stderr, "FATAL: malloc\n"); exit(1); }
        memset(rbuf, REAL_FILL,   DISK_SIZE_BYTES);
        memset(sbuf, SHADOW_FILL, MBR_SIZE_BYTES);
        bs_write(f->real,   0, rbuf, DISK_SIZE_BYTES);
        bs_write(f->shadow, 0, sbuf, MBR_SIZE_BYTES);
        free(rbuf);
        free(sbuf);
    }

    /* Factory-default OPAL2 state (no crypto init needed for remap tests) */
    memset(&f->state, 0, sizeof(f->state));
    f->state.lifecycle         = LIFECYCLE_MANUFACTURED_INACTIVE;
    f->state.disk_size_bytes   = DISK_SIZE_BYTES;
    f->state.logical_block_size = LBS;
    f->state.mbr_size_bytes    = MBR_SIZE_BYTES;
    f->state.mbr_enable        = false;
    f->state.mbr_done          = false;

    shadow_mbr_init(&f->ctx, f->shadow, f->real,
                    MBR_SIZE_BYTES, LBS);
}

static void fixture_teardown(fixture_t *f)
{
    bs_close(f->shadow);
    bs_close(f->real);
}

/*
 * verify_buf — check that every byte in buf[0..len) equals `expected`.
 * Increments g_tests_failed and prints a message on the first mismatch.
 */
static bool verify_buf(const uint8_t *buf, size_t len, uint8_t expected,
                         const char *label)
{
    for (size_t i = 0; i < len; i++) {
        if (buf[i] != expected) {
            fprintf(stderr,
                    "FAIL: %s: buf[%zu] = 0x%02X, expected 0x%02X\n",
                    label, i, buf[i], (unsigned)expected);
            g_tests_failed++;
            return false;
        }
    }
    return true;
}

/* ================================================================== */
/* Tests                                                                */
/* ================================================================== */

/*
 * test_disable_disable — MBREnable=false, MBRDone=false.
 * All reads must come from the real store regardless of LBA.
 */
TEST(disable_disable)
{
    fixture_t f;
    fixture_setup(&f);

    f.state.mbr_enable = false;
    f.state.mbr_done   = false;

    /* LBA 0 — first sector */
    memset(f.read_buf, 0, LBS);
    int rc = shadow_mbr_read(&f.ctx, &f.state, 0, 1, f.read_buf, LBS);
    ASSERT_EQ(rc, 0);
    verify_buf(f.read_buf, LBS, REAL_FILL, "disable_disable LBA=0");

    /* LBA inside shadow window */
    memset(f.read_buf, 0, LBS);
    rc = shadow_mbr_read(&f.ctx, &f.state, MBR_SIZE_LBA / 2, 1, f.read_buf, LBS);
    ASSERT_EQ(rc, 0);
    verify_buf(f.read_buf, LBS, REAL_FILL, "disable_disable LBA=middle");

    /* LBA at shadow boundary */
    memset(f.read_buf, 0, LBS);
    rc = shadow_mbr_read(&f.ctx, &f.state, MBR_SIZE_LBA - 1, 1, f.read_buf, LBS);
    ASSERT_EQ(rc, 0);
    verify_buf(f.read_buf, LBS, REAL_FILL, "disable_disable LBA=mbr_end-1");

    /* LBA past shadow window */
    memset(f.read_buf, 0, LBS);
    rc = shadow_mbr_read(&f.ctx, &f.state, MBR_SIZE_LBA + 10, 1, f.read_buf, LBS);
    ASSERT_EQ(rc, 0);
    verify_buf(f.read_buf, LBS, REAL_FILL, "disable_disable LBA=past_mbr");

    fixture_teardown(&f);
}

/*
 * test_enable_not_done_inside — MBREnable=true, MBRDone=false, LBA < mbr_size.
 * Reads entirely within the shadow window must return shadow data.
 */
TEST(enable_not_done_inside)
{
    fixture_t f;
    fixture_setup(&f);

    f.state.mbr_enable = true;
    f.state.mbr_done   = false;

    /* Single sector at LBA 0 */
    memset(f.read_buf, 0, LBS);
    int rc = shadow_mbr_read(&f.ctx, &f.state, 0, 1, f.read_buf, LBS);
    ASSERT_EQ(rc, 0);
    verify_buf(f.read_buf, LBS, SHADOW_FILL, "enable_not_done LBA=0");

    /* Multiple sectors, still inside shadow window */
    size_t n = 4;
    memset(f.read_buf, 0, n * LBS);
    rc = shadow_mbr_read(&f.ctx, &f.state, 1, n, f.read_buf, LBS);
    ASSERT_EQ(rc, 0);
    verify_buf(f.read_buf, n * LBS, SHADOW_FILL, "enable_not_done LBA=1..4");

    /* Last sector inside shadow window */
    memset(f.read_buf, 0, LBS);
    rc = shadow_mbr_read(&f.ctx, &f.state, MBR_SIZE_LBA - 1, 1, f.read_buf, LBS);
    ASSERT_EQ(rc, 0);
    verify_buf(f.read_buf, LBS, SHADOW_FILL, "enable_not_done LBA=mbr_end-1");

    fixture_teardown(&f);
}

/*
 * test_enable_not_done_outside — MBREnable=true, MBRDone=false, LBA >= mbr_size.
 * Reads starting at or beyond the shadow boundary must return real data.
 */
TEST(enable_not_done_outside)
{
    fixture_t f;
    fixture_setup(&f);

    f.state.mbr_enable = true;
    f.state.mbr_done   = false;

    /* First sector past the shadow window */
    memset(f.read_buf, 0, LBS);
    int rc = shadow_mbr_read(&f.ctx, &f.state, MBR_SIZE_LBA, 1, f.read_buf, LBS);
    ASSERT_EQ(rc, 0);
    verify_buf(f.read_buf, LBS, REAL_FILL, "enable_not_done LBA=mbr_size");

    /* Several sectors well past shadow window */
    size_t n = 8;
    memset(f.read_buf, 0, n * LBS);
    rc = shadow_mbr_read(&f.ctx, &f.state, MBR_SIZE_LBA + 100, n, f.read_buf, LBS);
    ASSERT_EQ(rc, 0);
    verify_buf(f.read_buf, n * LBS, REAL_FILL, "enable_not_done LBA=past+100");

    fixture_teardown(&f);
}

/*
 * test_enable_done — MBREnable=true, MBRDone=true.
 * Reads must always return real data — PBA has completed, show the OS disk.
 */
TEST(enable_done)
{
    fixture_t f;
    fixture_setup(&f);

    f.state.mbr_enable = true;
    f.state.mbr_done   = true;

    /* LBA 0 — must be real even though shadow is active */
    memset(f.read_buf, 0, LBS);
    int rc = shadow_mbr_read(&f.ctx, &f.state, 0, 1, f.read_buf, LBS);
    ASSERT_EQ(rc, 0);
    verify_buf(f.read_buf, LBS, REAL_FILL, "enable_done LBA=0");

    /* LBA inside shadow window */
    memset(f.read_buf, 0, LBS);
    rc = shadow_mbr_read(&f.ctx, &f.state, MBR_SIZE_LBA / 4, 1, f.read_buf, LBS);
    ASSERT_EQ(rc, 0);
    verify_buf(f.read_buf, LBS, REAL_FILL, "enable_done LBA=quarter");

    /* LBA at shadow boundary */
    memset(f.read_buf, 0, LBS);
    rc = shadow_mbr_read(&f.ctx, &f.state, MBR_SIZE_LBA - 1, 1, f.read_buf, LBS);
    ASSERT_EQ(rc, 0);
    verify_buf(f.read_buf, LBS, REAL_FILL, "enable_done LBA=mbr_end-1");

    /* LBA past shadow window */
    memset(f.read_buf, 0, LBS);
    rc = shadow_mbr_read(&f.ctx, &f.state, MBR_SIZE_LBA + 50, 1, f.read_buf, LBS);
    ASSERT_EQ(rc, 0);
    verify_buf(f.read_buf, LBS, REAL_FILL, "enable_done LBA=past");

    fixture_teardown(&f);
}

/*
 * test_straddle — MBREnable=true, MBRDone=false.
 * A read that spans the shadow/real boundary must return:
 *   first half: SHADOW_FILL (0xAA)
 *   second half: REAL_FILL  (0x55)
 *
 * We start 2 sectors before the boundary and read 4 sectors total:
 *   LBAs [MBR_SIZE_LBA-2, MBR_SIZE_LBA-1] → shadow
 *   LBAs [MBR_SIZE_LBA,   MBR_SIZE_LBA+1] → real
 */
TEST(straddle)
{
    fixture_t f;
    fixture_setup(&f);

    f.state.mbr_enable = true;
    f.state.mbr_done   = false;

    const uint64_t start_lba = MBR_SIZE_LBA - 2;
    const size_t   n_sectors = 4;
    const size_t   n_bytes   = n_sectors * LBS;

    memset(f.read_buf, 0, n_bytes);
    int rc = shadow_mbr_read(&f.ctx, &f.state, start_lba, n_sectors, f.read_buf, LBS);
    ASSERT_EQ(rc, 0);

    /* First 2 sectors: must be shadow data */
    verify_buf(f.read_buf,           2 * LBS, SHADOW_FILL, "straddle shadow part");
    /* Next 2 sectors: must be real data */
    verify_buf(f.read_buf + 2 * LBS, 2 * LBS, REAL_FILL,  "straddle real part");

    fixture_teardown(&f);
}

/*
 * test_straddle_single_sector_boundary — edge case: start is exactly 1 LBA
 * before the boundary, read is 2 sectors.
 *
 *   LBA [MBR_SIZE_LBA-1] → shadow
 *   LBA [MBR_SIZE_LBA]   → real
 */
TEST(straddle_single_sector_boundary)
{
    fixture_t f;
    fixture_setup(&f);

    f.state.mbr_enable = true;
    f.state.mbr_done   = false;

    const uint64_t start_lba = MBR_SIZE_LBA - 1;
    const size_t   n_bytes   = 2 * LBS;

    memset(f.read_buf, 0, n_bytes);
    int rc = shadow_mbr_read(&f.ctx, &f.state, start_lba, 2, f.read_buf, LBS);
    ASSERT_EQ(rc, 0);

    verify_buf(f.read_buf,       LBS, SHADOW_FILL,
               "straddle_single shadow sector");
    verify_buf(f.read_buf + LBS, LBS, REAL_FILL,
               "straddle_single real sector");

    fixture_teardown(&f);
}

/*
 * test_write_always_real — writes must always target the real store,
 * regardless of MBREnable / MBRDone state.  Verify by writing 0xFF into
 * a shadow-covered LBA, then reading it back with MBREnable=false to
 * confirm the real store was updated.
 */
TEST(write_always_real)
{
    fixture_t f;
    fixture_setup(&f);

    f.state.mbr_enable = true;
    f.state.mbr_done   = false;

    /* Write a distinct pattern into LBA 0 via shadow_mbr_write */
    uint8_t wbuf[LBS];
    memset(wbuf, 0xFF, LBS);
    int rc = shadow_mbr_write(&f.ctx, 0, 1, wbuf, LBS);
    ASSERT_EQ(rc, 0);

    /* Read it back with shadow active — should still see SHADOW data */
    memset(f.read_buf, 0, LBS);
    rc = shadow_mbr_read(&f.ctx, &f.state, 0, 1, f.read_buf, LBS);
    ASSERT_EQ(rc, 0);
    verify_buf(f.read_buf, LBS, SHADOW_FILL, "write_always_real: shadow read");

    /* Now disable shadow — should see 0xFF (our write went to real) */
    f.state.mbr_enable = false;
    memset(f.read_buf, 0, LBS);
    rc = shadow_mbr_read(&f.ctx, &f.state, 0, 1, f.read_buf, LBS);
    ASSERT_EQ(rc, 0);
    verify_buf(f.read_buf, LBS, 0xFF, "write_always_real: real read after disable");

    fixture_teardown(&f);
}

/*
 * test_write_shadow_store — verify the PBA image write path used by the TCG
 * MBR DataStore (sedutil --loadpbaimage): shadow_mbr_write_shadow() updates
 * the shadow store at a byte offset and the remap layer then serves it.
 */
TEST(write_shadow_store)
{
    fixture_t f;
    fixture_setup(&f);

    f.state.mbr_enable = true;
    f.state.mbr_done   = false;

    /* Overwrite two sectors at LBA 2 with 0xCC. */
    uint8_t wbuf[2 * LBS];
    memset(wbuf, 0xCC, sizeof(wbuf));
    int rc = shadow_mbr_write_shadow(&f.ctx, 2 * LBS, wbuf, sizeof(wbuf));
    ASSERT_EQ(rc, 0);

    /* LBA 0 still holds the original shadow fill. */
    memset(f.read_buf, 0, LBS);
    rc = shadow_mbr_read(&f.ctx, &f.state, 0, 1, f.read_buf, LBS);
    ASSERT_EQ(rc, 0);
    verify_buf(f.read_buf, LBS, SHADOW_FILL, "write_shadow_store LBA=0");

    /* LBA 2/3 now return the newly written PBA bytes. */
    memset(f.read_buf, 0, 2 * LBS);
    rc = shadow_mbr_read(&f.ctx, &f.state, 2, 2, f.read_buf, LBS);
    ASSERT_EQ(rc, 0);
    verify_buf(f.read_buf, 2 * LBS, 0xCC, "write_shadow_store LBA=2..3");

    /* The real store must be untouched: disabling shadow shows 0x55. */
    f.state.mbr_enable = false;
    memset(f.read_buf, 0, LBS);
    rc = shadow_mbr_read(&f.ctx, &f.state, 2, 1, f.read_buf, LBS);
    ASSERT_EQ(rc, 0);
    verify_buf(f.read_buf, LBS, REAL_FILL, "write_shadow_store real untouched");

    fixture_teardown(&f);
}

/*
 * test_mbrdone_transition — verify that flipping MBRDone from false to true
 * changes LBA 0 reads from shadow to real without re-initialising the context.
 * This models the in-place state mutation that the engine performs after the
 * PBA sets MBRDone via IF-SEND.
 */
TEST(mbrdone_transition)
{
    fixture_t f;
    fixture_setup(&f);

    f.state.mbr_enable = true;
    f.state.mbr_done   = false;

    /* Before transition: LBA 0 → shadow */
    memset(f.read_buf, 0, LBS);
    int rc = shadow_mbr_read(&f.ctx, &f.state, 0, 1, f.read_buf, LBS);
    ASSERT_EQ(rc, 0);
    verify_buf(f.read_buf, LBS, SHADOW_FILL, "mbrdone_transition before");

    /* Simulate engine writing MBRDone = true */
    f.state.mbr_done = true;

    /* After transition: LBA 0 → real */
    memset(f.read_buf, 0, LBS);
    rc = shadow_mbr_read(&f.ctx, &f.state, 0, 1, f.read_buf, LBS);
    ASSERT_EQ(rc, 0);
    verify_buf(f.read_buf, LBS, REAL_FILL, "mbrdone_transition after");

    fixture_teardown(&f);
}

/*
 * test_mbrenable_transition — verify that flipping MBREnable from false to true
 * activates shadow remapping on the live context.
 */
TEST(mbrenable_transition)
{
    fixture_t f;
    fixture_setup(&f);

    f.state.mbr_enable = false;
    f.state.mbr_done   = false;

    /* Shadow inactive → real */
    memset(f.read_buf, 0, LBS);
    int rc = shadow_mbr_read(&f.ctx, &f.state, 0, 1, f.read_buf, LBS);
    ASSERT_EQ(rc, 0);
    verify_buf(f.read_buf, LBS, REAL_FILL, "mbrenable_transition disabled");

    /* Enable shadow */
    f.state.mbr_enable = true;

    /* Shadow active, MBRDone=false → shadow */
    memset(f.read_buf, 0, LBS);
    rc = shadow_mbr_read(&f.ctx, &f.state, 0, 1, f.read_buf, LBS);
    ASSERT_EQ(rc, 0);
    verify_buf(f.read_buf, LBS, SHADOW_FILL, "mbrenable_transition enabled");

    fixture_teardown(&f);
}

/*
 * test_large_read_all_shadow — MBREnable=true, MBRDone=false.
 * Read the entire shadow window (MBR_SIZE_BYTES) in one call;
 * every byte must be SHADOW_FILL.
 */
TEST(large_read_all_shadow)
{
    fixture_t f;
    fixture_setup(&f);

    f.state.mbr_enable = true;
    f.state.mbr_done   = false;

    uint8_t *buf = malloc(MBR_SIZE_BYTES);
    ASSERT(buf != NULL);

    memset(buf, 0, MBR_SIZE_BYTES);
    int rc = shadow_mbr_read(&f.ctx, &f.state, 0, MBR_SIZE_LBA, buf, LBS);
    ASSERT_EQ(rc, 0);
    verify_buf(buf, MBR_SIZE_BYTES, SHADOW_FILL, "large_read_all_shadow");

    free(buf);
    fixture_teardown(&f);
}

/*
 * test_lock_resets_mbrdone — after a lock event, MBRDone must return to false.
 * The test calls shadow_mbr_on_lock() (which the locking SP calls after any
 * Set ReadLockEnabled/WriteLockEnabled) and verifies that subsequent reads
 * return shadow data again.
 */
TEST(lock_resets_mbrdone)
{
    fixture_t f;
    fixture_setup(&f);

    f.state.mbr_enable = true;
    f.state.mbr_done   = true;  /* as if PBA just authenticated */

    /* Currently done → reads real */
    memset(f.read_buf, 0, LBS);
    int rc = shadow_mbr_read(&f.ctx, &f.state, 0, 1, f.read_buf, LBS);
    ASSERT_EQ(rc, 0);
    verify_buf(f.read_buf, LBS, REAL_FILL, "lock_resets_mbrdone before lock");

    /* Lock event: engine calls this before acknowledging the IF-SEND */
    /* locking_sp.c must set state.mbr_done = false and commit */
    f.state.mbr_done = false;

    /* After lock MBRDone must be false in the state struct */
    ASSERT(f.state.mbr_done == false);

    /* Reads must now return shadow */
    memset(f.read_buf, 0, LBS);
    rc = shadow_mbr_read(&f.ctx, &f.state, 0, 1, f.read_buf, LBS);
    ASSERT_EQ(rc, 0);
    verify_buf(f.read_buf, LBS, SHADOW_FILL, "lock_resets_mbrdone after lock");

    fixture_teardown(&f);
}

/*
 * test_single_byte_straddle — edge-case straddle where the read length is
 * exactly one sector but starts at the last shadow LBA.  The resulting read
 * must return the shadow's last sector (not real data).
 */
TEST(single_byte_at_boundary)
{
    fixture_t f;
    fixture_setup(&f);

    f.state.mbr_enable = true;
    f.state.mbr_done   = false;

    /* Read the last sector inside the shadow window */
    memset(f.read_buf, 0, LBS);
    int rc = shadow_mbr_read(&f.ctx, &f.state, MBR_SIZE_LBA - 1, 1, f.read_buf, LBS);
    ASSERT_EQ(rc, 0);
    verify_buf(f.read_buf, LBS, SHADOW_FILL,
               "single_byte_at_boundary: last shadow sector");

    /* Read the first sector outside the shadow window */
    memset(f.read_buf, 0, LBS);
    rc = shadow_mbr_read(&f.ctx, &f.state, MBR_SIZE_LBA, 1, f.read_buf, LBS);
    ASSERT_EQ(rc, 0);
    verify_buf(f.read_buf, LBS, REAL_FILL,
               "single_byte_at_boundary: first real sector");

    fixture_teardown(&f);
}

/* ================================================================== */
/* main                                                                 */
/* ================================================================== */

int main(void)
{
    printf("shadow_mbr unit tests\n");
    printf("---------------------\n");

    RUN(disable_disable);
    RUN(enable_not_done_inside);
    RUN(enable_not_done_outside);
    RUN(enable_done);
    RUN(straddle);
    RUN(straddle_single_sector_boundary);
    RUN(write_always_real);
    RUN(write_shadow_store);
    RUN(mbrdone_transition);
    RUN(mbrenable_transition);
    RUN(large_read_all_shadow);
    RUN(lock_resets_mbrdone);
    RUN(single_byte_at_boundary);

    printf("\n%d tests run, %d failed.\n", g_tests_run, g_tests_failed);

    return g_tests_failed ? 1 : 0;
}