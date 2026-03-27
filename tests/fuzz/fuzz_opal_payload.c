/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * fuzz_opal_payload.c — LibFuzzer harness for the OPAL2 engine.
 *
 * Feeds arbitrary byte sequences into the TCG IF-SEND / IF-RECV path and
 * verifies that no crashes, assertion failures, or memory errors occur.
 *
 * The engine is initialised once (LIFECYCLE_MANUFACTURED_INACTIVE) and
 * then hammered with arbitrary payloads.  Because the engine is a pure
 * state machine the fuzzer can drive it through all lifecycle states
 * (including StartSession, Authenticate, Set, Revert) purely from the
 * payload stream.
 *
 * Build:
 *   cmake -B build -DENABLE_FUZZ=ON -DENABLE_SANITIZERS=ON
 *   cmake --build build --target fuzz_opal_payload
 *
 * Run:
 *   ./build/fuzz/fuzz_opal_payload corpus/ -max_len=4096 -jobs=4
 *
 * Corpus:
 *   Seed the corpus with real IF-SEND captures from sedutil-cli --query,
 *   --initialsetup, etc. (see tests/integration/opal2_vectors/).
 *
 * References:
 *   https://llvm.org/docs/LibFuzzer.html
 *   TCG Storage Interface Interactions Specification v1.08
 */

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>
#include <stdlib.h>

#include "opal2/engine.h"
#include "opal2/state.h"
#include "opal2/crypto.h"
#include "opal2/opal2_types.h"
#include "backing/ram.h"

/* ------------------------------------------------------------------ */
/* Per-fuzz-session constants                                           */
/* ------------------------------------------------------------------ */

/* Simulated disk: 64 MiB, 512-byte sectors */
#define FUZZ_DISK_BYTES     (64ULL * 1024 * 1024)
#define FUZZ_LBS            512u
#define FUZZ_MBR_BYTES      (4u * 1024 * 1024)  /* 4 MiB shadow */

/* Response buffer — match OPAL2_MAX_COMPACKET */
#define RESP_BUF_SIZE       65536u

/* Number of IF-SEND / IF-RECV pairs to execute per LLVMFuzzerTestOneInput
 * invocation.  The fuzz data is split into equal-sized chunks; this limits
 * the maximum iteration count so individual invocations remain bounded. */
#define MAX_ROUNDS          8

/* ------------------------------------------------------------------ */
/* Persistent engine state (re-initialised on each new fuzzer process) */
/* ------------------------------------------------------------------ */

/*
 * We use a process-local "reset" strategy: we allocate the engine once and
 * re-create it for each fuzzer input so that accumulated session state does
 * not cause false positives from one input contaminating the next.  This is
 * slightly slower than keeping state across inputs but gives much better
 * coverage for StartSession → method → CloseSession chains.
 *
 * Re-initialise each call:  yes, because we want to explore all states.
 */

/* ------------------------------------------------------------------ */
/* Fuzzer helpers                                                       */
/* ------------------------------------------------------------------ */

/*
 * split_input — divide `data` of length `size` into up to `max_chunks`
 * non-overlapping chunks.  Fills `offsets[]` and `lengths[]` (both of
 * length max_chunks).  The last chunk absorbs any remainder bytes so that
 * every input byte is consumed.
 *
 * At least one chunk is always produced.
 */
static int split_input(const uint8_t *data, size_t size,
                       int max_chunks,
                       size_t offsets[], size_t lengths[])
{
    if (size == 0) return 0;

    /* Use the first byte as a "number of rounds" hint (1..MAX_ROUNDS) */
    int rounds = (int)(data[0] % (uint8_t)max_chunks) + 1;
    const uint8_t *payload = data + 1;
    size_t remaining = size - 1;

    if (remaining == 0) {
        offsets[0] = 0;
        lengths[0] = 0;
        return 1;
    }

    size_t chunk = remaining / (size_t)rounds;
    if (chunk == 0) chunk = 1;

    size_t off = 0;
    int actual = 0;
    for (int i = 0; i < rounds && off < remaining; i++) {
        offsets[actual] = (size_t)(payload - data) + off;
        if (i == rounds - 1) {
            lengths[actual] = remaining - off;  /* last chunk takes rest */
        } else {
            lengths[actual] = chunk;
        }
        off += lengths[actual];
        actual++;
    }
    return actual;
}

/* ------------------------------------------------------------------ */
/* LibFuzzer entry point                                                */
/* ------------------------------------------------------------------ */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /*
     * Initialise crypto once for the process lifetime.
     * opal2_crypto_init() is idempotent after the first call.
     */
    static bool crypto_ready = false;
    if (!crypto_ready) {
        opal2_crypto_init();
        crypto_ready = true;
    }

    /* Must have at least 4 bytes: 1 round selector + 1 protocol + 2 comid */
    if (size < 4) return 0;

    /* ----------------------------------------------------------------
     * Set up a fresh opal2_state_t and engine for this input.
     * Using RAM backing avoids any disk I/O and keeps the fuzzer fast.
     * ---------------------------------------------------------------- */
    opal2_state_t state;
    opal2_state_init(&state, FUZZ_DISK_BYTES, FUZZ_LBS, FUZZ_MBR_BYTES);

    opal2_engine_t *eng = opal2_engine_init(&state,
                                             NULL,    /* no state_path → saves are no-ops */
                                             false,   /* verbose off */
                                             false);  /* debug_tokens off */
    if (!eng) return 0;

    /* ----------------------------------------------------------------
     * Split the fuzz data into chunks; each chunk is one IF-SEND call.
     * ---------------------------------------------------------------- */
    size_t offsets[MAX_ROUNDS];
    size_t lengths[MAX_ROUNDS];

    int rounds = split_input(data, size, MAX_ROUNDS, offsets, lengths);

    /* Response buffer — stack-allocated, checked for overflows by ASan */
    uint8_t resp[RESP_BUF_SIZE];

    for (int r = 0; r < rounds; r++) {
        const uint8_t *chunk     = data + offsets[r];
        size_t         chunk_len = lengths[r];

        /* Need at least 3 bytes to extract protocol + comid */
        if (chunk_len < 3) continue;

        /*
         * Derive protocol and comid from the first 3 bytes of the chunk.
         * We keep the protocol nibble small (0x00–0x0F) so we hit valid
         * protocol IDs (0x01 = TCG, 0x02 = Discovery) frequently.
         */
        uint8_t  secp = chunk[0] & 0x0F;
        uint16_t spsp = ((uint16_t)chunk[1] << 8) | chunk[2];

        const uint8_t *payload     = chunk + 3;
        size_t         payload_len = chunk_len - 3;

        /* IF-SEND */
        (void)opal2_engine_if_send(eng, secp, spsp, payload, payload_len);

        /* IF-RECV (always drain the pending response) */
        memset(resp, 0, sizeof(resp));

        if (secp == OPAL2_PROTOCOL_DISC) {
            /* Level 0 Discovery does not require a prior IF-SEND */
            (void)opal2_engine_if_recv_level0(eng, resp, sizeof(resp));
        } else {
            (void)opal2_engine_if_recv(eng, secp, spsp, resp, sizeof(resp));
        }
    }

    /*
     * Also exercise Level 0 Discovery independently at the end to ensure
     * it builds a valid response regardless of engine state.
     */
    memset(resp, 0, sizeof(resp));
    (void)opal2_engine_if_recv_level0(eng, resp, sizeof(resp));

    opal2_engine_destroy(eng);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Optional: seed corpus generator                                      */
/* ------------------------------------------------------------------ */

/*
 * LLVMFuzzerInitialize — populate the seed corpus with a minimal valid
 * IF-SEND for Level 0 Discovery (protocol=0x02, spsp=0x0001, empty payload).
 *
 * This is invoked by libFuzzer before starting the main fuzzing loop when
 * -seed_corpus= is set.  It is optional; the fuzzer works without it.
 *
 * For additional seeds, capture real sedutil-cli sessions using:
 *   strace -e ioctl -s 65536 sedutil-cli --query /dev/ublkb0 2>&1 \
 *       | grep NVME | python3 tools/extract_ifsend.py > corpus/seed_query
 */
int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    /* Nothing to do — seeds are provided via -seed_corpus= directory. */
    return 0;
}
