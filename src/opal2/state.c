/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * state.c — OPAL2 persistent state (CBOR serialisation)
 *
 * CBOR map layout (string-keyed, order not significant on decode):
 *
 *   "version"           : uint   (format version, currently 1)
 *   "lifecycle"         : uint
 *   "msid_raw"          : bytes  (OPAL2_PIN_MAX_LEN)
 *   "msid_raw_len"      : uint
 *   "msid_hash"         : bytes  (32)
 *   "sid_hash"          : bytes  (32)
 *   "psid_hash"         : bytes  (32)
 *   "admin1_hash"       : bytes  (32)
 *   "bm0_hash"          : bytes  (32)
 *   "erase_hash"        : bytes  (32)
 *   "mbr_enable"        : bool
 *   "mbr_done"          : bool
 *   "mbr_size_bytes"    : uint
 *   "disk_size_bytes"   : uint
 *   "logical_block_size": uint
 *   "ranges"            : array of maps, each:
 *       "active"        : bool
 *       "range_start"   : uint
 *       "range_length"  : uint
 *       "rl_en"         : bool   (read_lock_enabled)
 *       "wl_en"         : bool   (write_lock_enabled)
 *       "rl"            : bool   (read_locked)
 *       "wl"            : bool   (write_locked)
 *       "mek"           : bytes  (32)
 *       "mek_valid"     : bool
 *
 * References:
 *   TCG OPAL SSC 2.01  §3.1.3  (TPer persistent data)
 *   RFC 8949            (CBOR)
 *   libcbor API         https://libcbor.readthedocs.io/en/v0.10/
 */

#include "state.h"
#include "crypto.h"

#include <cbor.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/stat.h>

#define STATE_FORMAT_VERSION 1U

/* ------------------------------------------------------------------ */
/* Internal: CBOR helper macros                                         */
/* ------------------------------------------------------------------ */

/*
 * MAP_ADD_* — append a key+value pair to a CBOR map.
 * All helpers jump to `fail` on allocation error.
 */

static cbor_item_t *make_str(const char *s)
{
    return cbor_build_string(s);
}

static cbor_item_t *make_bytes(const uint8_t *data, size_t len)
{
    return cbor_build_bytestring(data, len);
}

static cbor_item_t *make_uint(uint64_t v)
{
    return cbor_build_uint64(v);
}

static cbor_item_t *make_bool(bool v)
{
    return cbor_build_bool(v);
}

/*
 * map_push — append key/val pair into a pre-allocated CBOR map.
 * Returns false on failure; caller must clean up.
 */
static bool map_push(cbor_item_t *map, cbor_item_t *key, cbor_item_t *val)
{
    if (!key || !val) {
        if (key) cbor_decref(&key);
        if (val) cbor_decref(&val);
        return false;
    }
    struct cbor_pair pair = { .key = key, .value = val };
    bool ok = cbor_map_add(map, pair);
    cbor_decref(&key);
    cbor_decref(&val);
    return ok;
}

/* ------------------------------------------------------------------ */
/* Internal: lookup helpers for CBOR decode                            */
/* ------------------------------------------------------------------ */

/* Find a value by string key in a CBOR map item. Returns NULL if missing. */
static cbor_item_t *map_find(cbor_item_t *map, const char *key)
{
    if (!map || !cbor_isa_map(map)) return NULL;
    size_t count = cbor_map_size(map);
    struct cbor_pair *pairs = cbor_map_handle(map);
    for (size_t i = 0; i < count; i++) {
        cbor_item_t *k = pairs[i].key;
        if (cbor_isa_string(k)) {
            size_t klen = cbor_string_length(k);
            if (klen == strlen(key) &&
                memcmp(cbor_string_handle(k), key, klen) == 0) {
                return pairs[i].value;
            }
        }
    }
    return NULL;
}

/* Extract a uint64 from a map by key. Returns false if missing or wrong type. */
static bool get_uint(cbor_item_t *map, const char *key, uint64_t *out)
{
    cbor_item_t *v = map_find(map, key);
    if (!v || !cbor_isa_uint(v)) return false;
    *out = cbor_get_uint64(v);
    return true;
}

/* Extract a bool from a map by key. Returns false if missing or wrong type. */
static bool get_bool(cbor_item_t *map, const char *key, bool *out)
{
    cbor_item_t *v = map_find(map, key);
    if (!v || !cbor_isa_float_ctrl(v)) return false;
    if (cbor_is_bool(v)) {
        *out = cbor_ctrl_value(v) == CBOR_CTRL_TRUE;
        return true;
    }
    return false;
}

/*
 * get_bytes — copy a byte-string value from the map into a fixed-size buffer.
 * Returns false if missing, wrong type, or wrong length.
 */
static bool get_bytes(cbor_item_t *map, const char *key,
                      uint8_t *out, size_t expected_len)
{
    cbor_item_t *v = map_find(map, key);
    if (!v || !cbor_isa_bytestring(v)) return false;
    if (cbor_bytestring_length(v) != expected_len) return false;
    memcpy(out, cbor_bytestring_handle(v), expected_len);
    return true;
}

/* ------------------------------------------------------------------ */
/* Encode one locking range into a CBOR map                            */
/* ------------------------------------------------------------------ */

static cbor_item_t *encode_range(const opal2_locking_range_t *r)
{
    cbor_item_t *m = cbor_new_definite_map(9);
    if (!m) return NULL;

    if (!map_push(m, make_str("active"),       make_bool(r->active)))        goto fail;
    if (!map_push(m, make_str("range_start"),  make_uint(r->range_start)))   goto fail;
    if (!map_push(m, make_str("range_length"), make_uint(r->range_length)))  goto fail;
    if (!map_push(m, make_str("rl_en"),        make_bool(r->read_lock_enabled)))  goto fail;
    if (!map_push(m, make_str("wl_en"),        make_bool(r->write_lock_enabled))) goto fail;
    if (!map_push(m, make_str("rl"),           make_bool(r->read_locked)))   goto fail;
    if (!map_push(m, make_str("wl"),           make_bool(r->write_locked)))  goto fail;
    if (!map_push(m, make_str("mek"),          make_bytes(r->mek, OPAL2_MEK_LEN))) goto fail;
    if (!map_push(m, make_str("mek_valid"),    make_bool(r->mek_valid)))     goto fail;

    return m;

fail:
    cbor_decref(&m);
    return NULL;
}

/* ------------------------------------------------------------------ */
/* Decode one locking range from a CBOR map                            */
/* ------------------------------------------------------------------ */

static bool decode_range(cbor_item_t *m, opal2_locking_range_t *r)
{
    uint64_t tmp;

    if (!get_bool(m, "active",       &r->active))              return false;
    if (!get_uint(m, "range_start",  &r->range_start))         return false;
    if (!get_uint(m, "range_length", &r->range_length))        return false;
    if (!get_bool(m, "rl_en",        &r->read_lock_enabled))   return false;
    if (!get_bool(m, "wl_en",        &r->write_lock_enabled))  return false;
    if (!get_bool(m, "rl",           &r->read_locked))         return false;
    if (!get_bool(m, "wl",           &r->write_locked))        return false;
    if (!get_bytes(m, "mek",          r->mek, OPAL2_MEK_LEN))  return false;
    if (!get_bool(m, "mek_valid",    &r->mek_valid))           return false;

    (void)tmp;
    return true;
}

/* ------------------------------------------------------------------ */
/* Public: factory initialisation                                       */
/* ------------------------------------------------------------------ */

void opal2_state_init(opal2_state_t *state,
                      uint64_t       disk_size_bytes,
                      uint32_t       logical_block_size,
                      uint32_t       mbr_size_bytes)
{
    memset(state, 0, sizeof(*state));

    state->lifecycle         = LIFECYCLE_MANUFACTURED_INACTIVE;
    state->disk_size_bytes   = disk_size_bytes;
    state->logical_block_size = logical_block_size;
    state->mbr_size_bytes    = mbr_size_bytes;
    state->mbr_enable        = false;
    state->mbr_done          = false;

    /* ----------------------------------------------------------------
     * MSID: random 32-byte factory credential.
     * msid_raw is transmitted to the host in discovery / C_PIN_MSID.Get.
     * msid_hash = SHA-256(msid_raw) is used for authentication checks.
     * SID starts equal to MSID per TCG OPAL SSC 2.01 §3.2.2.
     * ---------------------------------------------------------------- */
    state->msid_raw_len = OPAL2_PIN_MAX_LEN;
    opal2_random_bytes(state->msid_raw, OPAL2_PIN_MAX_LEN);
    /* The C_PIN_MSID credential is the raw MSID itself.  Hosts read it via
     * Get(C_PIN_MSID) and then present it verbatim to take ownership. */
    memcpy(state->msid_hash, state->msid_raw, OPAL2_PIN_HASH_LEN);
    memcpy(state->sid_hash, state->msid_hash, OPAL2_PIN_HASH_LEN);

    /* admin1, BandMaster0, EraseMaster start with zero-length PINs disabled.
     * sedutil --initialsetup will set them. */
    memset(state->admin1_hash, 0, OPAL2_PIN_HASH_LEN);
    memset(state->bm0_hash,    0, OPAL2_PIN_HASH_LEN);
    memset(state->erase_hash,  0, OPAL2_PIN_HASH_LEN);

    /* ----------------------------------------------------------------
     * PSID: random, printed to stderr for physical label.
     * TCG OPAL SSC 2.01 §3.5: PSID allows factory-reset without password.
     * ---------------------------------------------------------------- */
    {
        uint8_t psid_raw[OPAL2_PIN_MAX_LEN];
        opal2_random_bytes(psid_raw, sizeof(psid_raw));
        opal2_hash_pin(psid_raw, sizeof(psid_raw), state->psid_hash);

        fprintf(stderr,
                "ublk-opal2: PSID (record for physical label): ");
        for (size_t i = 0; i < sizeof(psid_raw); i++) {
            fprintf(stderr, "%02X", psid_raw[i]);
        }
        fprintf(stderr, "\n");

        /* Wipe raw PSID — we only need the hash from here on. */
        memset(psid_raw, 0, sizeof(psid_raw));
    }

    /* ----------------------------------------------------------------
     * Locking ranges: range[0] = Global Range (always active).
     * All others start inactive.
     * ---------------------------------------------------------------- */
    for (int i = 0; i < OPAL2_MAX_RANGES; i++) {
        memset(&state->ranges[i], 0, sizeof(state->ranges[i]));
    }
    state->ranges[0].active       = true;
    state->ranges[0].range_start  = 0;
    state->ranges[0].range_length = 0;   /* 0 = entire disk */
    state->ranges[0].read_lock_enabled  = false;
    state->ranges[0].write_lock_enabled = false;
    state->ranges[0].read_locked        = false;
    state->ranges[0].write_locked       = false;
    state->ranges[0].mek_valid          = false;
    /* MEK will be generated on first Activate (TCG OPAL SSC 2.01 §4.3.5). */
}

/* ------------------------------------------------------------------ */
/* Public: save state to CBOR file (atomic)                            */
/* ------------------------------------------------------------------ */

opal2_status_t opal2_state_save(const opal2_state_t *state,
                                 const char          *path)
{
    opal2_status_t ret = OPAL2_ERROR_IO;

    /* ----------------------------------------------------------------
     * Build the top-level CBOR map.
     * ---------------------------------------------------------------- */
    cbor_item_t *root = cbor_new_definite_map(16);
    if (!root) return OPAL2_ERROR_NOMEM;

    /* version */
    if (!map_push(root, make_str("version"), make_uint(STATE_FORMAT_VERSION))) goto fail_mem;

    /* lifecycle */
    if (!map_push(root, make_str("lifecycle"), make_uint((uint64_t)state->lifecycle))) goto fail_mem;

    /* PINs */
    if (!map_push(root, make_str("msid_raw"),
                  make_bytes(state->msid_raw, OPAL2_PIN_MAX_LEN)))      goto fail_mem;
    if (!map_push(root, make_str("msid_raw_len"),
                  make_uint(state->msid_raw_len)))                       goto fail_mem;
    if (!map_push(root, make_str("msid_hash"),
                  make_bytes(state->msid_hash, OPAL2_PIN_HASH_LEN)))    goto fail_mem;
    if (!map_push(root, make_str("sid_hash"),
                  make_bytes(state->sid_hash,  OPAL2_PIN_HASH_LEN)))    goto fail_mem;
    if (!map_push(root, make_str("psid_hash"),
                  make_bytes(state->psid_hash, OPAL2_PIN_HASH_LEN)))    goto fail_mem;
    if (!map_push(root, make_str("admin1_hash"),
                  make_bytes(state->admin1_hash, OPAL2_PIN_HASH_LEN)))  goto fail_mem;
    if (!map_push(root, make_str("bm0_hash"),
                  make_bytes(state->bm0_hash,  OPAL2_PIN_HASH_LEN)))    goto fail_mem;
    if (!map_push(root, make_str("erase_hash"),
                  make_bytes(state->erase_hash, OPAL2_PIN_HASH_LEN)))   goto fail_mem;

    /* Shadow MBR */
    if (!map_push(root, make_str("mbr_enable"),     make_bool(state->mbr_enable)))          goto fail_mem;
    if (!map_push(root, make_str("mbr_done"),       make_bool(state->mbr_done)))            goto fail_mem;
    if (!map_push(root, make_str("mbr_size_bytes"), make_uint(state->mbr_size_bytes)))      goto fail_mem;

    /* Geometry */
    if (!map_push(root, make_str("disk_size_bytes"),    make_uint(state->disk_size_bytes)))    goto fail_mem;
    if (!map_push(root, make_str("logical_block_size"), make_uint(state->logical_block_size))) goto fail_mem;

    /* Locking ranges array */
    {
        cbor_item_t *arr = cbor_new_definite_array(OPAL2_MAX_RANGES);
        if (!arr) goto fail_mem;

        for (int i = 0; i < OPAL2_MAX_RANGES; i++) {
            cbor_item_t *rm = encode_range(&state->ranges[i]);
            if (!rm) {
                cbor_decref(&arr);
                goto fail_mem;
            }
            if (!cbor_array_push(arr, rm)) {
                cbor_decref(&rm);
                cbor_decref(&arr);
                goto fail_mem;
            }
            cbor_decref(&rm);
        }

        if (!map_push(root, make_str("ranges"), arr)) goto fail_mem;
    }

    /* ----------------------------------------------------------------
     * Serialise to a buffer.
     * ---------------------------------------------------------------- */
    uint8_t *buf  = NULL;
    size_t   blen = 0;
    blen = cbor_serialize_alloc(root, &buf, &blen);
    if (blen == 0 || !buf) goto fail_mem;

    /* ----------------------------------------------------------------
     * Atomic write: path.tmp → rename to path.
     * ---------------------------------------------------------------- */
    {
        /* Build temp path: path + ".tmp\0" */
        size_t plen = strlen(path);
        char  *tmp_path = malloc(plen + 5);
        if (!tmp_path) {
            free(buf);
            goto fail_mem;
        }
        memcpy(tmp_path, path, plen);
        memcpy(tmp_path + plen, ".tmp", 5);   /* includes NUL */

        FILE *f = fopen(tmp_path, "wb");
        if (!f) {
            free(tmp_path);
            free(buf);
            goto done;   /* ret already OPAL2_ERROR_IO */
        }

        size_t written = fwrite(buf, 1, blen, f);
        int    flush_err = fflush(f);
        fclose(f);
        free(buf);

        if (written != blen || flush_err != 0) {
            remove(tmp_path);
            free(tmp_path);
            goto done;
        }

        if (rename(tmp_path, path) != 0) {
            remove(tmp_path);
            free(tmp_path);
            goto done;
        }

        free(tmp_path);
        ret = OPAL2_OK;
    }
    goto done;

fail_mem:
    ret = OPAL2_ERROR_NOMEM;

done:
    cbor_decref(&root);
    return ret;
}

/* ------------------------------------------------------------------ */
/* Public: load state from CBOR file                                   */
/* ------------------------------------------------------------------ */

opal2_status_t opal2_state_load(opal2_state_t *state,
                                 const char    *path,
                                 uint64_t       disk_size_bytes,
                                 uint32_t       logical_block_size,
                                 uint32_t       mbr_size_bytes)
{
    struct stat sb;
    if (stat(path, &sb) != 0) {
        if (errno == ENOENT) {
            /* First boot: generate factory defaults. */
            opal2_state_init(state, disk_size_bytes,
                             logical_block_size, mbr_size_bytes);
            return OPAL2_OK;
        }
        return OPAL2_ERROR_IO;
    }

    /* ----------------------------------------------------------------
     * Read the entire file into memory.
     * ---------------------------------------------------------------- */
    FILE *f = fopen(path, "rb");
    if (!f) return OPAL2_ERROR_IO;

    size_t  fsize = (size_t)sb.st_size;
    uint8_t *fbuf = malloc(fsize);
    if (!fbuf) {
        fclose(f);
        return OPAL2_ERROR_NOMEM;
    }

    if (fread(fbuf, 1, fsize, f) != fsize) {
        fclose(f);
        free(fbuf);
        return OPAL2_ERROR_IO;
    }
    fclose(f);

    /* ----------------------------------------------------------------
     * CBOR decode.
     * ---------------------------------------------------------------- */
    struct cbor_load_result res;
    cbor_item_t *root = cbor_load(fbuf, fsize, &res);
    free(fbuf);

    if (!root || res.error.code != CBOR_ERR_NONE) {
        if (root) cbor_decref(&root);
        return OPAL2_ERROR_STATE;
    }

    if (!cbor_isa_map(root)) {
        cbor_decref(&root);
        return OPAL2_ERROR_STATE;
    }

    opal2_status_t ret = OPAL2_ERROR_STATE;
    memset(state, 0, sizeof(*state));

    /* version check */
    uint64_t version = 0;
    if (!get_uint(root, "version", &version) || version != STATE_FORMAT_VERSION) goto out;

    /* lifecycle */
    uint64_t lc = 0;
    if (!get_uint(root, "lifecycle", &lc)) goto out;
    state->lifecycle = (opal2_lifecycle_t)lc;

    /* PINs */
    if (!get_bytes(root, "msid_raw",    state->msid_raw,    OPAL2_PIN_MAX_LEN))   goto out;
    {
        uint64_t rlen = 0;
        if (!get_uint(root, "msid_raw_len", &rlen) || rlen > OPAL2_PIN_MAX_LEN)   goto out;
        state->msid_raw_len = (uint8_t)rlen;
    }
    if (!get_bytes(root, "msid_hash",   state->msid_hash,   OPAL2_PIN_HASH_LEN))  goto out;
    if (!get_bytes(root, "sid_hash",    state->sid_hash,    OPAL2_PIN_HASH_LEN))  goto out;
    if (!get_bytes(root, "psid_hash",   state->psid_hash,   OPAL2_PIN_HASH_LEN))  goto out;
    if (!get_bytes(root, "admin1_hash", state->admin1_hash, OPAL2_PIN_HASH_LEN))  goto out;
    if (!get_bytes(root, "bm0_hash",    state->bm0_hash,    OPAL2_PIN_HASH_LEN))  goto out;
    if (!get_bytes(root, "erase_hash",  state->erase_hash,  OPAL2_PIN_HASH_LEN))  goto out;

    /* Shadow MBR */
    if (!get_bool(root, "mbr_enable",     &state->mbr_enable))     goto out;
    if (!get_bool(root, "mbr_done",       &state->mbr_done))       goto out;
    {
        uint64_t msz = 0;
        if (!get_uint(root, "mbr_size_bytes", &msz)) goto out;
        state->mbr_size_bytes = (uint32_t)msz;
    }

    /* Geometry */
    if (!get_uint(root, "disk_size_bytes",    &state->disk_size_bytes))    goto out;
    {
        uint64_t lbs = 0;
        if (!get_uint(root, "logical_block_size", &lbs)) goto out;
        state->logical_block_size = (uint32_t)lbs;
    }

    /* Locking ranges */
    {
        cbor_item_t *arr = map_find(root, "ranges");
        if (!arr || !cbor_isa_array(arr)) goto out;
        if (cbor_array_size(arr) != OPAL2_MAX_RANGES) goto out;

        cbor_item_t **items = cbor_array_handle(arr);
        for (int i = 0; i < OPAL2_MAX_RANGES; i++) {
            if (!cbor_isa_map(items[i])) goto out;
            if (!decode_range(items[i], &state->ranges[i])) goto out;
        }
    }

    ret = OPAL2_OK;

out:
    cbor_decref(&root);
    return ret;
}
