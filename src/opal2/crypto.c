/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * crypto.c — OPAL2 crypto primitives
 *
 * Implements PIN hashing (SHA-256), secure random generation, MEK creation,
 * and optional AES-256-XTS sector encryption via libgcrypt.
 *
 * References:
 *   TCG Core Specification v2.01  §5.3.6  (credential storage)
 *   TCG OPAL SSC 2.01             §4.3.5  (locking range encryption)
 *   IEEE 1619-2007                §5.1    (XTS-AES tweak construction)
 *   libgcrypt manual              §17     (cipher API)
 */

#include "crypto.h"

#include <gcrypt.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

/* Minimum libgcrypt version we require. */
#define GCRYPT_MIN_VERSION "1.10.0"

/* ------------------------------------------------------------------ */
/* Internal helpers                                                     */
/* ------------------------------------------------------------------ */

/*
 * derive_xts_key_pair — expand a 32-byte MEK into a 64-byte XTS key pair.
 *
 * libgcrypt's XTS mode (GCRY_CIPHER_MODE_XTS) requires a 64-byte key:
 *   bytes [0..31]  → AES-256 data-encryption key  (K1)
 *   bytes [32..63] → AES-256 tweak-encryption key (K2)
 *
 * We derive K2 = SHA-256(K1) so callers only need to store/supply one
 * 32-byte MEK.  This is a deterministic, one-way expansion — it does not
 * weaken security because an attacker who knows K1 already has the MEK.
 */
__attribute__((used))
static void derive_xts_key_pair(const uint8_t k1[OPAL2_MEK_LEN],
                                 uint8_t       out64[64])
{
    /* K1 goes in the first half unchanged */
    memcpy(out64, k1, OPAL2_MEK_LEN);
    /* K2 = SHA-256(K1) fills the second half */
    gcry_md_hash_buffer(GCRY_MD_SHA256, out64 + OPAL2_MEK_LEN,
                        k1, OPAL2_MEK_LEN);
}

/* ------------------------------------------------------------------ */
/* Public API                                                           */
/* ------------------------------------------------------------------ */

/* TCG Core v2.01 §5.3.6 */
void opal2_crypto_init(void)
{
    if (!gcry_check_version(GCRYPT_MIN_VERSION)) {
        const char *have = gcry_check_version(NULL);
        if (!have) {
            fprintf(stderr, "opal2_crypto_init: libgcrypt unavailable\n");
            abort();
        }
        /*
         * The primitives we use (SHA-256, AES-256-XTS, strong RNG) are
         * available in older 1.8/1.9 releases too.  Warn rather than abort so
         * development and CI hosts with a distro libgcrypt still work.
         */
        fprintf(stderr,
                "opal2_crypto_init: warning: libgcrypt %s is older than the "
                "recommended %s (continuing)\n", have, GCRYPT_MIN_VERSION);
    }

    /*
     * Disable secure memory for now — we are a userspace daemon running as
     * a normal process after privilege drop; mlock of large heaps is
     * unreliable.  Production deployments should enable this.
     */
    gcry_control(GCRYCTL_DISABLE_SECMEM, 0);

    /* Signal that initialisation is complete. */
    gcry_control(GCRYCTL_INITIALIZATION_FINISHED, 0);
}

void opal2_hash_pin(const uint8_t *pin, size_t pin_len,
                    uint8_t hash_out[OPAL2_PIN_HASH_LEN])
{
    gcry_md_hash_buffer(GCRY_MD_SHA256, hash_out, pin, pin_len);
}

bool opal2_verify_pin(const uint8_t *pin, size_t pin_len,
                      const uint8_t stored_hash[OPAL2_PIN_HASH_LEN])
{
    /*
     * Constant-time comparison against the stored credential.  Hosts such as
     * sedutil send the already-hashed credential, so we compare the presented
     * bytes directly (zero-padding shorter credentials).  Never short-circuit.
     */
    if (pin_len > OPAL2_PIN_HASH_LEN)
        return false;

    uint8_t diff = 0;
    for (size_t i = 0; i < OPAL2_PIN_HASH_LEN; i++) {
        uint8_t p = (i < pin_len) ? pin[i] : 0;
        diff |= (uint8_t)(p ^ stored_hash[i]);
    }
    return diff == 0;
}

bool opal2_store_credential(uint8_t out[OPAL2_PIN_HASH_LEN],
                            const uint8_t *cred, size_t len)
{
    if (len > OPAL2_PIN_HASH_LEN)
        return false;

    memset(out, 0, OPAL2_PIN_HASH_LEN);
    if (len > 0 && cred != NULL)
        memcpy(out, cred, len);
    return true;
}

void opal2_random_bytes(uint8_t *buf, size_t len)
{
    gcry_randomize(buf, len, GCRY_STRONG_RANDOM);
}

void opal2_random_msid(uint8_t *buf, size_t len)
{
    static const char hex[] = "0123456789ABCDEF";
    uint8_t rnd[64];
    if (len > sizeof(rnd)) len = sizeof(rnd);
    opal2_random_bytes(rnd, len);
    for (size_t i = 0; i < len; i++)
        buf[i] = (uint8_t)hex[rnd[i] & 0x0F];
}

void opal2_gen_mek(uint8_t mek_out[OPAL2_MEK_LEN])
{
    opal2_random_bytes(mek_out, OPAL2_MEK_LEN);
}

/* ------------------------------------------------------------------ */
/* AES-256-XTS (only compiled when ENABLE_ENCRYPT is set)              */
/* ------------------------------------------------------------------ */

#ifdef ENABLE_ENCRYPT

/*
 * xts_op — shared implementation for encrypt and decrypt.
 *
 * encrypt_dir: GCRY_ENCRYPT or GCRY_DECRYPT
 *
 * XTS processes one 512-byte sector at a time.  The tweak for sector N
 * is the 128-bit little-endian integer N (IEEE 1619-2007 §5.1).
 * libgcrypt's XTS implementation expects the tweak to be supplied via
 * gcry_cipher_setiv() before each sector.
 */
static opal2_status_t xts_op(const uint8_t key[OPAL2_MEK_LEN],
                              uint64_t      sector_num,
                              uint8_t      *buf,
                              size_t        len,
                              int           encrypt_dir)
{
    if (len == 0 || (len % 512) != 0) {
        return OPAL2_ERROR_INVALID_PARAM;
    }

    /* Expand the 32-byte MEK into the 64-byte XTS key pair. */
    uint8_t xts_key[64];
    derive_xts_key_pair(key, xts_key);

    gcry_cipher_hd_t hd;
    gcry_error_t err;

    err = gcry_cipher_open(&hd, GCRY_CIPHER_AES256, GCRY_CIPHER_MODE_XTS, 0);
    if (err) {
        return OPAL2_ERROR_GENERAL;
    }

    err = gcry_cipher_setkey(hd, xts_key, sizeof(xts_key));
    if (err) {
        gcry_cipher_close(hd);
        return OPAL2_ERROR_GENERAL;
    }

    opal2_status_t status = OPAL2_OK;
    size_t         n_sectors = len / 512;

    for (size_t i = 0; i < n_sectors; i++) {
        /*
         * Build the 128-bit XTS tweak as a little-endian representation of
         * (sector_num + i).  Upper 64 bits are zero (LBA space < 2^64).
         */
        uint8_t  tweak[16];
        uint64_t lba = sector_num + (uint64_t)i;
        memset(tweak, 0, sizeof(tweak));
        /* Little-endian store of lba into tweak[0..7] */
        for (int b = 0; b < 8; b++) {
            tweak[b] = (uint8_t)(lba >> (8 * b));
        }

        err = gcry_cipher_setiv(hd, tweak, sizeof(tweak));
        if (err) {
            status = OPAL2_ERROR_GENERAL;
            break;
        }

        uint8_t *sector_buf = buf + i * 512;

        if (encrypt_dir == GCRY_ENCRYPT) {
            err = gcry_cipher_encrypt(hd, sector_buf, 512, NULL, 0);
        } else {
            err = gcry_cipher_decrypt(hd, sector_buf, 512, NULL, 0);
        }

        if (err) {
            status = OPAL2_ERROR_GENERAL;
            break;
        }
    }

    gcry_cipher_close(hd);

    /* Wipe the expanded key from the stack. */
    gcry_memset(xts_key, 0, sizeof(xts_key));

    return status;
}

opal2_status_t opal2_xts_encrypt(const uint8_t key[OPAL2_MEK_LEN],
                                  uint64_t      sector_num,
                                  uint8_t      *buf,
                                  size_t        len)
{
    return xts_op(key, sector_num, buf, len, GCRY_ENCRYPT);
}

opal2_status_t opal2_xts_decrypt(const uint8_t key[OPAL2_MEK_LEN],
                                  uint64_t      sector_num,
                                  uint8_t      *buf,
                                  size_t        len)
{
    return xts_op(key, sector_num, buf, len, GCRY_DECRYPT);
}

#endif /* ENABLE_ENCRYPT */
