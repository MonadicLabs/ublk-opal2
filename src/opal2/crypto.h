/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * crypto.h — OPAL2 crypto primitives (PIN hashing, MEK generation, AES-256-XTS)
 *
 * Wraps libgcrypt for all cryptographic operations used by the OPAL2 engine.
 * All functions are thread-safe after opal2_crypto_init() is called.
 */
#pragma once

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#include "opal2_types.h"

/* ------------------------------------------------------------------ */
/* Initialisation                                                       */
/* ------------------------------------------------------------------ */

/*
 * opal2_crypto_init — initialise libgcrypt.
 *
 * Must be called exactly once, before any other function in this module.
 * Aborts the process if the library version is incompatible or FIPS
 * self-test fails.
 */
void opal2_crypto_init(void);

/* ------------------------------------------------------------------ */
/* PIN hashing and verification                                         */
/* ------------------------------------------------------------------ */

/*
 * opal2_hash_pin — compute SHA-256(pin[0..pin_len)).
 *
 * TCG Core v2.01 §5.3.6: used for the PSID recovery credential, which is
 * presented in the clear by the operator and compared against a stored hash.
 * hash_out must point to at least 32 bytes of storage.
 */
void opal2_hash_pin(const uint8_t *pin, size_t pin_len,
                    uint8_t hash_out[OPAL2_PIN_HASH_LEN]);

/*
 * opal2_verify_pin — constant-time comparison of a presented credential
 * against a stored credential.
 *
 * OPAL hosts (notably sedutil) hash the passphrase themselves (PBKDF2) and
 * transmit the resulting credential in Clear/StartSession.  The TPer stores
 * that credential verbatim and compares it directly; it must NOT hash it a
 * second time.  Stored credentials are zero-padded to 32 bytes.
 *
 * Returns true if the presented credential matches, false otherwise.
 */
bool opal2_verify_pin(const uint8_t *pin, size_t pin_len,
                      const uint8_t stored_hash[OPAL2_PIN_HASH_LEN]);

/*
 * opal2_store_credential — write a presented credential into a 32-byte slot,
 * zero-padding any unused bytes.  Longer inputs are rejected (returns false).
 */
bool opal2_store_credential(uint8_t out[OPAL2_PIN_HASH_LEN],
                            const uint8_t *cred, size_t len);

/* ------------------------------------------------------------------ */
/* Random number generation                                             */
/* ------------------------------------------------------------------ */

/*
 * opal2_random_bytes — fill buf with len cryptographically strong random bytes.
 *
 * Uses GCRY_STRONG_RANDOM quality (suitable for key material).
 */
void opal2_random_bytes(uint8_t *buf, size_t len);

/*
 * opal2_random_msid — fill buf with len random printable ASCII characters
 * (upper-case hex digits).  Real drives ship a printable MSID; hosts such as
 * sedutil-cli handle it as a text credential, which raw random bytes break.
 */
void opal2_random_msid(uint8_t *buf, size_t len);

/*
 * opal2_gen_mek — generate a fresh AES-256 Media Encryption Key.
 *
 * Equivalent to opal2_random_bytes(mek_out, 32) but named explicitly for
 * clarity at call sites.  Called on first activation and on cryptographic
 * erase (TCG OPAL SSC 2.01 §4.3.5.3).
 */
void opal2_gen_mek(uint8_t mek_out[OPAL2_MEK_LEN]);

/* ------------------------------------------------------------------ */
/* AES-256-XTS sector encryption / decryption (optional)               */
/* ------------------------------------------------------------------ */

#ifdef ENABLE_ENCRYPT

/*
 * opal2_xts_encrypt — AES-256-XTS encrypt a block of sectors in-place.
 *
 * key        : 32-byte AES-256 key (the MEK).  XTS internally derives two
 *              sub-keys; libgcrypt expects a single 32-byte key for
 *              GCRY_CIPHER_AES256 in XTS mode (it uses the key twice,
 *              split internally as key1‖key2 from a 64-byte input in some
 *              implementations — see note below).
 * sector_num : first LBA of buf; used as the XTS tweak (128-bit little-endian
 *              sector index per IEEE 1619-2007 §5.1).
 * buf        : data buffer, modified in place.
 * len        : byte length of buf; must be a non-zero multiple of 512.
 *
 * Note on key length: libgcrypt's XTS mode for GCRY_CIPHER_AES256 expects a
 * 64-byte key (two independent 32-byte AES-256 keys concatenated).  This
 * function derives the second key as SHA-256(key) so that callers always
 * supply a single 32-byte MEK.
 *
 * Returns OPAL2_OK on success, OPAL2_ERROR_GENERAL on libgcrypt error.
 */
opal2_status_t opal2_xts_encrypt(const uint8_t key[OPAL2_MEK_LEN],
                                  uint64_t      sector_num,
                                  uint8_t      *buf,
                                  size_t        len);

/*
 * opal2_xts_decrypt — AES-256-XTS decrypt a block of sectors in-place.
 *
 * Arguments and key-derivation are identical to opal2_xts_encrypt.
 *
 * Returns OPAL2_OK on success, OPAL2_ERROR_GENERAL on libgcrypt error.
 */
opal2_status_t opal2_xts_decrypt(const uint8_t key[OPAL2_MEK_LEN],
                                  uint64_t      sector_num,
                                  uint8_t      *buf,
                                  size_t        len);

#endif /* ENABLE_ENCRYPT */
