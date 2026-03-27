/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * shadow_mbr.c — Shadow MBR LBA remap implementation
 *
 * Implements the TCG OPAL SSC 2.01 Pre-Boot Authentication shadow overlay.
 * See shadow_mbr.h for the full description.
 *
 * References:
 *   TCG OPAL SSC 2.01 §4.3.5   (Shadow MBR)
 *   CLAUDE.md §Shadow MBR
 */

#include "shadow_mbr.h"

#include <stdint.h>
#include <stddef.h>

/* ------------------------------------------------------------------ */
/* Lifecycle                                                            */
/* ------------------------------------------------------------------ */

void shadow_mbr_init(shadow_mbr_t    *s,
                     backing_store_t *shadow,
                     backing_store_t *real,
                     uint32_t         mbr_size_bytes,
                     uint32_t         lba_size)
{
    s->shadow       = shadow;
    s->real         = real;
    s->mbr_size_lba = (lba_size > 0) ? (mbr_size_bytes / lba_size) : 0;
}

/* ------------------------------------------------------------------ */
/* Block I/O                                                            */
/* ------------------------------------------------------------------ */

/*
 * shadow_mbr_read — implements the remap logic documented in shadow_mbr.h.
 *
 * Three cases:
 *   1. Remap not active, or entire range is beyond the shadow boundary
 *      → single read from real store.
 *   2. Entire range is within the shadow
 *      → single read from shadow store.
 *   3. Range straddles the shadow boundary (lba < mbr_size_lba < lba+num_blocks)
 *      → read shadow[lba..mbr_size_lba) into the first part of buf,
 *        then real[mbr_size_lba..lba+num_blocks) into the second part.
 *
 * The remap is only active when MBREnable==true AND MBRDone==false.
 */
int shadow_mbr_read(const shadow_mbr_t  *s,
                    const opal2_state_t *state,
                    uint64_t             lba,
                    uint32_t             num_blocks,
                    void                *buf,
                    uint32_t             block_size)
{
    /* Determine whether the shadow overlay is active. */
    bool remap_active = state->mbr_enable && !state->mbr_done;

    if (!remap_active || lba >= s->mbr_size_lba) {
        /* Case 1: passthrough to real backing store. */
        uint64_t byte_off = lba * block_size;
        size_t   byte_len = (size_t)num_blocks * block_size;
        return bs_read(s->real, byte_off, buf, byte_len);
    }

    uint64_t end_lba = lba + num_blocks;  /* exclusive */

    if (end_lba <= s->mbr_size_lba) {
        /* Case 2: entirely within shadow. */
        uint64_t byte_off = lba * block_size;
        size_t   byte_len = (size_t)num_blocks * block_size;
        return bs_read(s->shadow, byte_off, buf, byte_len);
    }

    /* Case 3: straddles the boundary. */
    uint64_t shadow_blocks = s->mbr_size_lba - lba;      /* blocks from shadow */
    uint64_t real_blocks   = end_lba - s->mbr_size_lba;  /* blocks from real   */

    size_t shadow_bytes = (size_t)shadow_blocks * block_size;
    size_t real_bytes   = (size_t)real_blocks   * block_size;

    /* First part: shadow[lba .. mbr_size_lba) */
    uint8_t *dst_shadow = (uint8_t *)buf;
    if (bs_read(s->shadow, lba * block_size, dst_shadow, shadow_bytes) != 0) {
        return -1;
    }

    /* Second part: real[mbr_size_lba .. end_lba) */
    uint8_t *dst_real = dst_shadow + shadow_bytes;
    if (bs_read(s->real, s->mbr_size_lba * block_size, dst_real, real_bytes) != 0) {
        return -1;
    }

    return 0;
}

/*
 * shadow_mbr_write — always writes to the real backing store.
 *
 * Per TCG OPAL SSC 2.01 and CLAUDE.md: writes never go to the shadow via
 * normal block I/O; the shadow is populated exclusively through IF-SEND.
 */
int shadow_mbr_write(const shadow_mbr_t *s,
                     uint64_t            lba,
                     uint32_t            num_blocks,
                     const void         *buf,
                     uint32_t            block_size)
{
    uint64_t byte_off = lba * block_size;
    size_t   byte_len = (size_t)num_blocks * block_size;
    return bs_write(s->real, byte_off, buf, byte_len);
}

/*
 * shadow_mbr_write_shadow — write to the shadow MBR store at a byte offset.
 *
 * Called only from the OPAL2 engine MBRControl / DataStore IF-SEND path
 * (sedutil-cli --loadpbaimage).
 */
int shadow_mbr_write_shadow(const shadow_mbr_t *s,
                              uint64_t            offset,
                              const uint8_t      *data,
                              size_t              len)
{
    return bs_write(s->shadow, offset, data, len);
}
