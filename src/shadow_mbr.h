/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * shadow_mbr.h — Shadow MBR LBA remap logic
 *
 * Implements the TCG OPAL SSC 2.01 Pre-Boot Authentication (PBA) shadow
 * overlay.  Every block READ is evaluated here before dispatching to the
 * real backing store:
 *
 *   if (MBREnable && !MBRDone && lba < mbr_size_lba)
 *       read from shadow store   (split if request straddles boundary)
 *   else
 *       read from real store
 *
 * WRITEs always go to the real backing store; the shadow is written
 * exclusively through the TCG MBRControl / DataStore IF-SEND path
 * (shadow_mbr_write_shadow).
 *
 * References:
 *   TCG OPAL SSC 2.01 §4.3.5   (Shadow MBR)
 *   CLAUDE.md §Shadow MBR
 */
#pragma once

#include <stdint.h>
#include <stddef.h>

#include "opal2/opal2_types.h"
#include "backing/backing.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------ */
/* Shadow MBR context                                                   */
/* ------------------------------------------------------------------ */

typedef struct {
    backing_store_t *shadow;        /* shadow MBR backing store (PBA image) */
    backing_store_t *real;          /* real data backing store              */
    uint64_t         mbr_size_lba;  /* shadow region size in LBAs           */
} shadow_mbr_t;

/* ------------------------------------------------------------------ */
/* Lifecycle                                                            */
/* ------------------------------------------------------------------ */

/*
 * shadow_mbr_init — initialise a shadow_mbr_t.
 *
 * shadow and real must be already-opened backing stores; ownership is
 * NOT transferred (the caller is still responsible for calling bs_close
 * on them).
 *
 * mbr_size_bytes : byte size of the shadow region (≤ 128 MiB per spec).
 * lba_size       : logical block size in bytes (typically 512).
 *
 * mbr_size_lba is derived as mbr_size_bytes / lba_size.
 */
void shadow_mbr_init(shadow_mbr_t    *s,
                     backing_store_t *shadow,
                     backing_store_t *real,
                     uint32_t         mbr_size_bytes,
                     uint32_t         lba_size);

/* ------------------------------------------------------------------ */
/* Block I/O                                                            */
/* ------------------------------------------------------------------ */

/*
 * shadow_mbr_read — read num_blocks starting at lba into buf.
 *
 * Implements the remap decision described in the module header:
 *
 *   - Entirely within shadow  → one read from shadow store.
 *   - Straddles the boundary  → two reads: shadow[lba..mbr_end] +
 *                                           real[mbr_end..lba+n].
 *   - Entirely beyond shadow  → one read from real store.
 *
 * state      : live OPAL2 state (read MBREnable, MBRDone).
 * lba        : starting logical block address.
 * num_blocks : number of blocks to read.
 * buf        : destination buffer; must be at least num_blocks * block_size.
 * block_size : bytes per block (must match the value used at init).
 *
 * Returns 0 on success, -1 on I/O error.
 *
 * TCG OPAL SSC 2.01 §4.3.5 / CLAUDE.md §Shadow MBR
 */
int shadow_mbr_read(const shadow_mbr_t  *s,
                    const opal2_state_t *state,
                    uint64_t             lba,
                    uint32_t             num_blocks,
                    void                *buf,
                    uint32_t             block_size);

/*
 * shadow_mbr_write — write num_blocks from buf starting at lba.
 *
 * Normal block writes always target the real backing store, regardless of
 * MBREnable / MBRDone.  The shadow is written only through the explicit
 * TCG IF-SEND path (shadow_mbr_write_shadow below).
 *
 * Returns 0 on success, -1 on I/O error.
 */
int shadow_mbr_write(const shadow_mbr_t *s,
                     uint64_t            lba,
                     uint32_t            num_blocks,
                     const void         *buf,
                     uint32_t            block_size);

/*
 * shadow_mbr_write_shadow — write len bytes at byte offset into the shadow
 * MBR store.
 *
 * Called exclusively from the OPAL2 engine (MBRControl / DataStore
 * IF-SEND handlers) to populate the PBA image.
 *
 * offset : byte offset within the shadow store (0 = start of shadow).
 * data   : source buffer.
 * len    : byte count to write.
 *
 * Returns 0 on success, -1 on I/O error.
 */
int shadow_mbr_write_shadow(const shadow_mbr_t *s,
                              uint64_t            offset,
                              const uint8_t      *data,
                              size_t              len);

#ifdef __cplusplus
}
#endif
