/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * discovery.h — Level 0 Discovery response builder
 *
 * Level 0 Discovery is a fixed binary structure (not TCG token-encoded)
 * returned in response to a Security Receive with Protocol ID 0x02.
 *
 * References:
 *   TCG Storage Interface Interactions Specification v1.08  §3.3.4
 *   TCG Storage Architecture Core Specification v2.01  §3.3.6
 *   TCG Storage Security Subsystem Class: OPAL v2.01   §3.1.2
 */
#pragma once

#include <stdint.h>
#include <stddef.h>

#include "opal2_types.h"

/* ------------------------------------------------------------------ */
/* Feature codes                                                        */
/* ------------------------------------------------------------------ */

#define DISC0_FEAT_TPER        0x0001
#define DISC0_FEAT_LOCKING     0x0002
#define DISC0_FEAT_GEOMETRY    0x0003
#define DISC0_FEAT_DATASTORE   0x0202
#define DISC0_FEAT_OPAL_SSC2   0x0203

/* ------------------------------------------------------------------ */
/* On-wire structures (packed, big-endian)                              */
/* ------------------------------------------------------------------ */

#pragma pack(push, 1)

/*
 * disc0_header_t — 48-byte Level 0 Discovery response header.
 *
 * length_of_parameter_data is total response length minus 4 (does not
 * include the field itself).
 *
 * TCG Storage Interface Interactions Specification v1.08  §3.3.4.1
 */
typedef struct {
    uint32_t length_of_parameter_data; /* BE, total_len - 4  */
    uint32_t revision;                 /* BE, = 0x00000001   */
    uint8_t  reserved[40];
} disc0_header_t;

/*
 * disc0_feat_hdr_t — common 4-byte header preceding every Feature Descriptor.
 *
 *   feature_code : identifies the feature (DISC0_FEAT_*)
 *   version      : feature descriptor version (upper 4 bits of byte 2)
 *   reserved     : lower 4 bits of byte 2
 *   length       : byte count of the descriptor body that follows
 *
 * TCG Storage Interface Interactions Specification v1.08  §3.3.4.2
 */
typedef struct {
    uint16_t feature_code;  /* BE */
    uint8_t  version;       /* version<<4 | reserved */
    uint8_t  length;        /* body length in bytes   */
} disc0_feat_hdr_t;

/* TPer Feature body (0x0001), 12 bytes */
typedef struct {
    uint8_t  flags;         /* bit1=Sync, bit2=Async, bit3=ACK/NAK,
                               bit4=BufferMgmt, bit5=Streaming,
                               bit6=ComIDMgmt */
    uint8_t  reserved[11];
} disc0_tper_body_t;

/* Locking Feature body (0x0002), 12 bytes */
typedef struct {
    uint8_t  flags;         /* bit1=LockingSupported, bit2=LockingEnabled,
                               bit3=Locked, bit4=MediaEncryption,
                               bit5=MBREnabled, bit6=MBRDone */
    uint8_t  reserved[11];
} disc0_locking_body_t;

/* Geometry Feature body (0x0003), 24 bytes */
typedef struct {
    uint8_t  align;         /* bit0=ALIGN */
    uint8_t  reserved0[7];
    uint32_t logical_block_size;     /* BE */
    uint64_t alignment_granularity;  /* BE */
    uint64_t lowest_aligned_lba;     /* BE */
} disc0_geometry_body_t;

/* OPAL SSC 2.0 Feature body (0x0203), 20 bytes */
typedef struct {
    uint16_t base_comid;              /* BE, = 0x7FE9 */
    uint16_t num_comids;              /* BE, = 1      */
    uint8_t  range_crossing;         /* 0 = not supported */
    uint16_t locking_objects_per_range; /* BE, = 1 */
    uint16_t num_locking_ranges;        /* BE, = 8 */
    uint32_t initial_cpin_sid_indicator; /* BE, = 0 */
    uint32_t cpin_sid_supported;         /* BE, = 0 */
    uint8_t  reserved;
} disc0_opal_ssc2_body_t;

/* DataStore Feature body (0x0202), 12 bytes */
typedef struct {
    uint16_t reserved;
    uint16_t max_tables;        /* BE */
    uint32_t max_total_size;    /* BE */
    uint32_t table_size_align;  /* BE, = 1 */
} disc0_datastore_body_t;

#pragma pack(pop)

/* ------------------------------------------------------------------ */
/* Public API                                                           */
/* ------------------------------------------------------------------ */

/*
 * opal2_build_discovery0 — build a Level 0 Discovery response.
 *
 * Reads OPAL2 state (MBREnable, MBRDone, locking status, geometry) from
 * *state and serialises all mandatory Feature Descriptors into out_buf.
 *
 * Parameters:
 *   state   : current TPer state (read-only)
 *   out_buf : caller-supplied output buffer
 *   out_cap : capacity of out_buf in bytes
 *
 * Returns the number of bytes written, or 0 if out_buf is too small.
 *
 * TCG Storage Interface Interactions Specification v1.08  §3.3.4
 */
size_t opal2_build_discovery0(const opal2_state_t *state,
                               uint8_t             *out_buf,
                               size_t               out_cap);
