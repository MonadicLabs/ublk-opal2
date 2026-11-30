/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * discovery.c — Level 0 Discovery response builder
 *
 * Builds the binary Feature Descriptor list returned by Security Receive
 * with Protocol ID 0x02 (TCG Level 0 Discovery).
 *
 * All multi-byte integer fields are big-endian per the TCG spec.
 *
 * References:
 *   TCG Storage Interface Interactions Specification v1.08  §3.3.4
 *   TCG Storage Architecture Core Specification v2.01  §3.3.6
 *   TCG Storage Security Subsystem Class: OPAL v2.01   §3.1.2
 */

#include <string.h>
#include <stdint.h>
#include <stddef.h>
#include <arpa/inet.h>   /* htonl / htons */

#include "discovery.h"
#include "opal2_types.h"

/* ------------------------------------------------------------------ */
/* Internal helpers                                                     */
/* ------------------------------------------------------------------ */

/* Write a 32-bit big-endian value at *p and advance *p by 4. */
static inline void put_be32(uint8_t **p, uint32_t v)
{
    uint32_t be = htonl(v);
    memcpy(*p, &be, 4);
    *p += 4;
}

/* Write a 16-bit big-endian value at *p and advance *p by 2. */
static inline void put_be16(uint8_t **p, uint16_t v)
{
    uint16_t be = htons(v);
    memcpy(*p, &be, 2);
    *p += 2;
}

/* Write a 64-bit big-endian value at *p and advance *p by 8. */
static inline void put_be64(uint8_t **p, uint64_t v)
{
    uint8_t *d = *p;
    d[0] = (uint8_t)(v >> 56);
    d[1] = (uint8_t)(v >> 48);
    d[2] = (uint8_t)(v >> 40);
    d[3] = (uint8_t)(v >> 32);
    d[4] = (uint8_t)(v >> 24);
    d[5] = (uint8_t)(v >> 16);
    d[6] = (uint8_t)(v >>  8);
    d[7] = (uint8_t)(v      );
    *p += 8;
}

/*
 * write_feat_hdr — emit a 4-byte Feature Descriptor header.
 *
 * feature_code : DISC0_FEAT_* constant
 * version      : descriptor version (4 bits, upper nibble of byte 2)
 * minor        : descriptor minor version (4 bits, lower nibble of byte 2)
 * body_len     : byte count of the body that follows this header
 *
 * TCG Storage Interface Interactions Specification v1.08 §3.3.4.2
 */
static inline void write_feat_hdr_vh(uint8_t **p,
                                     uint16_t  feature_code,
                                     uint8_t   version,
                                     uint8_t   minor,
                                     uint8_t   body_len)
{
    put_be16(p, feature_code);
    *(*p)++ = (uint8_t)(((version << 4) & 0xF0) | (minor & 0x0F));
    *(*p)++ = body_len;
}

static inline void write_feat_hdr(uint8_t **p,
                                   uint16_t  feature_code,
                                   uint8_t   version,
                                   uint8_t   body_len)
{
    write_feat_hdr_vh(p, feature_code, version, 0, body_len);
}

/* ------------------------------------------------------------------ */
/* Feature descriptor builders                                          */
/* ------------------------------------------------------------------ */

/*
 * write_tper_feature — emit TPer Feature Descriptor (0x0001).
 *
 * TCG Storage Interface Interactions Specification v1.08  §3.3.4.3.1
 *
 * We advertise:
 *   Sync = 1  (synchronous protocol supported)
 *   Streaming = 1  (streaming protocol supported)
 *   All other flags = 0
 *
 * Bit positions (OPAL SSC v2.30 Table 3):
 *   byte 4, bit 0 = Sync Supported
 *   byte 4, bit 5 = Streaming Supported
 */
static void write_tper_feature(uint8_t **p)
{
    /* body length = 12 bytes */
    write_feat_hdr(p, DISC0_FEAT_TPER, 1, 12);

    /* flags byte: bit0=Sync, bit5=Streaming (OPAL SSC v2.30 Table 3) */
    *(*p)++ = (uint8_t)((1 << 0) | (1 << 5));
    /* reserved bytes */
    memset(*p, 0, 11);
    *p += 11;
}

/*
 * write_locking_feature — emit Locking Feature Descriptor (0x0002).
 *
 * TCG Storage Interface Interactions Specification v1.08  §3.3.4.3.2
 *
 * Bit layout of the flags byte (OPAL SSC v2.30 Table 4, bit 0 = LSB):
 *   bit 0: LockingSupported
 *   bit 1: LockingEnabled
 *   bit 2: Locked  (any range currently locked)
 *   bit 3: MediaEncryption
 *   bit 4: MBREnabled
 *   bit 5: MBRDone
 *   bit 6: MBR Shadowing Not Supported (must be 0)
 *   bit 7: HW Reset for LOR/DOR Supported (VU)
 */
static void write_locking_feature(uint8_t **p, const opal2_state_t *state)
{
    /* body length = 12 bytes */
    write_feat_hdr(p, DISC0_FEAT_LOCKING, 3, 12);

    uint8_t flags = 0;

    /* LockingSupported and MediaEncryption are capabilities: always true. */
    flags |= (1 << 0);
    flags |= (1 << 3);

    /* LockingEnabled: set unless the Locking SP is Manufactured-Inactive */
    bool locking_enabled =
        (state->lifecycle != LIFECYCLE_MANUFACTURED_INACTIVE);
    if (locking_enabled) {
        flags |= (1 << 1); /* LockingEnabled */

        /* Locked: check if the Global Range (index 0) is read- or write-locked */
        const opal2_locking_range_t *gr = &state->ranges[0];
        if (gr->read_locked || gr->write_locked)
            flags |= (1 << 2); /* Locked */
    }

    if (state->mbr_enable)
        flags |= (1 << 4); /* MBREnabled */
    if (state->mbr_done)
        flags |= (1 << 5); /* MBRDone */

    *(*p)++ = flags;
    memset(*p, 0, 11);
    *p += 11;
}

/*
 * write_geometry_feature — emit Geometry Feature Descriptor (0x0003).
 *
 * TCG Storage Interface Interactions Specification v1.08  §3.3.4.3.3
 */
static void write_geometry_feature(uint8_t **p, const opal2_state_t *state)
{
    /* body length = 28 bytes (OPAL SSC v2.30 Table 5, Length = 0x1C):
     *   ALIGN byte + 7 reserved + LBS(4) + AG(8) + LALBA(8) */
    write_feat_hdr(p, DISC0_FEAT_GEOMETRY, 1, 28);

    *(*p)++ = 0x00; /* ALIGN = 0 (no special alignment required) */
    memset(*p, 0, 7);
    *p += 7;

    put_be32(p, state->logical_block_size);
    put_be64(p, 1ULL);   /* AlignmentGranularity = 1 LBA */
    put_be64(p, 0ULL);   /* LowestAlignedLBA = 0 */
}

/*
 * write_opal_ssc2_feature — emit OPAL SSC V2 Feature Descriptor (0x0203).
 *
 * OPAL SSC v2.30 §3.1.1.5, Table 6:
 *   descriptor version = 0x2, SSC minor version = 0x3
 *   body = 16 bytes:
 *     u16 BaseComID
 *     u16 NumberOfComIDs
 *     u8  RangeCrossingBehavior (bit 0) + reserved
 *     u16 NumberOfLockingSPAdminAuthorities  (>= 4)
 *     u16 NumberOfLockingSPUserAuthorities   (>= 8)
 *     u8  InitialCPINSIDPINIndicator
 *     u8  BehaviorOfCPINSIDPINUponTPerRevert
 *     u8  reserved[5]
 */
static void write_opal_ssc2_feature(uint8_t **p)
{
    /* body length = 16 bytes */
    write_feat_hdr_vh(p, DISC0_FEAT_OPAL_SSC2, 2, 3, 16);

    put_be16(p, OPAL2_COMID);    /* Base ComID = 0x7FE9 */
    put_be16(p, 1);              /* Number of ComIDs = 1 */
    *(*p)++ = 0x00;              /* RangeCrossingBehavior = 0 */
    put_be16(p, 4);              /* Number of Locking SP Admin Authorities */
    put_be16(p, 8);              /* Number of Locking SP User Authorities */
    *(*p)++ = 0x00;              /* Initial C_PIN_SID PIN Indicator (== MSID) */
    *(*p)++ = 0x00;              /* C_PIN_SID upon Revert becomes MSID */
    memset(*p, 0, 5);            /* reserved */
    *p += 5;
}

/*
 * write_datastore_feature — emit DataStore Feature Descriptor (0x0202).
 *
 * TCG Storage Security Subsystem Class: OPAL v2.01  §3.1.2.4
 *
 * body = 12 bytes:
 *   u16 reserved
 *   u16 MaxNumberOfDataStoreTables = 1
 *   u32 MaxTotalSizeOfDataStoreTables = mbr_size_bytes / 512
 *   u32 DataStoreTableSizeAlignment = 1
 */
static void write_datastore_feature(uint8_t **p, const opal2_state_t *state)
{
    /* body length = 12 bytes */
    write_feat_hdr(p, DISC0_FEAT_DATASTORE, 1, 12);

    put_be16(p, 0);  /* reserved */
    put_be16(p, 1);  /* MaxNumberOfDataStoreTables */
    put_be32(p, state->mbr_size_bytes / state->logical_block_size);
    put_be32(p, 1);  /* DataStoreTableSizeAlignment */
}

/* ------------------------------------------------------------------ */
/* Public API                                                           */
/* ------------------------------------------------------------------ */

/*
 * opal2_build_discovery0 — build a complete Level 0 Discovery response.
 *
 * Layout:
 *   [disc0_header_t 48 bytes]
 *   [TPer descriptor      ~16 bytes]
 *   [Locking descriptor   ~16 bytes]
 *   [Geometry descriptor  ~28 bytes]
 *   [OPAL SSC 2 descriptor ~24 bytes]
 *   [DataStore descriptor  ~16 bytes]
 *
 * The header's length_of_parameter_data field is patched after all
 * descriptors are written.
 *
 * TCG Storage Interface Interactions Specification v1.08  §3.3.4
 */
size_t opal2_build_discovery0(const opal2_state_t *state,
                               uint8_t             *out_buf,
                               size_t               out_cap)
{
    /* Minimum sane buffer: header + five descriptors (rough lower bound) */
    if (!state || !out_buf || out_cap < 48)
        return 0;

    memset(out_buf, 0, out_cap < 512 ? out_cap : 512);

    uint8_t *p   = out_buf;
    uint8_t *end = out_buf + out_cap;

    /* ---- Header: 48 bytes ----------------------------------------- */
    uint8_t *hdr_start = p;
    p += 4;  /* length_of_parameter_data — filled in later (BE u32) */
    put_be32(&p, 0x00000001);  /* revision = 1 */
    memset(p, 0, 40);          /* reserved[10] */
    p += 40;

    /* ---- Feature Descriptors -------------------------------------- */

    /* Rough size check before emitting each descriptor.
     * Each descriptor is at most 32 bytes; abort if less than that remains. */
#define SPACE_CHECK(need) do { if ((size_t)(end - p) < (need)) return 0; } while (0)

    SPACE_CHECK(16);
    write_tper_feature(&p);

    SPACE_CHECK(16);
    write_locking_feature(&p, state);

    SPACE_CHECK(32);
    write_geometry_feature(&p, state);

    SPACE_CHECK(28);
    write_opal_ssc2_feature(&p);

    SPACE_CHECK(20);
    write_datastore_feature(&p, state);

#undef SPACE_CHECK

    /* ---- Patch header length_of_parameter_data -------------------- */
    size_t total = (size_t)(p - hdr_start);
    uint32_t param_len = (uint32_t)(total - 4); /* excludes the field itself */
    uint32_t be_len = htonl(param_len);
    memcpy(hdr_start, &be_len, 4);

    return total;
}
