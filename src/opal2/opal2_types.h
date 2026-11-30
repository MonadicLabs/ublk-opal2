/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * opal2_types.h — Shared types for the ublk-opal2 OPAL2 engine
 *
 * All OPAL2 engine modules include this header for common constants,
 * status codes, and the central opal2_state_t definition.
 */
#pragma once

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

/* ------------------------------------------------------------------ */
/* Status codes                                                         */
/* ------------------------------------------------------------------ */

typedef enum {
    OPAL2_OK                    = 0x00,
    OPAL2_ERROR_GENERAL         = 0x01,
    OPAL2_ERROR_AUTH            = 0x02,  /* authentication failed     */
    OPAL2_ERROR_NOT_AUTHORIZED  = 0x03,
    OPAL2_ERROR_NO_SESSION      = 0x04,
    OPAL2_ERROR_INVALID_SP      = 0x05,
    OPAL2_ERROR_INVALID_METHOD  = 0x06,
    OPAL2_ERROR_INVALID_PARAM   = 0x07,
    OPAL2_ERROR_LOCKED          = 0x08,  /* drive is locked           */
    OPAL2_ERROR_SP_BUSY         = 0x09,
    OPAL2_ERROR_SP_FAILED       = 0x0A,
    OPAL2_ERROR_SP_DISABLED     = 0x0B,
    OPAL2_ERROR_SP_FROZEN       = 0x0C,
    OPAL2_ERROR_NO_SESSIONS_AVL = 0x0D,
    OPAL2_ERROR_UNIQUENESS_CONF = 0x0E,
    OPAL2_ERROR_INSUFFICIENT_SPACE = 0x0F,
    OPAL2_ERROR_INSUFFICIENT_ROWS  = 0x10,
    OPAL2_ERROR_INVALID_FUNCTION   = 0x11,
    OPAL2_ERROR_INVALID_REFERENCE  = 0x12,
    OPAL2_ERROR_UNKNOWN_ERROR      = 0x3F,
    OPAL2_ERROR_TPER_MALFUNCTION   = 0x40,
    OPAL2_ERROR_TRANSACTION_FAIL   = 0x41,
    OPAL2_ERROR_RESPONSE_TOO_LARGE = 0x42,
    OPAL2_ERROR_SESSION_ABORT      = 0x43,
    OPAL2_ERROR_IO                 = 0x80,  /* I/O error (not OPAL)   */
    OPAL2_ERROR_NOMEM              = 0x81,
    OPAL2_ERROR_STATE              = 0x82,  /* bad state file          */
} opal2_status_t;

/* ------------------------------------------------------------------ */
/* UIDs (8 bytes each, from TCG Core / OPAL SSC spec)                  */
/* ------------------------------------------------------------------ */

/* SP UIDs */
#define UID_ADMIN_SP      (const uint8_t[]){0x00,0x00,0x02,0x05,0x00,0x00,0x00,0x01}
#define UID_LOCKING_SP    (const uint8_t[]){0x00,0x00,0x02,0x05,0x00,0x00,0x00,0x02}
/* Session Manager */
#define UID_SM            (const uint8_t[]){0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xFF}
#define UID_THISSP        (const uint8_t[]){0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01}

/* Authority UIDs (passed as HostSigningAuthority to StartSession) */
#define UID_SID           (const uint8_t[]){0x00,0x00,0x00,0x09,0x00,0x00,0x00,0x06}
#define UID_PSID          (const uint8_t[]){0x00,0x00,0x00,0x09,0x00,0x01,0xFF,0x01}
#define UID_ADMIN1        (const uint8_t[]){0x00,0x00,0x00,0x09,0x00,0x01,0x00,0x01}
#define UID_BM0           (const uint8_t[]){0x00,0x00,0x00,0x09,0x00,0x00,0x80,0x01}
#define UID_ERASEM        (const uint8_t[]){0x00,0x00,0x00,0x09,0x00,0x00,0x84,0x01}

/* Object / table UIDs */
#define UID_C_PIN_SID     (const uint8_t[]){0x00,0x00,0x00,0x0B,0x00,0x00,0x00,0x01}
#define UID_C_PIN_MSID    (const uint8_t[]){0x00,0x00,0x00,0x0B,0x00,0x00,0x84,0x02}
#define UID_C_PIN_ADMIN1  (const uint8_t[]){0x00,0x00,0x00,0x0B,0x00,0x01,0x00,0x01}
#define UID_C_PIN_BM0     (const uint8_t[]){0x00,0x00,0x00,0x0B,0x00,0x00,0x80,0x01}
#define UID_C_PIN_ERASEM  (const uint8_t[]){0x00,0x00,0x00,0x0B,0x00,0x00,0x84,0x01}
#define UID_LOCKING_GLOBAL (const uint8_t[]){0x00,0x00,0x08,0x02,0x00,0x00,0x00,0x01}
#define UID_LOCKING_INFO  (const uint8_t[]){0x00,0x00,0x08,0x01,0x00,0x00,0x00,0x01}
#define UID_MBRCONTROL    (const uint8_t[]){0x00,0x00,0x08,0x03,0x00,0x00,0x00,0x01}
#define UID_MBR           (const uint8_t[]){0x00,0x00,0x08,0x04,0x00,0x00,0x00,0x00}

/* Backwards-compatible aliases used by locking_sp.c */
#define UID_ADMIN1_C_PIN  UID_C_PIN_ADMIN1
#define UID_BM0_C_PIN     UID_C_PIN_BM0
#define UID_ERASEM_C_PIN  UID_C_PIN_ERASEM

/* Method UIDs */
#define UID_M_PROPERTIES     (const uint8_t[]){0x00,0x00,0x00,0x00,0x00,0x00,0xFF,0x01}
#define UID_M_STARTSESSION   (const uint8_t[]){0x00,0x00,0x00,0x00,0x00,0x00,0xFF,0x02}
#define UID_M_REVERT         (const uint8_t[]){0x00,0x00,0x00,0x06,0x00,0x00,0x00,0x02}
#define UID_M_ACTIVATE       (const uint8_t[]){0x00,0x00,0x00,0x06,0x00,0x00,0x00,0x03}
#define UID_M_GET            (const uint8_t[]){0x00,0x00,0x00,0x06,0x00,0x00,0x00,0x16}
#define UID_M_SET            (const uint8_t[]){0x00,0x00,0x00,0x06,0x00,0x00,0x00,0x17}
#define UID_M_AUTHENTICATE   (const uint8_t[]){0x00,0x00,0x00,0x06,0x00,0x00,0x00,0x1C}
#define UID_M_REVERTSP       (const uint8_t[]){0x00,0x00,0x00,0x06,0x00,0x00,0x00,0x11}
#define UID_M_ERASE          (const uint8_t[]){0x00,0x00,0x00,0x06,0x00,0x00,0x00,0x08}
#define UID_M_GENKEY         (const uint8_t[]){0x00,0x00,0x00,0x06,0x00,0x00,0x00,0x10}

/* ------------------------------------------------------------------ */
/* Lifecycle states                                                     */
/* ------------------------------------------------------------------ */

typedef enum {
    LIFECYCLE_MANUFACTURED_INACTIVE = 0,
    LIFECYCLE_MANUFACTURED          = 1,
    LIFECYCLE_LOCKING_SP_ACTIVE     = 2,
} opal2_lifecycle_t;

/* ------------------------------------------------------------------ */
/* Locking range descriptor                                             */
/* ------------------------------------------------------------------ */

#define OPAL2_MAX_RANGES 9   /* Global + 8 named ranges */

typedef struct {
    bool     active;
    uint64_t range_start;    /* in LBAs */
    uint64_t range_length;   /* in LBAs, 0 = whole disk */
    bool     read_lock_enabled;
    bool     write_lock_enabled;
    bool     read_locked;
    bool     write_locked;
    uint8_t  mek[32];        /* per-range Media Encryption Key */
    bool     mek_valid;
} opal2_locking_range_t;

/* ------------------------------------------------------------------ */
/* Central OPAL2 state (persisted via CBOR)                            */
/* ------------------------------------------------------------------ */

#define OPAL2_PIN_HASH_LEN  32  /* SHA-256 */
#define OPAL2_PIN_MAX_LEN   32
#define OPAL2_MEK_LEN       32  /* AES-256 key */

typedef struct {
    /* -- Lifecycle -------------------------------------------------- */
    opal2_lifecycle_t lifecycle;

    /* -- PINs (stored as SHA-256 hashes) ---------------------------- */
    uint8_t sid_hash[OPAL2_PIN_HASH_LEN];      /* SID (Admin SP)     */
    uint8_t msid_hash[OPAL2_PIN_HASH_LEN];     /* MSID (factory)     */
    uint8_t psid_hash[OPAL2_PIN_HASH_LEN];     /* PSID (revert only) */
    uint8_t admin1_hash[OPAL2_PIN_HASH_LEN];   /* Admin1 (Locking SP)*/
    uint8_t bm0_hash[OPAL2_PIN_HASH_LEN];      /* BandMaster0        */
    uint8_t erase_hash[OPAL2_PIN_HASH_LEN];    /* EraseMaster        */

    /* Raw MSID (sent in Discovery, before any password set) */
    uint8_t msid_raw[OPAL2_PIN_MAX_LEN];
    uint8_t msid_raw_len;

    /* -- Locking ranges --------------------------------------------- */
    opal2_locking_range_t ranges[OPAL2_MAX_RANGES];

    /* -- Shadow MBR ------------------------------------------------- */
    bool     mbr_enable;
    bool     mbr_done;
    uint32_t mbr_size_bytes;   /* default 128 MiB */

    /* -- Device geometry (set at init, not OPAL-mutable) ------------ */
    uint64_t disk_size_bytes;
    uint32_t logical_block_size;   /* typically 512 */

} opal2_state_t;

/* ------------------------------------------------------------------ */
/* ComPacket / Packet framing constants (TCG Core §3.3.3)              */
/* ------------------------------------------------------------------ */

#define OPAL2_COMID           0x7FE9   /* OPAL2 well-known ComID */
#define OPAL2_PROTOCOL_ID     0x01     /* TCG */
#define OPAL2_PROTOCOL_DISC   0x02     /* Level 0 Discovery      */

/* TCG token types */
#define TCG_TOK_TINY_ATOM_START   0x00
#define TCG_TOK_SHORT_ATOM_START  0x80
#define TCG_TOK_MEDIUM_ATOM_START 0xC0
#define TCG_TOK_LONG_ATOM_START   0xE0
#define TCG_TOK_START_LIST        0xF0
#define TCG_TOK_END_LIST          0xF1
#define TCG_TOK_START_NAME        0xF2
#define TCG_TOK_END_NAME          0xF3
#define TCG_TOK_CALL              0xF8
#define TCG_TOK_END_OF_DATA       0xF9
#define TCG_TOK_END_SESSION       0xFA
#define TCG_TOK_START_TRANSACTION 0xFB
#define TCG_TOK_END_TRANSACTION   0xFC
#define TCG_TOK_EMPTY_ATOM        0xFF

/* Method status codes (returned in EndOfData) */
#define METHOD_STATUS_SUCCESS      0x00
#define METHOD_STATUS_NOT_AUTHORIZED 0x01
#define METHOD_STATUS_OBSOLETE     0x02
#define METHOD_STATUS_SP_BUSY      0x03
#define METHOD_STATUS_SP_FAILED    0x04
#define METHOD_STATUS_SP_DISABLED  0x05
#define METHOD_STATUS_SP_FROZEN    0x06
#define METHOD_STATUS_NO_SESSIONS  0x07
#define METHOD_STATUS_UNIQUENESS_CONFLICT 0x08
#define METHOD_STATUS_INSUFFICIENT_SPACE  0x09
#define METHOD_STATUS_INSUFFICIENT_ROWS   0x0A
#define METHOD_STATUS_INVALID_FUNCTION    0x0C
#define METHOD_STATUS_INVALID_PARAMETER   0x0D
#define METHOD_STATUS_INVALID_REFERENCE   0x0E
#define METHOD_STATUS_UNKNOWN_ERROR       0x0F
#define METHOD_STATUS_TPER_MALFUNCTION    0x10
#define METHOD_STATUS_TRANSACTION_FAIL    0x11
#define METHOD_STATUS_RESPONSE_OVERFLOW   0x12
#define METHOD_STATUS_AUTHORITY_LOCKED_OUT 0x13

/* ------------------------------------------------------------------ */
/* ComPacket structures (packed, on-wire)                              */
/* ------------------------------------------------------------------ */

#pragma pack(push, 1)

typedef struct {
    uint8_t  reserved[4];
    uint16_t extended_comid;
    uint16_t comid;
    uint32_t outstanding_data;
    uint32_t min_transfer;
    uint32_t length;           /* bytes of Packet data following */
    /* Packet data follows */
} opal2_compacket_t;

typedef struct {
    uint32_t tsn;              /* Tper Session Number */
    uint32_t hsn;              /* Host Session Number */
    uint32_t seq_number;
    uint16_t reserved;
    uint16_t ack_type;
    uint32_t acknowledgment;
    uint32_t length;           /* bytes of SubPacket data following */
    /* SubPacket data follows */
} opal2_packet_t;

typedef struct {
    uint8_t  reserved[6];
    uint16_t kind;             /* 0x0000 = Data */
    uint32_t length;           /* bytes of payload following */
    /* payload follows */
} opal2_subpacket_t;

#pragma pack(pop)

#define COMPACKET_HDR_SIZE   sizeof(opal2_compacket_t)
#define PACKET_HDR_SIZE      sizeof(opal2_packet_t)
#define SUBPACKET_HDR_SIZE   sizeof(opal2_subpacket_t)
#define TOTAL_HDR_SIZE       (COMPACKET_HDR_SIZE + PACKET_HDR_SIZE + SUBPACKET_HDR_SIZE)

/* Maximum payload sizes */
#define OPAL2_MAX_COMPACKET  65536
#define OPAL2_MAX_PAYLOAD    (OPAL2_MAX_COMPACKET - TOTAL_HDR_SIZE)
