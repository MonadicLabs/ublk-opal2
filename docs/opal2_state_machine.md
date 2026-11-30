# OPAL2 State Machine

This document describes the full lifecycle and locking state machines
implemented in `ublk-opal2`, with transitions mapped to their TCG specification
references and their corresponding `sedutil-cli` commands.

---

## Lifecycle states

The OPAL2 engine tracks three lifecycle states defined in `opal2_lifecycle_t`
(`src/opal2/opal2_types.h`):

| Internal | Wire value | Name | Meaning |
|---|---|---|---|
| 0 | 8 | `Manufactured-Inactive` | Factory fresh; Locking SP inactive |
| 1 | 9 | `Manufactured` | Locking SP in its normal active state |
| 2 | 9 | `Locking-SP-Active` | Both SPs active; full locking and MBR features available |

Internal values are used in `.opal2state`; the wire value is what
`Get LifeCycleState` reports (OPAL SSC v2.30 Table 49). sedutil checks for
`8` before activating the Locking SP.

### Full lifecycle diagram

```
  ┌────────────────────────────────────────────┐
  │         Manufactured-Inactive              │
  │  (factory default, no password set)        │
  │                                            │
  │  SID = MSID (discoverable)                 │
  │  Locking SP: disabled                      │
  │  MBREnable: false, MBRDone: false          │
  └────────────────┬───────────────────────────┘
                   │
                   │  Admin SP: Activate (SID auth)
                   │  (sedutil-cli --initialsetup or --activateLockingSP)
                   │  TCG OPAL SSC 2.01 §3.3.3.1
                   ▼
  ┌────────────────────────────────────────────┐
  │              Manufactured                  │
  │  (Admin SP active, Locking SP activating)  │
  │                                            │
  │  SID: set by user, != MSID                 │
  │  MEK: generated on Activate                │
  │  Locking SP: available but not active      │
  └────────────────┬───────────────────────────┘
                   │
                   │  Locking SP: Activate (SID auth)
                   │  (sedutil-cli --activateLockingSP)
                   │  TCG OPAL SSC 2.01 §3.3.3.2
                   │  (--initialsetup does both atomically)
                   ▼
  ┌────────────────────────────────────────────┐
  │           Locking-SP-Active                │◄──┐
  │  (full OPAL2 operation)                    │   │
  │                                            │   │  PIN change
  │  All lock/unlock/MBR operations available  │   │  (stays in same state)
  │  Ranges: locked or unlocked per config     │   │
  │  MBR: enable/disable/done per config       │───┘
  └─────────┬──────────────────┬───────────────┘
            │                  │
            │ Admin SP Revert  │ Admin SP RevertSP
            │ (SID auth)       │ (SID auth, nukes Locking SP)
            │ TCG Core §5.3.4  │ TCG Core §5.3.5
            │                  │
            │  ┌───────────────┘
            │  │
            │  │ PSID Revert (PSID only, no password required)
            │  │ TCG OPAL SSC 2.01 §3.5
            │  │
            ▼  ▼
  ┌────────────────────────────────────────────┐
  │         Manufactured-Inactive              │
  │  (factory reset complete)                  │
  │                                            │
  │  All PINs reset to MSID                    │
  │  MEK regenerated (data cryptographically   │
  │  erased if ENABLE_ENCRYPT=ON)              │
  │  MBREnable: false, MBRDone: false          │
  │  .mbr file zeroed                          │
  └────────────────────────────────────────────┘
```

---

## Locking state transitions

Within `Locking-SP-Active`, each locking range independently tracks a lock
state.  The Global Range (index 0) covers the entire disk; named ranges (1–8)
cover sub-regions.

### Lock state per range

```
                    ┌──────────────────────────────────────────┐
                    │         Range Unlocked                   │
                    │  read_lock_enabled  = false              │
                    │  write_lock_enabled = false              │
                    │  read_locked        = false              │
                    │  write_locked       = false              │
                    └──────┬────────────────────────┬──────────┘
                           │                        │
          Set ReadLockEnabled=true            Set WriteLockEnabled=true
          or WriteLockEnabled=true            (partial lock)
          (enable locking but stay unlocked)  TCG OPAL SSC §4.3.4
                           │                        │
                           ▼                        ▼
                    ┌──────────────────────────────────────────┐
                    │       Locking Enabled (Unlocked)         │
                    │  read_lock_enabled  = true               │
                    │  write_lock_enabled = true               │
                    │  read_locked        = false              │
                    │  write_locked       = false              │
                    └──────┬────────────────────────┬──────────┘
                           │                        │
             Set ReadLocked=true              Set ReadLocked=false
             WriteLocked=true                WriteLocked=false
             (lock — also resets MBRDone)    (unlock — requires auth)
             sedutil --setlockingrange lk    sedutil --setlockingrange RW
             TCG OPAL SSC §4.3.4            TCG OPAL SSC §4.3.4
                           │                        │
                           ▼                        │
                    ┌──────────────────────────────────────────┐
                    │              Locked                      │
                    │  read_locked  = true                     │
                    │  write_locked = true                     │◄─┘
                    │  MBRDone auto-reset to false             │
                    │  (TCG OPAL SSC §4.3.6.2)                │
                    └──────────────────────────────────────────┘
```

### Lock/unlock command reference

| Action | sedutil-cli command | IF-SEND target |
|---|---|---|
| Enable locking | `--enablelockingrange 0 <pw>` | Locking SP: Set [ReadLockEnabled=1, WriteLockEnabled=1] |
| Disable locking | `--disableLockingrange 0 <pw>` | Locking SP: Set [ReadLockEnabled=0, WriteLockEnabled=0] |
| Lock | `--setlockingrange 0 lk [pw]` | Locking SP: Set [ReadLocked=1, WriteLocked=1] |
| Unlock (R+W) | `--setlockingrange 0 RW <pw>` | Locking SP: Set [ReadLocked=0, WriteLocked=0] |
| Unlock (Read) | `--setlockingrange 0 RO <pw>` | Locking SP: Set [ReadLocked=0, WriteLocked=1] |

---

## MBR shadow state transitions

The MBR state machine operates independently within `Locking-SP-Active` and
is gated by two independent flags: `mbr_enable` and `mbr_done`.

```
  ┌───────────────────────────────────────────────────────────┐
  │                     MBR Disabled                          │
  │   mbr_enable = false                                      │
  │   All LBA reads → real store                              │
  └───────────────────────┬───────────────────────────────────┘
                          │
              setMBREnable on (Locking SP, Admin1 auth)
              sedutil --setMBREnable on <pw>
              IF-SEND: Set [MBREnable = 1] on MBRControl table
              TCG OPAL SSC §4.4.2.1
                          │
                          ▼
  ┌───────────────────────────────────────────────────────────┐
  │                  MBR Enabled, Done=false                  │
  │   mbr_enable = true, mbr_done = false                     │
  │   LBA < mbr_size_lba → shadow store                       │
  │   LBA >= mbr_size_lba → real store                        │◄─────────────┐
  └────────┬──────────────────────────────────────────────────┘              │
           │                                                                  │
           │  setmbrdone on (Locking SP, Admin1/BM0 auth)                    │
           │  sedutil --setmbrdone on <pw>                                   │
           │  IF-SEND: Set [MBRDone = 1] on MBRControl table                │
           │  TCG OPAL SSC §4.4.2.2                                         │
           ▼                                                                  │
  ┌───────────────────────────────────────────────────────────┐              │
  │                  MBR Enabled, Done=true                   │              │
  │   mbr_enable = true, mbr_done = true                      │              │
  │   All LBA reads → real store                              │              │
  │   (shadow is loaded but not shown)                        │              │
  └────────┬──────────────────────────────────────────────────┘              │
           │                                                                  │
           │  Any lock event (Set ReadLocked=true or WriteLocked=true)       │
           │  locking_sp.c: state.mbr_done = false                          │
           │                opal2_state_save() (atomic CBOR commit)         │
           │  TCG OPAL SSC §4.3.6.2 (MBRDone auto-reset on lock)           │
           └──────────────────────────────────────────────────────────────────┘

  setMBREnable off:
  Any state above → MBR Disabled (mbr_enable = false, mbr_done unchanged)
```

---

## PIN change workflow

All PIN changes are performed inside an authenticated session on the
appropriate SP.  The SID PIN is changed in the Admin SP; Admin1, BandMaster0,
and EraseMaster are changed in the Locking SP.

```
  Open session (StartSession) to target SP
         │
         │  Authenticate with current PIN
         │  Locking SP: Authenticate [UID_ADMIN1, challenge=current_pin]
         │  Admin SP:   Authenticate [UID_SID,    challenge=current_pin]
         │  TCG Core §5.3.5
         ▼
  Session authenticated
         │
         │  Set new PIN
         │  Set [UID_C_PIN_xxx, Values = [3 = new_pin_bytes]]
         │  TCG Core §5.3.6
         ▼
  opal2_state_save()     ← atomically persist the new credential
         │
         │  CloseSession (EndSession token)
         ▼
  Session closed
```

Credentials are zero-padded to 32 bytes.  Revert and RevertSP abort all open
sessions (the session table is cleared).

Credential storage:

The host (sedutil) hashes the passphrase with PBKDF2-HMAC-SHA1 and sends the
resulting 32-byte credential.  The TPer stores that credential verbatim and
compares directly; it must not hash it a second time.

```
Host:   PBKDF2(passphrase, serial, 75000, 32) → HostChallenge
Store:  credential bytes → state.sid_hash (or admin1_hash, bm0_hash, ...)
Verify: constant-time compare(HostChallenge, stored credential)
```

The raw MSID is returned by Get C_PIN_MSID and presented verbatim during take
ownership.  PSID is the exception: the operator enters it in the clear, so the
engine compares `SHA-256(PSID)` with `psid_hash`.

---

## Session lifecycle

Each TCG session follows the same open → use → close lifecycle.

```
  Host                                  TPer (ublk-opal2)
  ────                                  ─────────────────

  IF-SEND [secp=0x01, spsp=ComID]
    CALL SmUID.StartSession             (SM handler in session.c)
      [HostSessionID, SPID, Write, ...]
  ←── IF-RECV response
        SyncSession [HostSessionID, TperSessionID]   (TSN assigned)

  (session now open; TSN+HSN identify it)

  IF-SEND [secp=0x01, spsp=ComID]
    ComPacket [TSN, HSN, ...]
      CALL <object_uid>.<method_uid>    (routed by engine.c to admin_sp.c
        [params...]                      or locking_sp.c)
  ←── IF-RECV response
        ComPacket [TSN, HSN, ...]
          result...
          EOD [STATUS_SUCCESS]

  (repeat for as many method calls as needed)

  IF-SEND [secp=0x01, spsp=ComID]
    ComPacket [TSN, HSN, ...]
      EndSession (0xFA)
  ←── IF-RECV response
        ComPacket [TSN, HSN, ...]
          EndSession echo

  (session closed; TSN slot freed)
```

### Session limits

| Parameter | Value |
|---|---|
| Maximum concurrent sessions | 4 (`OPAL2_MAX_SESSIONS` in `session.h`) |
| Session table storage | `g_sessions[4]` (global) |
| TSN assignment | Monotonically incrementing counter |

### Control session (pre-StartSession)

Before any `StartSession`, the host may call `Properties` on the Session
Manager (`SmUID`) using TSN=0 / HSN=any.  This is used to negotiate ComPacket
sizes.  The response is assembled by the Properties handler in `admin_sp.c`.

---

## Error conditions and method status codes

The engine returns method-level status in every `EndOfData` token.
`OPAL2_ERROR_*` internal codes map to `METHOD_STATUS_*` on-wire codes
(defined in `opal2_types.h`).

| Condition | METHOD_STATUS | Typical cause |
|---|---|---|
| Wrong PIN | `NOT_AUTHORIZED (0x01)` | Authenticate with bad challenge |
| Drive locked | `SP_BUSY (0x03)` | Read/write while locked (no effect on OPAL ops) |
| Locking SP inactive | `SP_DISABLED (0x05)` | Method called before Activate |
| Too many sessions | `NO_SESSIONS (0x07)` | All 4 slots occupied |
| Unknown method UID | `INVALID_PARAMETER (0x0D)` | Unrecognised method UID in CALL |
| Wrong lifecycle | `SP_FROZEN (0x06)` | Revert when already Inactive |

---

## References

- TCG Storage Architecture Core Specification v2.01 — session model, token
  encoding, ComPacket framing (§3.2, §3.3, §5.1–5.3)
- TCG Storage Security Subsystem Class: OPAL v2.30 — lifecycle (§5.2),
  locking (§4.3), MBR shadow (§4.3.5), PSID
- TCG Storage Interface Interactions Specification v1.08 — IF-SEND / IF-RECV
  NVMe binding (§3.3.6, §3.3.7)
- `src/opal2/opal2_types.h` — enum definitions, UIDs, status codes
- `src/opal2/engine.c` — top-level dispatch
- `src/opal2/session.c` — ComPacket framing, SmUID handlers
- `src/opal2/admin_sp.c` — Admin SP method implementations
- `src/opal2/locking_sp.c` — Locking SP method implementations, MBRDone
  auto-reset
- `src/shadow_mbr.c` — LBA remap logic
