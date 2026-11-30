# sedutil-cli compatibility

This page describes how `ublk-opal2` maps the `sedutil-cli` commands used by
the PBA and installer workflows onto the TCG OPAL 2.0 engine, and what is
verified by the test suite.

---

## Transport

`sedutil-cli` uses `ioctl(fd, NVME_IOCTL_ADMIN_CMD, ...)` on Linux for NVMe
devices. Point it at the emulated controller node, not the ublk block device:

```bash
sedutil-cli --query /dev/nvme0
```

The daemon creates `/dev/nvme0` (CUSE) and `/dev/nvme0n1` (symlink to
`/dev/ublkbN`). See [nvme_frontend.md](nvme_frontend.md) for the transport
details and caveats.

Level 0 Discovery is returned for Security Receive with protocol `0x01`,
SP-specific `0x0001` (sedutil's encoding) as well as protocol `0x02`.

---

## Supported commands

| sedutil-cli command | TCG method(s) | Notes |
|---|---|---|
| `--scan`, `--query` | Level 0 Discovery | Reports OPAL 2.0, Locking, Geometry, DataStore descriptors |
| `--initialsetup <pw>` | Admin SP: StartSession(SID/MSID), Get C_PIN_MSID, Set C_PIN_SID; Locking SP: Get LifeCycleState, Activate, Set range, Set MBRControl | Full take-ownership sequence |
| `--setsidpassword <old> <new>` | Admin SP: Set C_PIN_SID | |
| `--setadmin1pwd <old> <new>` | Locking SP: Set C_PIN_Admin1 | |
| `--enablelockingrange <n> <pw>` | Locking SP: Set ReadLockEnabled/WriteLockEnabled | Range 0 (Global) |
| `--disableLockingrange <n> <pw>` | Locking SP: Set ReadLockEnabled/WriteLockEnabled = false | Range 0 |
| `--setlockingrange <n> RW\|RO\|LK [pw]` | Locking SP: Set ReadLocked/WriteLocked | `LK` resets `MBRDone` |
| `--setMBREnable on\|off <pw>` | Locking SP: Set MBRControl.Enable | `on` also sets Done=1 first |
| `--setMBRDone on\|off <pw>` | Locking SP: Set MBRControl.Done | |
| `--loadpbaimage <pw> <file>` | Locking SP: Set MBR DataStore (byte table) | Writes into the shadow store |
| `--PSIDrevert <PSID>` | Admin SP: StartSession(PSID), Revert | Uses the PSID printed at first boot |
| `--revertNoErase <pw>` | Locking SP: RevertSP | Returns Locking SP to Manufactured-Inactive |
| `--listLockingRanges <pw>` | LockingInfo: Get MaxRanges; Locking Range: Get | Named ranges are advertised but currently report the Global Range |
| `--printDefaultPassword` | Get C_PIN_MSID | Returns the raw MSID |

`--scan` only matches `/dev/sd*` and `/dev/nvme[0-9]*` controller nodes. The
CUSE node is named `nvme0` by default so it is discovered; `/dev/ublkbN` is not
scanned.

---

## Credential model

sedutil hashes the passphrase with PBKDF2-HMAC-SHA1 (75,000 iterations,
32-byte output, device serial as salt) and sends the **result** as the
`HostChallenge`. The TPer must store and compare that credential verbatim; it
must not hash it again.

Consequences implemented by the engine:

- `C_PIN_MSID` returns the raw 32-byte MSID. `sedutil` presents it verbatim
  (with hashing disabled) when taking ownership.
- `Set C_PIN_SID/Admin1/BandMaster0/EraseMaster` stores the received
  credential bytes.
- `StartSession` with `HostChallenge` + `HostSigningAuthority` authenticates
  the authority directly and marks the session authenticated.
- PSID is the exception: the operator types the printed PSID in the clear, so
  the engine compares `SHA-256(PSID)` against the stored hash.

Credentials are zero-padded to 32 bytes; direct comparison is constant-time.

---

## Authentication and sessions

sedutil authenticates inside `StartSession`:

```
StartSession(
  HostSessionID,
  SPID,                 # Admin SP or Locking SP UID
  Write = 1,
  0x00 = HostChallenge, # PBKDF2 hash, or raw MSID/PSID
  0x03 = HostSigningAuthority
)
```

The engine maps the authority UID to the expected credential:

| SP | Authority UID | Credential |
|---|---|---|
| Admin SP | `SID` (`00 00 00 09 00 00 00 06`) | `sid_hash` |
| Admin SP | `C_PIN_MSID` (`00 00 00 0B 00 00 84 02`) | `msid_hash` |
| Admin SP | `PSID` (`00 00 00 09 00 01 FF 01`) | `SHA-256(PSID)` |
| Locking SP | `Admin1` (`00 00 00 09 00 01 00 01`) | `admin1_hash` |
| Locking SP | `BandMaster0` (`00 00 00 09 00 00 80 01`) | `bm0_hash` |
| Locking SP | `EraseMaster` (`00 00 00 09 00 00 84 01`) | `erase_hash` |

A failed challenge returns method status `NOT_AUTHORIZED` and does not open a
session.

On Locking SP `Activate`, the engine sets `C_PIN_Admin1` (and `BandMaster0`)
to the current SID credential, which is what sedutil expects when it
immediately opens a Locking SP session with the same passphrase.

---

## Object and method UIDs

| Object | UID |
|---|---|
| Admin SP / Locking SP | `00 00 02 05 00 00 00 01` / `...:02` |
| ThisSP | `00 00 00 00 00 00 00 01` |
| Locking Global Range | `00 00 08 02 00 00 00 01` |
| MBRControl | `00 00 08 03 00 00 00 01` |
| MBR (byte table) | `00 00 08 04 00 00 00 00` |
| LockingInfo | `00 00 08 01 00 00 00 01` |
| C_PIN_SID / MSID / Admin1 | `00 00 00 0B 00 00 00 01` / `...84 02` / `00 01 00 01` |

Methods: Properties `FF01`, StartSession `FF02`, Revert `0202`, Activate
`0203`, Get `0016`, Set `0017`, Authenticate `001C`, RevertSP `0011`,
GenKey `0010`, Erase `0803`.

`Set` parameters are accepted in the form sedutil emits:

```
STARTLIST
  STARTNAME 0x01 (Values) STARTLIST
    STARTNAME <column> <value> ENDNAME
    ...
  ENDLIST ENDNAME
ENDLIST
```

The byte-table MBR write uses `STARTNAME 0x00 (offset)` followed by
`STARTNAME 0x01 <bytes atom>` and supports both medium and long atoms
(`--loadpbaimage` typically sends several-kilobyte chunks).

---

## Level 0 Discovery

The discovery response follows OPAL SSC v2.30:

| Feature | Code | Version | Length | Content |
|---|---|---|---|---|
| TPer | `0x0001` | 1 | 12 | Sync + Streaming supported |
| Locking | `0x0002` | 3 | 12 | LockingSupported/Enabled, Locked, MediaEncryption, MBREnabled/Done |
| Geometry | `0x0003` | 1 | 28 | ALIGN, LogicalBlockSize, AlignmentGranularity, LowestAlignedLBA |
| Opal SSC V2 | `0x0203` | 2.3 | 16 | Base ComID `0x7FE9`, 1 ComID, 4 admins, 8 users |
| DataStore | `0x0202` | 1 | 12 | One table, size = MBR size |

`--query` parses the Locking descriptor flags, so `Locked`, `LockingEnabled`,
`MBREnabled`, `MBRDone`, and `MediaEncrypt` reflect live state.

Wire lifecycle values follow OPAL SSC v2.30 Table 49: `8` =
Manufactured-Inactive, `9` = Manufactured. `Revert` and `RevertSP` return the
Locking SP to `8` and abort all sessions.

---

## Verified behaviour

`tests/unit/test_opal2_engine.c` drives the engine with the exact token
sequences sedutil emits for:

1. unauthenticated Admin SP session + `Get C_PIN_MSID`;
2. take ownership (MSID → SID, Set C_PIN_SID);
3. Get Locking SP LifeCycleState and Activate;
4. Locking SP session as Admin1;
5. range enable/disable and ReadWrite/lock transitions;
6. MBRControl Done/Enable and MBR DataStore writes (including long atoms);
7. `MBRDone` auto-reset on lock;
8. rejected wrong credentials;
9. PSID Revert.

The NVMe frontend translation (Identify, discovery encoding, Security
Send/Receive round-trip) is covered by the same test binary.

---

## Known gaps

- Named locking ranges 1..8 are advertised but not independently routed; Get
  on those objects currently returns the Global Range values.
- `--listLockingRanges` therefore reports the Global Range repeatedly.
- Enterprise SSC and Opal 1.0 are not implemented.
- Real data encryption is only active with `--encrypt`.
