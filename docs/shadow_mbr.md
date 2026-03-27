# Shadow MBR

The Shadow MBR is one of the most operationally important features in the
OPAL2 pre-boot authentication (PBA) workflow.  This document explains the
concept, the LBA remap logic, the state flags and their transitions, the
sedutil-cli workflow, edge cases, and the on-disk storage layout.

---

## What is the Shadow MBR and why does it exist?

A self-encrypting drive (SED) that supports OPAL2 has a problem at power-on:
the data encryption key (MEK) is never stored unprotected on the media, so
the data is unreadable until the user proves their identity.  On a traditional
BIOS/UEFI boot sequence the host CPU reads the disk's MBR (sector 0) to find
the bootloader.  If the drive is locked the MBR contains ciphertext, and the
system cannot boot.

The Shadow MBR solves this by transparently substituting a separate storage
region (up to 128 MiB per TCG OPAL SSC 2.01 §3.1.2) for the start of the
disk's LBA space.  When the substitution is active the host reads the Pre-Boot
Authentication (PBA) image instead of the real partition table.  The PBA is a
small operating system — typically a minimal Linux image — that presents the
user with a passphrase prompt.  After successful authentication it calls
`Set [MBRDone = true]` via IF-SEND, which makes the real disk visible again,
and hands control back to the firmware to continue the normal boot sequence.

```
Power-on (shadow active)          After PBA authentication
─────────────────────────         ─────────────────────────
LBA 0 → PBA image                 LBA 0 → real MBR/ESP
LBA 1 → PBA image                 LBA 1 → real partition table
...                                ...
LBA n-1 → PBA image (last PBA)    LBA n-1 → real data
LBA n → real data                 LBA n → real data
```

The drive never decrypts actual user data during this substitution; the
shadow region itself is stored in the clear (it is not user data).

---

## LBA remap decision tree

The remap is evaluated by `shadow_mbr_read()` in `src/shadow_mbr.c` for
**every read I/O**, before any crypto and before dispatching to the backing
store.  Writes bypass this logic entirely (see "Writes" below).

```
READ at LBA k, byte length n
│
├─ state.mbr_enable == false
│       └─► serve from real_store[k..k+n)
│
├─ state.mbr_done == true
│       └─► serve from real_store[k..k+n)
│
└─ state.mbr_enable == true  AND  state.mbr_done == false
        │
        ├─ k >= mbr_size_lba
        │       └─► serve from real_store[k..k+n)
        │
        ├─ k + n_lba <= mbr_size_lba   (entirely within shadow)
        │       └─► serve from shadow_store[k..k+n)
        │
        └─ straddle: k < mbr_size_lba < k + n_lba
                ├─► shadow_store[k .. mbr_size_lba)       → buf[0..(mbr_size_lba-k)*LBS)
                └─► real_store[mbr_size_lba .. k+n_lba)   → buf[(mbr_size_lba-k)*LBS .. n)
```

Where:
- `mbr_size_lba = state.mbr_size_bytes / state.logical_block_size`
- `n_lba = n / state.logical_block_size`
- `LBS = state.logical_block_size` (typically 512 bytes)

The split is performed in a single call to `shadow_mbr_read()`; callers
receive a contiguous buffer and do not need to be aware of the boundary.

---

## State flags

Both flags live in `opal2_state_t` (defined in `src/opal2/opal2_types.h`) and
are persisted atomically to the `.opal2state` CBOR file after every mutation.

### `mbr_enable` (bool, default: false)

Controls whether the shadow MBR feature is active at all.

| Value | Meaning |
|-------|---------|
| false | Shadow region is invisible; all reads go to the real backing store |
| true  | Shadow region is active; LBA remap is evaluated on every read |

Set by the host via:
```
sedutil-cli --setMBREnable on  <password> /dev/ublkb0
sedutil-cli --setMBREnable off <password> /dev/ublkb0
```

Which translates to an IF-SEND `Set [MBREnable = 1]` on the MBRControl table
in the Locking SP (TCG OPAL SSC 2.01 §4.4.2.1).

### `mbr_done` (bool, default: false)

Controls whether the PBA has completed authentication and handed control back
to the real OS.

| Value | Meaning |
|-------|---------|
| false | PBA has not yet run / authenticated; shadow is visible (if mbr_enable=true) |
| true  | PBA authenticated successfully; real disk is visible |

`mbr_done` is the **only flag the PBA itself writes**.  It is set via an
IF-SEND on the Locking SP:
```
Set [MBRDone = 1]
```

It must survive power cycles — it is part of the CBOR state and is flushed
synchronously (`opal2_commit_state()` → `opal2_state_save()`) before the
IF-SEND is acknowledged.

### State matrix

| `mbr_enable` | `mbr_done` | LBA < mbr_size | LBA >= mbr_size | Source    |
|:---:|:---:|:---:|:---:| ------- |
| false | any   | —   | —   | real    |
| true  | true  | —   | —   | real    |
| true  | false | yes | —   | shadow  |
| true  | false | —   | yes | real    |

---

## MBRDone auto-reset on lock

Per TCG OPAL SSC 2.01 §4.3.6.2: **locking the Global Range MUST atomically
reset `MBRDone` to false**.  This guarantees that the PBA runs on the next
power cycle, preventing an attacker from bypassing authentication by locking
the drive after the PBA has already set `MBRDone = true`.

The sequence in `src/opal2/locking_sp.c` is:

```
handle_set_locking_range()
    └─ if Set [ReadLockEnabled=true] or Set [WriteLockEnabled=true]
           state.mbr_done = false
           opal2_commit_state()   ← flush to disk before returning response
           shadow_mbr_on_lock()   ← notify shadow_mbr context
```

`shadow_mbr_on_lock()` is the public API so that the engine does not need to
reach directly into `opal2_state_t` from `locking_sp.c`.

---

## sedutil-cli workflow

The complete shadow MBR workflow as performed by `sedutil-cli`:

```bash
# 1. Factory setup: set SID password, activate Locking SP
sudo sedutil-cli --initialsetup <password> /dev/ublkb0

# 2. Enable shadow MBR (MBREnable → true, MBRDone stays false)
sudo sedutil-cli --setMBREnable on <password> /dev/ublkb0

# 3. Load PBA image into the shadow region (writes via IF-SEND DataStore)
#    pba.img must fit in the shadow region (default: 128 MiB)
sudo sedutil-cli --loadpbaimage <password> pba.img /dev/ublkb0

# 4. Verify: LBA 0 should now return the first byte of pba.img
sudo dd if=/dev/ublkb0 bs=512 count=1 | xxd | head

# 5. Simulate post-authentication MBRDone flip (normally done by PBA)
sudo sedutil-cli --setmbrdone on <password> /dev/ublkb0

# 6. LBA 0 now returns the real disk content
sudo dd if=/dev/ublkb0 bs=512 count=1 | xxd | head

# 7. Lock the drive (MBRDone auto-resets to false)
sudo sedutil-cli --setlockingrange 0 lk /dev/ublkb0

# 8. Verify MBRDone is false again
sudo sedutil-cli --query /dev/ublkb0 | grep -i MBRDone

# 9. Unlock (authentication required)
sudo sedutil-cli --setlockingrange 0 RW <password> /dev/ublkb0

# 10. Revert to factory state (does not erase data MEK)
sudo sedutil-cli --revertnoerase <password> /dev/ublkb0
```

The full automated version of this workflow is in
`tests/integration/sedutil_smoke.sh`.

---

## Writes

**Writes via normal block I/O (ublk read/write handlers) never go to the
shadow store.**  They always target `real_store`.  This is intentional:

1. The PBA needs to see its own writes (e.g. `/` filesystem, swap) go to real
   storage even while the shadow is being displayed.
2. The shadow store is exclusively written through the TCG IF-SEND path
   (`sedutil-cli --loadpbaimage` → IF-SEND `Set [MBR table]`), which bypasses
   the ublk read/write path entirely.

Attempting to write to the shadow region via normal block I/O silently writes
to the real store at the same LBA offset.  This is correct per the spec.

---

## Storage layout

```
/tmp/disk.img              ← real user data (ublk backing store)
/tmp/disk.img.mbr          ← shadow MBR content (up to 128 MiB)
/tmp/disk.img.opal2state   ← OPAL2 persistent state (CBOR)
```

### disk.img

The real block device data.  This is the file passed with `--backing-file`.
When `ENABLE_ENCRYPT=ON` and the locking range is locked, reads from this
file return ciphertext.

### disk.img.mbr

The shadow region content.  Default size: 128 MiB (134,217,728 bytes),
matching the maximum allowed by TCG OPAL SSC 2.01 §3.1.2.

The `.mbr` file is:
- **Pre-allocated** with `fallocate(2)` at daemon start to avoid filesystem
  fragmentation and guarantee contiguous layout.
- **Memory-mapped** (`mmap(2)`, `MAP_SHARED`) for zero-copy reads in the LBA
  remap path.

### disk.img.opal2state

CBOR-encoded `opal2_state_t`.  Written atomically via a write-then-rename
sequence (see `src/opal2/state.c`).  Inspect with:

```bash
python3 tools/opal2_inspect.py /tmp/disk.img.opal2state | jq .
```

Example output fields:

```json
{
  "lifecycle_name": "Locking-SP-Active",
  "mbr_summary": "enabled, MBRDone=false (shadow visible)",
  "mbr_enable": true,
  "mbr_done": false,
  "mbr_size_mib": 128.0,
  "disk_size_gib": 4.0,
  "pin_configured": {
    "sid": true,
    "msid": true,
    "psid": true,
    "admin1": true,
    "bm0": false,
    "erase": false
  },
  "ranges_summary": [
    {
      "range_index": 0,
      "range_start": 0,
      "range_length": 0,
      "lock_state": "locked (R+W)",
      "mek_sha256_prefix": "a3f2e1b0c4d59876..."
    }
  ]
}
```

---

## Edge cases

### Straddle reads

A read that starts inside the shadow window and ends outside it is split into
two sub-reads: one from the shadow store and one from the real store.  The
caller receives a single contiguous buffer.  See `shadow_mbr_read()` in
`src/shadow_mbr.c` and the corresponding straddle unit tests in
`tests/unit/test_shadow_mbr.c`.

### Alignment requirement

The shadow MBR size (`mbr_size_bytes`) must be a multiple of the logical block
size (`logical_block_size`).  `shadow_mbr_init()` asserts this at startup.

### MBRDone power-loss safety

`mbr_done` is flushed to the `.opal2state` file *before* the IF-SEND that sets
it is acknowledged.  If the daemon crashes between the flush and the ACK, the
PBA will re-execute on next boot (safe: re-authentication is required).  If the
daemon crashes after the ACK but before the flush, the worst case is that the
host retries the IF-SEND, which is idempotent.

### First-boot (no .opal2state)

On first start, `opal2_state_load()` detects the absent file and calls
`opal2_state_init()` to generate factory defaults (random MSID, PSID,
`mbr_enable=false`, `mbr_done=false`).  The `.mbr` file is created and
pre-allocated at the same time.

### Disabling shadow MBR (setMBREnable off)

When `mbr_enable` is set to false via `sedutil-cli --setMBREnable off`, the
shadow content is preserved in the `.mbr` file — it is not zeroed.  Re-enabling
shadow MBR (`--setMBREnable on`) reactivates the same shadow content.  To
install a new PBA image, run `--loadpbaimage` after re-enabling.

### PSID Revert

`sedutil-cli --psidrevert <PSID> /dev/ublkb0` calls the Admin SP `Revert`
method with the PSID credential.  This resets **all** OPAL state (including
`mbr_enable`, `mbr_done`, all PINs, and the MEK) to factory defaults.  The
real data is cryptographically erased (new MEK generated).  The `.mbr` file is
zeroed as part of the revert sequence.
