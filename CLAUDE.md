# ublk-opal2 — Userspace NVMe OPAL2 Block Device Emulator

## Project overview

`ublk-opal2` is a userspace block device driver (via Linux `ublk`/`io_uring`) that presents a virtual NVMe disk exposing a compliant **TCG OPAL 2.0** security subsystem. The primary validation target is `sedutil-cli`, which must be able to discover, initialize, lock, unlock, and erase the emulated drive without modification.

The project is useful for:
- Developing and testing OPAL2 tooling without physical SEDs
- CI/CD integration testing of full-disk-encryption workflows
- Fuzzing the TCG/OPAL command surface
- Educational exploration of the OPAL2 spec

---

## Architecture

```
sedutil-cli
    │  ioctl(NVME_IOCTL_IO_CMD)  —  Security Send/Receive (opcodes 0x81/0x82)
    │  ioctl(NVME_IOCTL_IO_CMD)  —  regular Read/Write NVMe I/O
    ▼
/dev/ublkbN          ← kernel ublk_drv character device
    │  io_uring SQE/CQE
    ▼
ublk-opal2 daemon    ← this project (single process, userspace)
    ├── ublk frontend     (ublksrv queue handler, one thread per queue)
    ├── shadow MBR remap  ← LBA intercept layer (BEFORE crypto, BEFORE backing I/O)
    │       ├── MBREnable=true + MBRDone=false → redirect LBA[0..mbr_lba) → shadow store
    │       └── otherwise → passthrough to backing store
    ├── block layer
    │       ├── backing store: file / ram / null   (real data)
    │       └── shadow store:  file / ram          (PBA image, default 128 MB)
    └── opal2 engine      (TCG IF-RECV / IF-SEND, SSC OPAL 2.0 state machine)
            ├── Level 0 Discovery  (advertises MBR feature descriptor)
            ├── Session Manager (SmUID)
            ├── Locking SP         (MBRControl table: MBREnable, MBRDone)
            ├── Admin SP
            └── Crypto engine (AES-256-XTS MEK, per-range)
```

### Key design decisions

- **Single process, no privilege after init.** CAP_SYS_ADMIN is needed only for `ublk` device setup; the main loop drops privileges afterward.
- **ublksrv library.** We use `libublksrv` (from the [ublksrv](https://github.com/ming1/ubdsrv) reference implementation) rather than raw `io_uring` + `ublk_cmd` ioctls.
- **NVMe frontend via CUSE.** A ublk device carries block I/O only, not NVMe Admin commands, so sedutil cannot talk to `/dev/ublkbN`. We therefore expose an emulated NVMe controller node (`/dev/nvmeN`, CUSE) whose Admin ioctls (`Identify`, Security Send/Receive `0x81`/`0x82`) are translated by `nvme_emul.c` into OPAL2 engine calls. Block I/O (and the shadow MBR) remains on ublk; `/dev/nvmeNn1` is symlinked to the ublk namespace for tools that expect it.
- **Shadow MBR is a first-class feature.** LBA remapping is done in the ublk read handler, before any crypto. See dedicated section below.
- **No actual encryption of backing store by default** (test/dev mode). A `--encrypt` flag enables real AES-256-XTS so locking actually renders data unreadable.
- **Persistent OPAL state** stored in a sidecar `.opal2state` file (CBOR-encoded) next to the backing image.

---

## Repository layout

```
ublk-opal2/
├── CLAUDE.md                  ← you are here
├── CMakeLists.txt
├── src/
│   ├── main.c                 ← CLI entry point, ublk device lifecycle
│   ├── ublk_handler.c/h       ← ublksrv queue callback, SG_IO/NVMe dispatch
│   ├── nvme_passthrough.c/h   ← NVMe Security Send/Receive opcode handling
│   ├── shadow_mbr.c/h         ← LBA remap logic (MBREnable/MBRDone gating)
│   ├── opal2/
│   │   ├── engine.c/h         ← top-level OPAL2 session dispatcher
│   │   ├── discovery.c/h      ← Level 0 Discovery response builder (MBR feature descriptor)
│   │   ├── session.c/h        ← SmUID / session open-close, token parser
│   │   ├── admin_sp.c/h       ← Admin SP methods (Activate, Revert, etc.)
│   │   ├── locking_sp.c/h     ← Locking SP methods (MBRControl, MBRDone, ranges, lock/unlock)
│   │   ├── crypto.c/h         ← MEK generation, AES-256-XTS wrappers (libgcrypt)
│   │   └── state.c/h          ← persistent state serialize/deserialize (CBOR)
│   └── backing/
│       ├── file.c/h           ← file-backed storage (used for both data and shadow)
│       ├── ram.c/h            ← RAM-backed storage (volatile, for tests)
│       └── null.c/h           ← null storage (discard writes, zero reads)
├── tests/
│   ├── unit/
│   │   ├── test_shadow_mbr.c  ← LBA remap unit tests (state matrix: all 4 MBREnable×MBRDone combos)
│   │   └── ...                ← other per-module unit tests
│   ├── integration/
│   │   ├── sedutil_smoke.sh   ← full sedutil-cli workflow test (includes PBA load + MBRDone cycle)
│   │   └── opal2_vectors/     ← TCG-published test vectors
│   └── fuzz/
│       └── fuzz_opal_payload.c
├── tools/
│   └── opal2_inspect.py       ← dump .opal2state file as human-readable JSON
└── docs/
    ├── opal2_state_machine.md
    ├── shadow_mbr.md          ← LBA remap spec, sedutil workflow, edge cases
    ├── nvme_passthrough.md
    └── sedutil_compatibility.md
```

---

## Build

### Dependencies

| Dependency | Min version | Notes |
|---|---|---|
| Linux kernel | 6.0 | `ublk_drv` module required |
| libublksrv | latest main | build from source |
| libgcrypt | 1.10 | AES-256-XTS, SHA-256 |
| libcbor | 0.10 | persistent state serialization |
| CMake | 3.22 | |
| clang or gcc | clang-15 / gcc-12 | C11 |

### Build steps

```bash
# 1. Kernel module (must be loaded)
sudo modprobe ublk_drv

# 2. Build libublksrv (if not packaged)
git clone https://github.com/ming1/ubdsrv
cd ubdsrv && ./configure && make && sudo make install
cd ..

# 3. Build ublk-opal2
cmake -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j$(nproc)
```

### CMake options

| Option | Default | Description |
|---|---|---|
| `ENABLE_ENCRYPT` | OFF | Compile real AES-256-XTS backing store encryption |
| `ENABLE_FUZZ` | OFF | Build libFuzzer harness |
| `ENABLE_SANITIZERS` | OFF | ASan + UBSan |
| `BACKING_DEFAULT` | `file` | Default backing type (`file`, `ram`, `null`) |

---

## Running

```bash
# Create a 4 GB backing file
truncate -s 4G /tmp/disk.img
# Shadow MBR store is auto-created at /tmp/disk.img.mbr (128 MB by default)

# Start the emulated device
sudo ./build/ublk-opal2 \
    --backing-file /tmp/disk.img \
    --size 4G \
    --queues 1 \
    --depth 128

# Device appears as /dev/ublkb0
# sedutil-cli discovery:
sudo sedutil-cli --scan
sudo sedutil-cli --query /dev/ublkb0
```

### CLI flags

```
--backing-file <path>   Path to backing image file
--backing-ram           Use volatile RAM backing (implies --size)
--backing-null          Null device (testing only)
--size <n[G|M|K]>       Device size (required for ram/null)
--queues <n>            ublk queue count (default: 1)
--depth <n>             Queue depth (default: 128)
--encrypt               Enable real AES-256-XTS locking range encryption
--mbr-size <n[M]>       Shadow MBR size in MB (default: 128, max: 128 per OPAL2 spec)
--shadow-file <path>    Override shadow MBR file path (default: <backing>.mbr)
--state-file <path>     Override OPAL state file path (default: <backing>.opal2state)
--nvme-cuse <name>      Emulated NVMe controller node (default: nvme0)
--no-nvme-cuse          Disable the emulated NVMe controller
--drop-privs            Drop to nobody after device setup (default: on)
--verbose               Verbose OPAL2 session trace to stderr
--debug-tokens          Dump raw TCG token streams (very verbose)
--debug-lba-remap       Log every LBA remap decision (shadow vs real) — very noisy
```

---

## OPAL2 compliance scope

### Implemented (sedutil-cli compatible)

- [x] Level 0 Discovery (Feature Descriptors: OPAL SSC 2.0, Locking, Geometry, DataStore)
- [x] Level 1 Discovery (Basic)
- [x] ComPacket / Packet / SubPacket framing (IF-SEND / IF-RECV)
- [x] Token encoding/decoding (atoms, lists, method calls)
- [x] Session Manager (SmUID) — StartSession / CloseSession / Sync
- [x] Admin SP — Properties, Activate, Revert, RevertSP
- [x] Locking SP — Authenticate, Get/Set on Locking table, MBRControl, MBRDone
- [x] PIN-based authentication (SID, MSID, BandMaster0, EraseMaster)
- [x] Single locking range (Global Range, Band 0)
- [x] MBR shadow (static, 128 MB, pre-boot auth payload)
- [x] Erase (cryptographic, regenerates MEK)
- [x] PSID Revert (factory reset without password)

### Not implemented / out of scope

- [ ] Multiple locking ranges (Band 1..N) — architecture supports it, not wired up
- [ ] Firmware Download commands
- [ ] Enterprise SSC
- [ ] Opal v1 (1.0) compatibility shim
- [ ] Real TPM integration

---

## Shadow MBR

This is a **first-class feature** and the most operationally critical part of the OPAL2 pre-boot auth workflow. `sedutil-cli` relies on it to install and boot the PBA image.

### Concept

The Shadow MBR is a separate storage region (up to 128 MB per OPAL2 spec) that can transparently overlay the start of the disk's LBA space. When active, the host reads the PBA image instead of the real partition table / bootloader — allowing an auth prompt to run before the OS.

### LBA remap logic (`shadow_mbr.c`)

The remap is evaluated for **every read I/O** in the ublk handler, before crypto and before dispatching to the backing store:

```
READ  LBA k, length n
    │
    ├─ state.MBREnable == true
    │  AND state.MBRDone == false
    │  AND k < mbr_size_lba
    │       ├─ entirely within shadow  → read shadow_store[k..k+n]
    │       └─ straddles boundary      → split: shadow[k..mbr_end] + backing[mbr_end..k+n]
    │
    └─ otherwise → read backing_store[k..k+n]

WRITE LBA k  →  always goes to backing_store (shadow is written via IF-SEND only)
```

**Writes never go to the shadow via normal block I/O.** The shadow is written exclusively through the TCG `MBRControl` / `DataStore` IF-SEND path (`sedutil-cli --loadpbaimage`).

### State flags (in `opal2_state_t`, persisted in `.opal2state`)

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `MBREnable` | bool | false | Shadow MBR feature active |
| `MBRDone` | bool | false | PBA has completed auth; show real disk |
| `mbr_size_bytes` | u32 | 134217728 | Shadow region size (128 MB) |

`MBRDone` is the **only flag the PBA itself writes** (via IF-SEND after successful auth) to hand off to the real OS. It must survive power cycles — it is part of the CBOR state, flushed synchronously after every `Set [MBRDone]` command.

### sedutil-cli workflow

```bash
# 1. Initial setup (sets SID password, activates Locking SP)
sudo sedutil-cli --initialsetup <password> /dev/ublkb0

# 2. Enable shadow MBR
sudo sedutil-cli --setMBREnable on <password> /dev/ublkb0

# 3. Load PBA image into shadow
sudo sedutil-cli --loadpbaimage <password> pba.img /dev/ublkb0

# 4. Verify: MBRDone=false → reading LBA 0 returns shadow content
sudo dd if=/dev/ublkb0 bs=512 count=1 | xxd | head

# 5. Simulate post-auth MBRDone flip (what the PBA does after auth)
sudo sedutil-cli --setmbrdone on <password> /dev/ublkb0
# Now LBA 0 returns real disk content

# 6. Lock the drive
sudo sedutil-cli --setlockingrange 0 lk /dev/ublkb0

# 7. Unlock (MBRDone auto-resets to false on lock, per OPAL2 spec §4.3.6.2)
sudo sedutil-cli --setlockingrange 0 RW <password> /dev/ublkb0
# Shadow is visible again until PBA runs
```

### MBRDone auto-reset on lock

Per TCG OPAL SSC 2.0 spec §4.3.6.2: **locking the drive MUST reset `MBRDone` to `false`**. This ensures the PBA runs on next boot. Implemented in `locking_sp.c` — any `Set [ReadLockEnabled=true]` or `Set [WriteLockEnabled=true]` on the Global Range triggers `state.MBRDone = false` followed by `opal2_commit_state()`.

### Storage layout

```
/tmp/disk.img              ← real data (ublk backing store)
/tmp/disk.img.mbr          ← shadow MBR content (128 MB, pre-allocated)
/tmp/disk.img.opal2state   ← OPAL state (MBREnable, MBRDone, MEK, PINs…)
```

The `.mbr` file is pre-allocated at daemon start (`fallocate`) to avoid fragmentation and ensure atomic writes. It is memory-mapped (`mmap`) for zero-copy reads in the remap path.

### Level 0 Discovery advertisement

The MBR Feature Descriptor (Feature Code `0x0203`) is included in the Level 0 Discovery response built by `discovery.c`. Key fields:

```
MBREnabled   = state.MBREnable  (1 bit)
MBRDone      = state.MBRDone    (1 bit)
MBR size     = mbr_size_bytes / 512  (reported in LBAs)
```

`sedutil-cli --query` reads this descriptor to display the MBR status — verify it reflects live state correctly.

---

## sedutil-cli compatibility notes

`sedutil-cli` on Linux uses:
1. `ioctl(fd, SG_IO, ...)` with `SECURITY PROTOCOL IN/OUT` SCSI commands (for SATA/SAS)
2. `ioctl(fd, NVME_IOCTL_ADMIN_CMD, ...)` with NVMe Security Send (`0x81`) / Security Receive (`0x82`) for NVMe

A ublk block device does **not** carry NVMe Admin commands. The supported path is (2) against the CUSE-emulated controller node `/dev/nvmeN` (see `nvme_cuse.c` / `nvme_emul.c`). Data I/O continues to use the ublk namespace (`/dev/ublkbN`, exposed as `/dev/nvmeNn1`).

sedutil requests Level 0 Discovery as Security Receive with protocol `0x01` and SP-specific `0x0001`; the engine accepts that as well as protocol `0x02`.

Verify with:
```bash
sudo sedutil-cli --query /dev/nvme0
# Expected: OPAL 2.0 feature descriptor present, Locking Feature present
```

Full workflow test (including shadow MBR cycle):
```bash
sudo sedutil-cli --initialsetup <password> /dev/ublkb0
sudo sedutil-cli --setMBREnable on <password> /dev/ublkb0
sudo sedutil-cli --loadpbaimage <password> pba.img /dev/ublkb0
sudo sedutil-cli --setmbrdone on <password> /dev/ublkb0   # simulate post-PBA handoff
sudo sedutil-cli --setlockingrange 0 lk /dev/ublkb0       # MBRDone auto-resets here
sudo sedutil-cli --setlockingrange 0 RW <password> /dev/ublkb0
sudo sedutil-cli --revertnoerase <password> /dev/ublkb0
```

See `tests/integration/sedutil_smoke.sh` for the full automated version.

---

## OPAL2 state machine

The OPAL2 engine is a pure state machine; all state is in the `opal2_state_t` struct, which is the only thing serialized to disk.

```
Manufactured-Inactive
    │  Admin SP Activate
    ▼
Manufactured (Active)
    │  PIN set, Locking SP Activate
    ▼
Locking SP Active
    ├── Locked   ←→  Unlocked  (Authenticate + Set ReadLockEnabled/WriteLockEnabled)
    └── MBR shadowing on/off
```

See `docs/opal2_state_machine.md` for the full diagram.

---

## Testing

```bash
# Unit tests
ctest --test-dir build -L unit -V

# Integration (requires sudo + loaded ublk_drv)
sudo bash tests/integration/sedutil_smoke.sh /dev/ublkb0

# Fuzz (requires ENABLE_FUZZ=ON)
./build/fuzz/fuzz_opal_payload corpus/ -max_len=4096 -jobs=4
```

### TCG test vectors

The `tests/integration/opal2_vectors/` directory contains reference IF-SEND/IF-RECV byte sequences from TCG published documentation and third-party test suites. These are replayed against the engine in isolation (no ublk involved) to validate tokenizer and method dispatch correctness.

---

## Debugging

### Trace OPAL sessions

```bash
sudo ./build/ublk-opal2 --backing-file /tmp/disk.img --verbose --debug-tokens 2>opal_trace.log &
sudo sedutil-cli --query /dev/ublkb0
```

### Inspect state file

```bash
python3 tools/opal2_inspect.py /tmp/disk.img.opal2state | jq .
```

Output includes: lifecycle state, all PIN hashes, MEK (hex, only in debug builds), locking range table, MBR content hash.

### strace the ioctl path

```bash
strace -e ioctl -s 512 sedutil-cli --query /dev/ublkb0 2>&1 | grep NVME
```

---

## Code conventions

- C11, `-Wall -Wextra -Werror`
- No dynamic allocation in the hot I/O path (queue handler). Pre-allocated buffers only.
- All OPAL2 engine functions are **pure** (no I/O side effects) — they take a request buffer and write to a response buffer. Side effects (state mutation) go through `opal2_commit_state()`.
- Error propagation via explicit `opal2_status_t` enum (no errno in engine layer).
- Every public function documented with its TCG spec reference (e.g., `/* TCG Core v2.01 §5.1.3 */`).
- `clang-format` style: LLVM base, 4-space indent, 100-col limit. Run `make fmt` before committing.

---

## References

- TCG Storage Architecture Core Specification v2.01
- TCG Storage Security Subsystem Class: OPAL v2.01
- TCG Storage Interface Interactions Specification v1.08
- NVMe Base Specification 2.0 — Security Send/Receive commands (§5.24, §5.25)
- [ublksrv](https://github.com/ming1/ubdsrv) — reference ublk userspace server
- [sedutil](https://github.com/Drive-Trust-Alliance/sedutil) — DTA sedutil-cli source
- [libata-ata_pass_through](https://www.kernel.org/doc/html/latest/driver-api/libata.html) — kernel ATA passthrough reference
