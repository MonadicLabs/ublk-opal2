# ublk-opal2

A userspace **NVMe OPAL 2.0 self-encrypting-drive emulator** for Linux.

`ublk-opal2` presents:

- a **ublk block device** (`/dev/ublkbN`) backed by a file, RAM, or null store,
  with a transparent Shadow MBR overlay for pre-boot authentication (PBA);
- an emulated **NVMe controller node** (`/dev/nvmeN`, via CUSE) whose Admin
  commands (Identify and Security Send/Receive) are translated into a TCG
  OPAL 2.0 state machine;
- a TCG OPAL **engine** implementing Level 0 Discovery, the Admin SP, the
  Locking SP, locking ranges, MBRControl, the MBR DataStore, PINs, PSID
  Revert, and cryptographic erase.

It is intended for developing and testing OPAL tooling (notably
`sedutil-cli`) without physical self-encrypting drives: CI, PBA image
testing, and fuzzing the TCG command surface.

> Status: the engine and Block I/O paths are implemented and covered by unit
> tests. The CUSE controller is host-side; see
> [docs/nvme_frontend.md](docs/nvme_frontend.md) for how it attaches to a VM.

---

## Architecture

```
 sedutil-cli                     regular block I/O (dd, mount, PBA)
     │ NVME_IOCTL_ADMIN_CMD             │
     ▼                                  ▼
 /dev/nvmeN  (CUSE controller)    /dev/ublkbN  (ublk block device)
     │ Identify / Security            │
     │ Send / Security Receive        │
     ▼                                ▼
 nvme_emul.c                     ublk_handler.c
     │                                │
     ▼                                ├── shadow_mbr.c ── LBA remap
 nvme_passthrough.c                   │        │
     │                                │        ├── real store (file/ram/null)
     ▼                                │        └── shadow store (file/ram)
 opal2 engine  ◄──────────────────────┘
   ├── discovery.c       Level 0 Discovery / feature descriptors
   ├── session.c         TCG token codec, ComPacket framing, StartSession
   ├── admin_sp.c        Admin SP: Activate, Revert, C_PIN_SID, MSID
   ├── locking_sp.c      Locking SP: Authenticate, ranges, MBRControl, MBR
   ├── crypto.c          SHA-256, PBKDF2-compatible credentials, AES-XTS
   └── state.c           atomic CBOR persistence (.opal2state)
```

The ublk device carries only block I/O; NVMe Admin commands reach the engine
through the CUSE controller node. `/dev/nvmeNn1` is created as a convenience
symlink to the ublk namespace.

---

## Features

- **Level 0 Discovery** per TCG OPAL SSC v2.30: TPer, Locking, Geometry,
  Opal SSC V2, and DataStore feature descriptors.
- **Sessions**: StartSession (including HostChallenge authentication),
  SyncSession, Properties, EndSession.
- **Admin SP**: Authenticate (SID/MSID/PSID), Activate, Revert, Get/Set
  `C_PIN_SID`, Get `C_PIN_MSID`.
- **Locking SP**: Activate, Authenticate (Admin1/BandMaster0/EraseMaster),
  Get/Set Locking Range (ReadLocked/WriteLocked/LockEnabled), Get/Set
  MBRControl (MBREnable/MBRDone), MBR DataStore writes, RevertSP, Erase.
- **PSID Revert** using the PSID printed at first boot.
- **Shadow MBR** (up to 128 MiB) with automatic `MBRDone` reset on lock.
- **Credential model compatible with sedutil**: hosts hash the passphrase
  (PBKDF2-HMAC-SHA1) and the TPer stores/compares the resulting credential
  verbatim.
- **Persistence**: atomic CBOR state next to the backing image, reloaded on
  restart.

Not implemented: multiple independent locking ranges (Band 1..N), real TPM
integration, Enterprise SSC, firmware download. Backing-store encryption is
opt-in (`--encrypt`).

---

## Repository layout

```
src/
  main.c                 CLI, backing/shadow setup, CUSE + ublk lifecycle
  ublk_handler.c         ublksrv target: block I/O, flush, discard
  shadow_mbr.c           Shadow MBR LBA remap
  nvme_cuse.c            CUSE chardev transport (/dev/nvmeN)
  nvme_emul.c            NVMe Admin -> OPAL engine translation
  nvme_passthrough.c     Security Send/Receive -> engine, global engine
  ublk_json_stubs.c      no-op libublksrv JSON helpers (C-only build)
  opal2/                 TCG engine (discovery, session, SPs, state, crypto)
  backing/               file / ram / null backing stores
tests/unit/              shadow MBR + full engine/NVMe-translation tests
tests/integration/       sedutil-cli smoke test (needs root + real nodes)
tests/fuzz/              libFuzzer harness
tools/opal2_inspect.py   decode .opal2state to JSON
docs/                    architecture and subsystem documentation
```

---

## Dependencies

Runtime/build:

| Dependency | Minimum | Notes |
|---|---|---|
| Linux kernel | 6.0 | `ublk_drv` module; `/dev/cuse` for the NVMe frontend |
| libublksrv | current `main` | vendored as `third_party/ublksrv` |
| liburing | 2.2 | vendored as `third_party/liburing` |
| libgcrypt | 1.8 | SHA-256, strong RNG, optional AES-256-XTS |
| libcbor | 0.10 | persistent state |
| libfuse3 | 3.x | optional, enables the CUSE NVMe frontend |
| CMake | 3.22 | |
| C compiler | C11 | gcc 12 / clang 15 |

Tooling:

- `sedutil-cli` for end-to-end tests;
- Python 3 with `cbor2` for `tools/opal2_inspect.py`;
- `clang-format` for `make fmt`.

On Debian/Ubuntu:

```bash
sudo apt install build-essential cmake pkg-config git \
    libgcrypt20-dev libcbor-dev libfuse3-dev \
    autoconf automake libtool
```

---

## Building

The CMake build links artifacts built inside the two submodules. Initialise and
build them first:

```bash
git submodule update --init --recursive

# liburing
make -C third_party/liburing -j"$(nproc)"

# libublksrv (produces third_party/ublksrv/lib/.libs/libublksrv_la-*.o)
LIBURING_DIR="$PWD/third_party/liburing" third_party/ublksrv/build_with_liburing_src
```

Then build the daemon:

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j"$(nproc)"
```

Build options:

| Option | Default | Description |
|---|---|---|
| `ENABLE_ENCRYPT` | `OFF` | Real AES-256-XTS encryption of the backing store |
| `ENABLE_FUZZ` | `OFF` | Build the libFuzzer harness |
| `ENABLE_SANITIZERS` | `OFF` | ASan + UBSan |
| `BACKING_DEFAULT` | `file` | Default backing type (`file`, `ram`, `null`) |

The CUSE frontend is compiled automatically when `pkg-config fuse3` is found;
otherwise `--nvme-cuse` is unavailable and the daemon runs as a pure ublk
block device.

---

## Running

Load the kernel module and create a backing image:

```bash
sudo modprobe ublk_drv
truncate -s 4G /tmp/disk.img
```

Start the daemon (must run as root for ublk and CUSE):

```bash
sudo ./build/ublk-opal2 \
    --backing-file /tmp/disk.img \
    --size 4G \
    --queues 1 \
    --depth 128
```

By default this creates:

| Path | Purpose |
|---|---|
| `/dev/ublkb0` | ublk block device (data + Shadow MBR remap) |
| `/dev/nvme0` | CUSE NVMe controller (Admin / Security commands) |
| `/dev/nvme0n1` | symlink to `/dev/ublkb0` |
| `/tmp/disk.img.mbr` | Shadow MBR store (128 MiB pre-allocated) |
| `/tmp/disk.img.opal2state` | persistent OPAL state (CBOR) |

Discovery and query:

```bash
sudo sedutil-cli --scan
sudo sedutil-cli --query /dev/nvme0
```

Basic I/O:

```bash
sudo dd if=/dev/zero of=/dev/nvme0n1 bs=1M count=16 conv=fsync
sudo dd if=/dev/nvme0n1 bs=512 count=1 | xxd
```

### CLI reference

```
--backing-file <path>   File-backed storage
--backing-ram           Volatile RAM backing (requires --size)
--backing-null          Null device (requires --size)
--size <n[G|M|K]>       Device capacity (required for ram/null)
--queues <n>            ublk queue count (default: 1)
--depth <n>             Queue depth (default: 128)
--encrypt               Enable real AES-256-XTS backing encryption
--mbr-size <n[M]>       Shadow MBR size in MiB (default: 128, max: 128)
--shadow-file <path>    Override shadow MBR file path
--state-file <path>     Override OPAL state file path
--nvme-cuse <name>      Emulated NVMe controller node (default: nvme0)
--no-nvme-cuse          Disable the emulated NVMe controller
--drop-privs            Drop to nobody after setup (default: on)
--no-drop-privs         Keep privileges (testing only)
--verbose               Verbose OPAL2 session trace
--debug-tokens          Dump raw TCG token streams
--debug-lba-remap       Log every LBA remap decision
--help                  Show usage
```

When the CUSE frontend is active, privilege dropping is disabled because the
daemon must read/write the client's ioctl buffers (`process_vm_*`) with matching
credentials.

---

## Typical OPAL workflows

Full provisioning (`sedutil-cli`):

```bash
# Take ownership: sets SID, activates Locking SP, sets Admin1/BandMaster0
sudo sedutil-cli --initialsetup <password> /dev/nvme0

# Enable the shadow MBR and install a PBA image
sudo sedutil-cli --setMBREnable on <password> /dev/nvme0
sudo sedutil-cli --loadpbaimage <password> pba.img /dev/nvme0

# Lock / unlock
sudo sedutil-cli --setlockingrange 0 lk /dev/nvme0
sudo sedutil-cli --setlockingrange 0 RW <password> /dev/nvme0

# Factory reset without a password (uses the PSID printed at first boot)
sudo sedutil-cli --PSIDrevert <PSID> /dev/nvme0
```

Pre-boot authentication (what the PBA does):

```bash
sedutil-cli --scan
sedutil-cli --query /dev/nvme0                 # read Locked / MBREnabled
sedutil-cli --setMBRDone on <password> /dev/nvme0
sedutil-cli --setLockingRange 0 RW <password> /dev/nvme0
```

The installer workflow (see the `pba` and `secure-linux-install` projects)
additionally uses `--enablelockingrange`, `--disableLockingrange`,
`--setsidpassword`, `--setadmin1pwd`, and `--setmbrdone off`.

See [docs/sedutil_compatibility.md](docs/sedutil_compatibility.md) for the
supported command surface and protocol details.

---

## Testing

Unit tests (no root or kernel module required):

```bash
ctest --test-dir build -L unit --output-on-failure
```

This runs:

- `unit_shadow_mbr` — the full MBREnable × MBRDone remap matrix, straddling
  reads, writes, PBA-store writes, and transitions;
- `unit_opal2_engine` — token codec, ComPacket framing, Level 0 Discovery,
  Properties, the complete take-ownership → Activate → lock/unlock →
  MBR/PBA → PSID Revert flow, plus the NVMe Admin translation.

Sanitizers:

```bash
cmake -B build-asan -DCMAKE_BUILD_TYPE=Debug -DENABLE_SANITIZERS=ON
cmake --build build-asan -j"$(nproc)"
ctest --test-dir build-asan -L unit --output-on-failure
```

Integration (requires root, `ublk_drv`, `/dev/cuse`, and `sedutil-cli`):

```bash
sudo bash tests/integration/sedutil_smoke.sh /dev/nvme0
```

Fuzzing:

```bash
cmake -B build-fuzz -DENABLE_FUZZ=ON -DENABLE_SANITIZERS=ON
cmake --build build-fuzz --target fuzz_opal_payload
./build-fuzz/fuzz_opal_payload corpus/ -max_len=4096 -jobs=4
```

---

## Debugging

```bash
sudo ./build/ublk-opal2 --backing-file /tmp/disk.img --verbose \
    --debug-tokens --debug-lba-remap 2>opal_trace.log &

sudo sedutil-cli --query /dev/nvme0
```

Inspect persisted state:

```bash
python3 tools/opal2_inspect.py /tmp/disk.img.opal2state | jq .
python3 tools/opal2_inspect.py /tmp/disk.img.opal2state --no-mek
```

Trace the ioctl path:

```bash
strace -e ioctl -s 512 sedutil-cli --query /dev/nvme0 2>&1 | grep NVME
```

---

## Limitations and caveats

- **Transport scope.** ublk provides block I/O only. `sedutil-cli` talks to an
  NVMe controller via `NVME_IOCTL_ADMIN_CMD`; that path is served by the CUSE
  node on the *same host/namespace*. To test inside a QEMU guest, the daemon
  must run in that guest (with ublk/CUSE available) or another VM transport
  must be added. See [docs/nvme_frontend.md](docs/nvme_frontend.md).
- **Single locking range.** The Global Range (index 0) is fully implemented;
  named ranges 1..8 are advertised but not independently routed.
- **No encryption by default.** Without `--encrypt`, locking changes visibility
  and reports state but does not transform data on disk.
- **Root required for setup.** Privilege drop happens after ublk setup; with
  CUSE active it is skipped (see above).
- **Linux only.** ublk, CUSE, and `io_uring` are Linux-specific.

---

## References

- TCG Storage Architecture Core Specification v2.01
- TCG Storage Security Subsystem Class: OPAL v2.30
- TCG Storage Interface Interactions Specification v1.08
- NVMe Base Specification 2.0 — Security Send/Receive (§5.24, §5.25)
- [libublksrv](https://github.com/ming1/ubdsrv), [liburing](https://github.com/axboe/liburing)
- [sedutil](https://github.com/Drive-Trust-Alliance/sedutil)
- `docs/shadow_mbr.md`, `docs/opal2_state_machine.md`,
  `docs/nvme_frontend.md`, `docs/sedutil_compatibility.md`
