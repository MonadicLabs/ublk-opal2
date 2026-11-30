# NVMe controller frontend (CUSE)

A `ublk` device is a generic block device: it carries READ/WRITE/FLUSH/DISCARD,
not NVMe Admin commands. `sedutil-cli` on Linux, however, talks to NVMe drives
by opening an NVMe controller character node (`/dev/nvmeN`) and issuing
`ioctl(fd, NVME_IOCTL_ADMIN_CMD, &cmd)`.

`ublk-opal2` therefore exposes two complementary nodes:

| Node | Implemented by | Carries |
|---|---|---|
| `/dev/ublkbN` | ublk + `ublk_handler.c` | Block I/O, Shadow MBR remap |
| `/dev/nvmeN` | CUSE + `nvme_cuse.c` | Identify, Security Send/Receive |
| `/dev/nvmeNn1` | symlink to `/dev/ublkbN` | Convenience namespace path |

The controller and namespace are not kernel-linked; the symlink simply lets
tools that expect `/dev/nvmeNn1` reach the ublk store.

---

## Why CUSE?

CUSE (Character device in USErspace, part of FUSE) lets a userspace process
create a character device and service its `open`/`read`/`write`/`ioctl`
operations. This is enough to emulate the NVMe Admin surface sedutil needs,
without writing a kernel module or a full NVMe target.

The frontend is optional at build time: it is compiled only when
`pkg-config fuse3` succeeds and `/dev/cuse` exists at runtime. Without it the
daemon is a pure ublk block device and OPAL commands have no transport.

---

## Command translation

`nvme_emul.c` translates the command subset used by OPAL tooling:

| Opcode | Command | Handling |
|---|---|---|
| `0x06` | Identify | Fills a 4096-byte Identify Controller structure |
| `0x81` | Security Send | Calls `opal2_engine_if_send()` (IF-SEND) |
| `0x82` | Security Receive | Calls `opal2_engine_if_recv()` / Level 0 Discovery |

Security Send/Receive decode `cdw10` exactly as the NVMe base spec and sedutil
expect:

```
secp = (cdw10 >> 24) & 0xFF     Security Protocol (0x01 = TCG)
spsp = (cdw10 >>  8) & 0xFFFF   Security Protocol Specific (ComID)
len  = data_len (or cdw11)      payload length
addr = user-space buffer pointer
```

sedutil requests Level 0 Discovery with Security Receive protocol `0x01` and
SP-specific `0x0001`; the engine accepts that as well as protocol `0x02`.
Normal OPAL traffic uses ComID `0x7FE9`.

Identify returns the fields sedutil reads:

| Offset | Field | Value in this emulator |
|---|---|---|
| 4 | Serial Number (20 B) | `UBLKOPAL2SERIAL00001` |
| 24 | Model Number (40 B) | `ublk-opal2 Virtual NVMe OPAL2 SSD` |
| 64 | Firmware Revision (8 B) | `1.0` |

---

## Host buffer access

In CUSE unrestricted-ioctl mode the kernel does not interpret the ioctl
payload, so the daemon:

1. requests the `struct nvme_admin_cmd` argument with
   `fuse_reply_ioctl_retry()` (single retry, in+out iovec on `arg`);
2. reads the command's data buffer from the caller with
   `process_vm_readv()` (fallback: `/proc/<pid>/mem`) for Security Send and
   Identify output;
3. writes Security Receive / Identify data back with
   `process_vm_writev()` (fallback: `/proc/<pid>/mem`).

Because these operations require access to another process's memory, the
daemon and `sedutil-cli` must run with compatible credentials (typically both
root). **When the CUSE frontend is active, privilege dropping is disabled
automatically.** If you do not need the frontend, pass `--no-nvme-cuse` to keep
the default privilege drop.

---

## Starting and stopping

```bash
# default: /dev/nvme0
sudo ./build/ublk-opal2 --backing-file /tmp/disk.img

# choose a different controller name
sudo ./build/ublk-opal2 --backing-file /tmp/disk.img --nvme-cuse nvme1

# pure block device, no controller node
sudo ./build/ublk-opal2 --backing-file /tmp/disk.img --no-nvme-cuse
```

On startup the daemon logs the created node and namespace link:

```
[cuse] NVMe controller emulated at /dev/nvme0
[ublk] namespace link /dev/nvme0n1 -> /dev/ublkb0
```

Both nodes are removed when the daemon exits. If `/dev/cuse` is missing or the
process lacks permission, startup continues with a warning (and no OPAL
transport).

---

## Testing the frontend without root

The command translation is split from the FUSE plumbing so it can be tested
directly (`nvme_emul_admin()` in `src/nvme_emul.c`). `unit_opal2_engine`
exercises:

- Identify Controller and the serial/model fields;
- Level 0 Discovery through the sedutil protocol encoding;
- a Security Send/Receive round-trip that drives the TCG engine.

Live testing requires `/dev/cuse`, `ublk_drv`, root, and `sedutil-cli`:

```bash
sudo sedutil-cli --scan
sudo sedutil-cli --query /dev/nvme0
```

---

## QEMU / VM caveat

The CUSE node exists in the daemon's host namespace. A QEMU guest does not see
it. To run a PBA inside a guest, either:

1. run `ublk-opal2` (and its ublk/CUSE setup) **inside the guest**, or
2. add a VM-visible transport (for example an NVMe target) that forwards
   Security Send/Receive to the same engine.

The engine API (`nvme_security_send` / `nvme_security_recv`) is transport
agnostic, so alternative frontends can be added without changing OPAL logic.

---

## Limitations

- One controller per daemon; the default name is `nvme0`.
- `NVME_IOCTL_ADMIN_CMD` is supported; other admin ioctls return `ENOTTY`.
- The controller does not expose a real kernel namespace: `/dev/nvmeNn1` is a
  symlink and `/sys/block/nvmeNn1` does not exist.
- FUSE3 and CUSE kernel support are required (`CONFIG_CUSE`, `/dev/cuse`).
