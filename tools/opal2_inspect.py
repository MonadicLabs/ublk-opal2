#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""
opal2_inspect.py — Dump an ublk-opal2 CBOR state file as human-readable JSON.

The .opal2state file is a CBOR-encoded map written by src/opal2/state.c.
This tool decodes it, converts raw byte fields to hex strings, adds
human-readable annotations (lifecycle name, MBR content hash, etc.), and
emits pretty-printed JSON to stdout.

Usage:
    python3 opal2_inspect.py <path.opal2state> [--json] [--raw] [--no-mek]

Options:
    --json      Emit compact JSON (no pretty-printing).  Default: pretty.
    --raw       Emit raw CBOR map as-decoded (no annotations or hex conversion).
    --no-mek    Redact the MEK field (useful for sharing debug output safely).

Examples:
    python3 tools/opal2_inspect.py /tmp/disk.img.opal2state | jq .
    python3 tools/opal2_inspect.py /tmp/disk.img.opal2state --no-mek

Requirements:
    pip install cbor2
"""

import sys
import json
import binascii
import argparse
import hashlib


# ------------------------------------------------------------------ #
# CBOR → Python → JSON conversion                                      #
# ------------------------------------------------------------------ #

def bytes_to_hex(b: bytes) -> str:
    """Return the hex encoding of a bytes object."""
    return binascii.hexlify(b).decode("ascii")


def convert_for_json(obj, redact_mek: bool = False, _key: str = "") -> object:
    """
    Recursively convert a decoded CBOR object to a JSON-serialisable form.

    - bytes  → hex string (with "0x" prefix for readability)
    - dict   → recurse
    - list   → recurse
    - other  → pass through (int, bool, str, float, None)

    When redact_mek=True, any key named "mek" is replaced with "<redacted>".
    """
    if isinstance(obj, bytes):
        if redact_mek and _key == "mek":
            return "<redacted>"
        return bytes_to_hex(obj)
    if isinstance(obj, dict):
        return {
            k: convert_for_json(v, redact_mek=redact_mek, _key=k)
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [convert_for_json(item, redact_mek=redact_mek) for item in obj]
    return obj


# ------------------------------------------------------------------ #
# Annotation helpers                                                   #
# ------------------------------------------------------------------ #

# Matches the opal2_lifecycle_t enum in opal2_types.h.
_LIFECYCLE_NAMES = {
    0: "Manufactured-Inactive",
    1: "Manufactured",
    2: "Locking-SP-Active",
}


def annotate_lifecycle(display: dict, raw: dict) -> None:
    """Add a human-readable lifecycle_name field."""
    lc = raw.get("lifecycle", -1)
    display["lifecycle_name"] = _LIFECYCLE_NAMES.get(lc, f"Unknown ({lc})")


def annotate_mbr_status(display: dict, raw: dict) -> None:
    """Add a summary field describing the current MBR shadow state."""
    enable = raw.get("mbr_enable", False)
    done   = raw.get("mbr_done",   False)
    size   = raw.get("mbr_size_bytes", 0)

    if not enable:
        summary = "disabled"
    elif done:
        summary = "enabled, MBRDone=true (real disk visible)"
    else:
        summary = "enabled, MBRDone=false (shadow visible)"

    display["mbr_summary"] = summary
    display["mbr_size_mib"] = round(size / (1024 * 1024), 2) if size else 0


def annotate_geometry(display: dict, raw: dict) -> None:
    """Add human-friendly disk size fields."""
    disk_bytes = raw.get("disk_size_bytes", 0)
    lbs        = raw.get("logical_block_size", 512)
    if disk_bytes:
        display["disk_size_gib"]  = round(disk_bytes / (1024 ** 3), 3)
        display["disk_size_lbas"] = disk_bytes // lbs if lbs else 0


def annotate_ranges(display: dict, raw: dict) -> None:
    """
    Add a ranges_summary list: one entry per active locking range with a
    human-readable lock_state string.
    """
    raw_ranges = raw.get("ranges", [])
    summaries = []
    for i, r in enumerate(raw_ranges):
        if not r.get("active", False):
            continue

        rl_en = r.get("read_lock_enabled",  False)
        wl_en = r.get("write_lock_enabled", False)
        rl    = r.get("read_locked",        False)
        wl    = r.get("write_locked",       False)

        if rl and wl:
            lock_state = "locked (R+W)"
        elif rl:
            lock_state = "read-locked"
        elif wl:
            lock_state = "write-locked"
        elif rl_en or wl_en:
            lock_state = "unlocked (locking enabled)"
        else:
            lock_state = "unlocked (locking disabled)"

        mek_bytes = r.get("mek", b"")
        mek_hash  = (
            hashlib.sha256(mek_bytes).hexdigest()[:16] + "..."
            if isinstance(mek_bytes, bytes) and r.get("mek_valid", False)
            else "not-valid"
        )

        summaries.append({
            "range_index":  i,
            "range_start":  r.get("range_start",  0),
            "range_length": r.get("range_length", 0),
            "lock_state":   lock_state,
            "mek_sha256_prefix": mek_hash,
        })

    display["ranges_summary"] = summaries


def annotate_pin_presence(display: dict, raw: dict) -> None:
    """
    Add a pin_status map indicating which PINs are set to non-zero hashes.
    A zero hash means the credential has not been configured.
    """
    zero32 = bytes(32)
    pins = {}
    for field in ("sid_hash", "msid_hash", "psid_hash",
                  "admin1_hash", "bm0_hash", "erase_hash"):
        val = raw.get(field, zero32)
        if isinstance(val, bytes):
            pins[field.replace("_hash", "")] = (val != zero32)
        else:
            pins[field.replace("_hash", "")] = None  # could not determine
    display["pin_configured"] = pins


# ------------------------------------------------------------------ #
# Main                                                                  #
# ------------------------------------------------------------------ #

def parse_args():
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "state_file",
        metavar="<path.opal2state>",
        help="Path to the .opal2state CBOR file",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        default=False,
        help="Emit compact (single-line) JSON instead of pretty-printed",
    )
    parser.add_argument(
        "--raw",
        action="store_true",
        default=False,
        help="Emit the raw decoded CBOR map (no annotations or hex conversion)",
    )
    parser.add_argument(
        "--no-mek",
        dest="no_mek",
        action="store_true",
        default=False,
        help="Redact MEK fields (safe to share in bug reports)",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()

    # ---------------------------------------------------------------- #
    # Dependency check                                                   #
    # ---------------------------------------------------------------- #
    try:
        import cbor2  # noqa: F401
    except ImportError:
        print(
            "Error: cbor2 is not installed.\n"
            "Install it with:  pip install cbor2",
            file=sys.stderr,
        )
        return 1

    import cbor2  # local import after check

    # ---------------------------------------------------------------- #
    # Load and decode                                                    #
    # ---------------------------------------------------------------- #
    path = args.state_file
    try:
        with open(path, "rb") as fh:
            raw_bytes = fh.read()
    except OSError as exc:
        print(f"Error: cannot open {path!r}: {exc}", file=sys.stderr)
        return 1

    if not raw_bytes:
        print(f"Error: {path!r} is empty", file=sys.stderr)
        return 1

    try:
        state = cbor2.loads(raw_bytes)
    except Exception as exc:  # noqa: BLE001 — cbor2 raises various types
        print(f"Error: CBOR decode failed: {exc}", file=sys.stderr)
        return 1

    if not isinstance(state, dict):
        print(
            f"Error: top-level CBOR item is not a map "
            f"(got {type(state).__name__})",
            file=sys.stderr,
        )
        return 1

    # ---------------------------------------------------------------- #
    # --raw mode: emit as-is                                            #
    # ---------------------------------------------------------------- #
    if args.raw:
        # bytes objects are not JSON-serialisable; convert to hex
        display = convert_for_json(state, redact_mek=args.no_mek)
        indent = None if args.json else 2
        print(json.dumps(display, indent=indent))
        return 0

    # ---------------------------------------------------------------- #
    # Annotated mode (default)                                          #
    # ---------------------------------------------------------------- #
    display = convert_for_json(state, redact_mek=args.no_mek)

    # Add human-readable annotations
    annotate_lifecycle(display, state)
    annotate_mbr_status(display, state)
    annotate_geometry(display, state)
    annotate_ranges(display, state)
    annotate_pin_presence(display, state)

    # Move annotations to the top of the output for readability
    ordered: dict = {}
    priority_keys = [
        "lifecycle",
        "lifecycle_name",
        "mbr_summary",
        "mbr_enable",
        "mbr_done",
        "mbr_size_bytes",
        "mbr_size_mib",
        "disk_size_bytes",
        "disk_size_gib",
        "disk_size_lbas",
        "logical_block_size",
        "pin_configured",
        "ranges_summary",
    ]
    for k in priority_keys:
        if k in display:
            ordered[k] = display.pop(k)
    # Append remaining fields (PIN hashes, raw ranges array, etc.)
    ordered.update(display)

    indent = None if args.json else 2
    print(json.dumps(ordered, indent=indent))
    return 0


if __name__ == "__main__":
    sys.exit(main())
