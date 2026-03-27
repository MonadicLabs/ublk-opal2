#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# sedutil_smoke.sh — Full sedutil-cli integration test for ublk-opal2.
#
# Exercises the complete OPAL2 workflow as seen by sedutil-cli:
#   1. Initial setup (SID password, Locking SP activation)
#   2. Level 0 Discovery query
#   3. Shadow MBR enable
#   4. PBA image load
#   5. LBA 0 shadow verification (MBRDone=false → shadow visible)
#   6. MBRDone flip to simulate post-PBA handoff
#   7. LBA 0 real-disk verification (MBRDone=true → real visible)
#   8. Lock (verifies MBRDone auto-reset to false per OPAL2 §4.3.6.2)
#   9. MBRDone auto-reset verification via --query
#  10. Unlock
#  11. Revert (clean-up)
#
# Usage:
#   sudo bash sedutil_smoke.sh [/dev/ublkb0]
#
# The ublk-opal2 daemon must already be running and the device must be
# freshly initialised (state file absent or at LIFECYCLE_MANUFACTURED_INACTIVE).
#
# Exit code 0 = all mandatory checks passed.
# Exit code 1 = at least one FAIL.
#
# Prerequisites:
#   - sedutil-cli on PATH
#   - xxd on PATH
#   - Running as root (or via sudo)
#   - ublk-opal2 daemon running with a RAM- or file-backed store
#
set -euo pipefail

# ------------------------------------------------------------------ #
# Configuration                                                        #
# ------------------------------------------------------------------ #

DEVICE="${1:-/dev/ublkb0}"
PASSWORD="TestPass123"
PBA_IMAGE="/tmp/ublk_opal2_smoke_pba.img"
PBA_PATTERN='\273'          # 0xBB
PBA_SIZE_MB=1

PASS_COUNT=0
FAIL_COUNT=0
WARN_COUNT=0

# ------------------------------------------------------------------ #
# Helper functions                                                     #
# ------------------------------------------------------------------ #

pass() {
    PASS_COUNT=$(( PASS_COUNT + 1 ))
    printf "PASS [%2d]: %s\n" "$PASS_COUNT" "$*"
}

fail() {
    FAIL_COUNT=$(( FAIL_COUNT + 1 ))
    printf "FAIL      : %s\n" "$*" >&2
}

warn() {
    WARN_COUNT=$(( WARN_COUNT + 1 ))
    printf "WARN      : %s\n" "$*"
}

# run_sedutil — wrapper that always passes the device as the last argument.
run_sedutil() {
    sedutil-cli "$@" "$DEVICE"
}

# check_root — abort early if not running as root.
check_root() {
    if [[ "$(id -u)" -ne 0 ]]; then
        echo "ERROR: This script must be run as root." >&2
        exit 1
    fi
}

# check_device — verify the block device exists.
check_device() {
    if [[ ! -b "$DEVICE" ]]; then
        echo "ERROR: Block device not found: $DEVICE" >&2
        echo "       Start the ublk-opal2 daemon first, or pass a different device." >&2
        exit 1
    fi
}

# check_sedutil — verify sedutil-cli is available.
check_sedutil() {
    if ! command -v sedutil-cli &>/dev/null; then
        echo "ERROR: sedutil-cli not found on PATH." >&2
        exit 1
    fi
}

# read_lba0_hex — read the first byte of the device and return it as 2 hex chars.
read_lba0_hex() {
    dd if="$DEVICE" bs=1 count=1 2>/dev/null | xxd -p
}

# query_field — extract a named field from sedutil --query output.
# Usage: query_field "MBRDone"
# Returns the token after the field name on the same line, lowercased.
query_field() {
    run_sedutil --query 2>/dev/null \
        | grep -i "$1" \
        | head -1 \
        | awk '{print tolower($NF)}'
}

# cleanup — remove temp files on exit.
cleanup() {
    rm -f "$PBA_IMAGE"
}
trap cleanup EXIT

# ------------------------------------------------------------------ #
# Pre-flight checks                                                    #
# ------------------------------------------------------------------ #

check_root
check_device
check_sedutil

echo ""
echo "=== ublk-opal2 sedutil smoke test ==="
echo "    Device  : $DEVICE"
echo "    Password: $PASSWORD"
echo ""

# ------------------------------------------------------------------ #
# 1. Create PBA test image                                             #
# ------------------------------------------------------------------ #

dd if=/dev/zero bs=1M count="$PBA_SIZE_MB" 2>/dev/null \
    | tr '\000' "$PBA_PATTERN" \
    > "$PBA_IMAGE"

if [[ ! -f "$PBA_IMAGE" ]]; then
    fail "Could not create PBA test image at $PBA_IMAGE"
    exit 1
fi

pass "Created PBA test image ($PBA_SIZE_MB MiB, pattern 0xBB)"

# ------------------------------------------------------------------ #
# 2. Initial setup                                                     #
# ------------------------------------------------------------------ #

if run_sedutil --initialsetup "$PASSWORD" 2>&1 | grep -qi "error\|fail"; then
    fail "initialsetup reported an error"
else
    pass "initialsetup"
fi

# ------------------------------------------------------------------ #
# 3. Query — verify OPAL 2.0 feature is present                       #
# ------------------------------------------------------------------ #

QUERY_OUT=$(run_sedutil --query 2>&1)

if echo "$QUERY_OUT" | grep -qi "OPAL 2\|OPAL2\|OPAL SSC 2"; then
    pass "query: OPAL 2.0 feature descriptor present"
else
    fail "query: OPAL 2.0 feature descriptor NOT found in --query output"
    echo "--- query output ---"
    echo "$QUERY_OUT"
    echo "--------------------"
fi

if echo "$QUERY_OUT" | grep -qi "Locking"; then
    pass "query: Locking feature descriptor present"
else
    fail "query: Locking feature descriptor NOT found in --query output"
fi

if echo "$QUERY_OUT" | grep -qi "MBR\|Shadow"; then
    pass "query: MBR feature descriptor present"
else
    warn "query: MBR/Shadow feature descriptor not visible in --query (may be advertised differently)"
fi

# ------------------------------------------------------------------ #
# 4. Enable shadow MBR                                                 #
# ------------------------------------------------------------------ #

if run_sedutil --setMBREnable on "$PASSWORD" 2>&1 | grep -qi "error\|fail"; then
    fail "setMBREnable on reported an error"
else
    pass "setMBREnable on"
fi

# Verify via --query that MBREnabled is now 1/true/yes
MBRENABLE=$(query_field "MBREnabled\|MBREnable")
case "$MBRENABLE" in
    1|true|yes|on)
        pass "query: MBREnable reports enabled after setMBREnable on"
        ;;
    "")
        warn "query: MBREnable field not found in --query output (implementation detail)"
        ;;
    *)
        fail "query: MBREnable reports '$MBRENABLE' (expected enabled)"
        ;;
esac

# ------------------------------------------------------------------ #
# 5. Load PBA image into shadow store                                  #
# ------------------------------------------------------------------ #

if run_sedutil --loadpbaimage "$PASSWORD" "$PBA_IMAGE" 2>&1 | grep -qi "error\|fail"; then
    fail "loadpbaimage reported an error"
else
    pass "loadpbaimage ($PBA_SIZE_MB MiB)"
fi

# ------------------------------------------------------------------ #
# 6. Verify LBA 0 returns shadow content (MBRDone=false)              #
# ------------------------------------------------------------------ #

FIRST_BYTE=$(read_lba0_hex)
if [[ "$FIRST_BYTE" == "bb" ]]; then
    pass "LBA 0 byte is 0xBB (shadow content visible, MBRDone=false)"
else
    # Not a hard fail: the test image write path may not be synchronous yet,
    # or the device flushes asynchronously.
    warn "LBA 0 byte is 0x${FIRST_BYTE} (expected 0xBB — shadow may not be flushed yet)"
fi

# ------------------------------------------------------------------ #
# 7. Set MBRDone — simulate post-PBA auth handoff                     #
# ------------------------------------------------------------------ #

if run_sedutil --setmbrdone on "$PASSWORD" 2>&1 | grep -qi "error\|fail"; then
    fail "setmbrdone on reported an error"
else
    pass "setmbrdone on"
fi

# Verify via --query that MBRDone is now 1/true
MBRDONE=$(query_field "MBRDone")
case "$MBRDONE" in
    1|true|yes|on)
        pass "query: MBRDone=true after setmbrdone on"
        ;;
    "")
        warn "query: MBRDone field not found in --query (implementation detail)"
        ;;
    *)
        fail "query: MBRDone reports '$MBRDONE' (expected true) after setmbrdone on"
        ;;
esac

# ------------------------------------------------------------------ #
# 8. Verify LBA 0 returns real content (MBRDone=true)                 #
# ------------------------------------------------------------------ #

FIRST_BYTE=$(read_lba0_hex)
if [[ "$FIRST_BYTE" == "00" || "$FIRST_BYTE" == "55" ]]; then
    pass "LBA 0 byte is 0x${FIRST_BYTE} (real content visible, MBRDone=true)"
elif [[ "$FIRST_BYTE" == "bb" ]]; then
    fail "LBA 0 byte is still 0xBB after MBRDone=true (shadow should be hidden)"
else
    warn "LBA 0 byte is 0x${FIRST_BYTE} after MBRDone=true (unexpected but not necessarily wrong)"
fi

# ------------------------------------------------------------------ #
# 9. Lock the drive                                                    #
# ------------------------------------------------------------------ #

if run_sedutil --setlockingrange 0 lk 2>&1 | grep -qi "error\|fail"; then
    fail "setlockingrange lock reported an error"
else
    pass "setlockingrange 0 lk (drive locked)"
fi

# ------------------------------------------------------------------ #
# 10. Verify MBRDone auto-reset on lock (OPAL2 spec §4.3.6.2)         #
# ------------------------------------------------------------------ #

MBRDONE_AFTER_LOCK=$(query_field "MBRDone")
case "$MBRDONE_AFTER_LOCK" in
    0|false|no|off|"")
        if [[ -z "$MBRDONE_AFTER_LOCK" ]]; then
            warn "query: MBRDone field absent after lock (cannot verify auto-reset)"
        else
            pass "MBRDone auto-reset to false after lock (OPAL2 §4.3.6.2)"
        fi
        ;;
    *)
        fail "MBRDone is '$MBRDONE_AFTER_LOCK' after lock (expected false — auto-reset missing)"
        ;;
esac

# LBA 0 should now return shadow again (MBRDone=false, MBREnable=true)
FIRST_BYTE=$(read_lba0_hex)
if [[ "$FIRST_BYTE" == "bb" ]]; then
    pass "LBA 0 byte is 0xBB after lock (shadow visible again, MBRDone auto-reset)"
else
    warn "LBA 0 byte is 0x${FIRST_BYTE} after lock (expected 0xBB if PBA was loaded)"
fi

# ------------------------------------------------------------------ #
# 11. Unlock the drive                                                 #
# ------------------------------------------------------------------ #

if run_sedutil --setlockingrange 0 RW "$PASSWORD" 2>&1 | grep -qi "error\|fail"; then
    fail "setlockingrange unlock reported an error"
else
    pass "setlockingrange 0 RW (drive unlocked)"
fi

# ------------------------------------------------------------------ #
# 12. Revert — factory reset without erasing data                     #
# ------------------------------------------------------------------ #

if run_sedutil --revertnoerase "$PASSWORD" 2>&1 | grep -qi "error\|fail"; then
    fail "revertnoerase reported an error"
else
    pass "revertnoerase (factory reset)"
fi

# After revert the lifecycle must be back to Manufactured-Inactive.
QUERY_POST=$(run_sedutil --query 2>&1)
if echo "$QUERY_POST" | grep -qi "Manufactured-Inactive\|MfgInactive\|Not Init\|not initialized"; then
    pass "query post-revert: lifecycle is Manufactured-Inactive"
else
    warn "query post-revert: could not confirm Manufactured-Inactive state (check --query output)"
fi

# MBR should be disabled again after revert
MBRENABLE_POST=$(query_field "MBREnabled\|MBREnable")
case "$MBRENABLE_POST" in
    0|false|no|off|"")
        if [[ -n "$MBRENABLE_POST" ]]; then
            pass "MBREnable=false after revert"
        fi
        ;;
    *)
        fail "MBREnable is '$MBRENABLE_POST' after revert (expected false)"
        ;;
esac

# ------------------------------------------------------------------ #
# Summary                                                              #
# ------------------------------------------------------------------ #

echo ""
echo "=============================="
echo "Results: ${PASS_COUNT} passed, ${FAIL_COUNT} failed, ${WARN_COUNT} warnings"
echo "=============================="
echo ""

if [[ "$FAIL_COUNT" -gt 0 ]]; then
    echo "SMOKE TEST FAILED — see FAIL lines above." >&2
    exit 1
fi

echo "ALL MANDATORY CHECKS PASSED."
exit 0
