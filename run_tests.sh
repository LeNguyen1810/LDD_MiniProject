#!/usr/bin/env bash
set -u

KO_PATH="${1:-./sbpipe.ko}"
STRESS_SEC="${2:-62}"
TEST_BIN="./test_sbpipe"
LOG_DIR="/tmp/sbpipe_logs"
mkdir -p "$LOG_DIR"

if [[ $EUID -ne 0 ]]; then
    echo "Run as root: sudo $0 [sbpipe.ko] [stress_seconds]"
    exit 2
fi
if [[ ! -f "$KO_PATH" || ! -x "$TEST_BIN" ]]; then
    echo "Missing $KO_PATH or $TEST_BIN"
    exit 2
fi

FAIL=0
DMESG_BEFORE=$(dmesg | wc -l)

echo "=== SBPIPE TEST RUN: $(date -Is) | KO=$KO_PATH | STRESS=${STRESS_SEC}s ==="
echo "Kernel: $(uname -r) | CPUs: $(nproc)"

rmmod sbpipe 2>/dev/null || true

# TC01a: invalid capacity rejected (<64)
if insmod "$KO_PATH" capacity=32 2>/dev/null; then
    echo "[FAIL] TC01a invalid capacity=32 accepted"
    rmmod sbpipe 2>/dev/null || true
    FAIL=1
else
    echo "[PASS] TC01a invalid capacity=32 rejected"
fi

# TC01b: custom capacity=512
if insmod "$KO_PATH" capacity=512 && [[ "$(cat /sys/module/sbpipe/parameters/capacity)" == "512" ]]; then
    echo "[PASS] TC01b custom capacity=512 applied"
    rmmod sbpipe || { echo "[FAIL] TC01b unload"; FAIL=1; }
else
    echo "[FAIL] TC01b custom capacity=512 failed"
    rmmod sbpipe 2>/dev/null || true
    FAIL=1
fi

# TC01c: default load creates /dev/sbpipe0 and /dev/sbpipe1, capacity=4096
if insmod "$KO_PATH" && [[ -c /dev/sbpipe0 && -c /dev/sbpipe1 && \
      "$(cat /sys/module/sbpipe/parameters/capacity)" == "4096" ]]; then
    echo "[PASS] TC01c loaded default /dev/sbpipe0, /dev/sbpipe1 (capacity=4096)"
else
    echo "[FAIL] TC01c load/device node check failed"
    exit 1
fi

# TC02..TC12
if timeout 45 "$TEST_BIN" core; then
    echo "[PASS] CORE suite (TC02..TC12)"
else
    echo "[FAIL] CORE suite (TC02..TC12) rc=$?"
    FAIL=1
fi

# TC13: rmmod refused while open, clean unload after close
"$TEST_BIN" hold /dev/sbpipe0 3 &
HPID=$!
sleep 0.5
if rmmod sbpipe 2>/dev/null; then
    echo "[FAIL] TC13a rmmod succeeded while device open"
    FAIL=1
    insmod "$KO_PATH" || true
else
    echo "[PASS] TC13a rmmod refused while device open"
fi
wait "$HPID" 2>/dev/null || true
if rmmod sbpipe && [[ ! -e /dev/sbpipe0 && ! -e /dev/sbpipe1 ]] && ! lsmod | grep -q '^sbpipe '; then
    echo "[PASS] TC13b clean unload left no nodes/module"
else
    echo "[FAIL] TC13b clean unload failed"
    FAIL=1
fi

# TC14: stress test (>=4W, >=4R, >=60s)
if insmod "$KO_PATH" capacity=4096; then
    if timeout $((STRESS_SEC + 60)) "$TEST_BIN" stress 4 4 "$STRESS_SEC"; then
        :
    else
        echo "[FAIL] TC14 stress rc=$?"
        FAIL=1
    fi
    rmmod sbpipe || { echo "[FAIL] final rmmod failed"; FAIL=1; }
else
    echo "[FAIL] TC14 reload failed"
    FAIL=1
fi

# dmesg check (delta + full saved)
dmesg | tail -n +"$((DMESG_BEFORE + 1))" > "$LOG_DIR/sbpipe_dmesg_delta.log"
dmesg > "$LOG_DIR/sbpipe_dmesg_full.log"
BAD_PATTERN='BUG:|Oops:|WARNING:|Call Trace:|general protection fault|scheduling while atomic|Unable to handle kernel|KASAN:|UBSAN:'
if grep -qE "$BAD_PATTERN" "$LOG_DIR/sbpipe_dmesg_delta.log"; then
    echo "[FAIL] DMESG contains kernel error/warning:"
    grep -nE "$BAD_PATTERN" "$LOG_DIR/sbpipe_dmesg_delta.log"
    FAIL=1
else
    echo "[PASS] DMESG clean (no oops/BUG/WARNING/Call Trace)"
fi

echo "=== SUMMARY: FAIL=$FAIL | dmesg saved at $LOG_DIR/sbpipe_dmesg_delta.log ==="
exit $FAIL
