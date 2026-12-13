#!/usr/bin/env bash
# Shared helpers for the inert H10 round-2 harness. Synthetic loopback bytes only; no third-party targets.
set -uo pipefail

OUT="${OUT:?OUT must be set}"
DLL="${DLL:?DLL must be set}"
mkdir -p "$OUT"

section() { echo; echo "################ $* ################"; }

# run_arm <arm> [ENV=VAL ...]  -> runs one fresh process, filters structured lines, records the exit code.
run_arm() {
    local arm="$1"; shift
    section "ARM $arm"
    local log="$OUT/arm-$arm.log"
    env U29_ARM="$arm" "$@" dotnet "$DLL" >"$log" 2>&1
    local code=$?
    grep -E "U29R2\||Unhandled exception|OutOfMemoryException|Killed" "$log" | sed -e 's/^/  /' || true
    echo "ARM_END|$arm|DOTNET_EXIT=$code"
    if [ "$code" -eq 137 ]; then echo "KERNEL_KILL|$arm|SIGNAL=SIGKILL|EXIT=137"; fi
    if [ "$code" -eq 139 ]; then echo "PROCESS_CRASH|$arm|SIGNAL=SIGSEGV|EXIT=139"; fi
    if [ "$code" -eq 134 ]; then echo "PROCESS_ABORT|$arm|SIGNAL=SIGABRT|EXIT=134"; fi
    return 0
}

# run_external <label> <served-body-arm> <url> [ENV=VAL ...] -> one fresh client process against a real component.
run_external() {
    local label="$1" servedArm="$2" url="$3"; shift 3
    section "EXTERNAL $label (served body=$servedArm url=$url)"
    local log="$OUT/ext-$label.log"
    env U29_ARM="$label" H10_EXTERNAL_URL="$url" H10_EXTERNAL_ARM="$servedArm" "$@" dotnet "$DLL" >"$log" 2>&1
    local code=$?
    grep -E "U29R2\||Unhandled exception|OutOfMemoryException|Killed" "$log" | sed -e 's/^/  /' || true
    echo "ARM_END|$label|DOTNET_EXIT=$code"
    if [ "$code" -eq 137 ]; then echo "KERNEL_KILL|$label|SIGNAL=SIGKILL|EXIT=137"; fi
    return 0
}
