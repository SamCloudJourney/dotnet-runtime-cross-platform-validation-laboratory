#!/usr/bin/env bash
# H10 round-3 inert .NET Framework 4.8 train arms (synthetic loopback bytes only).
# Usage: OUT=... EXE=... bash run-net48.sh
set -uo pipefail
OUT="${OUT:?OUT must be set}"
EXE="${EXE:?EXE must be set}"
mkdir -p "$OUT"

section() { echo; echo "################ $* ################"; }

run_arm() {
    local arm="$1"; shift
    section "NET48 ARM $arm"
    local log="$OUT/arm-$arm.log"
    env U29_ARM="$arm" "$@" "$EXE" >"$log" 2>&1
    local code=$?
    grep -E "R3N48\||Unhandled exception|OutOfMemoryException" "$log" | sed -e 's/^/  /' || true
    echo "ARM_END|$arm|EXIT=$code"
    if [ "$code" -eq 137 ]; then echo "KERNEL_KILL|$arm|EXIT=137"; fi
    return 0
}

echo "HOST|$(uname -a 2>/dev/null || systeminfo 2>/dev/null | head -2)"
echo "RUNTIME_LIST|$(dotnet --list-runtimes 2>/dev/null | tr '\n' ';')"

section "GROUP controls (must succeed)"
run_arm A_benign_plain
run_arm A_malformed_trailer
run_arm G_legit_8k_trailer
run_arm F_compressed_trailer_benign
run_arm D3_trailer_len_small_recovery

section "GROUP sibling message guard (#2780, same 2.85.0 build, net462 client asset)"
run_arm B_msg_over_limit
run_arm C_compressed_msg_over_limit
run_arm C2_reverse_compressed_msg_accepted H10_CLIENT_LIMIT=67108864

section "GROUP trailer length (the defect) on the .NET Framework train"
run_arm D_trailer_len_1GB_default
run_arm D_limit_1024 H10_CLIENT_LIMIT=1024
run_arm D_maxint_trailer_len
run_arm D_trailer_len_2GB

section "GROUP compressed trailer (the defect, unbounded decompression)"
run_arm E_compressed_trailer_bomb_default
run_arm E_limit_1024 H10_CLIENT_LIMIT=1024
run_arm E_bomb_1G

section "GROUP text/base64 transport"
run_arm T_A_benign_plain
run_arm T_D_trailer_len_1GB_default
run_arm T_E_compressed_trailer_bomb_default

section "GROUP repeat-from-zero determinism (fresh process per arm)"
run_arm D_trailer_len_1GB_default
run_arm E_compressed_trailer_bomb_default

echo
echo "NET48_ARMS_DONE"
