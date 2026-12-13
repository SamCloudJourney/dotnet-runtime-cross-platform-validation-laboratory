#!/usr/bin/env bash
# H10 round-3 independent repeat-from-zero core subset (synthetic loopback bytes only).
# Usage: OUT=... DLL=... bash run-repeat-r3.sh
set -uo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

echo "HOST|$(uname -a)"
echo "HOST_MEM_MB|$(free -m 2>/dev/null | awk 'NR==2{print $2}')"
echo "REPEAT_FROM_ZERO|start|FILE=$(basename "${BASH_SOURCE[0]}")"

section "controls"
run_arm A_benign_plain H10_RSS_SAMPLE=0
run_arm A_malformed_trailer H10_RSS_SAMPLE=0
run_arm G_legit_8k_trailer H10_RSS_SAMPLE=0
run_arm F_compressed_trailer_benign H10_RSS_SAMPLE=0
run_arm D3_trailer_len_small_recovery H10_RSS_SAMPLE=0

section "sibling message guard"
run_arm B_msg_over_limit H10_RSS_SAMPLE=0
run_arm C_compressed_msg_over_limit H10_RSS_SAMPLE=0
run_arm C2_reverse_compressed_msg_accepted H10_RSS_SAMPLE=0

section "defect"
run_arm D_trailer_len_1GB_default
run_arm D_limit_1024
run_arm E_compressed_trailer_bomb_default
run_arm E_limit_1024
run_arm T_D_trailer_len_1GB_default
run_arm T_E_compressed_trailer_bomb_default

section "capacity"
run_arm X_conc8_trailer_1GB
run_arm X_recovery_D DOTNET_GCHeapHardLimit=0x18000000

echo
echo "REPEAT_ARMS_DONE"
