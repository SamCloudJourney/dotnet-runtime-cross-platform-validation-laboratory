#!/usr/bin/env bash
# Core differential + controls + repair-relevant arms, one fresh process per arm.
# SYNTHETIC LOOPBACK BYTES ONLY. Usage: OUT=... DLL=... bash run-core.sh
set -uo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

echo "HOST|$(uname -a)"
echo "HOST_MEM_MB|$(free -m 2>/dev/null | awk 'NR==2{print $2}')"
echo "HOST_CPUS|$(nproc 2>/dev/null || true)"

section "GROUP controls (must succeed)"
run_arm A_benign_plain H10_RSS_SAMPLE=0
run_arm A_malformed_trailer H10_RSS_SAMPLE=0
run_arm G_legit_8k_trailer H10_RSS_SAMPLE=0
run_arm F_compressed_trailer_benign H10_RSS_SAMPLE=0
run_arm D3_trailer_len_small_recovery H10_RSS_SAMPLE=0

section "GROUP sibling message guard (#2780, same package/build)"
run_arm B_msg_over_limit H10_RSS_SAMPLE=0
run_arm C_compressed_msg_over_limit H10_RSS_SAMPLE=0
run_arm C2_reverse_compressed_msg_accepted H10_RSS_SAMPLE=0

section "GROUP trailer length (the defect)"
run_arm D_trailer_len_1GB_default
run_arm D_limit_1024
run_arm D_maxint_trailer_len H10_RSS_SAMPLE=0
run_arm D_trailer_len_2GB

section "GROUP compressed trailer (the defect, decompression)"
run_arm E_compressed_trailer_bomb_default
run_arm E_limit_1024
run_arm E_deflate_bomb
run_arm E_bomb_1G
run_arm E_bomb_2G

section "GROUP text/base64 transport"
run_arm T_A_benign_plain H10_RSS_SAMPLE=0
run_arm T_D_trailer_len_1GB_default
run_arm T_E_compressed_trailer_bomb_default

section "GROUP server-streaming call shape"
run_arm S_stream_benign H10_RSS_SAMPLE=0
run_arm S_stream_D_1GB
run_arm S_stream_E_bomb

section "GROUP managed heap cap (catchable OOM control)"
run_arm D2_trailer_len_1GB_heapcap DOTNET_GCHeapHardLimit=0x18000000
run_arm E2_compressed_trailer_bomb_heapcap DOTNET_GCHeapHardLimit=0x18000000

section "GROUP recovery after a catchable OOM (same process)"
run_arm X_recovery_D DOTNET_GCHeapHardLimit=0x18000000
run_arm X_recovery_E DOTNET_GCHeapHardLimit=0x18000000

section "GROUP capacity: modest concurrency (no deliberate kernel-kill pressure)"
CONC_ARMS="${CONC_ARMS:-X_conc2_E_bomb X_conc4_E_bomb X_conc6_E_bomb}"
for conc_arm in $CONC_ARMS; do
    run_arm "$conc_arm"
done
run_arm X_conc4_A_benign H10_RSS_SAMPLE=0
run_arm X_conc8_msg_guard H10_RSS_SAMPLE=0

section "GROUP sustained allocation churn"
run_arm X_sustained_E_bomb_30
run_arm X_seq100_D_1GB H10_RSS_SAMPLE=0

section "GROUP repeat-from-zero (determinism of the primitive)"
run_arm D_trailer_len_1GB_default H10_RSS_SAMPLE=1
run_arm E_compressed_trailer_bomb_default H10_RSS_SAMPLE=1
run_arm T_D_trailer_len_1GB_default H10_RSS_SAMPLE=1
run_arm E_bomb_1G H10_RSS_SAMPLE=1

echo
echo "CORE_ARMS_DONE"
