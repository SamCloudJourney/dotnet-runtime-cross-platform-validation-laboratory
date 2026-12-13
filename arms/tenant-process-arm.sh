#!/usr/bin/env bash
# CELL-V18 round-2 co-tenancy-at-scale arm: N tenant app processes on ONE 4-vCPU node process space.
# One attacker saturates tenant #1; every co-tenant's benign latency is measured during the attack.
# Inert loopback only.
# Args: <dotnet> <probe-dll> <base-port> <hdrfile> [tenants] [attack-conns] [secs] <train-label>
set -uo pipefail
DOTNET=$1; DLL=$2; BASE=$3; HDR=$4; NT=${5:-8}; CONNS=${6:-16}; SECS=${7:-20}; LABEL=${8:-10.0.16}
WORK=$(mktemp -d "/tmp/v18tenantproc.XXXXXX"); PIDS=()
cleanup() { for p in "${PIDS[@]:-}"; do kill "$p" >/dev/null 2>&1 || true; done; sleep 0.5; for p in "${PIDS[@]:-}"; do kill -9 "$p" >/dev/null 2>&1 || true; done; rm -rf "$WORK"; }
trap cleanup EXIT
echo "## TENANT_PROC START label=$LABEL tenants=$NT node_cpus=$(nproc) $(date -u +%FT%TZ)"
start_app() {
  local port=$1
  "$DOTNET" "$DLL" app "$port" >"$WORK/app-$port.log" 2>&1 &
  local pid=$!
  for _ in $(seq 1 300); do
    if curl -s -m 1 "http://127.0.0.1:$port/health" >/dev/null 2>&1; then echo "$pid"; return 0; fi
    sleep 0.1
  done
  echo ""
}
for i in $(seq 1 "$NT"); do
  port=$((BASE + i))
  pid=$(start_app "$port")
  [ -z "$pid" ] && { echo "## TENANT_PROC SKIP tenant=$i not-ready"; continue; }
  PIDS+=("$pid")
done
# warm every tenant and record baseline benign latency per tenant
declare -A BASE_P50 BASE_P99
for i in $(seq 1 "$NT"); do
  port=$((BASE + i))
  for _w in 1 2 3; do curl -s -m 2 "http://127.0.0.1:$port/api/values" >/dev/null 2>&1; done
  out=$("$DOTNET" "$DLL" bench "http://127.0.0.1:$port" 12 /api/values - 2>/dev/null | grep '## BENCH' | tail -1)
  BASE_P50[$i]=$(echo "$out" | grep -o 'p50=[0-9.]*' | cut -d= -f2)
  BASE_P99[$i]=$(echo "$out" | grep -o 'p99=[0-9.]*' | cut -d= -f2)
  echo "## TENANT_PROC_BASE label=$LABEL tenant=$i $out"
done
# per-process CPU before
declare -A U0
for i in "${!PIDS[@]}"; do U0[$i]=$(awk '{print $14+$15}' "/proc/${PIDS[$i]}/stat" 2>/dev/null || echo 0); done
# one attacker saturates tenant #1 only
"$DOTNET" "$DLL" attackka "http://127.0.0.1:$((BASE+1))" "$CONNS" "$SECS" /index.html "$HDR" >"$WORK/attack.log" 2>&1 &
ATK=$!
sleep 3
echo "## TENANT_PROC PHASE under_attack $(date -u +%FT%TZ)"
for i in $(seq 1 "$NT"); do
  port=$((BASE + i))
  out=$("$DOTNET" "$DLL" bench "http://127.0.0.1:$port" 10 /api/values - 2>/dev/null | grep '## BENCH' | tail -1)
  p50=$(echo "$out" | grep -o 'p50=[0-9.]*' | cut -d= -f2); p99=$(echo "$out" | grep -o 'p99=[0-9.]*' | cut -d= -f2)
  ap=$(echo "$out" | grep -o 'codes=\[[^]]*\]')
  awk -v b="${BASE_P50[$i]}" -v a="$p50" -v b99="${BASE_P99[$i]}" -v a99="$p99" -v l="$LABEL" -v t="$i" 'BEGIN{r=(b>0? a/b:0); printf "## TENANT_PROC_COTENANT label=%s tenant=%s base_p50_ms=%s attack_p50_ms=%s inflation=%.1fx base_p99_ms=%s attack_p99_ms=%s codes=%s\n", l, t, b, a, r, b99, a99, "'"$ap"'"}' 2>/dev/null
done
# readiness of every tenant during the attack (health probe, 2s timeout)
for i in $(seq 1 "$NT"); do
  port=$((BASE + i))
  "$DOTNET" "$DLL" probe "http://127.0.0.1:$port" 3 2000 /health 2>/dev/null | grep '## PROBE ' | sed "s/^/## TENANT_PROC_HEALTH_ATTACK label=$LABEL tenant=$i /"
done
wait "$ATK" 2>/dev/null
grep '## ATTACKKA' "$WORK/attack.log" | sed "s/^/## TENANT_PROC_ATTACK label=$LABEL /"
# per-process CPU delta = which tenant consumed the node
i=0
for pid in "${PIDS[@]}"; do
  i=$((i+1)); u1=$(awk '{print $14+$15}' "/proc/$pid/stat" 2>/dev/null || echo 0)
  awk -v u0="${U0[$((i-1))]:-0}" -v u1="$u1" -v s="$SECS" -v l="$LABEL" -v t="$i" 'BEGIN{printf "## TENANT_PROC_CPU label=%s tenant=%s cpu_cores_avg=%.2f\n", l, t, (u1-u0)/100.0/s}'
done
sleep 1
echo "## TENANT_PROC PHASE recovery"
for i in $(seq 1 "$NT"); do
  port=$((BASE + i))
  out=$("$DOTNET" "$DLL" bench "http://127.0.0.1:$port" 8 /api/values - 2>/dev/null | grep '## BENCH' | tail -1)
  echo "## TENANT_PROC_RECOVERY label=$LABEL tenant=$i $out"
done
echo "## TENANT_PROC END label=$LABEL $(date -u +%FT%TZ)"
