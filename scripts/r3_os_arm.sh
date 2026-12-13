#!/bin/bash
# H12 round-3 single-process arm matrix, runnable on Linux x64 / Windows x64 (git bash) / macOS arm64.
# Inert synthetic form bodies only; loopback only; no secrets, no external target, no persistence.
#
# Contract (env):
#   LABEL    scenario label
#   DOTNET   exact dotnet executable (SDK 11.0.101 install root / preinstalled SDK)
#   PUB      publish directory for the train (framework-dependent)
#   RUNTIME  shared-framework version expected (11.0.1 or 10.0.16)
#   OUT      receipt directory
#   ARMS     comma list (default: benign,c8-5,array-c8-5,l8-9,c9-6,chunked-c9-6)
set -uo pipefail
: "${LABEL:?}" "${DOTNET:?}" "${PUB:?}" "${RUNTIME:?}"
OUT=${OUT:-$PWD/out-$LABEL}
PORT=${PORT:-18123}
WORK=$OUT/work
mkdir -p "$WORK"
BASE="http://127.0.0.1:$PORT"
ARMS=${ARMS:-benign,c8-5,array-c8-5,l8-9,c9-6,chunked-c9-6}
winpath() { if [ "${RUNNER_OS:-}" = "Windows" ]; then cygpath -w "$1"; else printf '%s' "$1"; fi; }
hashf() { (sha256sum "$1" 2>/dev/null || shasum -a 256 "$1" 2>/dev/null) | cut -d' ' -f1; }

# ---- inert synthetic form bodies (no business content, no data) -----------------------------
# NOTE: bash arithmetic loops only (no `seq`): BSD seq on macOS emits a decreasing sequence when the
# first argument exceeds the last, which corrupted the nested bodies on the macOS runner in the first
# round-3 run (c8-5/c9-6 bound 0 instances there). Fixed for the rerun.
gen_n() { # depth n root leaf outfile : depth+1 value levels of n values, leaf at deepest level
  local depth=$1 n=$2 root=$3 leaf=$4 out=$5 j k key
  : > "$out"
  for ((j = 0; j <= depth; j++)); do
    key="$root"
    for ((k = 1; k <= j; k++)); do key="$key.a"; done
    for ((i = 1; i <= n; i++)); do printf '%s=v&' "$key" >> "$out"; done
  done
  key="$root"; for ((k = 1; k <= depth; k++)); do key="$key.a"; done
  printf '%s.%s=n' "$key" "$leaf" >> "$out"
}
gen_l8() { # round-2 shape: levels=8, count=9 -> 1,883 B, 48,427,560 instances
  local levels=$1 count=$2 out=$3 key="roots" j i leaf
  : > "$out"
  for ((j = 1; j <= levels; j++)); do
    for ((i = 1; i <= count; i++)); do printf '%s=v&' "$key" >> "$out"; done
    key="$key.Next"
  done
  leaf="roots"; for ((j = 1; j <= levels - 1; j++)); do leaf="$leaf.Next"; done
  printf '%s.Name=n' "$leaf" >> "$out"
}
gen_orders_benign() { printf 'orders=x&orders.Lines=y&orders.Lines.Tags=t&orders.Lines.Tags.Name=n' > "$1"; }
gen_scalar() { printf 'nums=7' > "$1"; for ((i = 1; i <= 999; i++)); do printf '&nums=7' >> "$1"; done; }

gen_orders_benign "$WORK/benign.form"
gen_n 8 5 r b "$WORK/c8-5.form"            # /c8: 9 levels x 5 -> 2,441,405 instances, ~670 B
gen_n 9 6 r b "$WORK/c9-6.form"            # /c9: 10 levels x 6 -> 72,559,410 instances, ~803 B
gen_l8 8 9 "$WORK/l8-9.form"               # /l8: round-2 1,883 B shape -> 48,427,560 instances
gen_scalar "$WORK/scalar.form"

echo "OS_ARM label=$LABEL runtime=$RUNTIME arms=$ARMS uname=$(uname -a) nproc=$(nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo '?')" \
     "mem_bytes=$( (sysctl -n hw.memsize 2>/dev/null || awk '/MemTotal/{print $2*1024}' /proc/meminfo 2>/dev/null || echo 0) )"
for f in benign c8-5 c9-6 l8-9 scalar; do
  echo "OS_ARM_FORM label=$LABEL form=$f bytes=$(wc -c < "$WORK/$f.form") values=$(tr -cd '=' < "$WORK/$f.form" | wc -c | tr -d ' ') sha256=$(hashf "$WORK/$f.form")"
done
echo "OS_ARM_ENV_EXPECT label=$LABEL runtime=$RUNTIME"

export ASPNETCORE_URLS="$BASE" ASPNETCORE_ENVIRONMENT=Production DOTNET_CLI_TELEMETRY_OPTOUT=1
export DOTNET_NOLOGO=1 DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1 DOTNET_ROLL_FORWARD=LatestPatch
"$DOTNET" "$(winpath "$PUB/CellH12R3.dll")" > "$WORK/server.log" 2>&1 &
SPID=$!
cleanup() { kill "$SPID" 2>/dev/null || true; }
trap cleanup EXIT

READY=0
for ((i = 1; i <= 240; i++)); do
  code=$(curl -s -m 2 -o /dev/null -w '%{http_code}' "$BASE/healthz" 2>/dev/null || true)
  if [ "$code" = "200" ]; then READY=1; break; fi
  kill -0 "$SPID" 2>/dev/null || break
  sleep 0.25
done
if [ "$READY" != "1" ]; then
  echo "OS_ARM_FAIL label=$LABEL stage=start http=$code"
  tail -30 "$WORK/server.log"
  exit 0
fi

curl -s -m 10 "$BASE/env" > "$WORK/env.json"
echo "OS_ARM_RUNTIME label=$LABEL $(grep -o '\"runtimeVersion\":\"[^\"]*\"' "$WORK/env.json" | head -1) $(grep -o '\"framework\":\"[^\"]*\"' "$WORK/env.json" | head -1) $(grep -o '\"os\":\"[^\"]*\"' "$WORK/env.json" | head -1) $(grep -o '\"arch\":\"[^\"]*\"' "$WORK/env.json" | head -1)"
echo "OS_ARM_MVC label=$LABEL $(grep -o '\"mvcSha256\":\"[a-f0-9]*\"' "$WORK/env.json" | head -1)"
echo "OS_ARM_LIMITS label=$LABEL $(grep -o '\"limits\":{[^}]*}' "$WORK/env.json" | head -1)"

post() { # path formfile outfile  -> prints "<http> <time_total>"
  local path=$1 file=$2 out=$3
  curl -s -m 900 -o "$(winpath "$out")" -w '%{http_code} %{time_total}' -X POST \
    -H 'Content-Type: application/x-www-form-urlencoded' \
    --data-binary "@$(winpath "$file")" "$BASE$path" 2>/dev/null || echo "000 0"
}
post_chunked() { # path formfile outfile -> chunked transfer (-H Transfer-Encoding), no Content-Length
  local path=$1 file=$2 out=$3
  curl -s -m 900 -o "$(winpath "$out")" -w '%{http_code} %{time_total}' -X POST \
    -H 'Content-Type: application/x-www-form-urlencoded' \
    -H 'Transfer-Encoding: chunked' -H 'Content-Length:' \
    --data-binary "@$(winpath "$file")" "$BASE$path" 2>/dev/null || echo "000 0"
}
extract() { # file -> "instances=.. cpuMs=.. allocMB=.. http_status_body=.."
  local f=$1 inst cpu alloc
  inst=$(grep -o '"totalInstances":[0-9]*' "$f" 2>/dev/null | head -1 | cut -d: -f2)
  cpu=$(grep -o '"cpuMs":[0-9.]*' "$f" 2>/dev/null | head -1 | cut -d: -f2)
  alloc=$(grep -o '"allocBytes":[0-9]*' "$f" 2>/dev/null | head -1 | cut -d: -f2)
  if [ -n "$alloc" ]; then alloc=$((alloc / 1000000)); fi
  echo "instances=${inst:-na} cpuMs=${cpu:-na} allocMB=${alloc:-na}"
}

has_arm() { local want=$1 a; IFS=','; for a in $ARMS; do [ "$a" = "$want" ] && return 0; done; return 1; }

if has_arm benign; then res=$(post /orders "$WORK/benign.form" "$WORK/r-benign.json"); echo "OS_ARM_RESULT label=$LABEL arm=benign http_time=$res $(extract "$WORK/r-benign.json") bytes=$(wc -c < "$WORK/benign.form")"; fi
if has_arm c8-5; then res=$(post /c8 "$WORK/c8-5.form" "$WORK/r-c8.json"); echo "OS_ARM_RESULT label=$LABEL arm=c8-5 http_time=$res $(extract "$WORK/r-c8.json") bytes=$(wc -c < "$WORK/c8-5.form")"; fi
if has_arm array-c8-5; then res=$(post /c8-array "$WORK/c8-5.form" "$WORK/r-array.json"); echo "OS_ARM_RESULT label=$LABEL arm=array-c8-5 http_time=$res $(extract "$WORK/r-array.json") bytes=$(wc -c < "$WORK/c8-5.form")"; fi
if has_arm l8-9; then res=$(post /l8 "$WORK/l8-9.form" "$WORK/r-l8.json"); echo "OS_ARM_RESULT label=$LABEL arm=l8-9 http_time=$res $(extract "$WORK/r-l8.json") bytes=$(wc -c < "$WORK/l8-9.form")"; fi
if has_arm c9-6; then res=$(post /c9 "$WORK/c9-6.form" "$WORK/r-c9.json"); echo "OS_ARM_RESULT label=$LABEL arm=c9-6 http_time=$res $(extract "$WORK/r-c9.json") bytes=$(wc -c < "$WORK/c9-6.form")"; fi
if has_arm chunked-c9-6; then res=$(post_chunked /c9 "$WORK/c9-6.form" "$WORK/r-c9-chunked.json"); echo "OS_ARM_RESULT label=$LABEL arm=chunked-c9-6 http_time=$res $(extract "$WORK/r-c9-chunked.json") bytes=$(wc -c < "$WORK/c9-6.form")"; fi
if has_arm scalar; then res=$(post /scalar "$WORK/scalar.form" "$WORK/r-scalar.json"); echo "OS_ARM_RESULT label=$LABEL arm=scalar http_time=$res $(extract "$WORK/r-scalar.json") bytes=$(wc -c < "$WORK/scalar.form")"; fi

echo "OS_ARM_DONE label=$LABEL"
