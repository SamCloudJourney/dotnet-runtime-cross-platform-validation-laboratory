#!/usr/bin/env bash
# H42W25 toolchain + provenance record for one evidence subdirectory.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
SUB="${H42W25_EVIDENCE_SUBDIR:-local}"
EVID="$ROOT/evidence/$SUB"
VICTIM="$ROOT/work/victim"
OUT="$EVID/toolchain"
mkdir -p "$OUT"
{
  echo "utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "uname=$(uname -a 2>/dev/null)"
  echo "github_run_id=${GITHUB_RUN_ID:-na} github_run_attempt=${GITHUB_RUN_ATTEMPT:-na}"
  echo "github_job=${GITHUB_JOB:-na} github_ref=${GITHUB_REF_NAME:-na} github_sha=${GITHUB_SHA:-na}"
  echo "runner_os=${RUNNER_OS:-na} runner_arch=${RUNNER_ARCH:-na}"
  echo "runner_name=${RUNNER_NAME:-na}"
  echo "dotnet_root_env=${DOTNET_ROOT:-unset}"
  echo "python=$(python3 --version 2>&1 | head -1)"
  echo "git=$(git --version 2>&1 | head -1)"
} > "$OUT/provenance.txt" 2>&1
( dotnet --version; echo "--- list-sdks ---"; dotnet --list-sdks ) > "$OUT/sdks.txt" 2>&1
dotnet --info > "$OUT/dotnet-info.txt" 2>&1 || true
( dotnet fsi --help 2>&1 || true ) > "$OUT/fsi-help.txt"
grep -n -i -A1 "typecheck-only" "$OUT/fsi-help.txt" > "$OUT/fsi-typecheck-only.txt" 2>&1 || true
( cd "$VICTIM" 2>/dev/null && dotnet --version ) > "$OUT/pinned-sdk.txt" 2>&1 || true
cp "$VICTIM/global.json" "$OUT/global.json" 2>/dev/null || true
DLL="$(awk -v v="$(cat "$OUT/pinned-sdk.txt" 2>/dev/null | tr -d '\r\n')" 'index($0, v " [")==1 { s=$0; sub(/^[^[]*\[/,"",s); sub(/\].*/,"",s); print s "/" v "/FSharp/FSharp.DependencyManager.Nuget.dll"; exit }' < <(dotnet --list-sdks))"
if [ -n "${DLL:-}" ] && [ -f "$DLL" ]; then
  { echo "dll=$DLL"; shasum -a 256 "$DLL" 2>/dev/null || sha256sum "$DLL"; } > "$OUT/served-dependency-manager-dll.txt"
  fcsl="$(dirname "$DLL")/FSharp.Compiler.Service.dll"
  if [ -f "$fcsl" ]; then { echo "dll=$fcsl"; shasum -a 256 "$fcsl" 2>/dev/null || sha256sum "$fcsl"; } > "$OUT/served-fcs-dll.txt"; fi
fi
echo "TOOLCHAIN-OK $SUB pinned=$(cat "$OUT/pinned-sdk.txt" 2>/dev/null | tr -d '\r\n')"
