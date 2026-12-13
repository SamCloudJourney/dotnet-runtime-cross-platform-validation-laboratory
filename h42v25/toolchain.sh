#!/usr/bin/env bash
# H42V25 toolchain + provenance record for one evidence subdirectory.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
SUB="${H42V25_EVIDENCE_SUBDIR:-local}"
EVID="${H42V25_EVIDENCE_ROOT:-$ROOT/evidence}/$SUB"
VICTIM="$ROOT/work/victim"
OUT="$EVID/toolchain"
mkdir -p "$OUT"
{
  echo "utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "uname=$(uname -a 2>/dev/null)"
  echo "github_run_id=${GITHUB_RUN_ID:-na} github_run_attempt=${GITHUB_RUN_ATTEMPT:-na}"
  echo "github_job=${GITHUB_JOB:-na} github_ref=${GITHUB_REF_NAME:-na} github_sha=${GITHUB_SHA:-na}"
  echo "runner_os=${RUNNER_OS:-na} runner_arch=${RUNNER_ARCH:-na}"
  echo "dotnet_root_env=${DOTNET_ROOT:-unset}"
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
fi
echo "TOOLCHAIN-OK $SUB pinned=$(cat "$OUT/pinned-sdk.txt" 2>/dev/null | tr -d '\r\n')"
