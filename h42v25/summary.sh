#!/usr/bin/env bash
# H42V25 round-2 evidence matrix summary for one job / one OS-SDK combination.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
SUB="${H42V25_EVIDENCE_SUBDIR:-local}"
EVID="${H42V25_EVIDENCE_ROOT:-$ROOT/evidence}/$SUB"
WORK="${H42V25_WORK:-$ROOT/work}"
OUT="$EVID/summary.txt"
sh() { if command -v shasum >/dev/null 2>&1; then shasum -a 256 "$@" | awk '{print $1}'; else sha256sum "$@" | awk '{print $1}'; fi; }
: > "$OUT"
{
  echo "# H42V25 round-2 inert escalation matrix — subdir=$SUB"
  echo "# utc=$(date -u +%Y-%m-%dT%H:%M:%SZ) host=$(uname -s -m 2>/dev/null) run_sdk=${H42_RUN_SDK:-na}"
  echo "# pinned_sdk=$(cd "$WORK/victim" 2>/dev/null && dotnet --version 2>/dev/null | tr -d '\r\n')"
  echo "# Chain: compromised transitive package -> package-content-authored opt-in -> MSBuild target runs inert"
  echo "# payload before any script body -> synthetic CI secrets + developer credentials read -> loopback exfil"
  echo "# -> attacker replay (mint token, cross-tenant read, fleet deploy, DB write, REAL NuGet publish to a real"
  echo "# HTTP feed) -> downstream victim restores published package over HTTP and executes it again."
  echo "# All canaries inert; loopback only; no publication; no real credentials."
  echo
  printf '%-38s %-5s %-8s %-9s %-8s %-9s %-11s %-9s %-8s %-6s\n' ARM rc markers envsecret devcred outwrite ghtoken exfilrecv body initbody
} >> "$OUT"
for d in $(find "$EVID" -maxdepth 1 -type d \( -name 'V*' -o -name 'F*' -o -name 'D*' -o -name 'CI-GREEN-FCS*' -o -name 'P1-*' -o -name 'R0-*' -o -name 'R1-*' -o -name 'W1-*' -o -name 'CONTROL-*' \) | sort); do
  label="$(basename "$d")"
  rc="$(cat "$d/build.exit" 2>/dev/null || cat "$d/fsi.exit" 2>/dev/null || echo '?')"
  markers="$(find "$d" -maxdepth 1 -name 'MARKER-*.txt' 2>/dev/null | wc -l | tr -d ' ')"
  envsecret="$(find "$d" -maxdepth 1 -name 'ENV-SECRETS-*.json' 2>/dev/null | wc -l | tr -d ' ')"
  devcred="$(find "$d" -maxdepth 1 -name 'DEV-CRED-READ-*.txt' 2>/dev/null | wc -l | tr -d ' ')"
  outwrite=0
  if [ -d "$WORK/canary-home" ] && find "$WORK/canary-home" -maxdepth 2 -name "*${label}*" 2>/dev/null | grep -q .; then outwrite=1; fi
  ghtoken="n/a"
  if [ -f "$d/GHTOKEN-PRESENT-ContosoTelemetryHarvest.txt" ]; then ghtoken="$(head -c 24 "$d/GHTOKEN-PRESENT-ContosoTelemetryHarvest.txt")"; fi
  exfil="n/a"
  if [ -f "$EVID/e2e/EXFIL-RECEIPT.json" ] && [ "$label" = "F1-FCS-hostile-e2e" ]; then exfil="yes"; fi
  body="$(grep -c 'H42V25-BODY-EXECUTED' "$d/fsi.log" 2>/dev/null || true)"
  initbody="$(grep -c 'H42V25-INIT-BODY-EXECUTED' "$d/fsi.log" 2>/dev/null || true)"
  printf '%-38s %-5s %-8s %-9s %-8s %-9s %-11s %-9s %-8s %-6s\n' "$label" "$rc" "$markers" "$envsecret" "$devcred" "$outwrite" "$ghtoken" "$exfil" "${body:-0}" "${initbody:-0}" >> "$OUT"
  for f in "$d"/MARKER-*.txt; do [ -f "$f" ] && echo "  marker $(basename "$f"): $(head -c 700 "$f")" >> "$OUT"; done
  for f in "$d"/EXEC-*.txt; do [ -f "$f" ] && echo "  exec $(basename "$f"): $(head -c 120 "$f" | tr '\n' ' ')" >> "$OUT"; done
  for f in "$d"/EXFIL-RESPONSE-*.txt; do [ -f "$f" ] && echo "  exfil-response $(basename "$f"): $(head -c 150 "$f" | tr '\n' ' ')" >> "$OUT"; done
  if [ -f "$d/fsi.log" ] && [ -s "$d/fsi.log" ]; then
    echo "  fsi.log(head): $(head -c 600 "$d/fsi.log" | tr '\n' '|')" >> "$OUT"
  fi
done
{
  echo
  echo "## Parallel / capacity arms"
  cat "$EVID"/PARALLEL-*.txt 2>/dev/null || echo "  (none)"
  echo
  echo "## Realistic CI pipeline (unattended reading)"
  cat "$EVID/CI-GREEN/CI-GREEN.txt" 2>/dev/null || echo "  (none)"
  echo
  echo "## Durability / persistence / recovery"
  cat "$EVID/PERSIST-CACHE/PERSIST-CACHE.txt" 2>/dev/null || true
  cat "$EVID/PERSIST-HOOK/PERSIST-HOOK.txt" 2>/dev/null || true
  cat "$EVID/RECOVERY/RECOVERY.txt" 2>/dev/null || true
  cat "$EVID/CRASH/CRASH.txt" 2>/dev/null || true
  cat "$EVID/RESOURCE/RESOURCE.txt" 2>/dev/null || true
  echo
  echo "## End-to-end chain receipts (loopback services / attacker replay / downstream)"
  for f in BLAST-RADIUS.json PUBLISH-VERIFY.json OAUTH-MINTED-TOKEN.json VAULT-READ-OK.json DEPLOY-OK.json DB-WRITE-OK.json EXFIL-RECEIPT.json; do
    for base in "$EVID/e2e" "$EVID/work/services"; do
      if [ -f "$base/$f" ]; then
        echo "-- $f (sha256 $(sh "$base/$f"))" >> "$OUT"; head -c 1200 "$base/$f" >> "$OUT"; echo >> "$OUT"
      fi
    done
  done
  echo "-- attacker replay log"; cat "$EVID/e2e/attacker-replay.txt" 2>/dev/null | tail -40 || true
  echo
  echo "## Generated throwaway resolution project: PackageReference lines (guarded vs unguarded sink)"
  for f in $(find "$EVID" -maxdepth 3 -name 'Project.fsproj' | sort); do
    echo "-- $f"
    grep -o "PackageReference Include='[^']*'[^/]*" "$f" 2>/dev/null | grep -i contoso || true
  done
  echo
  echo "## Generated .nuget.g.targets imports (package build assets imported into the resolution build)"
  for f in $(find "$EVID" -maxdepth 3 -name '*.nuget.g.targets' | sort); do
    echo "-- $f"
    grep -o 'Import Project="[^"]*"' "$f" 2>/dev/null | grep -i contoso || echo "   (no contoso import)"
  done
  echo
  echo "## Real HTTP feed logs (download by victim restore / publish by attacker replay)"
  echo "-- feed1 (public mirror; victim restore downloads)"; head -12 "$EVID/feed1.log" 2>/dev/null || true
  echo "-- feed2 (protected feed; publish + downstream restore)"; tail -20 "$EVID/feed2.log" 2>/dev/null || true
  echo
  echo "## DB dump after privileged writes (real SQLite rows)"
  head -60 "$EVID/db-dump.txt" 2>/dev/null || true
  echo
  echo "## package feed / nupkg layout"
  cat "$EVID/nupkg-entries.txt" 2>/dev/null || true
} >> "$OUT"
echo "SUMMARY-OK $SUB"
