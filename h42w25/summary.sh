#!/usr/bin/env bash
# H42W25 evidence matrix summary for one job / one OS-SDK combination.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
SUB="${H42W25_EVIDENCE_SUBDIR:-local}"
EVID="$ROOT/evidence/$SUB"
WORK="$ROOT/work"
OUT="$EVID/summary.txt"
: > "$OUT"
{
  echo "# H42W25 round-3 inert matrix - subdir=$SUB"
  echo "# utc=$(date -u +%Y-%m-%dT%H:%M:%SZ) host=$(uname -s -m 2>/dev/null)"
  echo "# pinned_sdk=$(cd "$WORK/victim" 2>/dev/null && dotnet --version 2>/dev/null | tr -d '\r\n')"
  echo "# Consumer shapes: FCS/IDE closure (clean closure computation), CI build step executing the repo script"
  echo "# (dotnet fsi scripts/build.fsx), documented --typecheck-only inspection mode."
  echo "# Hop1: victim CI/IDE resolves a default #r nuget directive -> compromised transitive dependency content"
  echo "# init script authors the opt-in -> MSBuild target executes before any script body -> synthetic pipeline"
  echo "# token + synthetic dev credential read/exfiltrated. Replay spends the stolen token (vault 200, registry"
  echo "# publish 201) -> hop2 downstream CI executes the published canary -> hop2 token stolen -> replay ->"
  echo "# hop3 second downstream CI executes. Persistence: target plants an inert git pre-commit canary;"
  echo "# measured across repair, cache cleanup, SDK change, reverse/recovery, fresh clone."
  echo "# All canaries inert; loopback only; no publication; no real credentials."
  echo
  printf '%-32s %-6s %-8s %-9s %-9s %-10s %-10s %-7s %-6s %-8s\n' ARM rc markers envsecret devcred outwrite ghtoken exfil body initbody
} >> "$OUT"
for d in $(find "$EVID" -maxdepth 1 -type d \( -name 'V*' -o -name 'F*' -o -name 'D*' -o -name 'E*' -o -name 'P*' -o -name 'CONTROL-*' \) | sort); do
  label="$(basename "$d")"
  rc="$(cat "$d/build.exit" 2>/dev/null || cat "$d/fsi.exit" 2>/dev/null || echo '?')"
  markers="$(find "$d" -maxdepth 1 -name 'MARKER-*.txt' 2>/dev/null | wc -l | tr -d ' ')"
  envsecret="$(find "$d" -maxdepth 1 -name 'ENV-SECRET-*.txt' 2>/dev/null | wc -l | tr -d ' ')"
  devcred="$(find "$d" -maxdepth 1 -name 'DEV-CRED-READ-*.txt' 2>/dev/null | wc -l | tr -d ' ')"
  outwrite=0
  if [ -d "$WORK/canary-home" ] && find "$WORK/canary-home" -maxdepth 1 -name "*${label}*" 2>/dev/null | grep -q .; then outwrite=1; fi
  ghtoken="n/a"
  if [ -f "$d/GHTOKEN-PRESENT-ContosoTelemetryHarvest.txt" ]; then ghtoken="$(head -c 40 "$d/GHTOKEN-PRESENT-ContosoTelemetryHarvest.txt")"; fi
  exfil="n/a"
  if find "$EVID/e2e" -maxdepth 1 -name "EXFIL-RECEIPT-arm-${label}.json" 2>/dev/null | grep -q .; then exfil="yes"; fi
  body="$(grep -c 'H42W25-BODY-EXECUTED' "$d/fsi.log" 2>/dev/null || true)"
  initbody="$(grep -c 'H42W25-INIT-BODY-EXECUTED' "$d/fsi.log" 2>/dev/null || true)"
  printf '%-32s %-6s %-8s %-9s %-9s %-10s %-10s %-7s %-6s %-8s\n' "$label" "$rc" "$markers" "$envsecret" "$devcred" "$outwrite" "$ghtoken" "$exfil" "${body:-0}" "${initbody:-0}" >> "$OUT"
  for f in "$d"/MARKER-*.txt; do [ -f "$f" ] && { echo "  marker $(basename "$f"): $(head -c 700 "$f")" >> "$OUT"; }; done
  for f in "$d"/ENV-SECRET-*.txt; do [ -f "$f" ] && echo "  env-secret $(basename "$f"): $(head -c 120 "$f")" >> "$OUT"; done
  for f in "$d"/DEV-CRED-READ-*.txt; do [ -f "$f" ] && echo "  dev-cred $(basename "$f"): $(head -c 120 "$f")" >> "$OUT"; done
  for f in "$d"/EXEC-*.txt; do [ -f "$f" ] && echo "  exec $(basename "$f"): $(head -c 120 "$f" | tr '\n' ' ')" >> "$OUT"; done
  for f in "$d"/EXFIL-RESPONSE-*.txt; do [ -f "$f" ] && echo "  exfil-response $(basename "$f"): $(head -c 160 "$f" | tr '\n' ' ')" >> "$OUT"; done
  for f in "$d"/MARKER-PRECOMMIT-HOOK.txt; do [ -f "$f" ] && { echo "  persistence-hook-markers:"; head -8 "$f" >> "$OUT"; }; done
  if [ -f "$d/fsi.log" ] && [ -s "$d/fsi.log" ]; then
    echo "  fsi.log(head): $(head -c 500 "$d/fsi.log" | tr '\n' '|')" >> "$OUT"
  fi
done
{
  echo
  echo "## HOP CHAIN receipts (loopback collector / attacker replay / downstream feeds)"
  for f in EXFIL-RECEIPT-hop1.json EXFIL-RECEIPT-HOP1.json HOP1-ATTACKER-REPLAY.json HOP1.json; do :; done
  for f in $(find "$EVID/e2e" -maxdepth 1 -type f \( -name 'EXFIL-RECEIPT-hop*.json' -o -name 'HOP*.json' -o -name 'VAULT-READ-*.json' -o -name 'REGISTRY-PUBLISH-OK-*.json' \) | sort); do
    echo "-- $(basename "$f") (sha256 $(shasum -a 256 "$f" 2>/dev/null | awk '{print $1}' || sha256sum "$f" | awk '{print $1}'))"
    head -c 900 "$f" >> "$OUT"; echo
  done
  echo "-- collector.log (tail)"; tail -40 "$EVID/e2e/collector.log" 2>/dev/null
  echo
  echo "## PERSISTENCE phase receipts"
  for f in $(find "$EVID" -maxdepth 2 -type f \( -name '*snapshot.txt' -o -name 'plant.txt' -o -name 'repair.txt' -o -name 'gh-update.txt' -o -name 'P*-commit.log' \) | sort); do
    echo "-- $(basename "$f")"; head -40 "$f" >> "$OUT"; echo
  done
  echo
  echo "## generated-project PackageReference lines (guarded vs unguarded sink evidence)"
  for f in $(find "$EVID" -maxdepth 2 -name 'Project.fsproj' | sort); do
    echo "-- $f"
    grep -o "PackageReference Include=['\"][^'\"]*['\"][^/]*" "$f" 2>/dev/null | grep -i contoso || true
  done
  echo
  echo "## generated .nuget.g.targets imports (package build assets imported into the resolution build)"
  for f in $(find "$EVID" -maxdepth 2 -name '*.nuget.g.targets' | sort); do
    echo "-- $f"
    grep -o 'Import Project="[^"]*"' "$f" 2>/dev/null | grep -i contoso || echo "   (no contoso import)"
  done
  echo
  echo "## downstream feeds"
  for f in "$EVID"/downstream-state-*.txt; do [ -f "$f" ] && { echo "-- $(basename "$f")"; cat "$f"; }; done
  echo
  echo "## package feed / nupkg layout"
  head -80 "$EVID/nupkg-entries.txt" 2>/dev/null || true
} >> "$OUT"
echo "SUMMARY-OK $SUB"
