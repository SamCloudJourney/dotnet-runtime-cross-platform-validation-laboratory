#!/usr/bin/env bash
# cell-w23 R3 hop 2: fresh downstream CI runner (no cluster credentials) - artifact-store + cache persistence
# of the resolved secret bundle produced by the victim deploy job. Inert synthetic canaries only.
set -u
WS="${GITHUB_WORKSPACE:?GITHUB_WORKSPACE required}"
echo "=== R3B: downstream CI consumer on a FRESH runner ==="
date -u
echo "R3B_HOST=$(hostname) R3B_UID=$(id -u) R3B_USER=$(id -un)"
echo "R3B_UMASK=$(umask)"
echo "R3B_GH_ACTOR=${GITHUB_ACTOR:-unknown} R3B_GH_RUN=${GITHUB_RUN_ID:-unknown} R3B_GH_WORKFLOW=${GITHUB_WORKFLOW:-unknown}"

echo "=== R3B.1: artifact-store copy (downloaded by this job from the victim job's upload) ==="
DL="$WS/w23-dl"
echo "R3B_ARTIFACT_DL_DIR_PRESENT=$([ -d "$DL" ] && echo yes || echo no)"
echo "R3B_ARTIFACT_DL_FILE_COUNT=$(find "$DL" -type f 2>/dev/null | wc -l)"
chmod -R a+rX "$DL" 2>/dev/null || true
F="$(find "$DL" -name 'values.k8s.yaml' 2>/dev/null | head -1)"
if [ -n "$F" ] && [ -f "$F" ]; then
  echo "R3B_ARTIFACT_OVERRIDE_PRESENT=yes"
  echo "R3B_ARTIFACT_OVERRIDE_SIZE=$(stat -c '%s' "$F")"
  echo "R3B_ARTIFACT_OVERRIDE_MODE=$(stat -c '%a' "$F")"
  echo "R3B_ARTIFACT_OVERRIDE_SHA256=$(sha256sum "$F" | cut -d' ' -f1)"
  echo "R3B_ARTIFACT_CANARY_DB=$([ "$(grep -c "$CANARY_DB" "$F")" -gt 0 ] && echo yes || echo no)"
  echo "R3B_ARTIFACT_CANARY_JWT=$([ "$(grep -c "$CANARY_JWT" "$F")" -gt 0 ] && echo yes || echo no)"
  echo "R3B_ARTIFACT_CANARY_API=$([ "$(grep -c "$CANARY_API" "$F")" -gt 0 ] && echo yes || echo no)"
  echo "R3B_ARTIFACT_CANARY_LINES=$(grep -cE 'CELL-W23R3' "$F" || true)"
  sudo useradd -m -s /bin/bash w23sec >/dev/null 2>&1 || true
  echo "R3B_SECOND_UID=$(id -u w23sec 2>/dev/null)"
  sudo chmod -R a+rX "$DL" 2>/dev/null || true
  if sudo -u w23sec test -r "$F"; then echo "R3B_FRESH_RUNNER_SECOND_UID_READABLE=yes"; else echo "R3B_FRESH_RUNNER_SECOND_UID_READABLE=no"; fi
  sudo -u w23sec cat "$F" > "$WS/r3b-second-uid-copy.txt" 2>/dev/null
  echo "R3B_SECOND_UID_CANARY_LINES=$(grep -cE 'CELL-W23R3' "$WS/r3b-second-uid-copy.txt" 2>/dev/null || echo 0)"
else
  echo "R3B_ARTIFACT_OVERRIDE_PRESENT=no"
fi

echo "=== R3B.2: workflow-cache copy (restored on this fresh runner; survives victim runner destruction) ==="
CR="$WS/w23-cache"
echo "R3B_CACHE_DIR_PRESENT=$([ -d "$CR" ] && echo yes || echo no)"
CF="$(find "$CR" -name 'values.k8s.yaml' 2>/dev/null | head -1)"
if [ -n "$CF" ] && [ -f "$CF" ]; then
  echo "R3B_CACHE_OVERRIDE_PRESENT=yes"
  echo "R3B_CACHE_OVERRIDE_SHA256=$(sha256sum "$CF" | cut -d' ' -f1)"
  echo "R3B_CACHE_CANARY_DB=$([ "$(grep -c "$CANARY_DB" "$CF")" -gt 0 ] && echo yes || echo no)"
  echo "R3B_CACHE_CANARY_JWT=$([ "$(grep -c "$CANARY_JWT" "$CF")" -gt 0 ] && echo yes || echo no)"
  echo "R3B_CACHE_CANARY_API=$([ "$(grep -c "$CANARY_API" "$CF")" -gt 0 ] && echo yes || echo no)"
  echo "R3B_CACHE_EQUALS_ARTIFACT=${CF:+$([ -n "${F:-}" ] && [ "$(sha256sum "$CF" | cut -d' ' -f1)" = "$(sha256sum "$F" | cut -d' ' -f1)" ] && echo yes || echo no)}"
else
  echo "R3B_CACHE_OVERRIDE_PRESENT=no"
fi

echo "=== R3B.3: GitHub artifact-store retention/durability metadata (real service) ==="
GH_TOKEN="${GH_TOKEN:-${GITHUB_TOKEN:-}}" python3 - <<'PY'
import json, os, urllib.request, datetime
tok = os.environ.get("GH_TOKEN", "")
repo = os.environ.get("GITHUB_REPOSITORY", "")
run_id = os.environ.get("GITHUB_RUN_ID", "")
print(f"R3B_ARTIFACT_API_REPO={repo} R3B_ARTIFACT_API_RUN={run_id}")
if not tok or not repo:
    print("R3B_ARTIFACT_API=unavailable")
    raise SystemExit(0)
req = urllib.request.Request(
    f"https://api.github.com/repos/{repo}/actions/runs/{run_id}/artifacts?per_page=100",
    headers={"Authorization": "Bearer " + tok, "Accept": "application/vnd.github+json",
             "X-GitHub-Api-Version": "2022-11-28"})
try:
    with urllib.request.urlopen(req, timeout=30) as r:
        data = json.load(r)
except Exception as e:
    print(f"R3B_ARTIFACT_API=error:{type(e).__name__}")
    raise SystemExit(0)
arts = data.get("artifacts", [])
print(f"R3B_ARTIFACT_API_COUNT={len(arts)}")
def ts(s):
    return datetime.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
for a in arts:
    print(f"R3B_ARTIFACT_NAME={a.get('name')} R3B_ARTIFACT_ID={a.get('id')} R3B_ARTIFACT_SIZE_BYTES={a.get('size_in_bytes')} R3B_ARTIFACT_EXPIRED={a.get('expired')}")
    try:
        c, e = ts(a.get("created_at")), ts(a.get("expires_at"))
        print(f"R3B_ARTIFACT_CREATED_AT={a.get('created_at')} R3B_ARTIFACT_EXPIRES_AT={a.get('expires_at')}")
        print(f"R3B_ARTIFACT_RETENTION_SECONDS={int((e-c).total_seconds())} R3B_ARTIFACT_RETENTION_DAYS={(e-c).days}")
    except Exception:
        pass
PY

echo "=== R3B.4: cleanup (second user removed) ==="
sudo userdel -r w23sec >/dev/null 2>&1 || true
echo "R3B_USERDEL_EXIT=$?"
echo "R3B_DONE"
