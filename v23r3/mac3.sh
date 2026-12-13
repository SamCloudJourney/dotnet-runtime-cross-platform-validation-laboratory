#!/usr/bin/env bash
# Inert macOS round-3 arm for cell-w23 (synthetic canaries only; no real secret, no external service).
# NEW AXES vs round 2: REAL Helm 4 consumer parity on macOS (previously a stated gap: no real Helm
# preinstalled on the macOS runner), second local macOS user, owner-only fix-equivalent consumption,
# umask/hardened-home controls, and file-vs-directory mode receipts on APFS.
set -u
CELL="${CELL:-/tmp/w23mac}"; rm -rf "$CELL"; mkdir -p "$CELL/bin"
echo "ARM=macos-round3"
date -u
uname -a
echo "MACOS_HOST=$(hostname)"
id
echo "UMASK=$(umask)"
echo "DOTNET=$(dotnet --version 2>&1 | head -1)"
echo "MACOS_PRODUCT_VERSION=17.0.1"

echo "=== R3M.1: real Helm 4 (consumer parity - closes the round-2/4 macOS gap) ==="
if ! command -v helm >/dev/null 2>&1; then
  curl -fsSL --retry 3 -o "$CELL/helm.tgz" https://get.helm.sh/helm-v4.3.2-darwin-arm64.tar.gz 2>/dev/null || true
  if [ -s "$CELL/helm.tgz" ]; then
    tar -xzf "$CELL/helm.tgz" -C "$CELL" 2>/dev/null || true
    if [ -f "$CELL/darwin-arm64/helm" ]; then cp "$CELL/darwin-arm64/helm" "$CELL/bin/helm"; chmod 755 "$CELL/bin/helm"; fi
  fi
fi
if ! command -v helm >/dev/null 2>&1 && [ -x "$CELL/bin/helm" ]; then export PATH="$CELL/bin:$PATH"; fi
if ! command -v helm >/dev/null 2>&1; then
  echo "MACOS_HELM_DOWNLOAD=failed"
  if command -v brew >/dev/null 2>&1; then brew install helm >/dev/null 2>&1 || true; fi
fi
if command -v helm >/dev/null 2>&1; then
  echo "MACOS_HELM_PRESENT=yes"
  echo "MACOS_HELM_VERSION=$(helm version --short 2>&1 | head -1)"
else
  echo "MACOS_HELM_PRESENT=no"
fi

echo "=== R3M.2: shipped-package AppHost build (17.0.1) ==="
W="$CELL/w"; mkdir -p "$W/proj"
sed -e "s/@VER@/17.0.1/g" -e "s/@KVER@/17.0.1/g" v23r3/apphost.csproj.template > "$W/proj/apphost.csproj"
cp v23r3/Program.cs "$W/proj/Program.cs"
( cd "$W/proj" && dotnet build apphost.csproj -v minimal > build.log 2>&1 ); echo "R3M_BUILD_EXIT=$?"
tail -3 "$W/proj/build.log"
if [ ! -f "$W/proj/bin/Debug/net10.0/apphost.dll" ]; then echo "R3M_BUILD_FAILED_ABORT=yes"; exit 0; fi

echo "=== R3M.3: second local macOS user (standard user, own uid) ==="
sudo dscl . -create /Users/w23mac 2>/dev/null || true
sudo dscl . -create /Users/w23mac UserShell /bin/bash 2>/dev/null || true
sudo dscl . -create /Users/w23mac RealName "w23mac" 2>/dev/null || true
sudo dscl . -create /Users/w23mac UniqueID 1002 2>/dev/null || true
sudo dscl . -create /Users/w23mac PrimaryGroupID 20 2>/dev/null || true
sudo dscl . -create /Users/w23mac NFSHomeDirectory /Users/w23mac 2>/dev/null || true
echo "R3M_SECOND_USER_UID=$(id -u w23mac 2>/dev/null)"

run_prepare() { # $1 out dir, $2 log
  ( cd "$W/proj" && env Parameters__dbpassword="$CANARY_DB" Parameters__jwtsigningkey="$CANARY_JWT" \
      Parameters__apikey="$CANARY_API" dotnet exec bin/Debug/net10.0/apphost.dll \
      --operation publish --step prepare-k8s --output-path "$1" --yes > "$2" 2>&1 )
  echo "R3M_PREPARE_EXIT=$?"
}

echo "=== R3M.4: victim deploy prepare, traversable /tmp root, default umask ==="
OUT="$CELL/out"
( umask 0022; run_prepare "$OUT" "$W/prepare.log" )
grep -E "Aspire AppHost version|parameter values saved|Successfully generated" "$W/prepare.log" | sort -u | head -4
F="$OUT/values.k8s.yaml"
if [ -f "$F" ]; then
  stat -f 'R3M_OVERRIDE_MODE=%Lp R3M_OVERRIDE_OWNER=%Su:%Sg R3M_OVERRIDE_SIZE=%z' "$F"
  stat -f 'R3M_OVERRIDE_DIR_MODE=%Lp' "$OUT"
  echo "R3M_OVERRIDE_SHA256=$(shasum -a 256 "$F" | cut -d' ' -f1)"
  echo 'R3M_OVERRIDE_CONTENT<<'; cat "$F"; echo '>>'
  echo "R3M_CANARY_DB=$([ "$(grep -c "$CANARY_DB" "$F")" -gt 0 ] && echo yes || echo no)"
  echo "R3M_CANARY_JWT=$([ "$(grep -c "$CANARY_JWT" "$F")" -gt 0 ] && echo yes || echo no)"
  echo "R3M_CANARY_API=$([ "$(grep -c "$CANARY_API" "$F")" -gt 0 ] && echo yes || echo no)"
  if sudo -u w23mac /bin/test -r "$F"; then echo "R3M_SECOND_USER_READABLE=yes"; else echo "R3M_SECOND_USER_READABLE=no"; fi
  sudo -u w23mac /bin/cat "$F" > "$CELL/second-user-copy.txt" 2>/dev/null
  echo "R3M_SECOND_USER_CANARY_LINES=$(grep -cE 'CELL-W23R3M' "$CELL/second-user-copy.txt" 2>/dev/null || echo 0)"
  echo "R3M_VICTIM_HOME_MODE=$(stat -f '%Lp' "$HOME")"
  echo "R3M_VICTIM_HOME_GROUP=$(stat -f '%Sg' "$HOME")"
  echo "R3M_SECOND_USER_GROUPS=$(id -Gn w23mac 2>/dev/null | tr ' ' ',')"
else
  echo "R3M_OVERRIDE_ABSENT=yes"
fi

echo '--- R3M.5: real Helm 4 consumer renders the resolved canaries (macOS consumer parity) ---'
if command -v helm >/dev/null 2>&1; then
  ( cd "$OUT" && helm template production . --namespace default -f values.yaml -f values.k8s.yaml > "$CELL/render.yaml" 2>&1 )
  echo "R3M_RENDER_EXIT=$?"
  echo "R3M_RENDER_CANARY_DB=$([ "$(grep -c "$CANARY_DB" "$CELL/render.yaml" 2>/dev/null)" -gt 0 ] && echo yes || echo no)"
  echo "R3M_RENDER_CANARY_JWT=$([ "$(grep -c "$CANARY_JWT" "$CELL/render.yaml" 2>/dev/null)" -gt 0 ] && echo yes || echo no)"
  echo "R3M_RENDER_CANARY_API=$([ "$(grep -c "$CANARY_API" "$CELL/render.yaml" 2>/dev/null)" -gt 0 ] && echo yes || echo no)"
  echo "R3M_RENDER_SECRET_OBJECTS=$(grep -c '^kind: Secret' "$CELL/render.yaml" 2>/dev/null || echo 0)"
  echo '--- one-factor consumer baseline: chart without the deploy override ---'
  ( cd "$OUT" && helm template production . --namespace default -f values.yaml > "$CELL/render-nooverride.yaml" 2>&1 )
  echo "R3M_RENDER_WITHOUT_OVERRIDE_EXIT=$?"
  echo "R3M_RENDER_WITHOUT_OVERRIDE_CANARY_DB=$([ "$(grep -c "$CANARY_DB" "$CELL/render-nooverride.yaml" 2>/dev/null)" -gt 0 ] && echo yes || echo no)"
else
  echo "R3M_RENDER_EXIT=not_measured_helm_absent"
fi

echo '--- R3M.6: fix-equivalent 0600 override is still consumed by real Helm; second user denied ---'
FIXDIR="$CELL/fixchart"; rm -rf "$FIXDIR"; cp -R "$OUT" "$FIXDIR" 2>/dev/null
chmod 600 "$FIXDIR/values.k8s.yaml" 2>/dev/null
echo "R3M_FIX600_MODE=$(stat -f '%Lp' "$FIXDIR/values.k8s.yaml" 2>/dev/null)"
if sudo -u w23mac /bin/test -r "$FIXDIR/values.k8s.yaml"; then echo "R3M_FIX600_SECOND_USER_READABLE=yes"; else echo "R3M_FIX600_SECOND_USER_READABLE=no"; fi
if command -v helm >/dev/null 2>&1; then
  ( cd "$FIXDIR" && helm template production . --namespace default -f values.yaml -f values.k8s.yaml > "$CELL/render-fix600.yaml" 2>&1 )
  echo "R3M_RENDER_FIX600_EXIT=$?"
  echo "R3M_RENDER_FIX600_CANARY_DB=$([ "$(grep -c "$CANARY_DB" "$CELL/render-fix600.yaml" 2>/dev/null)" -gt 0 ] && echo yes || echo no)"
fi

echo '--- R3M.7: controls - umask 077 / hardened home ancestor / repair+recovery ---'
rm -rf "$CELL/out-umask077"
( umask 077; run_prepare "$CELL/out-umask077" "$W/umask077.log" )
echo "R3M_UMASK077_MODE=$(stat -f '%Lp' "$CELL/out-umask077/values.k8s.yaml" 2>/dev/null)"
if sudo -u w23mac /bin/test -r "$CELL/out-umask077/values.k8s.yaml"; then echo "R3M_UMASK077_SECOND_USER_READABLE=yes"; else echo "R3M_UMASK077_SECOND_USER_READABLE=no"; fi
cp "$F" "$CELL/repair-0600.yaml" 2>/dev/null; chmod 600 "$CELL/repair-0600.yaml"
if sudo -u w23mac /bin/test -r "$CELL/repair-0600.yaml"; then echo "R3M_REPAIR600_SECOND_USER_READABLE=yes"; else echo "R3M_REPAIR600_SECOND_USER_READABLE=no"; fi
chmod 644 "$CELL/repair-0600.yaml"
if sudo -u w23mac /bin/test -r "$CELL/repair-0600.yaml"; then echo "R3M_RECOVERY644_SECOND_USER_READABLE=yes"; else echo "R3M_RECOVERY644_SECOND_USER_READABLE=no"; fi
HOME_OUT="$HOME/w23-home-out"
run_prepare "$HOME_OUT" "$W/homeasc.log" >/dev/null
echo "R3M_HOME_ANCESTOR_FILE_MODE=$(stat -f '%Lp' "$HOME_OUT/values.k8s.yaml" 2>/dev/null)"
if sudo -u w23mac /bin/test -r "$HOME_OUT/values.k8s.yaml"; then echo "R3M_HOME_ANCESTOR_SECOND_USER_READABLE=yes"; else echo "R3M_HOME_ANCESTOR_SECOND_USER_READABLE=no"; fi

echo "=== R3M.8: cleanup (second user removed in-run) ==="
sudo dscl . -delete /Users/w23mac 2>/dev/null || true
echo "R3M_USERDEL_EXIT=$?"
rm -rf "$CELL" "$HOME_OUT" 2>/dev/null
echo "R3M_DONE"
