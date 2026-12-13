#!/usr/bin/env bash
# Inert macOS arm for cell-v23 (synthetic canaries only; no real secret, no external service).
# Measures the shipped Aspire.Hosting.Kubernetes 17.0.1 deploy-prepare writer on APFS:
# the created values.k8s.yaml mode, whether a SECOND local macOS user can read the resolved secrets,
# and the repair / umask / hardened-home / recovery controls. No cluster, no Helm cluster call.
set -u
CELL="${CELL:-/tmp/w23mac}"; mkdir -p "$CELL/bin"
echo "ARM=macos"
date -u
uname -a
id
echo "UMASK=$(umask)"
echo "DOTNET=$(dotnet --version 2>&1 | head -1)"
if ! command -v helm >/dev/null 2>&1; then
  cat > "$CELL/bin/helm" <<'SH'
#!/bin/bash
if [ "${1:-}" = "version" ]; then echo "v4.3.2+inert-mac-shim"; exit 0; fi
echo "HELM_SHIM_INERT"; exit 0
SH
  chmod 755 "$CELL/bin/helm"; export PATH="$CELL/bin:$PATH"
  echo "HELM_PREINSTALLED=no HELM_SHIM=inert"
else
  echo "HELM_PREINSTALLED=yes"
  helm version --short 2>&1 | head -1
fi

echo "=== STEP 1: shipped-package AppHost build (17.0.1) ==="
W="$CELL/w"; mkdir -p "$W/proj"
sed -e "s/@VER@/17.0.1/g" -e "s/@KVER@/17.0.1/g" v23r3/apphost.csproj.template > "$W/proj/apphost.csproj"
cp v23r3/Program.cs "$W/proj/Program.cs"
( cd "$W/proj" && dotnet build apphost.csproj -v minimal > build.log 2>&1 )
echo "BUILD_EXIT=$?"
grep -E "warning|error" "$W/proj/build.log" | head -3
tail -3 "$W/proj/build.log"
if [ ! -f "$W/proj/bin/Debug/net10.0/apphost.dll" ]; then echo "BUILD_FAILED_ARM_ABORT=yes"; exit 0; fi

echo "=== STEP 2: second local macOS user (standard user) ==="
sudo dscl . -create /Users/v23mac 2>/dev/null || true
sudo dscl . -create /Users/v23mac UserShell /bin/bash 2>/dev/null || true
sudo dscl . -create /Users/v23mac RealName "v23mac" 2>/dev/null || true
sudo dscl . -create /Users/v23mac UniqueID 1002 2>/dev/null || true
sudo dscl . -create /Users/v23mac PrimaryGroupID 20 2>/dev/null || true
sudo dscl . -create /Users/v23mac NFSHomeDirectory /Users/v23mac 2>/dev/null || true
echo "SECOND_USER_EXIT=$?"
echo "SECOND_USER_UID=$(id -u v23mac 2>/dev/null)"

run_prepare() { # $1 output dir, $2 log
  ( cd "$W/proj" && env Parameters__dbpassword="$CANARY_DB" Parameters__jwtsigningkey="$CANARY_JWT" \
      Parameters__apikey="$CANARY_API" dotnet exec bin/Debug/net10.0/apphost.dll \
      --operation publish --step prepare-k8s --output-path "$1" --yes > "$2" 2>&1 )
  echo "PREPARE_EXIT=$?"
}

echo "=== STEP 3: victim deploy prepare, traversable /tmp root, default umask ==="
OUT="$CELL/out"; rm -rf "$OUT"
( umask 0022; run_prepare "$OUT" "$W/prepare.log" )
grep -E "Aspire AppHost version|parameter values saved|Successfully generated" "$W/prepare.log" | sort -u | head -4
F="$OUT/values.k8s.yaml"
if [ -f "$F" ]; then
  stat -f 'MACOS_OVERRIDE_MODE=%Lp MACOS_OVERRIDE_OWNER=%Su:%Sg MACOS_OVERRIDE_SIZE=%z' "$F"
  echo "MACOS_OVERRIDE_SHA256=$(shasum -a 256 "$F" | cut -d' ' -f1)"
  echo 'MACOS_OVERRIDE_CONTENT<<'; cat "$F"; echo '>>'
  echo "MACOS_CANARY_DB=$([ "$(grep -c "$CANARY_DB" "$F")" -gt 0 ] && echo yes || echo no)"
  echo "MACOS_CANARY_JWT=$([ "$(grep -c "$CANARY_JWT" "$F")" -gt 0 ] && echo yes || echo no)"
  echo "MACOS_CANARY_API=$([ "$(grep -c "$CANARY_API" "$F")" -gt 0 ] && echo yes || echo no)"
  if sudo -u v23mac /bin/test -r "$F"; then echo "MACOS_SECOND_USER_READABLE=yes"; else echo "MACOS_SECOND_USER_READABLE=no"; fi
  sudo -u v23mac /bin/cat "$F" > "$CELL/second-user-copy.txt" 2>/dev/null
  echo "MACOS_SECOND_USER_CANARY_LINES=$(grep -cE 'CELL-W23' "$CELL/second-user-copy.txt" 2>/dev/null)"
else
  echo "MACOS_OVERRIDE_ABSENT=yes"
fi

echo '--- control: repair 0600 / recovery 0644 ---'
cp "$F" "$CELL/repair-0600.yaml" 2>/dev/null; chmod 600 "$CELL/repair-0600.yaml"
if sudo -u v23mac /bin/test -r "$CELL/repair-0600.yaml"; then echo "MACOS_REPAIR_600_SECOND_USER_READABLE=yes"; else echo "MACOS_REPAIR_600_SECOND_USER_READABLE=no"; fi
chmod 644 "$CELL/repair-0600.yaml"
if sudo -u v23mac /bin/test -r "$CELL/repair-0600.yaml"; then echo "MACOS_RECOVERY_644_SECOND_USER_READABLE=yes"; else echo "MACOS_RECOVERY_644_SECOND_USER_READABLE=no"; fi
echo '--- control: reverse - product prepare under umask 077 ---'
rm -rf "$CELL/out-umask077"
( umask 077; run_prepare "$CELL/out-umask077" "$W/umask077.log" )
stat -f 'MACOS_UMASK077_MODE=%Lp' "$CELL/out-umask077/values.k8s.yaml" 2>/dev/null
if sudo -u v23mac /bin/test -r "$CELL/out-umask077/values.k8s.yaml"; then echo "MACOS_UMASK077_SECOND_USER_READABLE=yes"; else echo "MACOS_UMASK077_SECOND_USER_READABLE=no"; fi
echo '--- control: hardened user home ancestor ---'
HOME_OUT="$HOME/v23-home-out"
run_prepare "$HOME_OUT" "$W/homeasc.log" >/dev/null
stat -f 'MACOS_VICTIM_HOME_MODE=%Lp' "$HOME" 2>/dev/null
stat -f 'MACOS_HOME_ANCESTOR_MODE=%Lp' "$HOME_OUT/values.k8s.yaml" 2>/dev/null
if sudo -u v23mac /bin/test -r "$HOME_OUT/values.k8s.yaml"; then echo "MACOS_HOME_ANCESTOR_SECOND_USER_READABLE=yes"; else echo "MACOS_HOME_ANCESTOR_SECOND_USER_READABLE=no"; fi
echo '--- consumer parity: real helm template if helm exists ---'
if command -v helm >/dev/null 2>&1; then
  ( cd "$OUT" && helm template production . --namespace default -f values.yaml -f values.k8s.yaml > "$CELL/render.yaml" 2>&1 )
  echo "MACOS_RENDER_EXIT=$?"
  echo "MACOS_RENDER_CANARY_DB=$([ "$(grep -c "$CANARY_DB" "$CELL/render.yaml" 2>/dev/null)" -gt 0 ] && echo yes || echo no)"
fi
echo "=== STEP 4: cleanup (second user removed in-run) ==="
sudo dscl . -delete /Users/v23mac 2>/dev/null || true
echo "MACOS_USERDEL_EXIT=$?"
rm -rf "$CELL" "$HOME_OUT" 2>/dev/null
echo "MACOS_TEARDOWN_DONE"
