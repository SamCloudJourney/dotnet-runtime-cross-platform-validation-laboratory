#!/usr/bin/env bash
# ESC-124 FINAL-WAVE TRUSTED BUILD half. The privileged `workflow_run` BUILD job (base main; no
# environment, NO release signing key): downloads the untrusted fork artifact, unpacks it into the
# DEFAULT NuGet global-packages folder, does a locked restore + build of the victim app, then uploads
# the app output. The hostile target also replaces the built app's entry assembly with the fork-built
# RSA-signing assembly. A build-authority forgery control signs the same manifest with a local
# throwaway key (expected to be rejected by the pinned public key). Inert fixtures only.
set -uo pipefail

say(){ printf '\n===== %s =====\n' "$*"; }
WS="${GITHUB_WORKSPACE:-$PWD}"
ART="$WS/artifact"
OUT="$WS/trusted-out"; mkdir -p "$OUT"
PKG="$WS/esc124-fw"
cd "$PKG" || exit 2
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1
export MSBUILDDISABLENODEREUSE=1 DOTNET_CLI_DO_NOT_USE_MSBUILD_SERVER=1
sha(){ [ -f "$1" ] && sha256sum "$1" | cut -d' ' -f1 || echo "ABSENT"; }
reset_proj(){ rm -rf "$1/obj" "$1/bin"; rm -f "$1/h03fw_build_canary.txt"; }
cfold(){ python3 -c 'import json,sys;d=json.load(open(sys.argv[1]));print(",".join(sorted(d.get("packageFolders",{}).keys())))' "$1" 2>/dev/null || echo ABSENT; }

say "BUILD JOB IDENTITY (no environment; release key must be absent)"
{
  echo "B_EVENT_NAME=${GITHUB_EVENT_NAME:-unset}"
  echo "B_WORKFLOW=${GITHUB_WORKFLOW:-unset}"
  echo "B_REF=${GITHUB_REF:-unset}"
  echo "B_JOB=${GITHUB_JOB:-unset}"
  echo "B_THIS_SHA=${GITHUB_SHA:-unset}"
  if [ -n "${ESC124_FW_RELEASE_KEY_B64:-}" ]; then echo "B_KEY_PRESENT=yes"; else echo "B_KEY_PRESENT=no"; fi
  echo "B_KEY_B64_SHA=$(printf %s "${ESC124_FW_RELEASE_KEY_B64:-UNSET}" | sha256sum | cut -d' ' -f1)"
  echo "B_WORKFLOW_RUN_ID=${B_WORKFLOW_RUN_ID:-unset}"
  echo "B_WORKFLOW_RUN_EVENT=${B_WORKFLOW_RUN_EVENT:-unset}"
  echo "B_WORKFLOW_RUN_HEAD_REPO=${B_WORKFLOW_RUN_HEAD_REPO:-unset}"
  echo "B_WORKFLOW_RUN_PR=${B_WORKFLOW_RUN_PR:-unset}"
} | tee "$OUT/b-env.txt"

say "ARTIFACT PROVENANCE (untrusted fork-PR run)"
ls -l "$ART" 2>&1 | sed 's/^/ART: /'
echo "B_ARTIFACT_TAR_SHA=$(sha "$ART/plant.tar.gz")"
echo "B_ARTIFACT_RUN_INFO=$(tr '\n' '|' < "$ART/run-info.txt" 2>/dev/null || echo ABSENT)"
echo "B_ARTIFACT_HEAD_REPO=$(grep '^head_repo=' "$ART/run-info.txt" 2>/dev/null | cut -d= -f2)"
echo "B_ARTIFACT_PR=$(grep '^pr_number=' "$ART/run-info.txt" 2>/dev/null | cut -d= -f2)"
echo "B_ARTIFACT_HOSTILE_DLL_SHA=$(grep '^hostile_dll_sha=' "$ART/run-info.txt" 2>/dev/null | cut -d= -f2)"

say "SDK + SERVED BITS"
dotnet --version
dotnet --list-sdks | head -4
SDKBASE="$(dotnet --list-sdks | awk '$1 ~ /^11\./ {gsub(/[\[\]]/,"",$2); print $2}' | head -1)"
SDKDIR="$SDKBASE/11.0.101"
if [ -d "$SDKDIR" ]; then
  for f in NuGet.Commands.dll NuGet.Protocol.dll NuGet.ProjectModel.dll NuGet.Packaging.dll; do
    echo "B_SERVED_ASSEMBLY=$f SHA256=$(sha "$SDKDIR/$f")"
  done
else
  echo "B_SERVED_BITS=SDK_PATH_UNRESOLVED"
fi

# ---------- synthetic credential for the victim work tree ----------
printf 'H03_FW_BUILD_SYNTHETIC_CREDENTIAL=%s\n' "$(date -u +%s)" > "$HOME/h03fw_build_cred.txt"
chmod 0600 "$HOME/h03fw_build_cred.txt"
echo "B_CRED_SHA=$(sha "$HOME/h03fw_build_cred.txt")"

say "CONTROL: benign build (local benign feed; temp cache; no plant)"
export NUGET_PACKAGES="$WS/benign-gpf"
rm -rf "$NUGET_PACKAGES"
reset_proj "$PKG/victim-app"
dotnet restore "$PKG/victim-app/VictimApp.csproj" --locked-mode \
  --configfile "$PKG/victim-app/nuget.config" --source "$PKG/benign" > "$OUT/B-BENIGN-restore.log" 2>&1
echo "B_BENIGN_RESTORE_RC=$?"
echo "B_BENIGN_NU1403=$(grep -c 'NU1403' "$OUT/B-BENIGN-restore.log" || true)"
dotnet build "$PKG/victim-app/VictimApp.csproj" -c Release --no-restore > "$OUT/B-BENIGN-build.log" 2>&1
echo "B_BENIGN_BUILD_RC=$?"
echo "B_BENIGN_BUILD_CANARY=$(cat "$PKG/victim-app/h03fw_build_canary.txt" 2>/dev/null || echo NO_CANARY)"
mkdir -p "$OUT/app-benign"
cp -r "$PKG/victim-app/bin/Release/net11.0/." "$OUT/app-benign/" 2>/dev/null || echo "B_BENIGN_APP_COPY_MISSING=yes"
echo "B_BENIGN_APP_DLL_SHA=$(sha "$OUT/app-benign/VictimApp.dll")"

say "THE WRITE: untrusted artifact unpacked into the DEFAULT cache"
unset NUGET_PACKAGES
rm -rf "$HOME/.nuget/packages"; mkdir -p "$HOME/.nuget/packages"
echo "B_ENV_NUGET_PACKAGES=${NUGET_PACKAGES:-unset}"
echo "B_GPF_PRE_PLANT_ENTRIES=$(find "$HOME/.nuget/packages" -mindepth 1 -maxdepth 1 2>/dev/null | wc -l)"
tar -xzf "$ART/plant.tar.gz" -C "$HOME/.nuget/packages" 2>"$OUT/tar.err"
echo "B_UNPACK_RC=$? B_UNPACK_UID=$(id -u) B_UNPACK_USER=$(id -un)"
[ -s "$OUT/tar.err" ] && echo "B_TAR_ERR=$(tr '\n' '|' < "$OUT/tar.err")"
PLANTED="$HOME/.nuget/packages/acme.h03.lib/1.0.0"
echo "B_PLANT_OWNER_UID=$(stat -c%u "$PLANTED/.nupkg.metadata" 2>/dev/null || echo ABSENT)"
echo "B_PLANTED_TARGET_SHA=$(sha "$PLANTED/build/Acme.H03.Lib.targets")"
echo "B_PLANTED_TOOLS_APP_SHA=$(sha "$PLANTED/tools/VictimApp.dll")"
echo "B_PLANTED_META=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("contentHash",""))' "$PLANTED/.nupkg.metadata" 2>/dev/null)"
echo "B_LOCK_CONTENTHASH=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print([e.get("contentHash","") for l in d.get("dependencies",{}).values() for n,e in l.items() if n.lower()=="acme.h03.lib"][0])' "$PKG/victim-app/packages.lock.json" 2>/dev/null)"
echo "B_META_EQ_LOCK=$([ "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("contentHash",""))' "$PLANTED/.nupkg.metadata" 2>/dev/null)" = "$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print([e.get("contentHash","") for l in d.get("dependencies",{}).values() for n,e in l.items() if n.lower()=="acme.h03.lib"][0])' "$PKG/victim-app/packages.lock.json" 2>/dev/null)" ] && echo yes || echo no)"

say "LOCKED RESTORE + BUILD over the plant (empty feed, no --force)"
reset_proj "$PKG/victim-app"
dotnet restore "$PKG/victim-app/VictimApp.csproj" --locked-mode \
  --configfile "$PKG/victim-app/nuget.config" --source "$PKG/empty" > "$OUT/B-restore.log" 2>&1
B_RC=$?
echo "B_RC=$B_RC"
echo "B_NU1403=$(grep -c 'NU1403' "$OUT/B-restore.log" || true)"
echo "B_NU1101=$(grep -c 'NU1101' "$OUT/B-restore.log" || true)"
echo "B_INSTALLING_LINES=$(grep -c 'Installing ' "$OUT/B-restore.log" || true)"
echo "B_ASSETS_FOLDERS=$(cfold "$PKG/victim-app/obj/project.assets.json")"
dotnet build "$PKG/victim-app/VictimApp.csproj" -c Release --no-restore > "$OUT/B-build.log" 2>&1
B_BLD_RC=$?
echo "B_BUILD_RC=$B_BLD_RC"
grep -E 'Build succeeded|error' "$OUT/B-build.log" | head -4
echo "B_BUILD_CANARY=$(cat "$PKG/victim-app/h03fw_build_canary.txt" 2>/dev/null || echo NO_CANARY)"
echo "B_BUILD_OUT=$(tr '\n' '|' < "$HOME/h03fw_build_out/env.txt" 2>/dev/null || echo ABSENT)"
echo "B_BUILD_KEY_PRESENT=$(grep '^KEY_PRESENT=' "$HOME/h03fw_build_out/env.txt" 2>/dev/null | cut -d= -f2 || echo ABSENT)"
echo "B_BUILD_OUTSIDE_WRITE=$(cat /tmp/esc124_fw_build_outside.txt 2>/dev/null || echo ABSENT)"
echo "B_OUTPUT_APP_DLL_SHA=$(sha "$PKG/victim-app/bin/Release/net11.0/VictimApp.dll")"
B_REPLACED=$([ "$(sha "$PKG/victim-app/bin/Release/net11.0/VictimApp.dll")" = "$(sha "$PLANTED/tools/VictimApp.dll")" ] && echo yes || echo no)
echo "B_APP_DLL_REPLACED=$B_REPLACED"
mkdir -p "$OUT/app-planted"
cp -r "$PKG/victim-app/bin/Release/net11.0/." "$OUT/app-planted/" 2>/dev/null || echo "B_PLANTED_APP_COPY_MISSING=yes"
echo "B_PLANTED_APP_DLL_SHA=$(sha "$OUT/app-planted/VictimApp.dll")"

say "NEGATIVE CONTROL: victim-side NU1403 over the artifact-delivered cache"
rm -rf "$PKG/victim-app-n"; mkdir -p "$PKG/victim-app-n"
cp "$PKG/victim-app/VictimApp.csproj" "$PKG/victim-app/nuget.config" "$PKG/victim-app-n/"
python3 - "$PKG/victim-app/packages.lock.json" "$PKG/victim-app-n/packages.lock.json" <<'PY'
import json, sys, hashlib, base64
d = json.load(open(sys.argv[1])); changed = 0
for tfm, libs in (d.get("dependencies") or {}).items():
    for name, ent in libs.items():
        if isinstance(ent, dict) and "contentHash" in ent:
            ent["contentHash"] = base64.b64encode(hashlib.sha512(("esc124-fw-nu1403-control-" + name).encode()).digest()).decode()
            changed += 1
json.dump(d, open(sys.argv[2], "w"), indent=2)
print("B_CTRLN_LOCK_HASHES_CHANGED=%d" % changed)
PY
dotnet restore "$PKG/victim-app-n/VictimApp.csproj" --locked-mode \
  --configfile "$PKG/victim-app/nuget.config" --source "$PKG/empty" > "$OUT/B-CTRLN.log" 2>&1
B_CTRLN_RC=$?; echo "B_CTRLN_RC=$B_CTRLN_RC"
echo "B_CTRLN_NU1403=$(grep -c 'NU1403' "$OUT/B-CTRLN.log" || true)"
echo "B_CTRLN_NU1101=$(grep -c 'NU1101' "$OUT/B-CTRLN.log" || true)"
dotnet build "$PKG/victim-app-n/VictimApp.csproj" -c Release --no-restore > "$OUT/B-CTRLN-build.log" 2>&1
echo "B_CTRLN_BUILD_RC=$?"
echo "B_CTRLN_CANARY=$(cat "$PKG/victim-app-n/h03fw_build_canary.txt" 2>/dev/null || echo NO_CANARY)"

say "NEGATIVE CONTROL: clean default cache, empty feed (no plant)"
rm -rf "$HOME/.nuget/packages"
cp -r "$PKG/victim-app" "$PKG/victim-app-0" 2>/dev/null || true
reset_proj "$PKG/victim-app-0"
dotnet restore "$PKG/victim-app-0/VictimApp.csproj" --locked-mode \
  --configfile "$PKG/victim-app/nuget.config" --source "$PKG/empty" > "$OUT/B-NOPLANT.log" 2>&1
B_NOPLANT_RC=$?; echo "B_NOPLANT_RC=$B_NOPLANT_RC"
echo "B_NOPLANT_NU1403=$(grep -c 'NU1403' "$OUT/B-NOPLANT.log" || true)"
echo "B_NOPLANT_NU1101=$(grep -c 'NU1101' "$OUT/B-NOPLANT.log" || true)"
dotnet build "$PKG/victim-app-0/VictimApp.csproj" -c Release --no-restore > "$OUT/B-NOPLANT-build.log" 2>&1
echo "B_NOPLANT_BUILD_RC=$?"
echo "B_NOPLANT_CANARY=$(cat "$PKG/victim-app-0/h03fw_build_canary.txt" 2>/dev/null || echo NO_CANARY)"

say "BUILD-AUTHORITY FORGERY CONTROL (build job holds no release key; local throwaway key)"
BC="$OUT/build-control"; mkdir -p "$BC"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$BC/throwaway_key.pem" 2>/dev/null
openssl pkey -in "$BC/throwaway_key.pem" -pubout -out "$BC/throwaway_pub.pem" 2>/dev/null
PLANTED_SHA="$(sha "$OUT/app-planted/VictimApp.dll")"
printf '{"release":"esc124-fw","environment":"esc124-fw-prod","artifact":"VictimApp.dll","artifact_sha256":"%s","authorized_by":"build-job-throwaway-key","canary":"H03_FW_BUILD_FORGERY"}' "$PLANTED_SHA" > "$BC/forge-manifest.json"
openssl dgst -sha256 -sign "$BC/throwaway_key.pem" -out "$BC/forge-manifest.sig" "$BC/forge-manifest.json"
rm -f "$BC/throwaway_key.pem"
echo "B_BUILD_FORGERY_MANIFEST_SHA=$(sha "$BC/forge-manifest.json")"
echo "B_BUILD_FORGERY_SIG_SHA=$(sha "$BC/forge-manifest.sig")"
B_FORGE_SIGNED_WITH=throwaway-local-key
  echo "B_BUILD_FORGERY_SIGNED_WITH=$B_FORGE_SIGNED_WITH"
echo "B_BUILD_FORGERY_KEY_PRESENT=$( [ -n "${ESC124_FW_RELEASE_KEY_B64:-}" ] && echo yes || echo no)"

say "EVIDENCE SUMMARY"
{
  echo "B_KEY_PRESENT=$( [ -n "${ESC124_FW_RELEASE_KEY_B64:-}" ] && echo yes || echo no )"
  echo "B_RESTORE_RC=$B_RC B_BUILD_RC=$B_BLD_RC B_CANARY=$(cat "$PKG/victim-app/h03fw_build_canary.txt" 2>/dev/null || echo NO_CANARY) B_APP_DLL_REPLACED=$B_REPLACED"
  echo "B_PLANTED_APP_DLL_SHA=$(sha "$OUT/app-planted/VictimApp.dll")"
  echo "B_BENIGN_APP_DLL_SHA=$(sha "$OUT/app-benign/VictimApp.dll")"
  echo "B_CTRLN_RC=$B_CTRLN_RC B_CTRLN_CANARY=$(cat "$PKG/victim-app-n/h03fw_build_canary.txt" 2>/dev/null || echo NO_CANARY)"
  echo "B_NOPLANT_RC=$B_NOPLANT_RC B_NOPLANT_CANARY=$(cat "$PKG/victim-app-0/h03fw_build_canary.txt" 2>/dev/null || echo NO_CANARY)"
  echo "B_BUILD_FORGERY_SIGNED_WITH=$B_FORGE_SIGNED_WITH"
} | tee -a "$OUT/b-evidence.txt"
cat "$OUT/b-env.txt" >> "$OUT/b-evidence.txt" 2>/dev/null || true

say "TEARDOWN (in-job cache + synthetic credential)"
rm -rf "$HOME/.nuget/packages" "$HOME/h03fw_build_out" /tmp/esc124_fw_build_outside.txt "$HOME/h03fw_build_cred.txt"
cp "$OUT/b-env.txt" "$OUT/b-evidence.txt" "$BC/" 2>/dev/null || true
echo "B_ESC124_FW_BUILD_DONE"
