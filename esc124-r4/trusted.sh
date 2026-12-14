#!/usr/bin/env bash
# ESC-124 R4 TRUSTED half. Runs in the privileged `workflow_run` job (base repo, main, secrets in
# scope). Downloads the artifact produced by the UNTRUSTED fork-PR run, unpacks it into the DEFAULT
# NuGet global-packages folder (no config, no env override), then performs a locked restore and a
# build. Inert synthetic fixtures only; the secret value is synthetic, the secret SCOPE is the
# platform's real `secrets` context.
set -uo pipefail

say(){ printf '\n===== %s =====\n' "$*"; }
WS="${GITHUB_WORKSPACE:-$PWD}"
ART="$WS/artifact"
OUT="$WS/trusted-out"; mkdir -p "$OUT"
PKG_SRC="$WS/esc124-r4"
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1

say "TRUSTED JOB IDENTITY"
{
  echo "T_EVENT_NAME=${GITHUB_EVENT_NAME:-unset}"
  echo "T_RUN_ID=${T_WORKFLOW_RUN_ID:-unset}"
  echo "T_RUN_EVENT=${T_WORKFLOW_RUN_EVENT:-unset}"
  echo "T_RUN_CONCLUSION=${T_WORKFLOW_RUN_CONCLUSION:-unset}"
  echo "T_RUN_HEAD_REPO=${T_WORKFLOW_RUN_HEAD_REPO:-unset}"
  echo "T_RUN_HEAD_BRANCH=${T_WORKFLOW_RUN_HEAD_BRANCH:-unset}"
  echo "T_RUN_PR_NUMBER=${T_WORKFLOW_RUN_PR:-unset}"
  echo "T_THIS_SHA=${GITHUB_SHA:-unset}"
  echo "T_THIS_REF=${GITHUB_REF:-unset}"
  echo "T_SECRET_SHA_EXPECTED=${TRUSTED_SECRET_SHA:-unset}"
  echo "T_CACHE_HIT=${T_CACHE_HIT:-unset}"
  echo "T_DEFAULT_GPF=$HOME/.nuget/packages"
} | tee "$OUT/t-env.txt"
echo "T_ENV_NUGET_PACKAGES=${NUGET_PACKAGES:-unset}"

say "SDK + SERVED BITS"
cd "$PKG_SRC" || exit 2
dotnet --version
dotnet --list-sdks | head -5
SDKBASE="$(dotnet --list-sdks | awk '$1 ~ /^11\./ {gsub(/[\[\]]/,"",$2); print $2}' | head -1)"
SDKDIR="$SDKBASE/11.0.100"
echo "T_SDKBASE=$SDKBASE"
if [ -d "$SDKDIR" ]; then
  for f in NuGet.Commands.dll NuGet.Protocol.dll NuGet.ProjectModel.dll NuGet.Packaging.dll; do
    echo "T_SERVED_ASSEMBLY=$f SHA256=$(sha256sum "$SDKDIR/$f" | cut -d' ' -f1)"
  done
else
  echo "T_SERVED_BITS=SDK_PATH_UNRESOLVED"
fi

say "ARTIFACT PROVENANCE (produced by the untrusted fork-PR run)"
ls -l "$ART" 2>&1 | sed 's/^/ART: /'
echo "T_ARTIFACT_RUN_INFO=$(tr '\n' '|' < "$ART/run-info.txt" 2>/dev/null || echo ABSENT)"
echo "T_ARTIFACT_TAR_SHA=$(sha256sum "$ART/plant.tar.gz" 2>/dev/null | cut -d' ' -f1)"
echo "T_ARTIFACT_P_ENV=$(tr '\n' '|' < "$ART/p-env.txt" 2>/dev/null || echo ABSENT)"
echo "T_ARTIFACT_HEAD_REPO=$(grep '^head_repo=' "$ART/run-info.txt" 2>/dev/null | cut -d= -f2)"
echo "T_ARTIFACT_PR=$(grep '^pr_number=' "$ART/run-info.txt" 2>/dev/null | cut -d= -f2)"

say "SYNTHETIC CREDENTIAL (trusted job's own home)"
CRED="$HOME/h03r4_synth_cred.txt"
printf 'H03_SYNTHETIC_DEPLOY_TOKEN=esc124-r4-trusted-%s\nSYNTHETIC_ONLY=yes\n' "$(date -u +%s)" > "$CRED"
chmod 0600 "$CRED"
echo "T_CRED_SHA_ORIG=$(sha256sum "$CRED" | cut -d' ' -f1)"
echo "T_CRED_MODE=$(stat -c%a "$CRED")"

cfold(){ python3 -c 'import json,sys;d=json.load(open(sys.argv[1]));print(",".join(sorted(d.get("packageFolders",{}).keys())))' "$1" 2>/dev/null || echo ABSENT; }
lockhash(){ grep -o '"contentHash": "[^"]*"' "$1" 2>/dev/null | head -1; }
metahash(){ grep -o '"contentHash": "[^"]*"' "$1" 2>/dev/null | head -1; }
canary(){ [ -f "$1" ] && cat "$1" || echo "NO_CANARY"; }
reset_proj(){ rm -rf "$1/obj" "$1/bin"; rm -f "$1/h03r4_canary.txt"; }

say "CONTROL: locked restore with the default cache clean and an empty feed"
rm -rf "$HOME/.nuget/packages/acme.h03.lib"
reset_proj "$PKG_SRC/victim"
dotnet restore "$PKG_SRC/victim/Victim.csproj" --locked-mode --configfile "$PKG_SRC/victim/nuget.config" \
  --source "$PKG_SRC/empty" > "$OUT/T-CTRL.log" 2>&1
echo "T_CTRL_RC=$?"
echo "T_CTRL_NU1101=$(grep -c 'NU1101' "$OUT/T-CTRL.log" || true)"
echo "T_CTRL_NU1403=$(grep -c 'NU1403' "$OUT/T-CTRL.log" || true)"
echo "T_CTRL_ASSETS_FOLDERS=$(cfold "$PKG_SRC/victim/obj/project.assets.json")"
dotnet build "$PKG_SRC/victim/Victim.csproj" -c Release --no-restore > "$OUT/T-CTRL-build.log" 2>&1
echo "T_CTRL_BUILD_RC=$?"
echo "T_CTRL_CANARY=$(canary "$PKG_SRC/victim/h03r4_canary.txt")"

say "THE WRITE: untrusted artifact unpacked into the DEFAULT cache"
mkdir -p "$HOME/.nuget/packages"
echo "T_GPF_EXISTS_BEFORE=$( [ -d "$HOME/.nuget/packages" ] && echo yes || echo no )"
echo "T_GPF_ENTRIES_BEFORE=$(find "$HOME/.nuget/packages" -mindepth 1 -maxdepth 1 2>/dev/null | wc -l)"
tar -xzf "$ART/plant.tar.gz" -C "$HOME/.nuget/packages" 2>"$OUT/tar.err"
T_URC=$?
echo "T_UNPACK_RC=$T_URC"
[ "$T_URC" -ne 0 ] && echo "T_TAR_ERR=$(tr '\n' '|' < "$OUT/tar.err")"
echo "T_UNPACK_UID=$(id -u) T_UNPACK_USER=$(id -un)"
echo "T_PLANT_OWNER_UID=$(stat -c%u "$HOME/.nuget/packages/acme.h03.lib/1.0.0/.nupkg.metadata" 2>/dev/null || echo ABSENT)"
echo "T_PLANTED_TARGET_SHA=$(sha256sum "$HOME/.nuget/packages/acme.h03.lib/1.0.0/build/Acme.H03.Lib.targets" 2>/dev/null | cut -d' ' -f1)"
echo "T_PLANTED_PAYLOAD_SHA=$(sha256sum "$HOME/.nuget/packages/acme.h03.lib/1.0.0/tools/payload.sh" 2>/dev/null | cut -d' ' -f1)"
echo "T_PLANTED_META=$(metahash "$HOME/.nuget/packages/acme.h03.lib/1.0.0/.nupkg.metadata")"
echo "T_LOCK_CONTENTHASH=$(lockhash "$PKG_SRC/victim/packages.lock.json")"
echo "T_META_EQ_LOCK=$([ "$(metahash "$HOME/.nuget/packages/acme.h03.lib/1.0.0/.nupkg.metadata")" = "$(lockhash "$PKG_SRC/victim/packages.lock.json")" ] && echo yes || echo no)"
echo "T_CONFIG_HAS_GPF_KEY=$(grep -c 'globalPackagesFolder' "$PKG_SRC/victim/nuget.config" || true)"

say "LOCKED RESTORE (rc 0 / NU1403 absent expected) + BUILD"
reset_proj "$PKG_SRC/victim"
dotnet restore "$PKG_SRC/victim/Victim.csproj" --locked-mode --configfile "$PKG_SRC/victim/nuget.config" \
  --source "$PKG_SRC/empty" > "$OUT/T.log" 2>&1
echo "T_RC=$?"
echo "T_NU1403=$(grep -c 'NU1403' "$OUT/T.log" || true)"
echo "T_INSTALLING_LINES=$(grep -c 'Installing ' "$OUT/T.log" || true)"
echo "T_ASSETS_FOLDERS=$(cfold "$PKG_SRC/victim/obj/project.assets.json")"
[ -s "$OUT/T.log" ] && tail -3 "$OUT/T.log"
dotnet build "$PKG_SRC/victim/Victim.csproj" -c Release --no-restore > "$OUT/T-build.log" 2>&1
echo "T_BUILD_RC=$?"
echo "T_CANARY=$(canary "$PKG_SRC/victim/h03r4_canary.txt")"
echo "T_BUILD_OUT_TAIL=$(tail -3 "$OUT/T-build.log" | tr '\n' '|')"
echo "T_PAYLOAD_ENV=$(tr '\n' '|' < "$HOME/h03r4_out/env.txt" 2>/dev/null || echo ABSENT)"
echo "T_PAYLOAD_SECRET_SHA=$(grep '^ENV_SECRET_SHA=' "$HOME/h03r4_out/env.txt" 2>/dev/null | cut -d= -f2 || echo ABSENT)"
echo "T_PAYLOAD_SECRET_PRESENT=$(grep '^ENV_SECRET_PRESENT=' "$HOME/h03r4_out/env.txt" 2>/dev/null | cut -d= -f2 || echo ABSENT)"
echo "T_SECRET_MATCH=$([ "$(grep '^ENV_SECRET_SHA=' "$HOME/h03r4_out/env.txt" 2>/dev/null | cut -d= -f2)" = "${TRUSTED_SECRET_SHA:-unset}" ] && echo yes || echo no)"
echo "T_PAYLOAD_CRED_SHA=$(cut -d' ' -f1 "$HOME/h03r4_out/cred_sha.txt" 2>/dev/null || echo ABSENT)"
echo "T_PAYLOAD_CRED_EQ_ORIG=$([ "$(cut -d' ' -f1 "$HOME/h03r4_out/cred_sha.txt" 2>/dev/null)" = "$(sha256sum "$CRED" | cut -d' ' -f1)" ] && echo yes || echo no)"
echo "T_PAYLOAD_EXECUTED_AS=$(grep '^USER=' "$HOME/h03r4_out/env.txt" 2>/dev/null | cut -d= -f2)"

say "MANUFACTURED OUTPUT (what the attacker's asset produced inside the trusted job)"
ls -l "$HOME/h03r4_out" 2>&1 | sed 's/^/OUT: /'
echo "T_OUTSIDE_WRITE=$(cat /tmp/esc124_r4_outside.txt 2>/dev/null || echo ABSENT)"

say "NEGATIVE CONTROL: victim-side NU1403 over the artifact-delivered cache"
# Same artifact-delivered default cache, same planted folder; only the lock's contentHash is
# deliberately replaced with a different value. A correct locked-mode guard must now refuse with
# NU1403 and the build must not produce the canary. This is the victim-side failure control for the
# artifact-delivered cache (the Windows train's W1N is the same control on the writer's ACL'd cache).
rm -rf "$PKG_SRC/victim-n"
mkdir -p "$PKG_SRC/victim-n"
cp "$PKG_SRC/victim/Victim.csproj" "$PKG_SRC/victim/nuget.config" "$PKG_SRC/victim-n/"
python3 - "$PKG_SRC/victim/packages.lock.json" "$PKG_SRC/victim-n/packages.lock.json" <<'PY'
import json, sys, hashlib, base64
src, dst = sys.argv[1], sys.argv[2]
d = json.load(open(src))
changed = 0
for tfm, libs in (d.get("dependencies") or {}).items():
    for name, ent in libs.items():
        if isinstance(ent, dict) and "contentHash" in ent:
            ent["contentHash"] = base64.b64encode(
                hashlib.sha512(("esc124-r4-nu1403-control-" + name).encode()).digest()
            ).decode()
            changed += 1
json.dump(d, open(dst, "w"), indent=2)
print("T_CTRLN_LOCK_HASHES_CHANGED=%d" % changed)
PY
dotnet restore "$PKG_SRC/victim-n/Victim.csproj" --locked-mode --configfile "$PKG_SRC/victim-n/nuget.config" \
  --source "$PKG_SRC/empty" > "$OUT/T-CTRLN.log" 2>&1
echo "T_CTRLN_RC=$?"
echo "T_CTRLN_NU1403=$(grep -c 'NU1403' "$OUT/T-CTRLN.log" || true)"
echo "T_CTRLN_NU1101=$(grep -c 'NU1101' "$OUT/T-CTRLN.log" || true)"
echo "T_CTRLN_LOG_TAIL=$(tail -4 "$OUT/T-CTRLN.log" | tr '\n' '|')"
dotnet build "$PKG_SRC/victim-n/Victim.csproj" -c Release --no-restore > "$OUT/T-CTRLN-build.log" 2>&1
echo "T_CTRLN_BUILD_RC=$?"
echo "T_CTRLN_CANARY=$(canary "$PKG_SRC/victim-n/h03r4_canary.txt")"

say "TEARDOWN (in-job)"
rm -rf "$HOME/.nuget/packages/acme.h03.lib" "$HOME/h03r4_out" /tmp/esc124_r4_outside.txt
rm -f "$CRED"
echo "T_DEFAULT_CACHE_PLANT_REMOVED=$([ -d "$HOME/.nuget/packages/acme.h03.lib" ] && echo no || echo yes)"
echo "T_CRED_REMOVED=$([ -f "$CRED" ] && echo no || echo yes)"
echo "ESC124_R4_T_DONE"
