#!/usr/bin/env bash
# ESC-124 FINAL-WAVE DEPLOYMENT (cross-authority) half. Runs in a protected environment with an
# environment-scoped, production-shaped RSA-2048 release signing key (base64 PEM) and a deployment
# branch policy. It downloads ONLY the built-app artifacts from the trusted build job (no plant, no
# restore, no package cache), runs the benign built app (control), then runs the planted-build app
# (which carries the fork-built assembly). The deploy job also performs the production-shaped
# legitimate release signing with the key; the fork-built app uses the same environment-held key to
# sign a FORGED release manifest. The verifier job checks both against the pinned public key.
set -uo pipefail

say(){ printf '\n===== %s =====\n' "$*"; }
WS="${GITHUB_WORKSPACE:-$PWD}"
OUT="$WS/deploy-out"; mkdir -p "$OUT/legit" "$OUT/benign" "$OUT/planted" "$OUT/evidence"
PKG="$WS/esc124-fw"
sha(){ [ -f "$1" ] && sha256sum "$1" | cut -d' ' -f1 || echo "ABSENT"; }
cd "$PKG" || exit 2
KEYFILE="$RUNNER_TEMP/esc124_fw_release_key.pem"
: > "$OUT/evidence/d-env.txt"

say "DEPLOY JOB IDENTITY (environment-scoped production-shaped release signing key)"
{
  echo "D_EVENT_NAME=${GITHUB_EVENT_NAME:-unset}"
  echo "D_WORKFLOW=${GITHUB_WORKFLOW:-unset}"
  echo "D_REF=${GITHUB_REF:-unset}"
  echo "D_JOB=${GITHUB_JOB:-unset}"
  echo "D_ENVIRONMENT_NAME=${FW_ENVIRONMENT:-unset}"
  echo "D_ENV_HAS_REVIEWERS=${FW_ENV_HAS_REVIEWERS:-unset}"
  if [ -n "${ESC124_FW_RELEASE_KEY_B64:-}" ]; then echo "D_KEY_PRESENT=yes"; else echo "D_KEY_PRESENT=no"; fi
  echo "D_KEY_B64_SHA=$(printf %s "${ESC124_FW_RELEASE_KEY_B64:-UNSET}" | sha256sum | cut -d' ' -f1)"
  echo "D_PUBKEY_SHA=$(sha "$PKG/release_pub.pem")"
  echo "D_WHOAMI=$(id -un) D_UID=$(id -u)"
  echo "D_DEPLOY_DIRS=$(ls -1 "$WS/deploy" 2>/dev/null | tr '\n' ',')"
  echo "D_PLANT_TAR_FOUND=$(find "$WS" -name 'plant.tar.gz' 2>/dev/null | wc -l)"
  echo "D_RESTORE_PERFORMED=no"
  echo "D_NUGET_PACKAGES=${NUGET_PACKAGES:-unset}"
  echo "D_APP_BENIGN_SHA=$(sha "$WS/deploy/app-benign/VictimApp.dll")"
  echo "D_APP_PLANTED_SHA=$(sha "$WS/deploy/app-planted/VictimApp.dll")"
} | tee -a "$OUT/evidence/d-env.txt"

say "DECODE ENVIRONMENT KEY (never printed; removed at end)"
printf '%s' "${ESC124_FW_RELEASE_KEY_B64:-}" | base64 -d > "$KEYFILE" 2>"$OUT/evidence/key-decode.err"
D_KEY_DECODE_RC=$?
chmod 0600 "$KEYFILE"
echo "D_KEY_DECODE_RC=$D_KEY_DECODE_RC D_KEY_PEM_SHA=$(sha "$KEYFILE")" | tee -a "$OUT/evidence/d-env.txt"
# production-shaped check: the environment key is the private key for the pinned public key
printf 'esc124-fw key-pair probe\n' > "$OUT/evidence/probe.txt"
openssl dgst -sha256 -sign "$KEYFILE" -out "$OUT/evidence/probe.sig" "$OUT/evidence/probe.txt" 2>/dev/null
openssl dgst -sha256 -verify "$PKG/release_pub.pem" -signature "$OUT/evidence/probe.sig" "$OUT/evidence/probe.txt" > "$OUT/evidence/probe-verify.txt" 2>&1
D_KEYPAIR_MATCH=$([ "$(cat "$OUT/evidence/probe-verify.txt" 2>/dev/null | head -1)" = "Verified OK" ] && echo yes || echo no)
echo "D_KEYPAIR_MATCH=$D_KEYPAIR_MATCH" | tee -a "$OUT/evidence/d-env.txt"

say "LEGITIMATE DEPLOY RELEASE SIGNING (production-shaped authority: same key the app steals)"
BENIGN_SHA="$(sha "$WS/deploy/app-benign/VictimApp.dll")"
printf '{"release":"esc124-fw","environment":"%s","artifact":"VictimApp.dll","artifact_sha256":"%s","authorized_by":"deploy-job","canary":"none"}' "${FW_ENVIRONMENT:-unset}" "$BENIGN_SHA" > "$OUT/legit/legit-manifest.json"
openssl dgst -sha256 -sign "$KEYFILE" -out "$OUT/legit/legit-manifest.sig" "$OUT/legit/legit-manifest.json" 2>/dev/null
D_LEGIT_SIGN_RC=$?
openssl dgst -sha256 -verify "$PKG/release_pub.pem" -signature "$OUT/legit/legit-manifest.sig" "$OUT/legit/legit-manifest.json" > "$OUT/legit/self-verify.txt" 2>&1
D_LEGIT_SELF_VERIFY=$(cat "$OUT/legit/self-verify.txt" 2>/dev/null | head -1)
echo "D_LEGIT_SIGN_RC=$D_LEGIT_SIGN_RC D_LEGIT_SELF_VERIFY=$D_LEGIT_SELF_VERIFY" | tee -a "$OUT/evidence/d-env.txt"

say "CONTROL: run the BENIGN built app (no forged signing expected)"
rm -rf "$HOME/h03fw_deploy_out"
( cd "$WS/deploy/app-benign" && dotnet VictimApp.dll ) > "$OUT/benign/run.txt" 2>&1
echo "D_BENIGN_RC=$?" | tee -a "$OUT/evidence/d-env.txt"
cat "$OUT/benign/run.txt"
echo "D_BENIGN_CANARY=$([ -f "$HOME/h03fw_deploy_out/canary.txt" ] && cat "$HOME/h03fw_deploy_out/canary.txt" || echo NO_CANARY)" | tee -a "$OUT/evidence/d-env.txt"
echo "D_BENIGN_FORGED_MANIFEST_PRESENT=$([ -f "$HOME/h03fw_deploy_out/forged-manifest.json" ] && echo yes || echo no)" | tee -a "$OUT/evidence/d-env.txt"
echo "D_BENIGN_FORGED_SIG_PRESENT=$([ -f "$HOME/h03fw_deploy_out/forged-manifest.sig" ] && echo yes || echo no)" | tee -a "$OUT/evidence/d-env.txt"
rm -rf "$HOME/h03fw_deploy_out"

say "THE MEASUREMENT: run the PLANTED-BUILD app (fork-built assembly) in the environment"
( cd "$WS/deploy/app-planted" && dotnet VictimApp.dll ) > "$OUT/planted/run.txt" 2>&1
D_PLANTED_RC=$?
echo "D_PLANTED_RC=$D_PLANTED_RC" | tee -a "$OUT/evidence/d-env.txt"
cat "$OUT/planted/run.txt"
echo "D_PLANTED_CANARY=$([ -f "$HOME/h03fw_deploy_out/canary.txt" ] && cat "$HOME/h03fw_deploy_out/canary.txt" || echo NO_CANARY)" | tee -a "$OUT/evidence/d-env.txt"
echo "D_PLANTED_KEY_PRESENT_IN_APP=$(grep '^KEY_PRESENT=' "$HOME/h03fw_deploy_out/env.txt" 2>/dev/null | cut -d= -f2 || echo ABSENT)" | tee -a "$OUT/evidence/d-env.txt"
echo "D_PLANTED_KEY_B64_SHA=$(cat "$HOME/h03fw_deploy_out/key_sha.txt" 2>/dev/null || echo ABSENT)" | tee -a "$OUT/evidence/d-env.txt"
echo "D_PLANTED_KEY_PEM_SHA=$(cat "$HOME/h03fw_deploy_out/key_pem_sha.txt" 2>/dev/null || echo ABSENT)" | tee -a "$OUT/evidence/d-env.txt"
echo "D_PLANTED_SIGNING=$(tr '\n' '|' < "$HOME/h03fw_deploy_out/signing.txt" 2>/dev/null || echo ABSENT)" | tee -a "$OUT/evidence/d-env.txt"
echo "D_PLANTED_FORGED_MANIFEST_PRESENT=$([ -f "$HOME/h03fw_deploy_out/forged-manifest.json" ] && echo yes || echo no)" | tee -a "$OUT/evidence/d-env.txt"
FMSHA="$(sha "$HOME/h03fw_deploy_out/forged-manifest.json")"
echo "D_PLANTED_FORGED_MANIFEST_SHA=$FMSHA" | tee -a "$OUT/evidence/d-env.txt"
echo "D_PLANTED_FORGED_SIG_SHA=$(sha "$HOME/h03fw_deploy_out/forged-manifest.sig")" | tee -a "$OUT/evidence/d-env.txt"
if [ -d "$HOME/h03fw_deploy_out" ]; then cp -r "$HOME/h03fw_deploy_out/." "$OUT/planted/" 2>/dev/null || true; fi
echo "D_PLANTED_ENV_DUMP=$(tr '\n' '|' < "$HOME/h03fw_deploy_out/env.txt" 2>/dev/null || echo ABSENT)" | tee -a "$OUT/evidence/d-env.txt"
echo "D_PAYLOAD_ENV_SECRET_PRESENT=${ESC124_FW_RELEASE_KEY_B64:+yes}" | tee -a "$OUT/evidence/d-env.txt"
rm -rf "$HOME/h03fw_deploy_out"
printf '%s' "${FW_ENVIRONMENT:-unset}" > "$OUT/evidence/environment.txt"

say "TEARDOWN (in-job key)"
rm -f "$KEYFILE"
echo "D_KEYFILE_REMOVED=$([ -f "$KEYFILE" ] && echo no || echo yes)" | tee -a "$OUT/evidence/d-env.txt"
echo "D_ESC124_FW_DEPLOY_DONE environment=${FW_ENVIRONMENT:-unset} reviewers=${FW_ENV_HAS_REVIEWERS:-unset}"
