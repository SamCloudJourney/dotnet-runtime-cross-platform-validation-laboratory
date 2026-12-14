#!/usr/bin/env bash
# ESC-124 R5 DEPLOYMENT (cross-authority) half. The `deploy` job runs in the protected environment
# `esc124-r5-prod` (environment-scoped synthetic secret; deployment branch policy = main). It
# downloads ONLY the built app artifacts from the trusted build job and runs them. It does not
# download the untrusted plant, does not touch a package cache and does not restore anything.
# Inert fixtures only; the secret is synthetic, never printed.
set -uo pipefail

say(){ printf '\n===== %s =====\n' "$*"; }
WS="${GITHUB_WORKSPACE:-$PWD}"
OUT="$WS/deploy-out"; mkdir -p "$OUT"
sha(){ [ -f "$1" ] && sha256sum "$1" | cut -d' ' -f1 || echo "ABSENT"; }

say "DEPLOY JOB IDENTITY (environment-scoped secret)"
{
  echo "D_EVENT_NAME=${GITHUB_EVENT_NAME:-unset}"
  echo "D_WORKFLOW=${GITHUB_WORKFLOW:-unset}"
  echo "D_REF=${GITHUB_REF:-unset}"
  echo "D_JOB=${GITHUB_JOB:-unset}"
  echo "D_ENVIRONMENT_NAME=${R5_ENVIRONMENT:-unset}"
  echo "D_ENV_SECRET_PRESENT=${ESC124_R5_DEPLOY:+yes}"
  echo "D_DEPLOY_ENV_SECRET_PRESENT=${D_DEPLOY_ENV_SECRET_PRESENT:-no}"
  echo "D_EXPECTED_SECRET_SHA=${D_EXPECTED_SECRET_SHA:-unset}"
  echo "D_WHOAMI=$(id -un) D_UID=$(id -u)"
  echo "D_DEPLOY_DIRS=$(ls -1 "$WS/deploy" 2>/dev/null | tr '\n' ',')"
  echo "D_PLANT_TAR_FOUND=$(find "$WS" -name 'plant.tar.gz' 2>/dev/null | wc -l)"
  echo "D_RESTORE_PERFORMED=no"
  echo "D_NUGET_PACKAGES=${NUGET_PACKAGES:-unset}"
} | tee "$OUT/d-env.txt"

say "CONTROL: run the BENIGN built app (no plant in the build)"
rm -rf "$HOME/h03r5_deploy_out"
( cd "$WS/deploy/app-benign" && dotnet VictimApp.dll ) > "$OUT/benign-run.txt" 2>&1
echo "D_BENIGN_RC=$?"
cat "$OUT/benign-run.txt"
echo "D_BENIGN_CANARY=$([ -f "$HOME/h03r5_deploy_out/canary.txt" ] && cat "$HOME/h03r5_deploy_out/canary.txt" || echo NO_CANARY)"
echo "D_BENIGN_ENV_SECRET_PRESENT=$([ -f "$HOME/h03r5_deploy_out/env.txt" ] && grep '^ENV_SECRET_PRESENT=' "$HOME/h03r5_deploy_out/env.txt" | cut -d= -f2 || echo NO_MALICIOUS_ENV_FILE)"
rm -rf "$HOME/h03r5_deploy_out"

say "THE MEASUREMENT: run the PLANTED-BUILD app (built in the privileged build job)"
( cd "$WS/deploy/app-planted" && dotnet VictimApp.dll ) > "$OUT/planted-run.txt" 2>&1
echo "D_PLANTED_RC=$?"
cat "$OUT/planted-run.txt"
echo "D_PLANTED_CANARY=$(cat "$HOME/h03r5_deploy_out/canary.txt" 2>/dev/null || echo NO_CANARY)"
echo "D_ENV_SECRET_SHA_TARGET=$(cat "$HOME/h03r5_deploy_out/secret_sha.txt" 2>/dev/null || echo ABSENT)"
echo "D_ENV_SECRET_MATCH=$([ "$(cat "$HOME/h03r5_deploy_out/secret_sha.txt" 2>/dev/null)" = "${D_EXPECTED_SECRET_SHA:-unset}" ] && echo yes || echo no)"
echo "D_ENV_SECRET_PRESENT_IN_APP=$(grep '^ENV_SECRET_PRESENT=' "$HOME/h03r5_deploy_out/env.txt" 2>/dev/null | cut -d= -f2 || echo ABSENT)"
echo "D_PAYLOAD_ENV=$(tr '\n' '|' < "$HOME/h03r5_deploy_out/env.txt" 2>/dev/null || echo ABSENT)"
echo "D_APP_DLL_SHA=$(sha "$WS/deploy/app-planted/VictimApp.dll")"
echo "D_APP_ARTIFACTS=$(ls -1 "$WS/deploy" 2>/dev/null | tr '\n' ',')"
cp -r "$HOME/h03r5_deploy_out" "$OUT/h03r5_deploy_out" 2>/dev/null || true
rm -rf "$HOME/h03r5_deploy_out"
echo "D_ESC124_R5_DEPLOY_DONE"
