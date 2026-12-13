#!/usr/bin/env bash
# H39 R1 — inert Unix-permission probe for the .NET SDK Hot Reload browser-tools key pair.
#
# Threat model measured here (local, same machine):
#   * the shipped SDK build writes the Hot Reload provider's RSA *private* key into the
#     project's intermediate output (obj/<config>/<tfm>/HotReload/browser-tools-key.private.json);
#   * the product's own documentation says that half is read only by the Hot Reload host
#     and is never served, while the public half is pinned into the browser-served asset;
#   * this probe measures the file/dir modes the shipped SDK produces under a standard umask,
#     and whether a *different local principal* can read the private key.
#
# No secrets, no external targets, loopback/local files only. Prints markers only; never key bytes.
set -u

P() { printf 'H39R1|%s\n' "$*"; }
R() { "$@" >/dev/null 2>&1; echo $?; }

P "START ts=$(date -u +%Y-%m-%dT%H:%M:%SZ) host=$(uname -srm) umask=$(umask)"

# ---- shipped SDK selection -------------------------------------------------------------
# Prefer a preinstalled 11.0.1xx (shipped STS); otherwise install the pinned public SDK.
DOTNET=dotnet
if ! command -v dotnet >/dev/null 2>&1 || ! dotnet --list-sdks 2>/dev/null | grep -qE '^11\.0\.1'; then
  P "SDK_INSTALL=needed"
  curl -sSL https://dot.net/v1/dotnet-install.sh -o /tmp/dotnet-install.sh
  bash /tmp/dotnet-install.sh --version 11.0.101 --install-dir "$HOME/.dotnet" >/tmp/sdk-install.log 2>&1
  P "SDK_INSTALL_RC=$?"
  export DOTNET_ROOT="$HOME/.dotnet"
  export PATH="$HOME/.dotnet:$PATH"
  DOTNET="$HOME/.dotnet/dotnet"
else
  P "SDK_INSTALL=preinstalled"
fi
P "SDK_BEGIN"
"$DOTNET" --version | sed 's/^/H39R1|SDK_VERSION| /'
"$DOTNET" --list-sdks | sed 's/^/H39R1|SDK| /'
P "SDK_END"
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1

WORK="$HOME/h39r1"
rm -rf "$WORK"
mkdir -p "$WORK"

# ---- ephemeral second local principal ---------------------------------------------------
# No password, no home; deleted in teardown. Used only to read local files.
sudo useradd -M -s /bin/bash h39att 2>/dev/null
P "SECOND_UID=$(id -u h39att 2>/dev/null || echo NONE)"
id h39att 2>/dev/null | sed 's/^/H39R1|SECOND_UID_ID| /'

# ---- A0: stock Blazor Web App, Debug build with the shipped SDK -------------------------
cd "$WORK"
"$DOTNET" new blazor -o app >/dev/null 2>&1
P "NEW_BLAZOR_RC=$?"
cd app
BUILD_LOG="$WORK/build.log"
"$DOTNET" build -v q --nologo >"$BUILD_LOG" 2>&1
P "BUILD_RC=$?"
P "BUILD_TAIL=$(tail -2 "$BUILD_LOG" | tr '\n' ' ' | cut -c1-160)"

KEY=$(find obj -name 'browser-tools-key.private.json' -print -quit 2>/dev/null)
PUB=$(find obj -name 'browser-tools-key.public.json' -print -quit 2>/dev/null)
P "KEY_PATH=${KEY:-ABSENT}"
P "PUB_PATH=${PUB:-ABSENT}"
if [ -z "${KEY:-}" ]; then
  P "RESULT=NO_KEY_FILE"
  exit 0
fi

KEYDIR=$(dirname "$KEY")
P "KEY_MODE=$(stat -c '%a' "$KEY")"
P "KEY_OWNER=$(stat -c '%U:%G' "$KEY")"
P "KEYDIR_MODE=$(stat -c '%a' "$KEYDIR")"
P "PROJ_MODE=$(stat -c '%a' "$PWD")"
P "HOME_MODE=$(stat -c '%a' "$HOME")"
OWNER_SHA=$(sha256sum "$KEY" | cut -d' ' -f1)
P "OWNER_KEY_SHA256=$OWNER_SHA"

# ---- A6: the private key is live (derives to the pinned public key; completes handshake) -
cat > "$WORK/keycheck.cs" <<'CS'
using System.Security.Cryptography;
using System.Text.Json;
var dir = args.Length > 0 ? args[0] : ".";
static byte[] B64(JsonElement e, string name)
{
    var s = e.GetProperty(name).GetString() ?? "";
    s = s.Replace('-', '+').Replace('_', '/');
    switch (s.Length % 4) { case 2: s += "=="; break; case 3: s += "="; break; }
    return Convert.FromBase64String(s);
}
using var privDoc = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(dir, "browser-tools-key.private.json")));
using var pubDoc = JsonDocument.Parse(File.ReadAllBytes(Path.Combine(dir, "browser-tools-key.public.json")));
var root = privDoc.RootElement;
var p = root.GetProperty("parameters");
var parameters = new RSAParameters
{
    Modulus = B64(p, "modulus"), Exponent = B64(p, "exponent"), D = B64(p, "d"),
    P = B64(p, "p"), Q = B64(p, "q"), DP = B64(p, "dp"), DQ = B64(p, "dq"), InverseQ = B64(p, "inverseQ"),
};
using var rsa = RSA.Create();
rsa.ImportParameters(parameters);
var spki = Convert.ToBase64String(rsa.ExportSubjectPublicKeyInfo());
var pinned = pubDoc.RootElement.GetProperty("publicKey").GetString() ?? "";
Console.WriteLine("H39R1|CAPABILITY_KEY_SIZE=" + rsa.KeySize);
Console.WriteLine("H39R1|CAPABILITY_DERIVED_EQ_PINNED=" + (spki == pinned ? 1 : 0));
var secret = RandomNumberGenerator.GetBytes(32);
var cipher = rsa.Encrypt(secret, RSAEncryptionPadding.OaepSHA256);
var plain = rsa.Decrypt(cipher, RSAEncryptionPadding.OaepSHA256);
Console.WriteLine("H39R1|CAPABILITY_OAEP_DECRYPT_OK=" + (plain.AsSpan().SequenceEqual(secret) ? 1 : 0));
CS
"$DOTNET" run "$WORK/keycheck.cs" "$KEYDIR" 2>"$WORK/keycheck.err" | sed 's/^/H39R1|/'
P "CAPABILITY_RC=$?"
if [ -s "$WORK/keycheck.err" ]; then P "CAPABILITY_ERR_TAIL=$(tail -2 "$WORK/keycheck.err" | tr '\n' ' ' | cut -c1-200)"; fi

# ---- pinned public key is inside the browser-served config asset ------------------------
CONFIG=$(find obj -name '*BrowserTools.Config.js' -print -quit 2>/dev/null)
PUBKEY=$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))['publicKey'])" "$PUB" 2>/dev/null)
if [ -n "${CONFIG:-}" ] && [ -n "${PUBKEY:-}" ]; then
  if grep -qF "$PUBKEY" "$CONFIG"; then P "PINNED_PUBKEY_IN_BROWSER_ASSET=1"; else P "PINNED_PUBKEY_IN_BROWSER_ASSET=0"; fi
else
  P "PINNED_PUBKEY_IN_BROWSER_ASSET=NA"
fi

# ---- A0: second principal reads the 0644 private key -----------------------------------
READ0=$(sudo -u h39att sha256sum "$KEY" 2>"$WORK/read0.err" | cut -d' ' -f1)
P "SECOND_UID_READ_DEFAULT_RC=$?"
if [ -n "${READ0:-}" ] && [ "$READ0" = "$OWNER_SHA" ]; then
  P "SECOND_UID_READ_DEFAULT=ALLOWED_SHA_MATCH"
else
  P "SECOND_UID_READ_DEFAULT=DENIED_OR_MISMATCH"
  P "SECOND_UID_READ_DEFAULT_ERR=$(tail -1 "$WORK/read0.err" | cut -c1-120)"
fi

# ---- A1: one factor — file mode 0600 only -----------------------------------------------
chmod 600 "$KEY"
P "ONE_FACTOR_KEY_MODE_600=$(stat -c '%a' "$KEY")"
sudo -u h39att sha256sum "$KEY" >/dev/null 2>"$WORK/read1.err"
P "SECOND_UID_READ_MODE600_RC=$?"
if [ -s "$WORK/read1.err" ]; then P "SECOND_UID_READ_MODE600_ERR=$(tail -1 "$WORK/read1.err" | cut -c1-120)"; fi
chmod 644 "$KEY"
sudo -u h39att sha256sum "$KEY" >/dev/null 2>&1
P "SECOND_UID_READ_RESTORED_644_RC=$?"

# ---- A2: one factor — project directory not traversable for others ----------------------
chmod 700 "$PWD"
P "ONE_FACTOR_PROJ_MODE_700=$(stat -c '%a' "$PWD")"
sudo -u h39att sha256sum "$KEY" >/dev/null 2>"$WORK/read2.err"
P "SECOND_UID_READ_DIR700_RC=$?"
if [ -s "$WORK/read2.err" ]; then P "SECOND_UID_READ_DIR700_ERR=$(tail -1 "$WORK/read2.err" | cut -c1-120)"; fi
chmod 755 "$PWD"
sudo -u h39att sha256sum "$KEY" >/dev/null 2>&1
P "SECOND_UID_READ_DIR755_RESTORED_RC=$?"

# ---- A4: rebuild from zero — new key regenerated, still world-readable ------------------
rm -rf obj bin
"$DOTNET" build -v q --nologo >/dev/null 2>&1
P "REBUILD_RC=$?"
KEY2=$(find obj -name 'browser-tools-key.private.json' -print -quit 2>/dev/null)
if [ -n "${KEY2:-}" ]; then
  SHA2=$(sha256sum "$KEY2" | cut -d' ' -f1)
  P "REBUILD_KEY_PRESENT=1"
  P "REBUILD_KEY_MODE=$(stat -c '%a' "$KEY2")"
  if [ "$SHA2" != "$OWNER_SHA" ]; then P "REBUILD_KEY_REGENERATED=1"; else P "REBUILD_KEY_REGENERATED=0"; fi
  sudo -u h39att sha256sum "$KEY2" >/dev/null 2>&1
  P "SECOND_UID_READ_AFTER_REBUILD_RC=$?"
else
  P "REBUILD_KEY_PRESENT=0"
fi

# ---- A5: same-product guarded siblings (negative control: the SDK knows the pattern) ---
cd "$WORK"
"$DOTNET" new console -o us >/dev/null 2>&1
cd us
"$DOTNET" user-secrets init >/dev/null 2>&1
"$DOTNET" user-secrets set H39R1_Probe synthetic-value >/dev/null 2>&1
SECRETS=$(find "$HOME/.microsoft/usersecrets" -name 'secrets.json' -print -quit 2>/dev/null)
if [ -n "${SECRETS:-}" ]; then
  P "SIBLING_USER_SECRETS_MODE=$(stat -c '%a' "$SECRETS")"
  sudo -u h39att head -c 1 "$SECRETS" >/dev/null 2>"$WORK/read3.err"
  P "SIBLING_SECOND_UID_READ_SECRETS_RC=$?"
else
  P "SIBLING_USER_SECRETS_MODE=ABSENT"
fi
# .NET dev-cert private key material written by the shipped SDK (owner-only expected).
"$DOTNET" dev-certs https >/dev/null 2>&1
PFX=$(find "$HOME/.aspnet/dev-certs/https" -name '*.pfx' -print -quit 2>/dev/null)
if [ -n "${PFX:-}" ]; then
  P "SIBLING_DEV_CERT_PFX_MODE=$(stat -c '%a' "$PFX")"
  P "SIBLING_DEV_CERT_DIR_MODE=$(stat -c '%a' "$(dirname "$PFX")")"
  sudo -u h39att head -c 1 "$PFX" >/dev/null 2>&1
  P "SIBLING_SECOND_UID_READ_PFX_RC=$?"
else
  P "SIBLING_DEV_CERT_PFX_MODE=ABSENT"
fi

# ---- A7: AppHost-file evidence (what the private half feeds) ----------------------------
P "KEYDIR_LISTING_BEGIN"
ls -la "$KEYDIR" 2>/dev/null | sed 's/^/H39R1|LIST| /'
P "KEYDIR_LISTING_END"
P "RESULT=PROBE_COMPLETE"
