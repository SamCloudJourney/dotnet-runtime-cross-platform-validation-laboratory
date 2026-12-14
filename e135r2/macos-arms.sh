#!/usr/bin/env bash
# E135 R2 — macOS verify-surface arm (inert). Synthetic root; no external targets.
set -u
export DOTNET_NUGET_SIGNATURE_VERIFICATION=true
export DOTNET_CLI_TELEMETRY_OPTOUT=1

W="$GITHUB_WORKSPACE/e135r2-work-macos"
rm -rf "$W"
mkdir -p "$W"/{pkg,certs,cms,cfg,logs,unsigned}
PW="e135-r2-synthetic-not-a-secret"

echo "########## M1. SERVED BITS / OS ##########"
echo "START_UTC=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "MACOS_VERSION=$(sw_vers -productVersion 2>/dev/null || echo unknown)"
echo "ARCH=$(uname -m)"
echo "SDK_VERSION=$(dotnet --version)"
SDKDIR=$(dotnet --list-sdks | awk '/^11\.0\.101 /{gsub(/[\[\]]/,"",$2); print $2}' | head -1)
echo "SDK_DIR=$SDKDIR"
ASM="$SDKDIR/11.0.101/NuGet.Packaging.dll"
echo "ASSEMBLY=$ASM"
shasum -a 256 "$ASM"
stat -f 'SIZE=%z' "$ASM"
strings "$ASM" | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | head -3
BUNDLE="$SDKDIR/11.0.101/trustedroots/codesignctl.pem"
echo "BUNDLE=$BUNDLE"
echo "BUNDLE_CERTS_BEFORE=$(grep -c 'BEGIN CERTIFICATE' "$BUNDLE" 2>/dev/null || echo 0)"

echo "########## M2. PACKAGE ##########"
cd "$W/pkg"
cat > M.csproj <<'CS'
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net11.0</TargetFramework>
    <PackageId>E135.Mac.Lib</PackageId>
    <Version>1.0.0</Version>
    <Authors>e135-synthetic</Authors>
    <Description>Inert macOS verify-surface package.</Description>
  </PropertyGroup>
</Project>
CS
cat > C.cs <<'CS'
namespace E135.Mac;
public static class MacMarker { public static string Value => "E135_MAC_ASSEMBLY_PRESENT"; }
CS
dotnet pack -c Release -o "$W/unsigned" -p:NuGetAudit=false > "$W/logs/pack.log" 2>&1
echo "PACK_EXIT=$?"
ls -l "$W/unsigned"

echo "########## M3. CERTIFICATES (already expired signer) ##########"
dotnet build -c Release "$GITHUB_WORKSPACE/e135r2/certgen/certgen.csproj" > "$W/logs/certgen-build.log" 2>&1
echo "CERTGEN_BUILD_EXIT=$?"
dotnet "$GITHUB_WORKSPACE/e135r2/certgen/bin/Release/net11.0/certgen.dll" "$W/certs" -60 "$PW" > "$W/logs/certgen.log" 2>&1
echo "CERTGEN_EXIT=$?"
cat "$W/logs/certgen.log"
set -a
. "$W/certs/meta.env"
set +a

echo "########## M4. TRUST ATTEMPT (bounded) ##########"
cp "$BUNDLE" "$BUNDLE.orig"
cat "$W/certs/root.pem" >> "$BUNDLE"
echo "BUNDLE_CERTS_AFTER=$(grep -c 'BEGIN CERTIFICATE' "$BUNDLE" 2>/dev/null || echo 0)"
# Bounded attempt: a hanging security(1) is recorded as blocked, never waited on.
sudo -n security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "$W/certs/root.cer" > "$W/logs/security-add.log" 2>&1 &
SEC_PID=$!
SEC_RESULT=timeout
for i in $(seq 1 25); do
  if ! kill -0 "$SEC_PID" 2>/dev/null; then wait "$SEC_PID"; SEC_RESULT="exit=$?"; break; fi
  sleep 1
done
if [ "$SEC_RESULT" = "timeout" ]; then kill -9 "$SEC_PID" 2>/dev/null; fi
echo "SECURITY_ADD_TRUSTED_CERT=$SEC_RESULT"
grep -iE "error|failed|password|SecTrust" "$W/logs/security-add.log" | head -3

echo "########## M5. CUSTOM CMS SIGN (post-expiry) ##########"
dotnet build -c Release "$GITHUB_WORKSPACE/e135r2/cmssigner/cmssigner.csproj" > "$W/logs/cmssigner-build.log" 2>&1
echo "CMSSIGNER_BUILD_EXIT=$?"
CMS="$GITHUB_WORKSPACE/e135r2/cmssigner/bin/Release/net11.0/cmssigner.dll"
dotnet "$CMS" \
  "$W/unsigned/E135.Mac.Lib.1.0.0.nupkg" "$W/cms/mac-expired.nupkg" "$W/certs/signer.pfx" "$PW" "$W/certs/root.cer" > "$W/logs/cms-sign-expired.log" 2>&1
echo "CMS_SIGN_EXPIRED_EXIT=$?"
grep -E "CMS_SIGN|SIGNED_AFTER_NOTAFTER|CMS_WROTE|Unhandled|Exception" "$W/logs/cms-sign-expired.log" | head -8
dotnet "$CMS" \
  "$W/unsigned/E135.Mac.Lib.1.0.0.nupkg" "$W/cms/mac-valid.nupkg" "$W/certs/valid.pfx" "$PW" "$W/certs/root.cer" > "$W/logs/cms-sign-valid.log" 2>&1
echo "CMS_SIGN_VALID_EXIT=$?"
grep -E "SIGNED_AFTER_NOTAFTER|CMS_WROTE|Unhandled|Exception" "$W/logs/cms-sign-valid.log" | head -4

echo "########## M6. CONFIGS ##########"
for pair in "mac-true:true" "mac-false:false"; do
  name="${pair%%:*}"; attr="${pair##*:}"
  cat > "$W/cfg/$name.config" <<EOF
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <config><add key="signatureValidationMode" value="require" /></config>
  <trustedSigners>
    <author name="mac-expired"><certificate fingerprint="$SIGNER_FP" hashAlgorithm="SHA256" allowUntrustedRoot="$attr" /></author>
  </trustedSigners>
</configuration>
EOF
done
cat > "$W/cfg/mac-valid-false.config" <<EOF
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <config><add key="signatureValidationMode" value="require" /></config>
  <trustedSigners>
    <author name="mac-valid"><certificate fingerprint="$VALID_FP" hashAlgorithm="SHA256" allowUntrustedRoot="false" /></author>
  </trustedSigners>
</configuration>
EOF
cat > "$W/cfg/mac-valid-true.config" <<EOF
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <config><add key="signatureValidationMode" value="require" /></config>
  <trustedSigners>
    <author name="mac-valid"><certificate fingerprint="$VALID_FP" hashAlgorithm="SHA256" allowUntrustedRoot="true" /></author>
  </trustedSigners>
</configuration>
EOF

echo "########## M7. VERIFY ARMS (macOS served train) ##########"
verify() { # name config pkg
  local name="$1" cfg="$2" pkg="$3"
  dotnet nuget verify --all "$pkg" --configfile "$cfg" > "$W/logs/verify-$name.log" 2>&1
  echo "VERIFY_${name}_EXIT=$?"
  grep -E "NU3037|NU3018|Successfully verified|1 errors|0 errors" "$W/logs/verify-$name.log" | head -5
  return 0
}
verify expired_true "$W/cfg/mac-true.config" "$W/cms/mac-expired.nupkg"
verify expired_false "$W/cfg/mac-false.config" "$W/cms/mac-expired.nupkg"
verify valid_true "$W/cfg/mac-valid-true.config" "$W/cms/mac-valid.nupkg"
verify valid_false "$W/cfg/mac-valid-false.config" "$W/cms/mac-valid.nupkg"

echo "########## M8. SHIPPED SIGNER POST-EXPIRY ATTEMPT ##########"
cp "$W/unsigned/E135.Mac.Lib.1.0.0.nupkg" "$W/cms/mac-shipped-attempt.nupkg"
dotnet nuget sign "$W/cms/mac-shipped-attempt.nupkg" --certificate-path "$W/certs/signer.pfx" \
  --certificate-password "$PW" --allow-untrusted-root --overwrite > "$W/logs/sign-shipped-expired.log" 2>&1
echo "SHIPPED_SIGN_EXPIRED_EXIT=$?"
grep -E "NU30|error" "$W/logs/sign-shipped-expired.log" | head -4

echo "########## M9. NUGET.EXE / MONO AVAILABILITY ##########"
if command -v mono >/dev/null 2>&1; then
  echo "MONO_PRESENT=yes MONO_VERSION=$(mono --version 2>/dev/null | head -1)"
else
  echo "MONO_PRESENT=no"
fi
echo "NUGET_EXE_ON_MACOS=not-attempted (nuget.exe needs mono; absent unless recorded)"
echo "END_UTC=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
