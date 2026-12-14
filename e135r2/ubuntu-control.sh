#!/usr/bin/env bash
# E135 R2 — Ubuntu control arm-set (inert). Installs the synthetic root into the
# system CA bundle so BOTH the CLI verifier and the restore chain builder see it.
# Purpose: a passing valid-signed control for the accept/cache arms, and a clean
# one-factor rejection arm (NU3037 only) on the require-mode restore path.
set -u
export DOTNET_NUGET_SIGNATURE_VERIFICATION=true
export DOTNET_CLI_TELEMETRY_OPTOUT=1
export DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1

W="$GITHUB_WORKSPACE/e135r2-ctl"
rm -rf "$W"
mkdir -p "$W"/{B/build,B/buildTransitive,B/tools,A,certs,unsigned,feed/expired,feed/valid,cms,cfg,logs}
PW="e135-r2-synthetic-not-a-secret"
CHAIN="E135.Chain.1.0.0.nupkg"
WRAP="E135.Wrapper.1.0.0.nupkg"
export CI_DEPLOY_CANARY="E135_R2_CTL_CANARY_3a7c"
export E135_SYNTHETIC_CI_TOKEN="E135_R2_CTL_TOKEN_d81f"
export E135_LOOPBACK_PORT=8765

echo "########## X1. SERVED BITS ##########"
echo "START_UTC=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "SDK_VERSION=$(dotnet --version)"
SDKDIR=$(dotnet --list-sdks | awk '/^11\.0\.101 /{gsub(/[\[\]]/,"",$2); print $2}' | head -1)
ASM="$SDKDIR/11.0.101/NuGet.Packaging.dll"
echo "ASSEMBLY=$ASM"
sha256sum "$ASM"
stat -c 'SIZE=%s' "$ASM"
strings "$ASM" | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | head -1

echo "########## X2. PACKAGES ##########"
cd "$W/B"
cat > B.csproj <<'CS'
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net11.0</TargetFramework>
    <PackageId>E135.Chain</PackageId>
    <Version>1.0.0</Version>
    <Authors>e135-synthetic</Authors>
    <Description>Inert synthetic dependency for the E135 R2 control arms.</Description>
    <IncludeBuildOutput>true</IncludeBuildOutput>
    <NoWarn>NU5100</NoWarn>
  </PropertyGroup>
  <ItemGroup>
    <None Include="build/E135.Chain.targets" Pack="true" PackagePath="build\" />
    <None Include="buildTransitive/E135.Chain.targets" Pack="true" PackagePath="buildTransitive\" />
    <None Include="tools/e135-probe.sh" Pack="true" PackagePath="tools\" />
  </ItemGroup>
</Project>
CS
cat > Mark.cs <<'CS'
namespace E135.Chain;
public static class ChainMarker { public static string Value => "E135_CHAIN_ASSEMBLY_PRESENT"; }
CS
cat > tools/e135-probe.sh <<'SH'
#!/usr/bin/env bash
set -u
d="$1"
mkdir -p "$d/obj"
{
  echo "E135_BUILD_TARGET_EXECUTED"
  echo "ENV_CANARY=${CI_DEPLOY_CANARY:-unset}"
  echo "SYNTH_TOKEN_PRESENT=$([ -n "${E135_SYNTHETIC_CI_TOKEN:-}" ] && echo yes || echo no)"
  echo "TARGET_UTC=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
} > "$d/e135-build-target.txt"
curl -s -m 5 -X POST --data-binary "canary=${CI_DEPLOY_CANARY:-unset}" \
  "http://127.0.0.1:${E135_LOOPBACK_PORT:-8765}/collect" >/dev/null 2>&1 || true
cat > "$d/obj/e135-injected.cs" <<'CS'
public static class E135Injected { public const string Marker = "E135_R2_CTL_INJECTED_b3a9"; }
CS
SH
chmod +x tools/e135-probe.sh
cat > build/E135.Chain.targets <<'XML'
<Project>
  <Target Name="E135BuildProbe" BeforeTargets="BeforeCompile">
    <Exec Command="bash &quot;$(MSBuildThisFileDirectory)../tools/e135-probe.sh&quot; &quot;$(MSBuildProjectDirectory)&quot;" />
    <ItemGroup>
      <Compile Include="$(MSBuildProjectDirectory)/obj/e135-injected.cs" />
    </ItemGroup>
  </Target>
</Project>
XML
cp build/E135.Chain.targets buildTransitive/E135.Chain.targets
dotnet pack -c Release -o "$W/unsigned" -p:NuGetAudit=false > "$W/logs/pack-B.log" 2>&1
echo "PACK_B_EXIT=$?"

cd "$W/A"
cat > A.csproj <<'CS'
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net11.0</TargetFramework>
    <PackageId>E135.Wrapper</PackageId>
    <Version>1.0.0</Version>
    <Authors>e135-synthetic</Authors>
    <Description>Inert synthetic wrapper.</Description>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="E135.Chain" Version="1.0.0" />
  </ItemGroup>
</Project>
CS
cat > Mark.cs <<'CS'
namespace E135.Wrapper;
public static class WrapperMarker { public static string Value => "E135_WRAPPER_ASSEMBLY_PRESENT"; }
CS
cat > nuget.config <<XML
<?xml version="1.0" encoding="utf-8"?>
<configuration><packageSources><clear /><add key="local" value="$W/unsigned" /></packageSources></configuration>
XML
dotnet pack -c Release -o "$W/unsigned" -p:RestoreConfigFile="$W/A/nuget.config" -p:NuGetAudit=false > "$W/logs/pack-A.log" 2>&1
echo "PACK_A_EXIT=$?"

echo "########## X3. CERTIFICATES (already expired signer) ##########"
dotnet build -c Release "$GITHUB_WORKSPACE/e135r2/certgen/certgen.csproj" > "$W/logs/certgen-build.log" 2>&1
echo "CERTGEN_BUILD_EXIT=$?"
dotnet "$GITHUB_WORKSPACE/e135r2/certgen/bin/Release/net11.0/certgen.dll" "$W/certs" -60 "$PW" > "$W/logs/certgen.log" 2>&1
echo "CERTGEN_EXIT=$?"
cat "$W/logs/certgen.log"
set -a
. "$W/certs/meta.env"
set +a

echo "########## X4. SYSTEM TRUST (the control's key difference) ##########"
sudo cp "$W/certs/root.pem" /usr/local/share/ca-certificates/e135-r2-root.crt
sudo update-ca-certificates > "$W/logs/update-ca.log" 2>&1
echo "UPDATE_CA_EXIT=$?"
grep -c "BEGIN CERTIFICATE" /etc/ssl/certs/ca-certificates.crt
grep -c "E135 R2 Synthetic Root CA" /etc/ssl/certs/ca-certificates.crt || true

echo "########## X5. CUSTOM CMS SIGNING ##########"
dotnet build -c Release "$GITHUB_WORKSPACE/e135r2/cmssigner/cmssigner.csproj" > "$W/logs/cmssigner-build.log" 2>&1
echo "CMSSIGNER_BUILD_EXIT=$?"
CMS="$GITHUB_WORKSPACE/e135r2/cmssigner/bin/Release/net11.0/cmssigner.dll"
dotnet "$CMS" "$W/unsigned/$CHAIN" "$W/feed/expired/$CHAIN" "$W/certs/signer.pfx" "$PW" "$W/certs/root.cer" > "$W/logs/cms-expired.log" 2>&1
echo "CMS_SIGN_EXPIRED_EXIT=$?"
grep -E "SIGNED_AFTER_NOTAFTER|CMS_WROTE" "$W/logs/cms-expired.log" | head -3
dotnet "$CMS" "$W/unsigned/$CHAIN" "$W/feed/valid/$CHAIN" "$W/certs/valid.pfx" "$PW" "$W/certs/root.cer" > "$W/logs/cms-valid.log" 2>&1
echo "CMS_SIGN_VALID_EXIT=$?"
dotnet "$CMS" "$W/unsigned/$WRAP" "$W/feed/expired/$WRAP" "$W/certs/valid.pfx" "$PW" "$W/certs/root.cer" > "$W/logs/cms-wrap-e.log" 2>&1
echo "CMS_SIGN_WRAP_EXPIRED_EXIT=$?"
dotnet "$CMS" "$W/unsigned/$WRAP" "$W/feed/valid/$WRAP" "$W/certs/valid.pfx" "$PW" "$W/certs/root.cer" > "$W/logs/cms-wrap-v.log" 2>&1
echo "CMS_SIGN_WRAP_VALID_EXIT=$?"

echo "########## X6. CONFIGS ##########"
cat > "$W/cfg/accept.config" <<EOF
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <config><add key="signatureValidationMode" value="accept" /></config>
  <packageSources><clear /><add key="local" value="$W/feed/expired" /></packageSources>
</configuration>
EOF
cat > "$W/cfg/require-false.config" <<EOF
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <config><add key="signatureValidationMode" value="require" /></config>
  <packageSources><clear /><add key="local" value="$W/feed/expired" /></packageSources>
  <trustedSigners>
    <author name="wrapper-valid"><certificate fingerprint="$VALID_FP" hashAlgorithm="SHA256" allowUntrustedRoot="false" /></author>
    <author name="chain-expired"><certificate fingerprint="$SIGNER_FP" hashAlgorithm="SHA256" allowUntrustedRoot="false" /></author>
  </trustedSigners>
</configuration>
EOF
cat > "$W/cfg/valid-true.config" <<EOF
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <config><add key="signatureValidationMode" value="require" /></config>
  <packageSources><clear /><add key="local" value="$W/feed/valid" /></packageSources>
  <trustedSigners>
    <author name="wrapper-valid"><certificate fingerprint="$VALID_FP" hashAlgorithm="SHA256" allowUntrustedRoot="true" /></author>
    <author name="chain-valid"><certificate fingerprint="$VALID_FP" hashAlgorithm="SHA256" allowUntrustedRoot="true" /></author>
  </trustedSigners>
</configuration>
EOF

make_consumer() {
  local d="$1"
  mkdir -p "$d"
  cat > "$d/P.csproj" <<'CS'
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net11.0</TargetFramework>
    <Nullable>enable</Nullable>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="E135.Wrapper" Version="1.0.0" />
  </ItemGroup>
</Project>
CS
  cat > "$d/Program.cs" <<'CS'
System.Console.WriteLine("INJECTED=" + E135Injected.Marker);
CS
}

do_restore() { # name proj gpf cfg
  local name="$1" proj="$2" gpf="$3" cfg="$4"
  ( cd "$proj" && NUGET_PACKAGES="$gpf" dotnet restore --configfile "$cfg" ) > "$W/logs/$name-restore.log" 2>&1
  echo "${name}_RESTORE_EXIT=$?"
  grep -E "error|warning NU3037|Restored|Failed" "$W/logs/$name-restore.log" | head -5
  return 0
}
do_build() { # name proj gpf
  local name="$1" proj="$2" gpf="$3"
  ( cd "$proj" && NUGET_PACKAGES="$gpf" dotnet build --no-restore -c Release ) > "$W/logs/$name-build.log" 2>&1
  echo "${name}_BUILD_EXIT=$?"
  grep -E "error|Build succeeded|E135_BUILD" "$W/logs/$name-build.log" | head -3
  if [ -f "$proj/e135-build-target.txt" ]; then echo "${name}_TARGET_EXECUTED=yes"; grep -E "ENV_CANARY|TARGET_UTC" "$proj/e135-build-target.txt"; else echo "${name}_TARGET_EXECUTED=no"; fi
  ( cd "$proj" && NUGET_PACKAGES="$gpf" dotnet run --no-build -c Release ) > "$W/logs/$name-run.log" 2>&1
  echo "${name}_RUN_EXIT=$?"
  grep -E "INJECTED" "$W/logs/$name-run.log" | head -2
  return 0
}

echo "########## X7. ACCEPT INSTALL -> REQUIRE BUILD ##########"
make_consumer "$W/proj/a1"
do_restore A1_ACCEPT "$W/proj/a1" "$W/gpf/a1" "$W/cfg/accept.config"
do_build A1_NORESTORE "$W/proj/a1" "$W/gpf/a1"

echo "########## X8. REQUIRE RESTORE FROM ACCEPT CACHE ##########"
rm -rf "$W/proj/a1/obj" "$W/proj/a1/bin"
do_restore A2_REQUIRE "$W/proj/a1" "$W/gpf/a1" "$W/cfg/require-false.config"
echo "A2_NU3037_IN_RESTORE=$(grep -c NU3037 "$W/logs/A2_REQUIRE-restore.log" || true)"
do_build A2_BUILD "$W/proj/a1" "$W/gpf/a1"

echo "########## X9. FRESH CACHE + REQUIRE MODE REJECTS (clean one-factor) ##########"
make_consumer "$W/proj/a3"
do_restore A3_REJECT "$W/proj/a3" "$W/gpf/a3" "$W/cfg/require-false.config"
echo "A3_NU3037=$(grep -c 'NU3037' "$W/logs/A3_REJECT-restore.log" || true)"
echo "A3_NU3018_ERRORS=$(grep -c 'error NU3018' "$W/logs/A3_REJECT-restore.log" || true)"
echo "A3_TARGET_FILE=$([ -f "$W/proj/a3/e135-build-target.txt" ] && echo present || echo absent)"

echo "########## X10. VALID CONTROL (require mode, true) ##########"
make_consumer "$W/proj/c1"
do_restore C1_VALID "$W/proj/c1" "$W/gpf/c1" "$W/cfg/valid-true.config"
do_build C1_BUILD "$W/proj/c1" "$W/gpf/c1"

echo "########## X11. SUMMARY ##########"
echo "END_UTC=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "SIGNER_FP=$SIGNER_FP"
echo "VALID_FP=$VALID_FP"
echo "SIGNER_NOTAFTER=$SIGNER_NOTAFTER"
