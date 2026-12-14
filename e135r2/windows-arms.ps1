# E135 R2 — Windows verify-surface arm (inert). Synthetic root; no external targets.
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'

$W = Join-Path $env:GITHUB_WORKSPACE 'e135r2-work-win'
if (Test-Path $W) { Remove-Item -Recurse -Force $W }
New-Item -ItemType Directory -Force -Path (Join-Path $W 'pkg'),(Join-Path $W 'certs'),(Join-Path $W 'cms'),(Join-Path $W 'cfg'),(Join-Path $W 'logs'),(Join-Path $W 'unsigned') | Out-Null
$PW = 'e135-r2-synthetic-not-a-secret'

Write-Output '########## W1. SERVED BITS / OS ##########'
Write-Output ("START_UTC=" + (Get-Date).ToUniversalTime().ToString('o'))
Write-Output ("OS=" + [System.Environment]::OSVersion.VersionString)
Write-Output ("SDK_VERSION=" + (& dotnet --version))
$sdks = & dotnet --list-sdks
$sdkLine = $sdks | Where-Object { $_ -match '^11\.0\.101 ' } | Select-Object -First 1
$sdkDir = if ($sdkLine -match '\[(.+)\]') { $Matches[1] } else { '' }
Write-Output ("SDK_DIR=" + $sdkDir)
$asm = Join-Path $sdkDir '11.0.101\NuGet.Packaging.dll'
Write-Output ("ASSEMBLY=" + $asm)
Write-Output ("ASSEMBLY_SHA256=" + (Get-FileHash -Algorithm SHA256 $asm).Hash.ToLower())
Write-Output ("ASSEMBLY_SIZE=" + (Get-Item $asm).Length)
Write-Output ("ASSEMBLY_FILEVERSION=" + (Get-Item $asm).VersionInfo.FileVersion)

Write-Output '########## W2. PACKAGE ##########'
Set-Location (Join-Path $W 'pkg')
@'
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net11.0</TargetFramework>
    <PackageId>E135.Win.Lib</PackageId>
    <Version>1.0.0</Version>
    <Authors>e135-synthetic</Authors>
    <Description>Inert Windows verify-surface package.</Description>
  </PropertyGroup>
</Project>
'@ | Set-Content -Encoding utf8 'W.csproj'
@'
namespace E135.Win;
public static class WinMarker { public static string Value => "E135_WIN_ASSEMBLY_PRESENT"; }
'@ | Set-Content -Encoding utf8 'C.cs'
& dotnet pack -c Release -o (Join-Path $W 'unsigned') -p:NuGetAudit=false *> (Join-Path $W 'logs\pack.log')
Write-Output ("PACK_EXIT=" + $LASTEXITCODE)
Get-ChildItem (Join-Path $W 'unsigned') | ForEach-Object { Write-Output ("PKG=" + $_.Name + " SIZE=" + $_.Length) }

Write-Output '########## W3. CERTIFICATES (already expired signer) ##########'
& dotnet build -c Release (Join-Path $env:GITHUB_WORKSPACE 'e135r2\certgen\certgen.csproj') *> (Join-Path $W 'logs\certgen-build.log')
Write-Output ("CERTGEN_BUILD_EXIT=" + $LASTEXITCODE)
& dotnet (Join-Path $env:GITHUB_WORKSPACE 'e135r2\certgen\bin\Release\net11.0\certgen.dll') (Join-Path $W 'certs') -60 $PW *> (Join-Path $W 'logs\certgen.log')
Write-Output ("CERTGEN_EXIT=" + $LASTEXITCODE)
Get-Content (Join-Path $W 'logs\certgen.log') | ForEach-Object { Write-Output $_ }
$meta = @{}
Get-Content (Join-Path $W 'certs\meta.env') | ForEach-Object {
    if ($_ -match '^([^=]+)=(.*)$') { $meta[$Matches[1]] = $Matches[2] }
}
$SIGNER_FP = $meta['SIGNER_FP']
$VALID_FP = $meta['VALID_FP']
$SIGNER_NOTAFTER = $meta['SIGNER_NOTAFTER']
Write-Output ("SIGNER_FP=" + $SIGNER_FP)
Write-Output ("VALID_FP=" + $VALID_FP)
Write-Output ("SIGNER_NOTAFTER=" + $SIGNER_NOTAFTER)
Write-Output 'WINDOWS_ROOT_TRUST=not-attempted (synthetic root store installs block on this runner; both arms run untrusted, expiry evidence is the NU3037 warn/error flip)'

Write-Output '########## W4. CUSTOM CMS SIGN (post-expiry) ##########'
$pkgIn = Join-Path $W 'unsigned\E135.Win.Lib.1.0.0.nupkg'
$cmsProj = Join-Path $env:GITHUB_WORKSPACE 'e135r2\cmssigner\cmssigner.csproj'
& dotnet build -c Release $cmsProj *> (Join-Path $W 'logs\cmssigner-build.log')
Write-Output ("CMSSIGNER_BUILD_EXIT=" + $LASTEXITCODE)
$cmsDll = Join-Path $env:GITHUB_WORKSPACE 'e135r2\cmssigner\bin\Release\net11.0\cmssigner.dll'
& dotnet $cmsDll $pkgIn (Join-Path $W 'cms\win-expired.nupkg') (Join-Path $W 'certs\signer.pfx') $PW (Join-Path $W 'certs\root.cer') *> (Join-Path $W 'logs\cms-sign-expired.log')
Write-Output ("CMS_SIGN_EXPIRED_EXIT=" + $LASTEXITCODE)
Get-Content (Join-Path $W 'logs\cms-sign-expired.log') | Select-String -Pattern 'CMS_SIGN|CMS_WROTE|Unhandled|Exception' | Select-Object -First 8 | ForEach-Object { Write-Output $_ }
& dotnet $cmsDll $pkgIn (Join-Path $W 'cms\win-valid.nupkg') (Join-Path $W 'certs\valid.pfx') $PW (Join-Path $W 'certs\root.cer') *> (Join-Path $W 'logs\cms-sign-valid.log')
Write-Output ("CMS_SIGN_VALID_EXIT=" + $LASTEXITCODE)
Get-Content (Join-Path $W 'logs\cms-sign-valid.log') | Select-String -Pattern 'CMS_SIGNED_AFTER_NOTAFTER|CMS_WROTE|Unhandled|Exception' | Select-Object -First 4 | ForEach-Object { Write-Output $_ }

Write-Output '########## W5. CONFIGS ##########'
foreach ($pair in @(@('win-true','true'), @('win-false','false'))) {
    $name = $pair[0]; $attr = $pair[1]
    @"
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <config><add key="signatureValidationMode" value="require" /></config>
  <trustedSigners>
    <author name="win-expired"><certificate fingerprint="$SIGNER_FP" hashAlgorithm="SHA256" allowUntrustedRoot="$attr" /></author>
  </trustedSigners>
</configuration>
"@ | Set-Content -Encoding utf8 (Join-Path $W "cfg\$name.config")
}
@"
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <config><add key="signatureValidationMode" value="require" /></config>
  <trustedSigners>
    <author name="win-valid"><certificate fingerprint="$VALID_FP" hashAlgorithm="SHA256" allowUntrustedRoot="false" /></author>
  </trustedSigners>
</configuration>
"@ | Set-Content -Encoding utf8 (Join-Path $W 'cfg\win-valid-false.config')
@"
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <config><add key="signatureValidationMode" value="require" /></config>
  <trustedSigners>
    <author name="win-valid"><certificate fingerprint="$VALID_FP" hashAlgorithm="SHA256" allowUntrustedRoot="true" /></author>
  </trustedSigners>
</configuration>
"@ | Set-Content -Encoding utf8 (Join-Path $W 'cfg\win-valid-true.config')

Write-Output '########## W6. DOTNET NUGET VERIFY (Windows served train) ##########'
function Invoke-DotnetVerify([string]$name, [string]$cfg, [string]$pkg) {
    $log = Join-Path $W "logs\dotnet-verify-$name.log"
    & dotnet nuget verify --all $pkg --configfile $cfg *> $log
    Write-Output ("DOTNET_VERIFY_${name}_EXIT=" + $LASTEXITCODE)
    Get-Content $log | Select-String -Pattern 'NU3037|NU3018|Successfully verified|1 errors|0 errors' | Select-Object -First 5 | ForEach-Object { Write-Output $_ }
}
Invoke-DotnetVerify 'expired_true' (Join-Path $W 'cfg\win-true.config') (Join-Path $W 'cms\win-expired.nupkg')
Invoke-DotnetVerify 'expired_false' (Join-Path $W 'cfg\win-false.config') (Join-Path $W 'cms\win-expired.nupkg')
Invoke-DotnetVerify 'valid_true' (Join-Path $W 'cfg\win-valid-true.config') (Join-Path $W 'cms\win-valid.nupkg')
Invoke-DotnetVerify 'valid_false' (Join-Path $W 'cfg\win-valid-false.config') (Join-Path $W 'cms\win-valid.nupkg')

Write-Output '########## W7. NUGET.EXE VERIFY ##########'
$nuget = Join-Path $env:RUNNER_TEMP 'nuget.exe'
Invoke-WebRequest -Uri 'https://dist.nuget.org/win-x86-commandline/latest/nuget.exe' -OutFile $nuget
Write-Output ("NUGET_EXE_SHA256=" + (Get-FileHash -Algorithm SHA256 $nuget).Hash.ToLower())
$helpOut = & $nuget help 2>&1
$verLine = $helpOut | Select-String -Pattern 'NuGet Version' | Select-Object -First 1
Write-Output ("NUGET_EXE_VERSION=" + $verLine)
function Invoke-NugetExeVerify([string]$name, [string]$cfg, [string]$pkg) {
    $log = Join-Path $W "logs\nugetexe-verify-$name.log"
    & $nuget verify $pkg -All -ConfigFile $cfg -NonInteractive *> $log
    Write-Output ("NUGETEXE_VERIFY_${name}_EXIT=" + $LASTEXITCODE)
    Get-Content $log | Select-String -Pattern 'NU3037|NU3018|Successfully|error|warning' | Select-Object -First 6 | ForEach-Object { Write-Output $_ }
}
Invoke-NugetExeVerify 'expired_true' (Join-Path $W 'cfg\win-true.config') (Join-Path $W 'cms\win-expired.nupkg')
Invoke-NugetExeVerify 'expired_false' (Join-Path $W 'cfg\win-false.config') (Join-Path $W 'cms\win-expired.nupkg')
Invoke-NugetExeVerify 'valid_true' (Join-Path $W 'cfg\win-valid-true.config') (Join-Path $W 'cms\win-valid.nupkg')
Invoke-NugetExeVerify 'valid_false' (Join-Path $W 'cfg\win-valid-false.config') (Join-Path $W 'cms\win-valid.nupkg')

Write-Output '########## W8. SHIPPED SIGNER POST-EXPIRY ATTEMPT ##########'
Copy-Item $pkgIn (Join-Path $W 'cms\win-shipped-attempt.nupkg')
$signLog = Join-Path $W 'logs\sign-shipped-expired.log'
& dotnet nuget sign (Join-Path $W 'cms\win-shipped-attempt.nupkg') --certificate-path (Join-Path $W 'certs\signer.pfx') --certificate-password $PW --allow-untrusted-root --overwrite *> $signLog
Write-Output ("SHIPPED_SIGN_EXPIRED_EXIT=" + $LASTEXITCODE)
Get-Content $signLog | Select-String -Pattern 'NU30|error' | Select-Object -First 4 | ForEach-Object { Write-Output $_ }

Write-Output '########## W9. SUMMARY ##########'
Write-Output ("END_UTC=" + (Get-Date).ToUniversalTime().ToString('o'))
