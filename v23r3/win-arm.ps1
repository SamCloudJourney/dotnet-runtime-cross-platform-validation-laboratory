# Inert Windows ACL arm for cell-v23 (synthetic canaries only; no real secret, no external service).
# Measures the shipped Aspire.Hosting.Kubernetes 17.0.1 deploy-prepare writer on NTFS:
# the product-created values.k8s.yaml ACL, whether a SECOND local Windows user can read the resolved
# secrets, and the repair / hardened-home / recovery controls. No cluster, no Helm cluster call.
$ErrorActionPreference = "Continue"
$CELL = "C:\v23"
New-Item -ItemType Directory -Force -Path $CELL | Out-Null
New-Item -ItemType Directory -Force -Path "$CELL\bin" | Out-Null
$env:PATH = "$CELL\bin;$env:PATH"

Write-Host "ARM=windows"
Get-Date -Format o
[Environment]::OSVersion.VersionString
Write-Host "USER=$env:USERNAME"
dotnet --version

$helm = Get-Command helm -ErrorAction SilentlyContinue
if (-not $helm) {
  Write-Host "HELM_PREINSTALLED=no"
  # Build an inert helm.exe shim that satisfies the product's version precondition and records argv.
  New-Item -ItemType Directory -Force -Path "$CELL\helmshim" | Out-Null
  Set-Content -Path "$CELL\helmshim\helmshim.csproj" -Value @'
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <AssemblyName>helm</AssemblyName>
    <Nullable>enable</Nullable>
  </PropertyGroup>
</Project>
'@
  Set-Content -Path "$CELL\helmshim\Program.cs" -Value @'
var args = string.Join(" ", args);
if (args.Contains("version")) { Console.WriteLine("v4.3.2+inert-win-shim"); return 0; }
Console.WriteLine("HELM_SHIM_INERT " + args);
return 0;
'@
  Push-Location "$CELL\helmshim"
  dotnet publish helmshim.csproj -c Release -o "$CELL\bin" -v quiet 2>&1 | Select-Object -Last 3
  Pop-Location
} else {
  Write-Host "HELM_PREINSTALLED=yes"
  helm version --short 2>&1 | Select-Object -First 1
}

Write-Host "=== STEP 1: shipped-package AppHost build (17.0.1) ==="
New-Item -ItemType Directory -Force -Path "$CELL\proj" | Out-Null
$tpl = Get-Content -Raw "v23\apphost.csproj.template"
$tpl = $tpl.Replace("@VER@", "17.0.1").Replace("@KVER@", "17.0.1")
Set-Content -Path "$CELL\proj\apphost.csproj" -Value $tpl
Copy-Item "v23\Program.cs" "$CELL\proj\Program.cs" -Force
Push-Location "$CELL\proj"
dotnet build apphost.csproj -v minimal > "$CELL\build.log" 2>&1
Write-Host "BUILD_EXIT=$LASTEXITCODE"
Get-Content "$CELL\build.log" -Tail 4
Pop-Location
if (-not (Test-Path "$CELL\proj\bin\Debug\net10.0\apphost.dll")) {
  Write-Host "BUILD_FAILED_ARM_ABORT=yes"
  exit 0
}

$env:Parameters__dbpassword = $env:CANARY_DB
$env:Parameters__jwtsigningkey = $env:CANARY_JWT
$env:Parameters__apikey = $env:CANARY_API

function Invoke-Prepare([string]$outDir, [string]$logName) {
  New-Item -ItemType Directory -Force -Path $outDir | Out-Null
  Push-Location "$CELL\proj"
  dotnet exec bin\Debug\net10.0\apphost.dll --operation publish --step prepare-k8s --output-path $outDir --yes > "$CELL\$logName" 2>&1
  $code = $LASTEXITCODE
  Pop-Location
  Write-Host "PREPARE_EXIT=$code ($logName)"
  return $code
}

Write-Host "=== STEP 2: victim deploy prepare, traversable root C:\v23out, default ACL inheritance ==="
$OUT = "C:\v23out"
New-Item -ItemType Directory -Force -Path $OUT | Out-Null
Invoke-Prepare $OUT "prepare.log" | Out-Null
Get-Content "$CELL\prepare.log" | Select-String -Pattern "Aspire AppHost version|parameter values saved|Successfully generated" | Select-Object -First 3
$F = "$OUT\values.k8s.yaml"
if (Test-Path $F) {
  Write-Host "WINDOWS_OVERRIDE_PRESENT=yes"
  Write-Host "WINDOWS_OVERRIDE_SIZE=$((Get-Item $F).Length)"
  Write-Host "WINDOWS_OVERRIDE_SHA256=$((Get-FileHash $F -Algorithm SHA256).Hash)"
  Write-Host "WINDOWS_OVERRIDE_CONTENT<<"
  Get-Content $F
  Write-Host ">>"
  Write-Host "WINDOWS_CANARY_DB=$([bool](Select-String -Path $F -Pattern $env:CANARY_DB -Quiet))"
  Write-Host "WINDOWS_CANARY_JWT=$([bool](Select-String -Path $F -Pattern $env:CANARY_JWT -Quiet))"
  Write-Host "WINDOWS_CANARY_API=$([bool](Select-String -Path $F -Pattern $env:CANARY_API -Quiet))"
  Write-Host "WINDOWS_ACL_BEGIN"
  icacls $F | ForEach-Object { Write-Host "WINDOWS_ACL_LINE=$_" }
  Write-Host "WINDOWS_ACL_END"
} else { Write-Host "WINDOWS_OVERRIDE_ABSENT=yes" }

Write-Host "=== STEP 3: second local Windows user (standard user, own logon) ==="
$SECUSER = "v23sec"
$SECPASS = "V23!LabPassw0rd#7"
cmd /c "net user $SECUSER `"$SECPASS`" /add" 2>&1 | ForEach-Object { Write-Host "NET_USER_ADD=$_" }
cmd /c "net localgroup Users $SECUSER /add" 2>&1 | ForEach-Object { Write-Host "NET_GROUP_ADD=$_" }
cmd /c "net user $SECUSER" 2>&1 | Select-String -Pattern "User name|Local Group Memberships" | ForEach-Object { Write-Host "SECOND_USER_LINE=$_" }

$READOUT = "C:\v23readout"
New-Item -ItemType Directory -Force -Path $READOUT | Out-Null
icacls $READOUT /grant "${SECUSER}:(OI)(CI)(M)" /T 2>&1 | ForEach-Object { Write-Host "READOUT_ACL=$_" }

function Invoke-SecondUserRead([string]$target, [string]$label) {
  $dest = "$READOUT\$label-copy.txt"
  $err = "$READOUT\$label-err.txt"
  Remove-Item $dest, $err -ErrorAction SilentlyContinue
  $cmd = "cmd.exe /c type `"$target`" > `"$dest`" 2> `"$err`""
  schtasks /delete /tn "v23read-$label" /f 2>&1 | Out-Null
  schtasks /create /tn "v23read-$label" /tr $cmd /sc once /st 23:59 /ru $SECUSER /rp $SECPASS /f 2>&1 | ForEach-Object { Write-Host "SCHTASK_CREATE_$label=$_" }
  schtasks /run /tn "v23read-$label" 2>&1 | ForEach-Object { Write-Host "SCHTASK_RUN_$label=$_" }
  Start-Sleep -Seconds 8
  if ((Test-Path $dest) -and ((Get-Item $dest).Length -gt 0)) {
    return "yes"
  } else { return "no" }
}

Write-Host "WINDOWS_SECOND_USER_READ=$([string](Invoke-SecondUserRead $F "as-v23sec"))"
if (Test-Path "$READOUT\as-v23sec-copy.txt") {
  Write-Host "WINDOWS_SECOND_USER_CANARY=$([bool](Select-String -Path "$READOUT\as-v23sec-copy.txt" -Pattern $env:CANARY_DB -Quiet))"
  Write-Host "WINDOWS_SECOND_USER_LINES=$((Get-Content "$READOUT\as-v23sec-copy.txt").Count)"
  if (Test-Path "$READOUT\as-v23sec-err.txt") { Write-Host "WINDOWS_SECOND_USER_STDERR=$((Get-Content "$READOUT\as-v23sec-err.txt" -Raw))" }
} else { Write-Host "WINDOWS_SECOND_USER_CANARY=unmeasured" }

Write-Host "=== STEP 4: controls (repair / hardened home / recovery) ==="
$REPAIR = "$OUT\repair-0600.yaml"
Copy-Item $F $REPAIR -Force
icacls $REPAIR /inheritance:r /grant:r "$($env:USERNAME):(R,W)" 2>&1 | ForEach-Object { Write-Host "REPAIR_ACL=$_" }
Write-Host "WINDOWS_REPAIR_ACL_BEGIN"
icacls $REPAIR | ForEach-Object { Write-Host "WINDOWS_REPAIR_ACL_LINE=$_" }
Write-Host "WINDOWS_REPAIR_ACL_END"
Write-Host "WINDOWS_REPAIR_SECOND_USER_READ=$([string](Invoke-SecondUserRead $REPAIR "repair"))"
icacls $REPAIR /reset 2>&1 | Out-Null
Write-Host "WINDOWS_RECOVERY_SECOND_USER_READ=$([string](Invoke-SecondUserRead $REPAIR "recovery"))"
$HOMEOUT = "$env:USERPROFILE\v23home-out"
Write-Host "WINDOWS_HARDENED_HOME=$HOMEOUT"
Invoke-Prepare $HOMEOUT "prepare-home.log" | Out-Null
Write-Host "WINDOWS_HARDENED_HOME_FILE_EXISTS=$([bool](Test-Path "$HOMEOUT\values.k8s.yaml"))"
Write-Host "WINDOWS_HARDENED_HOME_SECOND_USER_READ=$([string](Invoke-SecondUserRead "$HOMEOUT\values.k8s.yaml" "home"))"

Write-Host "=== STEP 5: cleanup (in-run user/task/dir removal) ==="
foreach ($t in @("as-v23sec", "repair", "recovery", "home")) { schtasks /delete /tn "v23read-$t" /f 2>&1 | Out-Null }
cmd /c "net user $SECUSER /delete" 2>&1 | Out-Null
Write-Host "WINDOWS_TEARDOWN_DONE"
