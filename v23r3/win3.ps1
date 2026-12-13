# Inert Windows ACL-variant arm for cell-w23 round-3 (synthetic canaries only; no real secret, no service).
# NEW AXES: NTFS parent-DACL variants for the product-created deploy artifact, second-user read, attacker
# tamper/delete in a permissive shared CI workspace, owner-only fix-equivalent control, repair/recovery.
$ErrorActionPreference = "Continue"
$CELL = "C:\w23"
New-Item -ItemType Directory -Force -Path $CELL | Out-Null
$env:PATH = "$CELL\bin;$env:PATH"
New-Item -ItemType Directory -Force -Path "$CELL\bin" | Out-Null

Write-Host "ARM=windows-round3"
Get-Date -Format o
[Environment]::OSVersion.VersionString
Write-Host "USER=$env:USERNAME"
dotnet --version

$helm = Get-Command helm -ErrorAction SilentlyContinue
if (-not $helm) {
  Write-Host "HELM_PREINSTALLED=no"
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
  dotnet publish helmshim.csproj -c Release -o "$CELL\bin" -v quiet 2>&1 | Select-Object -Last 2
  Pop-Location
} else {
  Write-Host "HELM_PREINSTALLED=yes"
  helm version --short 2>&1 | Select-Object -First 1
}

Write-Host "=== R3W.1: shipped-package AppHost build (17.0.1) ==="
New-Item -ItemType Directory -Force -Path "$CELL\proj" | Out-Null
$tpl = Get-Content -Raw "v23r3\apphost.csproj.template"
$tpl = $tpl.Replace("@VER@", "17.0.1").Replace("@KVER@", "17.0.1")
Set-Content -Path "$CELL\proj\apphost.csproj" -Value $tpl
Copy-Item "v23r3\Program.cs" "$CELL\proj\Program.cs" -Force
Push-Location "$CELL\proj"
dotnet build apphost.csproj -v minimal > "$CELL\build.log" 2>&1
Write-Host "R3W_BUILD_EXIT=$LASTEXITCODE"
Get-Content "$CELL\build.log" -Tail 3
Pop-Location
if (-not (Test-Path "$CELL\proj\bin\Debug\net10.0\apphost.dll")) { Write-Host "R3W_BUILD_FAILED_ABORT=yes"; exit 0 }

$env:Parameters__dbpassword = $env:CANARY_DB
$env:Parameters__jwtsigningkey = $env:CANARY_JWT
$env:Parameters__apikey = $env:CANARY_API

function Invoke-Prepare([string]$outDir, [string]$logName) {
  New-Item -ItemType Directory -Force -Path $outDir | Out-Null
  Push-Location "$CELL\proj"
  dotnet exec bin\Debug\net10.0\apphost.dll --operation publish --step prepare-k8s --output-path $outDir --yes > "$CELL\$logName" 2>&1
  $code = $LASTEXITCODE
  Pop-Location
  Write-Host "R3W_PREPARE_EXIT=$code ($logName)"
  return $code
}

Write-Host "=== R3W.2: second local Windows user (standard user, own logon) ==="
$SECUSER = "w23sec"
$SECPASS = "W23!LabPassw0rd#7"
cmd /c "net user $SECUSER `"$SECPASS`" /add" 2>&1 | Out-Null
cmd /c "net localgroup Users $SECUSER /add" 2>&1 | Out-Null
cmd /c "net user $SECUSER" 2>&1 | Select-String -Pattern "User name|Local Group Memberships" | ForEach-Object { Write-Host "SECOND_USER_LINE=$_" }
$READOUT = "C:\w23readout"
New-Item -ItemType Directory -Force -Path $READOUT | Out-Null
icacls $READOUT /grant "${SECUSER}:(OI)(CI)(M)" /T 2>&1 | Out-Null

function Invoke-SecondUser([string]$command, [string]$label, [int]$waitSec = 8) {
  schtasks /delete /tn "w23run-$label" /f 2>&1 | Out-Null
  schtasks /create /tn "w23run-$label" /tr $command /sc once /st 23:59 /ru $SECUSER /rp $SECPASS /f 2>&1 | Out-Null
  schtasks /run /tn "w23run-$label" 2>&1 | Out-Null
  Start-Sleep -Seconds $waitSec
}
function Read-SecondUser([string]$target, [string]$label) {
  $dest = "$READOUT\$label-copy.txt"; $err = "$READOUT\$label-err.txt"
  Remove-Item $dest, $err -ErrorAction SilentlyContinue
  Invoke-SecondUser "cmd.exe /c type `"$target`" > `"$dest`" 2> `"$err`"" $label
  if ((Test-Path $dest) -and ((Get-Item $dest).Length -gt 0)) { return "yes" } else { return "no" }
}
function Show-Acl([string]$path, [string]$tag) {
  Write-Host "${tag}_ACL_BEGIN"
  icacls $path 2>&1 | ForEach-Object { Write-Host "${tag}_ACL_LINE=$_" }
  Write-Host "${tag}_ACL_END"
}

Write-Host "=== R3W.3: V1 - parent C:\w23out (default inherited DACL from C:\) ==="
$OUT1 = "C:\w23out"; New-Item -ItemType Directory -Force -Path $OUT1 | Out-Null
Invoke-Prepare $OUT1 "prepare-v1.log" | Out-Null
$F1 = "$OUT1\values.k8s.yaml"
if (Test-Path $F1) {
  Write-Host "R3W_V1_PRESENT=yes R3W_V1_SIZE=$((Get-Item $F1).Length) R3W_V1_SHA256=$((Get-FileHash $F1 -Algorithm SHA256).Hash)"
  Write-Host "R3W_V1_MODE=$((Get-Item $F1).Mode)"
  Show-Acl $F1 "R3W_V1"
  Write-Host "R3W_V1_SECOND_USER_READ=$([string](Read-SecondUser $F1 "v1read"))"
  $c1 = "$READOUT\v1read-copy.txt"
  if (Test-Path $c1) { Write-Host "R3W_V1_SECOND_USER_CANARY=$([bool](Select-String -Path $c1 -Pattern $env:CANARY_DB -Quiet))" }
} else { Write-Host "R3W_V1_PRESENT=no" }

Write-Host "=== R3W.4: V2 - permissive shared CI workspace C:\ProgramData\w23shared (explicit Authenticated Users (OI)(CI)M) ==="
$OUT2 = "C:\ProgramData\w23shared"; New-Item -ItemType Directory -Force -Path $OUT2 | Out-Null
icacls $OUT2 /inheritance:r /grant:r "$($env:USERNAME):(OI)(CI)F" /grant:r "Authenticated Users:(OI)(CI)(M)" 2>&1 | Out-Null
Show-Acl $OUT2 "R3W_V2_PARENT"
Invoke-Prepare $OUT2 "prepare-v2.log" | Out-Null
$F2 = "$OUT2\values.k8s.yaml"
if (Test-Path $F2) {
  Write-Host "R3W_V2_PRESENT=yes R3W_V2_SIZE=$((Get-Item $F2).Length) R3W_V2_SHA256=$((Get-FileHash $F2 -Algorithm SHA256).Hash)"
  Show-Acl $F2 "R3W_V2"
  Write-Host "R3W_V2_SECOND_USER_READ=$([string](Read-SecondUser $F2 "v2read"))"
  $c2 = "$READOUT\v2read-copy.txt"
  if (Test-Path $c2) { Write-Host "R3W_V2_SECOND_USER_CANARY=$([bool](Select-String -Path $c2 -Pattern $env:CANARY_JWT -Quiet))" }
  Write-Host '--- R3W.5: attacker anti-forensics in the shared workspace: delete the only local copy after harvest ---'
  Invoke-SecondUser "cmd.exe /c del /f /q `"$F2`"" "v2del"
  Write-Host "R3W_V2_AF_ARTIFACT_PRESENT_AFTER_ATTACKER=$([bool](Test-Path $F2))"
  Write-Host "R3W_V2_AF_ATTACKER_STOLEN_COPY=$([bool](Test-Path $c2))"
} else { Write-Host "R3W_V2_PRESENT=no" }

Write-Host "=== R3W.6: V2b - attacker TAMPER through the inherited write ACE (supply-chain rewrite gate) ==="
$F2B = "$OUT2\values-tamper-probe.yaml"
Copy-Item $F1 $F2B -Force -ErrorAction SilentlyContinue
if (Test-Path $F2B) {
  icacls $F2B /reset 2>&1 | Out-Null
  Invoke-SecondUser "cmd.exe /c echo tampered-by-tenant >> `"$F2B`"" "v2tamper" 6
  $tampered = (Select-String -Path $F2B -Pattern "tampered-by-tenant" -Quiet)
  Write-Host "R3W_V2B_ATTACKER_TAMPER_ALLOWED=$([bool]$tampered)"
  Remove-Item $F2B -Force -ErrorAction SilentlyContinue
}

Write-Host "=== R3W.7: V3 - owner-only parent (inheritance removed) = fix-equivalent control ==="
$OUT3 = "C:\w23private"; if (Test-Path $OUT3) { Remove-Item -Recurse -Force $OUT3 -ErrorAction SilentlyContinue }
New-Item -ItemType Directory -Force -Path $OUT3 | Out-Null
icacls $OUT3 /inheritance:r /grant:r "$($env:USERNAME):(OI)(CI)F" 2>&1 | Out-Null
Show-Acl $OUT3 "R3W_V3_PARENT"
Invoke-Prepare $OUT3 "prepare-v3.log" | Out-Null
$F3 = "$OUT3\values.k8s.yaml"
if (Test-Path $F3) {
  Write-Host "R3W_V3_PRESENT=yes R3W_V3_SIZE=$((Get-Item $F3).Length)"
  Show-Acl $F3 "R3W_V3"
  Write-Host "R3W_V3_SECOND_USER_READ=$([string](Read-SecondUser $F3 "v3read"))"
} else { Write-Host "R3W_V3_PRESENT=no" }

Write-Host "=== R3W.8: V4 - repair-after-leak (owner-only DACL on artifact + dir) / recovery ==="
if (Test-Path $F1) {
  $REPAIR = "$OUT1\repair-owneronly.yaml"; Copy-Item $F1 $REPAIR -Force
  icacls $REPAIR /inheritance:r /grant:r "$($env:USERNAME):(F)" 2>&1 | Out-Null
  Write-Host "R3W_V4_REPAIR_SECOND_USER_READ=$([string](Read-SecondUser $REPAIR "v4repair"))"
  icacls $REPAIR /reset 2>&1 | Out-Null
  Write-Host "R3W_V4_RECOVERY_SECOND_USER_READ=$([string](Read-SecondUser $REPAIR "v4recovery"))"
}
Write-Host "R3W_HARDENED_HOME=$env:USERPROFILE"
$HOMEOUT = "$env:USERPROFILE\w23home-out"
Invoke-Prepare $HOMEOUT "prepare-home.log" | Out-Null
Write-Host "R3W_HARDENED_HOME_FILE_EXISTS=$([bool](Test-Path "$HOMEOUT\values.k8s.yaml"))"
Write-Host "R3W_HARDENED_HOME_SECOND_USER_READ=$([string](Read-SecondUser "$HOMEOUT\values.k8s.yaml" "vhome"))"
Write-Host "R3W_PROFILE_ACL_BEGIN"; icacls $env:USERPROFILE 2>&1 | ForEach-Object { Write-Host "R3W_PROFILE_ACL_LINE=$_" }; Write-Host "R3W_PROFILE_ACL_END"

Write-Host "=== R3W.9: cleanup (in-run user/task/dir removal) ==="
foreach ($t in @("v1read", "v2read", "v2del", "v2tamper", "v3read", "v4repair", "v4recovery", "vhome")) {
  schtasks /delete /tn "w23run-$t" /f 2>&1 | Out-Null
}
cmd /c "net user $SECUSER /delete" 2>&1 | Out-Null
Write-Host "R3W_USERDEL_EXIT=$LASTEXITCODE"
Write-Host "R3W_DONE"
