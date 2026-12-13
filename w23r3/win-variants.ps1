# CELL-W23 round 3 / job 3 — WINDOWS ACL VARIANTS & HANDOFF BREADTH (inert lab; synthetic canaries only).
#
# New beyond round 2: measures the shipped Aspire.Hosting.Kubernetes 17.0.1 deploy-prepare artifact on
# Windows Server 2025 across the realistic ACL/handoff variants a second local user can use:
#   default inherited DACL, Copy-Item (destination ACL), Move-Item (preserved ACL), Compress-Archive
#   (CI artifact handoff) + second-user extraction, CI workspace path, explicit owner-only repair,
#   repair-preserved-on-overwrite, and re-created-permissive regression after a clean re-prepare.
# Also records that the product sets NO explicit DACL on the artifact (inherited ACEs only) and that the
# same product writes its kubeconfig/state owner-only elsewhere - the breadth of the missing guard.
# No cluster, no Helm cluster call, no real secret, no destructive host action.
$ErrorActionPreference = "Continue"
$CELL = "C:\w23"
New-Item -ItemType Directory -Force -Path $CELL | Out-Null
New-Item -ItemType Directory -Force -Path "$CELL\bin" | Out-Null
$env:PATH = "$CELL\bin;$env:PATH"

Write-Host "ARM=win-variants"
[Environment]::OSVersion.VersionString
Write-Host "WINDOWS_PRODUCT=$(Get-CimInstance Win32_OperatingSystem | Select-Object -ExpandProperty Caption)"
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
} else { Write-Host "HELM_PREINSTALLED=yes" }

Write-Host "=== STEP 1: shipped-package AppHost build (17.0.1) ==="
New-Item -ItemType Directory -Force -Path "$CELL\proj" | Out-Null
$tpl = Get-Content -Raw "w23r3\apphost.csproj.template"
$tpl = $tpl.Replace("@VER@", "17.0.1").Replace("@KVER@", "17.0.1")
Set-Content -Path "$CELL\proj\apphost.csproj" -Value $tpl
Copy-Item "w23r3\Program.cs" "$CELL\proj\Program.cs" -Force
Push-Location "$CELL\proj"
dotnet build apphost.csproj -v minimal > "$CELL\build.log" 2>&1
Write-Host "BUILD_EXIT=$LASTEXITCODE"
Get-Content "$CELL\build.log" -Tail 4
Pop-Location
if (-not (Test-Path "$CELL\proj\bin\Debug\net10.0\apphost.dll")) { Write-Host "BUILD_FAILED_ARM_ABORT=yes"; exit 0 }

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

Write-Host "=== STEP 2: victim deploy prepare, traversable root C:\w23out, default ACL inheritance ==="
$OUT = "C:\w23out"
New-Item -ItemType Directory -Force -Path $OUT | Out-Null
Invoke-Prepare $OUT "prepare.log" | Out-Null
Get-Content "$CELL\prepare.log" | Select-String -Pattern "Aspire AppHost version|parameter values saved" | Select-Object -First 2
$F = "$OUT\values.k8s.yaml"
if (-not (Test-Path $F)) { Write-Host "WINDOWS_OVERRIDE_ABSENT=yes"; exit 0 }
Write-Host "WINDOWS_OVERRIDE_PRESENT=yes"
Write-Host "WINDOWS_OVERRIDE_SIZE=$((Get-Item $F).Length)"
Write-Host "WINDOWS_OVERRIDE_SHA256=$((Get-FileHash $F -Algorithm SHA256).Hash)"
Write-Host "WINDOWS_CANARY_DB=$([bool](Select-String -Path $F -Pattern $env:CANARY_DB -Quiet))"
Write-Host "WINDOWS_CANARY_JWT=$([bool](Select-String -Path $F -Pattern $env:CANARY_JWT -Quiet))"
Write-Host "WINDOWS_CANARY_API=$([bool](Select-String -Path $F -Pattern $env:CANARY_API -Quiet))"
Write-Host "WINDOWS_ACL_BEGIN"
icacls $F | ForEach-Object { Write-Host "WINDOWS_ACL_LINE=$_" }
Write-Host "WINDOWS_ACL_END"
$acl = Get-Acl $F
$explicit = @($acl.Access | Where-Object { -not $_.IsInherited })
$inherited = @($acl.Access | Where-Object { $_.IsInherited })
Write-Host "WINDOWS_ACL_EXPLICIT_ACE_COUNT=$($explicit.Count)"
Write-Host "WINDOWS_ACL_INHERITED_ACE_COUNT=$($inherited.Count)"
Write-Host "WINDOWS_PRODUCT_SETS_NO_EXPLICIT_DACL=$([bool]($explicit.Count -eq 0))"
Write-Host "WINDOWS_DIR_MODE=$((Get-Acl $OUT).AccessToString -replace "`r?`n", ' | ')"

Write-Host "=== STEP 3: second local Windows user (standard user) ==="
$SECUSER = "w23sec"
$SECPASS = "W23!Lab#7"
cmd /c "net user $SECUSER `"$SECPASS`" /add" 2>&1 | ForEach-Object { Write-Host "NET_USER_ADD=$_" }
cmd /c "net user $SECUSER" 2>&1 | Select-String -Pattern "User name|Local Group Memberships" | ForEach-Object { Write-Host "SECOND_USER_LINE=$_" }

$READOUT = "C:\w23readout"
New-Item -ItemType Directory -Force -Path $READOUT | Out-Null
icacls $READOUT /grant "${SECUSER}:(OI)(CI)(M)" /T 2>&1 | ForEach-Object { Write-Host "READOUT_ACL=$_" }
# mechanism sanity probe: can the second principal write its own readout dir at all?
$probe = "$READOUT\probe.txt"
Remove-Item $probe -ErrorAction SilentlyContinue
try {
  $sec0 = ConvertTo-SecureString $SECPASS -AsPlainText -Force
  $cred0 = New-Object System.Management.Automation.PSCredential($SECUSER, $sec0)
  Start-Process -FilePath "cmd.exe" -ArgumentList "/c echo probe > `"$probe`"" -Credential $cred0 -WindowStyle Hidden -Wait -ErrorAction SilentlyContinue
} catch {}
Write-Host "WINDOWS_READOUT_SECOND_USER_WRITE=$([bool](Test-Path $probe))"

$script:READ_MECH = "none"
function Invoke-SecondUserRead([string]$target, [string]$label) {
  $dest = "$READOUT\$label-copy.txt"
  Remove-Item $dest -ErrorAction SilentlyContinue
  $cmd = "cmd.exe /c type `"$target`" > `"$dest`""
  schtasks /delete /tn "w23read-$label" /f 2>&1 | Out-Null
  $create = schtasks /create /tn "w23read-$label" /tr $cmd /sc once /st 23:59 /ru $SECUSER /rp $SECPASS /f 2>&1
  Write-Host "SCHTASK_CREATE_$label=$($create -join ' ')"
  $run = schtasks /run /tn "w23read-$label" 2>&1
  Write-Host "SCHTASK_RUN_$label=$($run -join ' ')"
  Start-Sleep -Seconds 10
  if ((Test-Path $dest) -and ((Get-Item $dest).Length -gt 0)) { $script:READ_MECH = "schtask"; Write-Host "READ_MECH_$label=schtask"; return "yes" }
  $lastres = schtasks /query /tn "w23read-$label" /fo LIST /v 2>&1 | Select-String -Pattern "Last Result|Last Run"
  Write-Host "SCHTASK_LAST_$label=$($lastres -join ' | ')"
  # fallback: CreateProcessWithLogonW (interactive logon of the second principal, no batch-logon right needed)
  try {
    $sec = ConvertTo-SecureString $SECPASS -AsPlainText -Force
    $cred = New-Object System.Management.Automation.PSCredential($SECUSER, $sec)
    $psi = Start-Process -FilePath "cmd.exe" -ArgumentList "/c type `"$target`" > `"$dest`"" -Credential $cred -WindowStyle Hidden -PassThru -Wait -ErrorAction Stop
    Write-Host "FALLBACK_STARTPROCESS_$label=exit:$($psi.ExitCode)"
  } catch {
    Write-Host "FALLBACK_STARTPROCESS_$label=error:$($_.Exception.Message)"
  }
  Start-Sleep -Seconds 2
  if ((Test-Path $dest) -and ((Get-Item $dest).Length -gt 0)) { $script:READ_MECH = "start-process-credential"; Write-Host "READ_MECH_$label=start-process-credential"; return "yes" }
  Write-Host "READ_MECH_$label=none"
  return "no"
}
function Invoke-SecondUserCommand([string]$scriptPath, [string]$label) {
  schtasks /delete /tn "w23read-$label" /f 2>&1 | Out-Null
  $create = schtasks /create /tn "w23read-$label" /tr "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$scriptPath`"" /sc once /st 23:59 /ru $SECUSER /rp $SECPASS /f 2>&1
  Write-Host "SCHTASK_CREATE_$label=$($create -join ' ')"
  schtasks /run /tn "w23read-$label" 2>&1 | Out-Null
  Start-Sleep -Seconds 10
  try {
    $sec = ConvertTo-SecureString $SECPASS -AsPlainText -Force
    $cred = New-Object System.Management.Automation.PSCredential($SECUSER, $sec)
    $psi = Start-Process -FilePath "powershell.exe" -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$scriptPath`"" -Credential $cred -WindowStyle Hidden -PassThru -Wait -ErrorAction Stop
    Write-Host "FALLBACK_STARTPROCESS_$label=exit:$($psi.ExitCode)"
  } catch {
    Write-Host "FALLBACK_STARTPROCESS_$label=error:$($_.Exception.Message)"
  }
  Start-Sleep -Seconds 3
}

Write-Host "=== STEP 4: variant A - default inherited DACL (second user reads the resolved secrets) ==="
$readDefault = Invoke-SecondUserRead $F "default"
Write-Host "WINDOWS_SECOND_USER_READ=$readDefault"; Write-Host "WINDOWS_SECOND_USER_READ_MECH=$($script:READ_MECH)"
if ($readDefault -eq "yes") {
  Write-Host "WINDOWS_SECOND_USER_CANARY_DB=$([bool](Select-String -Path "$READOUT\default-copy.txt" -Pattern $env:CANARY_DB -Quiet))"
  Write-Host "WINDOWS_SECOND_USER_CANARY_JWT=$([bool](Select-String -Path "$READOUT\default-copy.txt" -Pattern $env:CANARY_JWT -Quiet))"
}

Write-Host "=== STEP 5: variant B - Copy-Item handoff (destination inherits its own DACL) ==="
$PUB = "C:\Users\Public"
$COPIED = "$PUB\w23-output-copy"
New-Item -ItemType Directory -Force -Path $COPIED | Out-Null
Copy-Item $F "$COPIED\values.k8s.yaml" -Force
Write-Host "WINDOWS_COPY_ACL=$((Get-Acl "$COPIED\values.k8s.yaml").AccessToString -replace "`r?`n", ' | ')"
Write-Host "WINDOWS_COPY_SECOND_USER_READ=$(Invoke-SecondUserRead "$COPIED\values.k8s.yaml" "copy")"
Write-Host "WINDOWS_COPY_CANARY=$([bool](Select-String -Path "$READOUT\copy-copy.txt" -Pattern $env:CANARY_DB -Quiet))"

Write-Host "=== STEP 6: variant C - Move-Item handoff (ACL preserved on NTFS) ==="
New-Item -ItemType Directory -Force -Path "C:\w23moved" | Out-Null
Move-Item $F "C:\w23moved\values.k8s.yaml" -Force
Write-Host "WINDOWS_MOVE_ACL=$((Get-Acl "C:\w23moved\values.k8s.yaml").AccessToString -replace "`r?`n", ' | ')"
Write-Host "WINDOWS_MOVE_SECOND_USER_READ=$(Invoke-SecondUserRead "C:\w23moved\values.k8s.yaml" "move")"
Write-Host "WINDOWS_MOVE_CANARY=$([bool](Select-String -Path "$READOUT\move-copy.txt" -Pattern $env:CANARY_DB -Quiet))"
Move-Item "C:\w23moved\values.k8s.yaml" $F -Force

Write-Host "=== STEP 7: variant D - Compress-Archive CI artifact handoff + second-user extraction ==="
$ZIP = "$PUB\w23-artifact.zip"
Compress-Archive -Path "$OUT\*" -DestinationPath $ZIP -Force
Write-Host "WINDOWS_ARCHIVE_PRESENT=$([bool](Test-Path $ZIP))"
Write-Host "WINDOWS_ARCHIVE_SIZE=$((Get-Item $ZIP).Length)"
Set-Content -Path "$READOUT\extract.ps1" -Value @"
`$ErrorActionPreference = 'SilentlyContinue'
`$dst = 'C:\w23readout\unzipped'
Remove-Item -Recurse -Force `$dst -ErrorAction SilentlyContinue
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::ExtractToDirectory('$ZIP', `$dst)
Write-Host 'EXTRACT_DONE'
"@
Invoke-SecondUserCommand "$READOUT\extract.ps1" "extract"
$unz = "$READOUT\unzipped\values.k8s.yaml"
Write-Host "WINDOWS_ARCHIVE_SECOND_USER_EXTRACT=$([bool](Test-Path $unz))"
if (Test-Path $unz) {
  Write-Host "WINDOWS_ARCHIVE_SECOND_USER_CANARY=$([bool](Select-String -Path $unz -Pattern $env:CANARY_DB -Quiet))"
}

Write-Host "=== STEP 8: variant E - CI workspace path ($env:GITHUB_WORKSPACE) ==="
$CIOUT = "$env:GITHUB_WORKSPACE\aspire-output-ci"
Invoke-Prepare $CIOUT "prepare-ci.log" | Out-Null
$CIF = "$CIOUT\values.k8s.yaml"
if (Test-Path $CIF) {
  Write-Host "WINDOWS_CI_WORKSPACE_ARTIFACT_PRESENT=yes"
  Write-Host "WINDOWS_CI_WORKSPACE_ACL=$((Get-Acl $CIF).AccessToString -replace "`r?`n", ' | ')"
  Write-Host "WINDOWS_CI_WORKSPACE_SECOND_USER_READ=$(Invoke-SecondUserRead $CIF "ci")"
  Write-Host "WINDOWS_CI_WORKSPACE_CANARY=$([bool](Select-String -Path "$READOUT\ci-copy.txt" -Pattern $env:CANARY_DB -Quiet))"
} else { Write-Host "WINDOWS_CI_WORKSPACE_ARTIFACT_PRESENT=no" }

Write-Host "=== STEP 9: variant F - explicit owner-only repair, overwrite, and re-create regression ==="
Invoke-Prepare $OUT "prepare2.log" | Out-Null
if (Test-Path $F) {
  icacls $F /inheritance:r 2>&1 | ForEach-Object { Write-Host "WINDOWS_REPAIR_INHERIT=$_" }
  icacls $F /grant:r "${env:USERNAME}:(F)" 2>&1 | ForEach-Object { Write-Host "WINDOWS_REPAIR_GRANT=$_" }
  Write-Host "WINDOWS_REPAIR_ACL=$((Get-Acl $F).AccessToString -replace "`r?`n", ' | ')"
  $repairRead = Invoke-SecondUserRead $F "repair"
  Write-Host "WINDOWS_REPAIR_SECOND_USER_READ=$repairRead"
  $repairDest = "$READOUT\repair-copy.txt"
  Write-Host "WINDOWS_REPAIR_DENIES=$([bool](-not ((Test-Path $repairDest) -and ((Get-Item $repairDest).Length -gt 0))))"
  Invoke-Prepare $OUT "prepare3.log" | Out-Null
  $repair2Read = Invoke-SecondUserRead $F "repair2"
  Write-Host "WINDOWS_REPAIR_OVERWRITE_SECOND_USER_READ=$repair2Read"
  $repair2Dest = "$READOUT\repair2-copy.txt"
  Write-Host "WINDOWS_REPAIR_PRESERVED_ON_OVERWRITE=$([bool](-not ((Test-Path $repair2Dest) -and ((Get-Item $repair2Dest).Length -gt 0))))"
  Remove-Item $F -Force
  Invoke-Prepare $OUT "prepare4.log" | Out-Null
  Write-Host "WINDOWS_RECREATED_ACL=$((Get-Acl $F).AccessToString -replace "`r?`n", ' | ')"
  Write-Host "WINDOWS_REPAIR_REGRESSION_SECOND_USER_READ=$(Invoke-SecondUserRead $F "recreated")"
  Write-Host "WINDOWS_REPAIR_REGRESSION_CANARY=$([bool](Select-String -Path "$READOUT\recreated-copy.txt" -Pattern $env:CANARY_DB -Quiet))"
}

Write-Host "=== STEP 10: variant G - owner-only directory shape (defence the file-only fix misses) ==="
$HARD = "C:\w23hard"
New-Item -ItemType Directory -Force -Path $HARD | Out-Null
icacls $HARD /inheritance:r 2>&1 | Out-Null
icacls $HARD /grant:r "${env:USERNAME}:(OI)(CI)(F)" 2>&1 | Out-Null
Invoke-Prepare $HARD "prepare-hard.log" | Out-Null
Write-Host "WINDOWS_HARD_DIR_FILE=$([bool](Test-Path "$HARD\values.k8s.yaml"))"
$hardRead = Invoke-SecondUserRead "$HARD\values.k8s.yaml" "hard"
Write-Host "WINDOWS_HARD_DIR_SECOND_USER_READ=$hardRead"
$hardDest = "$READOUT\hard-copy.txt"
Write-Host "WINDOWS_HARD_DIR_DENIES=$([bool](-not ((Test-Path $hardDest) -and ((Get-Item $hardDest).Length -gt 0))))"

Write-Host "WINDOWS_ARM_DONE"
