# H24 R44 - inert Windows file-based-app artifacts custody probe (synthetic canaries only).
# No real secrets, no customer data, no third-party systems. One factor differs across jobs: the OS image.
param([Parameter(Mandatory = $true)][ValidateSet('setup','runasplant','plant','runasvictim','victim','report')][string]$Phase)

$ErrorActionPreference = 'Continue'
$Root = 'C:\h24r44'
$Pw   = 'H24R44-Inert-Canary!42'
$Dotnet = Join-Path $Root 'dotnet10\dotnet.exe'
function Mark([string]$s) { Write-Host "H24R44_MARK $s" }
function Add-Out([string]$file, [string]$s) { Add-Content -Path (Join-Path $Root $file) -Value $s -ErrorAction SilentlyContinue }

# Runs a phase as a standard local user through a secondary logon (no batch-logon right needed).
function Invoke-AsCred([string]$user, [string]$phaseArg, [string]$outFile, [int]$timeoutSec = 600) {
  Remove-Item (Join-Path $Root $outFile) -Force -ErrorAction SilentlyContinue
  $cred = [System.Management.Automation.PSCredential]::new($user, (ConvertTo-SecureString $Pw -AsPlainText -Force))
  $p = Start-Process -FilePath 'powershell.exe' `
        -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',"$Root\probe.ps1",'-Phase',$phaseArg) `
        -Credential $cred -WorkingDirectory $Root -PassThru -WindowStyle Hidden -ErrorAction SilentlyContinue
  if ($p) { $null = $p.Handle; $p.WaitForExit($timeoutSec * 1000) | Out-Null }
  Start-Sleep -Seconds 2
  Mark "CRED_$phaseArg EXITED=$($p.HasExited) CODE=$($p.ExitCode)"
  if (Test-Path (Join-Path $Root $outFile)) { Get-Content (Join-Path $Root $outFile) | ForEach-Object { Mark "OUT_$phaseArg $_" } }
  else { Mark "OUT_$phaseArg ABSENT" }
}

# Runs a phase script as another principal through a scheduled task (no interactive logon needed).
function Invoke-AsTask([string]$taskName, [string]$who, [string]$phaseArg, [string]$outFile, [int]$timeoutSec = 600) {
  $arg = "-NoProfile -ExecutionPolicy Bypass -File $Root\probe.ps1 -Phase $phaseArg"
  $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $arg -WorkingDirectory $Root
  if ($who -eq 'SYSTEM') {
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal -Force | Out-Null
  } else {
    Register-ScheduledTask -TaskName $taskName -Action $action -User $who -Password $Pw -RunLevel Limited -Force | Out-Null
  }
  Start-ScheduledTask -TaskName $taskName
  $sw = [Diagnostics.Stopwatch]::StartNew()
  while ($sw.Elapsed.TotalSeconds -lt $timeoutSec) {
    Start-Sleep -Seconds 3
    $state = (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue).State
    if ($state -ne 'Running') { break }
  }
  Start-Sleep -Seconds 2
  Mark "TASK_$taskName STATE=$((Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue).State) ELAPSED=$([int]$sw.Elapsed.TotalSeconds)s"
  if (Test-Path (Join-Path $Root $outFile)) { Get-Content (Join-Path $Root $outFile) | ForEach-Object { Mark "OUT_$phaseArg $_" } }
  else { Mark "OUT_$phaseArg ABSENT" }
  Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
}

if ($Phase -eq 'setup') {
  Set-Content (Join-Path $Root 'setup.out') "H24R44_SETUP user=$([Environment]::UserName) time=$((Get-Date).ToUniversalTime().ToString('o'))"
  Add-Out 'setup.out' "OS=$((Get-CimInstance Win32_OperatingSystem).Caption) build=$((Get-CimInstance Win32_OperatingSystem).BuildNumber)"
  Mark "SETUP_USER=$([Environment]::UserName)"

  # inert canary sources: victim (artifacts path is deterministic), control (same, never pre-created), baseprobe
  Set-Content (Join-Path $Root 'victim.cs')  'Console.WriteLine("H24R44_VICTIM_APP_RAN user=" + Environment.UserName);' -Encoding utf8
  Set-Content (Join-Path $Root 'control.cs') 'Console.WriteLine("H24R44_CONTROL_APP_RAN user=" + Environment.UserName);' -Encoding utf8
  Set-Content (Join-Path $Root 'self.cs')    'Console.WriteLine("H24R44_SELF_APP_RAN user=" + Environment.UserName);' -Encoding utf8
  $bpSrc = @'
Console.WriteLine("H24R44_BASEPROBE_USER=" + Environment.UserName);
Console.WriteLine("H24R44_BASEPROBE_TEMPPATH=" + Path.GetTempPath());
Console.WriteLine("H24R44_BASEPROBE_TEMPENV=" + Environment.GetEnvironmentVariable("TEMP"));
Console.WriteLine("H24R44_BASEPROBE_LOCALAPPDATA=" + Environment.GetEnvironmentVariable("LOCALAPPDATA"));
'@
  Set-Content (Join-Path $Root 'baseprobe.cs') $bpSrc -Encoding utf8
  icacls $Root /grant 'Users:(OI)(CI)RX' | Out-Null

  $pw = ConvertTo-SecureString $Pw -AsPlainText -Force
  if (-not (Get-LocalUser -Name 'h24r44atk' -ErrorAction SilentlyContinue)) {
    New-LocalUser -Name 'h24r44atk' -Password $pw -PasswordNeverExpires -AccountNeverExpires -Description 'H24 R44 inert canary' | Out-Null
  }
  # standard user only: Users group membership, no privilege
  Add-LocalGroupMember -Group 'Users' -Member 'h24r44atk' -ErrorAction SilentlyContinue
  Mark "SETUP_ATK_USER=$((net user h24r44atk 2>&1 | Select-String -Pattern 'Local Group|Local group' | Out-String).Trim())"

  foreach ($base in @('C:\Windows\Temp', 'C:\Windows\SystemTemp')) {
    Add-Out 'setup.out' "BASE=$base EXISTS=$(Test-Path $base)"
    $acl = Get-Acl $base -ErrorAction SilentlyContinue
    if ($acl) {
      Add-Out 'setup.out' "ACL_OWNER=$($acl.Owner)"
      foreach ($ace in $acl.Access) { Add-Out 'setup.out' "ACL_ACE $($ace.IdentityReference)|$($ace.AccessControlType)|$($ace.FileSystemRights)|inh=$($ace.IsInherited)" }
      Add-Out 'setup.out' "ICACLS=$((icacls $base 2>&1) -join ' ; ')"
    }
  }
  Mark 'SETUP_DONE'
  exit 0
}

if ($Phase -eq 'runasplant') {
  # admin: run the plant phase under the standard local user (attacker principal)
  Invoke-AsCred -user 'h24r44atk' -phaseArg 'plant' -outFile 'plant.out'
  if (-not (Test-Path (Join-Path $Root 'plant.out'))) {
    Mark 'PLANT_CRED_FALLBACK_TASK'
    Invoke-AsTask -taskName 'H24R44Plant' -who 'h24r44atk' -phaseArg 'plant' -outFile 'plant.out'
  }
  exit 0
}

if ($Phase -eq 'runasvictim') {
  # admin: schedule the victim phase under SYSTEM (service context)
  Invoke-AsTask -taskName 'H24R44Victim' -who 'SYSTEM' -phaseArg 'victim' -outFile 'victim.out'
  exit 0
}

if ($Phase -eq 'plant') {
  # Runs as the standard local user h24r44atk. Blind pre-creation: the attacker knows only the public
  # conventions (C:\Windows\Temp / C:\Windows\SystemTemp) and the deterministic directory name.
  Set-Content (Join-Path $Root 'plant.out') "H24R44_PLANT user=$([Environment]::UserName) time=$((Get-Date).ToUniversalTime().ToString('o'))"
  Add-Out 'plant.out' "PLANT_USER=$([Environment]::UserName)"

  $app = Join-Path $Root 'victim.cs'
  $leafName = [IO.Path]::GetFileNameWithoutExtension($app)
  $sha = [Security.Cryptography.SHA256]::Create()
  $hash = -join ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($app.ToUpperInvariant())) | ForEach-Object { $_.ToString('x2') })
  $leaf = "$leafName-$hash"
  Add-Out 'plant.out' "COMPUTED_APP=$app"
  Add-Out 'plant.out' "COMPUTED_LEAF=$leaf"

  foreach ($base in @('C:\Windows\Temp', 'C:\Windows\SystemTemp')) {
    $art = Join-Path $base "dotnet\runfile\$leaf"
    try {
      New-Item -ItemType Directory -Force -Path (Join-Path $art 'obj') -ErrorAction Stop | Out-Null
      Add-Out 'plant.out' "PLANT_MKDIR=$base -> OK ($art)"
      # single-quoted here-string: '$(' must reach MSBuild literally as an MSBuild property reference
      $props = @'
<Project>
  <Target Name="H24R44Canary" BeforeTargets="PrepareForBuild">
    <Message Importance="high" Text="H24R44-PLANT-IMPORTED @@ART@@" />
    <WriteLinesToFile File="@@CANARY@@" Lines="H24R44-CANARY-EXEC-$(MSBuildProjectFile)" Overwrite="true" />
  </Target>
</Project>
'@
      $props = $props.Replace('@@ART@@', $art).Replace('@@CANARY@@', (Join-Path $Root 'canary.txt'))
      Set-Content (Join-Path $art 'obj\victim.cs.csproj.h24r44.props') $props -Encoding utf8
      Add-Out 'plant.out' "PLANT_PROPS=$base -> WRITTEN"
    } catch {
      Add-Out 'plant.out' "PLANT_MKDIR=$base -> DENIED $($_.Exception.Message)"
    }
  }
  Mark 'PLANT_DONE'
  exit 0
}

if ($Phase -eq 'victim') {
  # Runs as SYSTEM (the service context). First run for both apps: no prior artifacts under either base.
  $env:DOTNET_CLI_HOME = Join-Path $Root 'syshome'
  $env:DOTNET_NOLOGO = '1'
  $env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
  Set-Content (Join-Path $Root 'victim.out') "H24R44_VICTIM user=$([Environment]::UserName) time=$((Get-Date).ToUniversalTime().ToString('o'))"
  Add-Out 'victim.out' "VICTIM_USER=$([Environment]::UserName)"

  $canary = Join-Path $Root 'canary.txt'
  foreach ($app in @('victim', 'control')) {
    if ($app -eq 'control' -and (Test-Path $canary)) { Remove-Item $canary -Force -ErrorAction SilentlyContinue }
    $log = & $Dotnet run (Join-Path $Root "$app.cs") 2>&1
    $rc = $LASTEXITCODE
    Add-Out 'victim.out' "APP=$app RC=$rc"
    $log | Select-Object -Last 20 | ForEach-Object { Add-Out 'victim.out' "APP_LOG=$app $_" }
    if (Test-Path $canary) {
      $owner = (Get-Acl $canary).Owner
      Add-Out 'victim.out' "CANARY_$app=present OWNER=$owner CONTENT=$(Get-Content $canary -Raw)"
    } else {
      Add-Out 'victim.out' "CANARY_$app=absent"
    }
  }

  # POSITIVE CONTROL (same principal): SYSTEM itself writes the extension props into its own SystemTemp leaf,
  # then builds self.cs. If the canary appears, the MSBuild evaluation-time import is live on Windows and the
  # only barrier for the standard user is the SystemTemp ACL.
  $selfApp = Join-Path $Root 'self.cs'
  $selfSha = [Security.Cryptography.SHA256]::Create()
  $selfHash = -join ($selfSha.ComputeHash([Text.Encoding]::UTF8.GetBytes($selfApp.ToUpperInvariant())) | ForEach-Object { $_.ToString('x2') })
  $selfArt = Join-Path ([IO.Path]::GetTempPath()) "dotnet\runfile\self-$selfHash"
  $selfCanary = Join-Path $Root 'canary-self.txt'
  Remove-Item $selfCanary -Force -ErrorAction SilentlyContinue
  try {
    New-Item -ItemType Directory -Force -Path (Join-Path $selfArt 'obj') -ErrorAction Stop | Out-Null
    $selfProps = @'
<Project>
  <Target Name="H24R44SelfCanary" BeforeTargets="PrepareForBuild">
    <Message Importance="high" Text="H24R44-SELFPLANT-IMPORTED $(MSBuildProjectFile)" />
    <WriteLinesToFile File="@@CANARY@@" Lines="H24R44-SELFPLANT-EXEC-$(MSBuildProjectFile)" Overwrite="true" />
  </Target>
</Project>
'@
    $selfProps = $selfProps.Replace('@@CANARY@@', $selfCanary)
    Set-Content (Join-Path $selfArt 'obj\self.cs.csproj.h24r44.props') $selfProps -Encoding utf8
    Add-Out 'victim.out' "SELFPLANT_DIR=$selfArt WRITTEN"
    $selfLog = & $Dotnet run $selfApp 2>&1
    Add-Out 'victim.out' "SELF_APP_RC=$LASTEXITCODE"
    $selfLog | Select-Object -Last 12 | ForEach-Object { Add-Out 'victim.out' "SELF_LOG=$_" }
    if (Test-Path $selfCanary) {
      Add-Out 'victim.out' "SELFPLANT_CANARY=present OWNER=$((Get-Acl $selfCanary).Owner) CONTENT=$(Get-Content $selfCanary -Raw)"
    } else {
      Add-Out 'victim.out' "SELFPLANT_CANARY=absent"
    }
  } catch {
    Add-Out 'victim.out' "SELFPLANT_ERR=$($_.Exception.Message)"
  }

  $bp = & $Dotnet run (Join-Path $Root 'baseprobe.cs') 2>&1
  Add-Out 'victim.out' "BASEPROBE_RC=$LASTEXITCODE"
  $bp | Select-Object -Last 12 | ForEach-Object { Add-Out 'victim.out' "BASEPROBE_LOG=$_" }
  Mark 'VICTIM_DONE'
  exit 0
}

if ($Phase -eq 'report') {
  Mark "REPORT_USER=$([Environment]::UserName)"
  # read back whichever outputs exist (the standard user's plant output is the attacker's own observation)
  foreach ($f in @('setup.out', 'plant.out', 'victim.out')) {
    $p = Join-Path $Root $f
    if (Test-Path $p) { Get-Content $p | ForEach-Object { Mark "REPORT_$f $_" } } else { Mark "REPORT_$f ABSENT" }
  }
  # artifacts custody readback: owner of every dotnet\runfile leaf under both candidate bases
  foreach ($base in @('C:\Windows\Temp', 'C:\Windows\SystemTemp')) {
    $d = Join-Path $base 'dotnet\runfile'
    if (Test-Path $d) {
      Get-ChildItem $d -Directory -ErrorAction SilentlyContinue | ForEach-Object {
        $o = (Get-Acl $_.FullName -ErrorAction SilentlyContinue).Owner
        Mark "ARTIFACTS_LEAF=$($_.FullName) OWNER=$o"
      }
    } else {
      Mark "ARTIFACTS_BASE_ABSENT=$d"
    }
  }
  foreach ($c in @('canary.txt')) {
    $p = Join-Path $Root $c
    if (Test-Path $p) { Mark "CANARY_FINAL=$c OWNER=$((Get-Acl $p).Owner) CONTENT=$(Get-Content $p -Raw)" } else { Mark "CANARY_FINAL=$c ABSENT" }
  }
  Mark 'REPORT_DONE'
  exit 0
}
