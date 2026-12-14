#!/usr/bin/env bash
# E161 FINAL-WAVE follow-up (FWb) -- Linux:
#   C. C3 same-leaf collision drop cause: conflict-resolution probe (pre/post ReferenceCopyLocalPaths,
#      _ConflictPackageFiles), package-id tie-break variant (C3b), and the R3-style C5 no-anchor control.
#   R. Retuned encoding layers under the rebuilt task assemblies:
#      route 1 (2/3/4-layer groups) and route 2 (2-layer, 3-layer, mixed) under shipped / r1 (escaping) /
#      r2 (escaping + containment) -- tests whether the escaping fix can be re-tuned around and whether
#      the containment patch is robust.
# Inert payloads only; everything under /tmp.
set -o pipefail
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1
export MSBUILDDISABLENODEREUSE=1 DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE=1
DN="$HOME/e161-sdk/dotnet"
SDKDIR="$HOME/e161-sdk/sdk/11.0.101"
FIX="$(cd "$(dirname "$0")" && pwd)"
W=/tmp/e161-fwb
SDK=11.0.101
TFM=net11.0
SDK_PIN=b3d046987b42a5546792b5fdb7d9b82f296dcb23
WEBROOT='contentFiles/any/any/wwwroot'
NATIVE='runtimes/browser-wasm/native'
L1='%252e%252e%252f'
L2='%252e%252e%252f'
L3_2='%25252e%25252e%252f'
L4_2='%2525252e%2525252e%252f'
G='%252e%252e%252f'
export NUGET_PACKAGES="$W/nuget"
export DOTNET_CLI_HOME="$W/home"
SECRET="${E161_CI_SECRET:-}"

rm -rf "$W"; mkdir -p "$W/feed" "$W/fx" "$W/nuget" "$W/home" "$W/bin" "$W/reb" "$W/logs"
RES="$W/RESULTS.txt"; : > "$RES"
say() { echo "FWB|$*"; }
record() { echo "$*" >> "$RES"; }
sha() { sha256sum "$1" 2>/dev/null | cut -d' ' -f1; }
exists() { [ -e "$1" ] && echo yes || echo no; }
bytes() { [ -f "$1" ] && stat -c %s "$1" 2>/dev/null || echo 0; }
secret_read() { if [ -n "$SECRET" ] && grep -Fq "secret=$SECRET" "$1" 2>/dev/null; then echo yes; else echo no; fi; }
ups() { local n=$1 s="" i; for ((i=0;i<n;i++)); do s="$s$G"; done; printf '%s' "$s"; }

say "RUN|utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)|host=$(uname -srm)"
"$DN" --list-sdks
say "SDK_PINNED=$SDK"

PAY="$W/fx/payload.targets"
cat > "$PAY" <<'X'
<Project>
  <Target Name="E161FwCanary" BeforeTargets="Build;CoreCompile">
    <WriteLinesToFile File="$(MSBuildThisFileDirectory)E161-FW-CANARY.txt"
      Lines="FW|CANARY|ran|project=$(MSBuildProjectFullPath)|user=$([System.Environment]::UserName)|utc=$([System.DateTime]::UtcNow.ToString('o'))|secret=$([System.Environment]::GetEnvironmentVariable('E161_CI_SECRET'))"
      Overwrite="true" />
  </Target>
</Project>
X
ANCHOR="$W/fx/anchor.targets"
cat > "$ANCHOR" <<'X'
<Project>
  <Target Name="E161FwAnchorCanary" BeforeTargets="Build;CoreCompile">
    <WriteLinesToFile File="$(MSBuildThisFileDirectory)E161-FW-ANCHOR-CANARY.txt"
      Lines="FW|ANCHOR|ran|project=$(MSBuildProjectFullPath)|user=$([System.Environment]::UserName)|utc=$([System.DateTime]::UtcNow.ToString('o'))"
      Overwrite="true" />
  </Target>
</Project>
X
say "PAYLOAD|sha=$(sha "$PAY")|anchor_sha=$(sha "$ANCHOR")|secret_env_len=${#SECRET}"

# ------------------------------------------------------------------ C3/C5/C3b packages
python3 "$FIX/mkpkg6.py" "$W/feed/Lab.FWAnchorT.1.0.0.nupkg" Lab.FWAnchorT 1.0.0 false None \
  "$NATIVE/Directory.Build.targets=$ANCHOR" >/dev/null
E161_DEPS="$TFM|Lab.FWAnchorT:1.0.0" python3 "$FIX/mkpkg6.py" "$W/feed/Lab.FWC3.1.0.0.nupkg" Lab.FWC3 1.0.0 false None \
  "$NATIVE/$(ups 5)lab.fwanchort%2f1.0.0%2fruntimes%2fbrowser-wasm%2fnative%2fDirectory.Build.targets=$PAY" >/dev/null
python3 "$FIX/mkpkg6.py" "$W/feed/Lab.FWC5.1.0.0.nupkg" Lab.FWC5 1.0.0 false None \
  "$NATIVE/$(ups 5)lab.fwanchort%2f1.0.0%2fruntimes%2fbrowser-wasm%2fnative%2fDirectory.Build.targets=$PAY" >/dev/null
python3 "$FIX/mkwrap6.py" "$W/feed/Lab.FWWrapC3.1.0.0.nupkg" Lab.FWWrapC3 1.0.0 Lab.FWC3 1.0.0 "$TFM" >/dev/null
python3 "$FIX/mkwrap6.py" "$W/feed/Lab.FWWrapC5.1.0.0.nupkg" Lab.FWWrapC5 1.0.0 Lab.FWC5 1.0.0 "$TFM" >/dev/null
# C3b: anchor has a HIGHER package id (Lab.ZAnchorT > Lab.FWC3) -- tests the package-id tie-break.
python3 "$FIX/mkpkg6.py" "$W/feed/Lab.ZAnchorT.1.0.0.nupkg" Lab.ZAnchorT 1.0.0 false None \
  "$NATIVE/Directory.Build.targets=$ANCHOR" >/dev/null
E161_DEPS="$TFM|Lab.ZAnchorT:1.0.0" python3 "$FIX/mkpkg6.py" "$W/feed/Lab.FWC3b.1.0.0.nupkg" Lab.FWC3b 1.0.0 false None \
  "$NATIVE/$(ups 5)lab.zanchort%2f1.0.0%2fruntimes%2fbrowser-wasm%2fnative%2fDirectory.Build.targets=$PAY" >/dev/null
python3 "$FIX/mkwrap6.py" "$W/feed/Lab.FWWrapC3b.1.0.0.nupkg" Lab.FWWrapC3b 1.0.0 Lab.FWC3b 1.0.0 "$TFM" >/dev/null

# ------------------------------------------------------------------ retuned-layer packages
for L in 2 3 4; do
  if [ "$L" = 2 ]; then ZG='%252e%252e/'; elif [ "$L" = 3 ]; then ZG='%25252e%25252e/'; else ZG='%2525252e%2525252e/'; fi
  python3 "$FIX/mkpkg6.py" "$W/feed/Lab.FWWebL$L.1.0.0.nupkg" "Lab.FWWebL$L" 1.0.0 true Content \
    "$WEBROOT/${ZG}${ZG}${ZG}${ZG}Directory.Build.targets=$PAY" \
    "Directory.Build.targets=$PAY" >/dev/null
done
# route-2 retunes: T2 = 6 x 2-layer groups; T3 = 6 x 3-layer groups; M2 = L1x3 + 2-layer x3
python3 "$FIX/mkpkg6.py" "$W/feed/Lab.FWWasmT2.1.0.0.nupkg" Lab.FWWasmT2 1.0.0 false None \
  "$NATIVE/${L2}${L2}${L2}${L2}${L2}${L2}Directory.Build.targets=$PAY" >/dev/null
python3 "$FIX/mkpkg6.py" "$W/feed/Lab.FWWasmT3.1.0.0.nupkg" Lab.FWWasmT3 1.0.0 false None \
  "$NATIVE/${L3_2}${L3_2}${L3_2}${L3_2}${L3_2}${L3_2}Directory.Build.targets=$PAY" >/dev/null
python3 "$FIX/mkpkg6.py" "$W/feed/Lab.FWWasmM2.1.0.0.nupkg" Lab.FWWasmM2 1.0.0 false None \
  "$NATIVE/${L1}${L1}${L1}${L2}${L2}${L2}Directory.Build.targets=$PAY" >/dev/null
for n in T2 T3 M2; do
  python3 "$FIX/mkwrap6.py" "$W/feed/Lab.FWWrapWasm$n.1.0.0.nupkg" "Lab.FWWrapWasm$n" 1.0.0 "Lab.FWWasm$n" 1.0.0 "$TFM" >/dev/null
done
say "PACKAGES|count=$(ls "$W/feed" | wc -l)"
record "PACKAGES|count=$(ls "$W/feed" | wc -l)"

# ================================================================== REBUILD r1/r2
echo "### REBUILD r1/r2 from pinned source"
mkdir -p "$W/sdk-src"
curl -sSL --retry 3 -m 240 "https://codeload.github.com/dotnet/sdk/tar.gz/$SDK_PIN" -o "$W/sdk.tar.gz" || true
say "REBUILD|tarball_bytes=$(bytes "$W/sdk.tar.gz")|tarball_sha=$(sha "$W/sdk.tar.gz")"
tar -xzf "$W/sdk.tar.gz" -C "$W/sdk-src" 2>/dev/null
SRCROOT="$W/sdk-src/sdk-$SDK_PIN/src/StaticWebAssetsSdk/Tasks"
for v in r1 r2; do cp -r "$SRCROOT" "$W/reb/$v"; done
python3 "$FIX/patch-swa.py" --src "$W/reb/r1" --mode escape | sed 's/^/FWB|REBUILD|patch-r1|/'
python3 "$FIX/patch-swa.py" --src "$W/reb/r2" --mode escape-contain | sed 's/^/FWB|REBUILD|patch-r2|/'
for v in r1 r2; do
  ( "$DN" build -nologo -v:q -c Release "$FIX/Rebuild.csproj" -p:E161TasksSrc="$W/reb/$v" -p:E161SdkDir="$SDKDIR" -o "$W/bin/reb-$v" > "$W/logs/rebuild-$v.log" 2>&1 )
  rc=$?; dll="$W/bin/reb-$v/Microsoft.NET.Sdk.StaticWebAssets.Tasks.dll"
  say "REBUILD|$v|build_rc=$rc|bytes=$(bytes "$dll")|sha=$(sha "$dll")"
  record "REBUILD|$v|rc=$rc|sha=$(sha "$dll")"
done
SHIP_DLL="$SDKDIR/Sdks/Microsoft.NET.Sdk.StaticWebAssets/tasks/net11.0/Microsoft.NET.Sdk.StaticWebAssets.Tasks.dll"
FW_DLL="$W/shipped-tasks.dll"; cp "$SHIP_DLL" "$FW_DLL"
say "SDK|shipped_dll_sha=$(sha "$FW_DLL")|bytes=$(bytes "$FW_DLL")"
use_dll() {
  local v="$1"; case "$v" in shipped) cp "$FW_DLL" "$SHIP_DLL" ;; *) cp "$W/bin/reb-$v/Microsoft.NET.Sdk.StaticWebAssets.Tasks.dll" "$SHIP_DLL" ;; esac
  local got want; got="$(sha "$SHIP_DLL")"
  case "$v" in shipped) want="$(sha "$FW_DLL")" ;; *) want="$(sha "$W/bin/reb-$v/Microsoft.NET.Sdk.StaticWebAssets.Tasks.dll")" ;; esac
  [ "$got" = "$want" ] && say "DLL|$v|installed=yes|sha=$got" || say "DLL|$v|installed=NO|sha=$got|want=$want"
}

# ------------------------------------------------------------------ project helpers
prep_root() {
  local root="$1"; mkdir -p "$root"
  printf '{ "sdk": { "version": "%s", "rollForward": "disable" } }\n' "$SDK" > "$root/global.json"
  cat > "$root/NuGet.config" <<N
<?xml version="1.0" encoding="utf-8"?>
<configuration><packageSources><clear /><add key="lab" value="$W/feed" /><add key="nuget.org" value="https://api.nuget.org/v3/index.json" /></packageSources></configuration>
N
}
addref() {
  python3 - "$1" "$2" <<'PY'
import sys
p, refs = sys.argv[1], sys.argv[2]
s = open(p, encoding='utf-8-sig').read()
s = s.replace('</Project>', '  <ItemGroup>\n' + refs + '\n  </ItemGroup>\n\n</Project>')
open(p, 'w', encoding='utf-8').write(s)
PY
}
addprobe2() { # conflict + candidate diagnostics
  python3 - "$1" <<'PY'
import sys
p = sys.argv[1]
s = open(p, encoding='utf-8-sig').read()
probe = '''
  <Target Name="FwPre" BeforeTargets="_HandlePackageFileConflicts" DependsOnTargets="ResolvePackageDependenciesForBuild">
    <Message Importance="high" Text="FW|PRE_RCL|%(ReferenceCopyLocalPaths.Identity)|%(ReferenceCopyLocalPaths.DestinationSubPath)" />
  </Target>
  <Target Name="FwPost" AfterTargets="_HandlePackageFileConflicts">
    <Message Importance="high" Text="FW|CONFLICT|%(_ConflictPackageFiles.Identity)|%(_ConflictPackageFiles.ConflictItemType)" />
    <Message Importance="high" Text="FW|POST_RCL|%(_ReferenceCopyLocalPathsWithoutConflicts.Identity)|%(_ReferenceCopyLocalPathsWithoutConflicts.DestinationSubPath)" />
    <Message Importance="high" Text="FW|POST_RTT|%(RuntimeTargetsCopyLocalItems.Identity)|%(RuntimeTargetsCopyLocalItems.DestinationSubPath)" />
  </Target>
  <Target Name="FwProbeIn" AfterTargets="_ComputeWasmBuildCandidates">
    <Message Importance="high" Text="FW|BC|%(_WasmBuildAssetCandidates.Identity)|%(_WasmBuildAssetCandidates.DestinationSubPath)" />
  </Target>
  <Target Name="FwProbeOut" AfterTargets="_ResolveWasmOutputs">
    <Message Importance="high" Text="FW|CAND|%(_WasmFrameworkCandidates.Identity)|%(_WasmFrameworkCandidates.RelativePath)|%(_WasmFrameworkCandidates.DestinationSubPath)" />
    <Message Importance="high" Text="FW|FWA|%(_WasmFrameworkAssets.Identity)|%(_WasmFrameworkAssets.RelativePath)" />
    <Message Importance="high" Text="FW|MAT|%(_WasmMaterializedFrameworkAssets.Identity)|%(_WasmMaterializedFrameworkAssets.RelativePath)" />
  </Target>
</Project>'''
s = s.replace('</Project>', probe)
open(p, 'w', encoding='utf-8').write(s)
PY
}
tpl_web() { local root="$1" refs="$2"; prep_root "$root"; ( cd "$root" && "$DN" new web -n Victim --no-restore >/dev/null 2>&1 ); addref "$root/Victim/Victim.csproj" "$refs"; }
tpl_wasm() { local root="$1" refs="$2" probe="${3:-no}"; prep_root "$root"; ( cd "$root" && "$DN" new blazorwasm -n Victim --no-restore >/dev/null 2>&1 ); addref "$root/Victim/Victim.csproj" "$refs"; [ "$probe" = yes ] && addprobe2 "$root/Victim/Victim.csproj"; return 0; }
two_build() {
  local label="$1" proj="$2" cf="$3" rc1 rc2 pl psha cy sr
  ( cd "$proj" && "$DN" build -nodeReuse:false -v:n > "$W/logs/$label-build1.log" 2>&1 ); rc1=$?
  pl=$(exists "$proj/Directory.Build.targets"); psha=$(sha "$proj/Directory.Build.targets")
  ( cd "$proj" && "$DN" build -nodeReuse:false -v:n > "$W/logs/$label-build2.log" 2>&1 ); rc2=$?
  cy=$(exists "$cf"); sr=$(secret_read "$cf")
  say "ARM|$label|build1_rc=$rc1|planted=$pl|plant_sha=$psha|build2_rc=$rc2|canary=$cy|secret_read=$sr"
  record "ARM|$label|build1_rc=$rc1|planted=$pl|plant_sha=$psha|build2_rc=$rc2|canary=$cy|secret_read=$sr"
  [ "$pl" = yes ] && say "PLANT|$label|bytes=$(bytes "$proj/Directory.Build.targets")|sha=$(sha "$proj/Directory.Build.targets")"
  [ "$cy" = yes ] && say "CANARYLINE|$label|$(sed -E 's/\|secret=.*/|secret=<redacted>/' "$cf" | head -1)"
  local nfx targets; nfx=$(find "$proj/obj" -path "*_framework*" -type f 2>/dev/null | wc -l | tr -d ' ')
  targets=$(find "$proj" -name "Directory.Build.targets" 2>/dev/null | sed "s#$proj/##" | tr '\n' ';')
  say "LEGIT|$label|obj_framework_files=$nfx|targets_files=[$targets]"
  [ "$rc1" != 0 ] && grep -h -i -e "error " -e "error:" -e "E161FW" "$W/logs/$label-build1.log" 2>/dev/null | sed 's/^ *//' | head -2 | sed "s/^/FWB|ERR1|$label|/" | cut -c1-360
  return 0
}

# ================================================================== C. C3 DROP CAUSE
echo "### C. C3 same-leaf collision -- conflict-resolution probe (C3, C5, C3b)"
c3_probe() { # label wrapper
  local label="$1" wrap="$2" R="$W/c3-$1"
  rm -rf "$R"; tpl_wasm "$R" "<PackageReference Include=\"$wrap\" Version=\"1.0.0\" />" yes
  ( cd "$R/Victim" && "$DN" build -nodeReuse:false -v:diag > "$W/logs/$label-diag.log" 2>&1 ); local rc=$?
  local lg="$W/logs/$label-diag.log"
  local pre post conf dup choos enccand
  pre=$(grep -h "FW|PRE_RCL|" "$lg" 2>/dev/null | grep -i -e 'lab.fw' -e 'lab.zanchor' -e 'Directory.Build.targets' | wc -l | tr -d ' ')
  post=$(grep -h "FW|POST_RCL|" "$lg" 2>/dev/null | grep -i -e 'lab.fw' -e 'lab.zanchor' -e 'Directory.Build.targets' | wc -l | tr -d ' ')
  conf=$(grep -h "FW|CONFLICT|" "$lg" 2>/dev/null | grep -i -e 'lab.fw' -e 'lab.zanchor' -e 'Directory.Build.targets' | wc -l | tr -d ' ')
  dup=$(grep -c "Skipping duplicate relative path" "$lg" 2>/dev/null || true)
  choos=$(grep -c "Choosing" "$lg" 2>/dev/null || true)
  enccand=$(grep -c "Encountered conflict" "$lg" 2>/dev/null || true)
  say "C3PROBE|$label|build_rc=$rc|diag_bytes=$(bytes "$lg")|pre_rcl=$pre|post_rcl=$post|conflict_items=$conf|dup_relpath=$dup|encountered_conflict=$enccand|choosing=$choos"
  record "C3PROBE|$label|rc=$rc|pre=$pre|post=$post|conf=$conf|dup=$dup|choos=$choos"
  local pat='lab\.fw\|lab\.zanchor\|Directory.Build.targets'
  for tag in PRE_RCL CONFLICT POST_RCL POST_RTT BC CAND FWA MAT; do
    grep -h "FW|$tag|" "$lg" 2>/dev/null | grep -i -e 'lab.fw' -e 'lab.zanchor' -e 'Directory.Build.targets' | sed 's/^ *//' | head -6 | sed "s/^/FWB|C3|$label|$tag|/" | cut -c1-330
  done
  grep -h "Encountered conflict" "$lg" 2>/dev/null | sed 's/^ *//' | head -3 | sed "s/^/FWB|C3|$label|CONFLICTMSG|/" | cut -c1-360
  grep -h "Choosing" "$lg" 2>/dev/null | sed 's/^ *//' | head -3 | sed "s/^/FWB|C3|$label|CHOOSE|/" | cut -c1-360
  grep -h "Skipping duplicate relative path" "$lg" 2>/dev/null | sed 's/^ *//' | head -2 | sed "s/^/FWB|C3|$label|DUPMSG|/" | cut -c1-330
  # filesystem: did any Directory.Build.targets appear at the project root (plant)?
  say "C3FS|$label|project_root_plant=$(exists "$R/Victim/Directory.Build.targets")|fw_canary=$(exists "$R/Victim/E161-FW-CANARY.txt")|anchor_canary=$(exists "$R/Victim/E161-FW-ANCHOR-CANARY.txt")"
}
c3_probe C3 Lab.FWWrapC3
c3_probe C5 Lab.FWWrapC5
c3_probe C3b Lab.FWWrapC3b

# ================================================================== R1. RETUNED LAYERS
echo "### R1. retuned route-1 layer counts (2/3/4) under shipped / r1 / r2"
for v in shipped r1 r2; do
  use_dll "$v"
  for L in 2 3 4; do
    R="$W/r1-L$L-$v"; rm -rf "$R"
    tpl_web "$R" "<PackageReference Include=\"Lab.FWWebL$L\" Version=\"1.0.0\" />"
    two_build "R1-L$L-$v" "$R/Victim" "$R/Victim/E161-FW-CANARY.txt"
  done
done

# ================================================================== R2. RETUNED LAYERS
echo "### R2. retuned route-2 layer counts (T2 2-layer, T3 3-layer, M2 mixed) under shipped / r1 / r2"
for v in shipped r1 r2; do
  use_dll "$v"
  for n in T2 T3 M2; do
    R="$W/r2-$n-$v"; rm -rf "$R"
    tpl_wasm "$R" "<PackageReference Include=\"Lab.FWWrapWasm$n\" Version=\"1.0.0\" />" no
    two_build "R2-$n-$v" "$R/Victim" "$R/Victim/E161-FW-CANARY.txt"
  done
done
use_dll shipped

# ================================================================== P3 validator on retuned packages
echo "### P3 validator boundary on retuned packages (NuGet.Packaging 6.13.2)"
V="$W/p3"; mkdir -p "$V"
cat > "$V/P3.csproj" <<'C'
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net11.0</TargetFramework><ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable></PropertyGroup>
  <ItemGroup><PackageReference Include="NuGet.Packaging" Version="6.13.2" /></ItemGroup>
</Project>
C
cat > "$V/Program.cs" <<'CS'
using NuGet.Packaging;
foreach (var path in args)
{
    var name = Path.GetFileName(path);
    try
    {
        using var stream = File.OpenRead(path);
        using var reader = new PackageArchiveReader(stream, leaveStreamOpen: false);
        await reader.ValidatePackageEntriesAsync(CancellationToken.None);
        Console.WriteLine($"FWB|P3V|ACCEPT|{name}");
    }
    catch (Exception ex)
    {
        Console.WriteLine($"FWB|P3V|REJECT|{name}|{ex.GetType().Name}|{ex.Message.Replace(Environment.NewLine, " ").Replace('\r', ' ')}");
    }
}
CS
cat > "$V/NuGet.config" <<'N'
<?xml version="1.0" encoding="utf-8"?>
<configuration><packageSources><clear /><add key="nuget.org" value="https://api.nuget.org/v3/index.json" /></packageSources></configuration>
N
( cd "$V" && "$DN" build -nodeReuse:false -v:q > "$V/build.log" 2>&1 ); vrc=$?
say "P3V|build_rc=$vrc"
if [ "$vrc" = 0 ]; then
  ( cd "$V" && "$DN" run --no-build -- \
      "$W/feed/Lab.FWWebL2.1.0.0.nupkg" "$W/feed/Lab.FWWebL3.1.0.0.nupkg" "$W/feed/Lab.FWWebL4.1.0.0.nupkg" \
      "$W/feed/Lab.FWWasmT2.1.0.0.nupkg" "$W/feed/Lab.FWWasmT3.1.0.0.nupkg" "$W/feed/Lab.FWWasmM2.1.0.0.nupkg" > "$V/run.log" 2>&1 )
  grep -h "^FWB|P3V|" "$V/run.log" | head -10
  grep -h "^FWB|P3V|" "$V/run.log" | sed 's/^FWB|/P3V|/' >> "$RES"
else
  grep -h -i "error" "$V/build.log" | head -3 | sed 's/^/FWB|P3V_ERR|/'
fi

say "SUMMARY|SDK=$SDK|payload_sha=$(sha "$PAY")|secret_len=${#SECRET}"
while IFS= read -r line; do say "RESULT|$line"; done < "$RES"
say "DONE|utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
exit 0
