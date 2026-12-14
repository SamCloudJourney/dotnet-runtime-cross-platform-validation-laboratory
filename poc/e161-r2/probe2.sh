#!/usr/bin/env bash
# E161 R2b — diagnostic for the three arms that did not produce a measurement in run 49237417643.
#   B  carrier asset silently absent from _WasmFrameworkCandidates
#   C  build_rc=1 before _ResolveWasmOutputs (k=2, tail E161-PLANT.dll)
#   D  build_rc=1 before _ResolveWasmOutputs (k=5, tail into the Newtonsoft cache)
# Inert: the only payload is text; nothing is executed.
set -uo pipefail
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1
export MSBUILDDISABLENODEREUSE=1 DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE=1
export PATH="$HOME/e161-sdk:$PATH"
DN="$HOME/e161-sdk/dotnet"
FIX="$(cd "$(dirname "$0")" && pwd)"
W=/tmp/e161-r2b
SDK=11.0.101; TFM=net11.0
G='%252e%252e%252f'
rm -rf "$W"; mkdir -p "$W/feed" "$W/fx"
ups() { local n=$1 s="" i; for ((i=0;i<n;i++)); do s="$s$G"; done; printf '%s' "$s"; }
printf 'E161-R2B-PAYLOAD (inert text)\n' > "$W/fx/payload.txt"
printf 'E161-R2B-PLANT-DLL (inert text, not a valid assembly)\n' > "$W/fx/E161-PLANT.dll"
echo "### E161 R2b diagnostic"; echo "R2B|utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"; "$DN" --list-sdks

mkproj () {
  local d=$1 refs=$2
  mkdir -p "$d"
  printf '{ "sdk": { "version": "%s", "rollForward": "disable" } }\n' "$SDK" > "$d/global.json"
  cat > "$d/NuGet.config" <<N
<?xml version="1.0" encoding="utf-8"?>
<configuration><packageSources><clear /><add key="lab" value="$W/feed" /><add key="nuget.org" value="https://api.nuget.org/v3/index.json" /></packageSources></configuration>
N
  cat > "$d/Client.csproj" <<C
<Project Sdk="Microsoft.NET.Sdk.BlazorWebAssembly">
  <PropertyGroup><TargetFramework>$TFM</TargetFramework><ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable><NoDefaultLaunchSettingsFile>true</NoDefaultLaunchSettingsFile></PropertyGroup>
  <ItemGroup><PackageReference Include="Microsoft.AspNetCore.Components.WebAssembly" Version="11.0.1" />$refs</ItemGroup>
  <Target Name="ProbeX" AfterTargets="_ResolveWasmOutputs">
    <Message Importance="high" Text="R2B|CAND|%(_WasmFrameworkCandidates.Identity)|%(_WasmFrameworkCandidates.RelativePath)" />
    <Message Importance="high" Text="R2B|MAT|%(_WasmMaterializedFrameworkAssets.Identity)" />
  </Target>
</Project>
C
  printf 'using Microsoft.AspNetCore.Components.WebAssembly.Hosting;\nvar b = WebAssemblyHostBuilder.CreateDefault(args);\nawait b.Build().RunAsync();\n' > "$d/Program.cs"
}
errs () { [ -f "$1" ] && grep -h -E "error [A-Z]+[0-9]+|error :|Unhandled|Exception" "$1" 2>/dev/null | sed 's/^ *//' | head -4 | sed 's/^/R2B|ERR|/'; }

# ---------------------------------------------------------------- 1: does NuGet extract runtimes/<name>?
echo "### D1 — package file directly under runtimes/ : extracted or not?"
mkdir -p "$W/d1"; rm -rf "$W/d1"/*
python3 "$FIX/mkpkg.py" "$W/feed/Lab.D1.1.0.0.nupkg" Lab.D1 1.0.0 false None \
  "runtimes/E161-D1.bin=$W/fx/payload.txt" "contentFiles/any/any/_._=$W/fx/payload.txt" >/dev/null
cat > "$W/d1/D1.csproj" <<P
<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net11.0</TargetFramework></PropertyGroup>
<ItemGroup><PackageReference Include="Lab.D1" Version="1.0.0" /></ItemGroup></Project>
P
printf 'class D1 { static void Main(){} }\n' > "$W/d1/D1.cs"
cp "$W/feed"/*.nupkg "$W/feed"/ 2>/dev/null
cat > "$W/d1/NuGet.config" <<N
<?xml version="1.0" encoding="utf-8"?>
<configuration><packageSources><clear /><add key="lab" value="$W/feed" /><add key="nuget.org" value="https://api.nuget.org/v3/index.json" /></packageSources></configuration>
N
( cd "$W/d1" && "$DN" restore > "$W/d1/restore.log" 2>&1 ); echo "R2B|D1|restore_rc=$?"
errs "$W/d1/restore.log"
echo "R2B|D1|extracted_files:"; find "$HOME/.nuget/packages/lab.d1" -maxdepth 3 -type f 2>/dev/null | sort | sed 's/^/  R2B|D1|FILE|/'

# ---------------------------------------------------------------- 2: arm C, with errors
echo "### D2 — arm C replay (k=2, tail E161-PLANT.dll), errors captured"
RC="$W/run-loadpath"; rm -rf "$RC"
python3 "$FIX/mkpkg.py" "$W/feed/Lab.Plant.1.0.0.nupkg" Lab.Plant 1.0.0 false None \
  "runtimes/E161-PLANT.dll=$W/fx/E161-PLANT.dll" \
  "runtimes/browser-wasm/native/$(ups 2)E161-PLANT.dll=$W/fx/payload.txt" >/dev/null
python3 "$FIX/mkwrap.py" "$W/feed/Lab.WrapPlant.1.0.0.nupkg" Lab.WrapPlant 1.0.0 Lab.Plant 1.0.0 "$TFM" >/dev/null
mkproj "$RC" "<PackageReference Include=\"Lab.WrapPlant\" Version=\"1.0.0\" />"
echo "R2B|D2|plant_src_exists=$([ -f "$HOME/.nuget/packages/lab.plant/1.0.0/runtimes/E161-PLANT.dll" ] && echo y || echo n)"
( cd "$RC" && "$DN" build -nodeReuse:false -v:n > "$RC/build.log" 2>&1 ); echo "R2B|D2|build_rc=$?"
errs "$RC/build.log"
grep -h "R2B|" "$RC/build.log" 2>/dev/null | head -8
echo "R2B|D2|bin_plant=$([ -f "$RC/bin/Debug/net11.0/E161-PLANT.dll" ] && echo YES || echo no)"
echo "R2B|D2|where:"; find "$RC" -name 'E161-PLANT.dll' -type f 2>/dev/null | sed 's/^/  R2B|D2|FILE|/'

# ---------------------------------------------------------------- 3: arm D, with errors
echo "### D3 — arm D replay (k=5 into the Newtonsoft cache), errors captured"
PF="$W/prefetch"; mkdir -p "$PF"
cat > "$PF/P.csproj" <<P
<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net11.0</TargetFramework></PropertyGroup>
<ItemGroup><PackageReference Include="Newtonsoft.Json" Version="13.0.3" /></ItemGroup></Project>
P
printf 'class P { static void Main(){} }\n' > "$PF/P.cs"
( cd "$PF" && "$DN" restore > "$PF/restore.log" 2>&1 ); echo "R2B|D3|prefetch_rc=$?"
RD="$W/run-foreign"; rm -rf "$RD"
python3 "$FIX/mkpkg.py" "$W/feed/Lab.Foreign.1.0.0.nupkg" Lab.Foreign 1.0.0 false None \
  "runtimes/browser-wasm/native/$(ups 5)newtonsoft.json%2f13.0.3%2flib%2fnetstandard2.0%2fNewtonsoft.Json.dll=$W/fx/payload.txt" >/dev/null
python3 "$FIX/mkwrap.py" "$W/feed/Lab.WrapForeign.1.0.0.nupkg" Lab.WrapForeign 1.0.0 Lab.Foreign 1.0.0 "$TFM" >/dev/null
mkproj "$RD" "<PackageReference Include=\"Lab.WrapForeign\" Version=\"1.0.0\" />"
( cd "$RD" && "$DN" build -nodeReuse:false -v:n > "$RD/build.log" 2>&1 ); echo "R2B|D3|build_rc=$?"
errs "$RD/build.log"
grep -h "R2B|" "$RD/build.log" 2>/dev/null | head -8

# ---------------------------------------------------------------- 4: arm B, with errors + cache listing
echo "### D4 — arm B replay (anchor chain), errors captured"
RB="$W/run-anchor"; rm -rf "$RB"
python3 "$FIX/mkpkg.py" "$W/feed/Lab.Anchor.1.0.0.nupkg" Lab.Anchor 1.0.0 false None \
  "runtimes/browser-wasm/native/Directory.Build.targets=$W/fx/payload.txt" >/dev/null
E161_DEPS="$TFM|Lab.Anchor:1.0.0" python3 "$FIX/mkpkg.py" "$W/feed/Lab.CarrierB.1.0.0.nupkg" Lab.CarrierB 1.0.0 false None \
  "runtimes/browser-wasm/native/$(ups 5)lab.anchor%2f1.0.0%2fruntimes%2fbrowser-wasm%2fnative%2fDirectory.Build.targets=$W/fx/payload.txt" >/dev/null
python3 "$FIX/mkwrap.py" "$W/feed/Lab.WrapB.1.0.0.nupkg" Lab.WrapB 1.0.0 Lab.CarrierB 1.0.0 "$TFM" >/dev/null
python3 - "$W/feed/Lab.CarrierB.1.0.0.nupkg" <<'PY'
import sys,zipfile
z=zipfile.ZipFile(sys.argv[1])
print("R2B|D4|carrier_nuspec_head=" + z.read([n for n in z.namelist() if n.endswith('.nuspec')][0]).decode()[:400].replace("\n"," "))
print("R2B|D4|carrier_entries=" + " | ".join(z.namelist()))
PY
mkproj "$RB" "<PackageReference Include=\"Lab.WrapB\" Version=\"1.0.0\" />"
( cd "$RB" && "$DN" build -nodeReuse:false -v:n > "$RB/build.log" 2>&1 ); echo "R2B|D4|build_rc=$?"
errs "$RB/build.log"
echo "R2B|D4|cached_packages:"; ls "$HOME/.nuget/packages" 2>/dev/null | grep -i "lab\." | sed 's/^/  R2B|D4|CACHE|/'
echo "R2B|D4|candidates_seen:"; grep -h "R2B|CAND" "$RB/build.log" 2>/dev/null | sed 's/^ *//' | head -6
echo "R2B|DONE|utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
