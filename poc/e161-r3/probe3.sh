#!/usr/bin/env bash
# E161 R3 -- .NET SDK Static Web Assets task-item re-decode, round 3 (INERT, lab-only).
#
# Arms, one factor each:
#   A  k=8..14, LEAF-style name (all encoded '..' inside the file name): map the
#      destination image past R2's k=5/6/7. k=8 -> /tmp, k>=9 clamp at /.
#   B  k=8..14, DIRECTORY-style name (the '..' groups end in encoded separators, so the
#      decoded name is a directory path and the file name is only the leaf): map the
#      RelativePath collapse R1 saw at k=14 across the whole 8..14 band, at a project
#      depth that keeps source and destination bases distinct for k=8/9/10.
#   C  anchor content (R10): attacker content from package A's extracted folder aimed at
#      <proj>/obj/... (k=5) and <proj>/packages/... (k=6), with the leaf-collision that
#      silently dropped R2's carrier removed. C3 vs C1 isolates the separator encoding;
#      C5 (no anchor dependency) isolates the silent drop without a collision.
#   D  load path (R11): a VALID managed assembly at the encoded entry (webcil passes) and a
#      DIFFERENT inert payload at the decoded runtimes/<name> source. Measure which bytes
#      any consumer reads and whether anything reaches a load path.
#
# All payloads are inert text or a lab-built, do-nothing class library. No exploit arm runs
# outside the fixture; nothing contacts a third party.
set -uo pipefail
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1
export MSBUILDDISABLENODEREUSE=1 DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE=1
export PATH="$HOME/e161-sdk:$PATH"
DN="$HOME/e161-sdk/dotnet"
FIX="$(cd "$(dirname "$0")" && pwd)"
W=/tmp/e161-r3
SDK=11.0.101
TFM=net11.0
G='%252e%252e%252f'

rm -rf "$W"; mkdir -p "$W/feed" "$W/fx" "$W/logs"
ups() { local n=$1 s="" i; for ((i=0;i<n;i++)); do s="$s$G"; done; printf '%s' "$s"; }
say() { echo "R3|$*"; }
norm() { python3 - "$@" <<'PY'
import os, sys
print(os.path.normpath(sys.argv[1] + "/" + "../" * int(sys.argv[2]) + sys.argv[3]))
PY
}
sha() { sha256sum "$1" 2>/dev/null | cut -d' ' -f1; }
mkmark() { # $1=path $2=text
  if mkdir -p "$(dirname "$1")" 2>/dev/null && printf '%s\n' "$2" > "$1" 2>/dev/null; then
    echo "mark:$1:user"
  else
    printf '%s\n' "$2" > "$W/fx/.mark.tmp"
    if sudo -n mkdir -p "$(dirname "$1")" 2>/dev/null && sudo -n cp "$W/fx/.mark.tmp" "$1" 2>/dev/null; then
      sudo -n chmod 644 "$1" 2>/dev/null; echo "mark:$1:sudo"
    else
      echo "mark:$1:FAILED"
    fi
  fi
}

echo "### E161 R3 differential"
say "RUN|utc=$(date -u +%Y-%m-%dT%H:%M:%SZ) host=$(uname -srm)"
"$DN" --list-sdks
say "SDK_PINNED=$SDK"
if sudo -n true 2>/dev/null; then say "SUDO=nopasswd"; else say "SUDO=absent"; fi
echo

# ---------------------------------------------------------------- inert fixture payloads
printf 'E161-R3-PAYLOAD (inert text, not code)\n' > "$W/fx/payload.txt"
printf 'E161-R3-INERT-DLL-AT-DECODED-SOURCE (inert text, deliberately NOT an assembly)\n' > "$W/fx/inert.dll"
printf 'E161-R3-ANCHOR-CONTENT attacker-published bytes (inert text)\n' > "$W/fx/anchor-content.bin"
say "PAYLOAD_SHA|payload=$(sha "$W/fx/payload.txt")|inert=$(sha "$W/fx/inert.dll")|anchor=$(sha "$W/fx/anchor-content.bin")"
cat > "$W/fx/anchor.targets" <<'X'
<Project>
  <Target Name="AnchorCanary" BeforeTargets="Build;CoreCompile">
    <WriteLinesToFile File="$(MSBuildThisFileDirectory)E161-ANCHOR-CANARY-RAN.txt"
                      Lines="anchor target ran in $(MSBuildProjectFullPath) as $([System.Environment]::UserName) utc=$([System.DateTime]::UtcNow.ToString('o'))"
                      Overwrite="true" />
  </Target>
</Project>
X

# ---------------------------------------------------------------- project scaffolding
mkproj () { # $1=dir $2=extra PackageReference xml $3=project name
  local d=$1 refs=$2 pn=${3:-Client}
  mkdir -p "$d"
  printf '{ "sdk": { "version": "%s", "rollForward": "disable" } }\n' "$SDK" > "$d/global.json"
  cat > "$d/NuGet.config" <<N
<?xml version="1.0" encoding="utf-8"?>
<configuration><packageSources><clear /><add key="lab" value="$W/feed" /><add key="nuget.org" value="https://api.nuget.org/v3/index.json" /></packageSources></configuration>
N
  cat > "$d/$pn.csproj" <<C
<Project Sdk="Microsoft.NET.Sdk.BlazorWebAssembly">
  <PropertyGroup><TargetFramework>$TFM</TargetFramework><ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable><NoDefaultLaunchSettingsFile>true</NoDefaultLaunchSettingsFile></PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Microsoft.AspNetCore.Components.WebAssembly" Version="11.0.1" />
    $refs
  </ItemGroup>
  <Target Name="ProbeX" AfterTargets="_ResolveWasmOutputs">
    <Message Importance="high" Text="R3|CAND|%(_WasmFrameworkCandidates.RelativePath)|%(_WasmFrameworkCandidates.DestinationSubPath)|%(_WasmFrameworkCandidates.Identity)" />
    <Message Importance="high" Text="R3|FW|%(_WasmFrameworkAssets.Identity)|%(_WasmFrameworkAssets.RelativePath)" />
    <Message Importance="high" Text="R3|MAT|%(_WasmMaterializedFrameworkAssets.Identity)|%(_WasmMaterializedFrameworkAssets.RelativePath)" />
  </Target>
  <Target Name="ProbeIn" AfterTargets="_ComputeWasmBuildCandidates">
    <Message Importance="high" Text="R3|BC|%(_WasmBuildAssetCandidates.Identity)|%(_WasmBuildAssetCandidates.DestinationSubPath)" />
  </Target>
  <Target Name="ProbeDll" AfterTargets="_ComputeWasmBuildCandidates">
    <Message Importance="high" Text="R3|DLLC|%(_WasmDllBuildCandidates.Identity)|%(_WasmDllBuildCandidates.DestinationSubPath)|%(_WasmDllBuildCandidates.RelativePath)" />
  </Target>
</Project>
C
  cat > "$d/Program.cs" <<'P'
using Microsoft.AspNetCore.Components.WebAssembly.Hosting;
var builder = WebAssemblyHostBuilder.CreateDefault(args);
await builder.Build().RunAsync();
P
}

build () { local d=$1; ( cd "$d" && "$DN" build -nodeReuse:false -v:n > "$d/build.log" 2>&1 ); printf '%s' $?; }
errs () { grep -h -i -e "error " -e "error:" "$1/build.log" 2>/dev/null | sed 's/^ *//' | head -4 | sed 's/^/R3|ERR|/'; }
probe_lines () { grep -h "R3|" "$1/build.log" 2>/dev/null | sed 's/^ *//' | grep -i -e 'lab\.' -e 'e161' -e 'Directory.Build.targets' | head -60; }
our_copies () { grep -h "Copying file from\|Materialized framework asset" "$1/build.log" 2>/dev/null | grep -i -e "e161" -e "lab." | sed 's/^ *//' | head -20; }
pair () { # $1=label $2=src $3=dst
  local lab=$1 s=$2 d=$3
  say "PAIR|$lab|src=$s|dst=$d"
  [ -e "$s" ] && ls -l "$s" | sed "s/^/R3|LS|$lab|/" || say "LS|$lab|src ABSENT"
  [ -e "$d" ] && ls -l "$d" | sed "s/^/R3|LS|$lab|/" || say "LS|$lab|dst ABSENT"
  if [ -f "$s" ] && [ -f "$d" ]; then
    say "SHA|$lab|src=$(sha "$s")|dst=$(sha "$d")"
    if cmp -s "$s" "$d"; then say "BYTES|$lab|IDENTICAL"; else say "BYTES|$lab|DIFFER"; fi
  else
    say "BYTES|$lab|INCOMPLETE src=$([ -f "$s" ] && echo y || echo n) dst=$([ -f "$d" ] && echo y || echo n)"
  fi
}

# ================================================================ ARM A -- leaf-style k=8..14
echo "### ARM A -- leaf-style name, k=8..14 (single factor: k)"
M8="E161-R3-MARK-A8-$(date +%s)-$RANDOM"
MR="E161-R3-MARK-AROOT-$(date +%s)-$RANDOM"
say "MARKER|A8=$M8|AROOT=$MR"
echo "R3|MARK|$(mkmark /home/E161-R3-A.txt "$M8")"
echo "R3|MARK|$(mkmark /E161-R3-A.txt "$MR")"
say "MARKER_SHA|home=$(sha /home/E161-R3-A.txt)|root=$(sha /E161-R3-A.txt)"
echo
for k in 8 9 10 11 12 13 14; do
  tag="a$k"; R="$W/run-$tag"; rm -rf "$R"
  name="$(ups "$k")E161-R3-A.txt"
  python3 "$FIX/mkpkg3.py" "$W/feed/Lab.R3A$k.1.0.0.nupkg" "Lab.R3A$k" 1.0.0 false None \
      "runtimes/browser-wasm/native/$name=$W/fx/payload.txt" >/dev/null
  python3 "$FIX/mkwrap.py" "$W/feed/Lab.WrapA$k.1.0.0.nupkg" "Lab.WrapA$k" 1.0.0 "Lab.R3A$k" 1.0.0 "$TFM" >/dev/null
  mkproj "$R" "<PackageReference Include=\"Lab.WrapA$k\" Version=\"1.0.0\" />"
  rc=$(build "$R")
  say "ARM|A-k$k|k=$k|build_rc=$rc"
  [ "$rc" = "0" ] || errs "$R"
  probe_lines "$R"
  our_copies "$R"
  src=$(norm "$HOME/.nuget/packages/lab.r3a$k/1.0.0/runtimes/browser-wasm/native" "$k" "E161-R3-A.txt")
  dst=$(norm "$R/obj/Debug/net11.0/fx/Client" "$k" "E161-R3-A.txt")
  say "A-k$k|src_expected=$src|dst_expected=$dst"
  pair "A-k$k" "$src" "$dst"
  for p in "$dst" /tmp/E161-R3-A.txt /home/E161-R3-A.txt /E161-R3-A.txt "$R/E161-R3-A.txt" "$R/obj/E161-R3-A.txt"; do
    [ -f "$p" ] && say "A-k$k|LANDED|$p|$(stat -c %s "$p")B|$(sha "$p")"
  done
  echo
done

# ================================================================ ARM B -- directory-style k=8..14
echo "### ARM B -- directory-style name (encoded separators), k=8..14 (single factor: k)"
for k in 8 9 10 11 12 13 14; do
  tag="b$k"; R="$W/deep/p/q/run-$tag"; rm -rf "$R"
  leaf="E161-R3-B$k.txt"
  tail="home/runner/$leaf"
  enc_tail="home%2frunner%2f$leaf"
  name="$(ups "$k")$enc_tail"
  # create the file at the resolved SOURCE path so every arm has real source bytes
  src=$(norm "$HOME/.nuget/packages/lab.r3b$k/1.0.0/runtimes/browser-wasm/native" "$k" "$tail")
  echo "R3|MARK|$(mkmark "$src" "E161-R3-B$k-SOURCE-AT-$(date +%s)")"
  python3 "$FIX/mkpkg3.py" "$W/feed/Lab.R3B$k.1.0.0.nupkg" "Lab.R3B$k" 1.0.0 false None \
      "runtimes/browser-wasm/native/$name=$W/fx/payload.txt" >/dev/null
  python3 "$FIX/mkwrap.py" "$W/feed/Lab.WrapB$k.1.0.0.nupkg" "Lab.WrapB$k" 1.0.0 "Lab.R3B$k" 1.0.0 "$TFM" >/dev/null
  mkproj "$R" "<PackageReference Include=\"Lab.WrapB$k\" Version=\"1.0.0\" />"
  rc=$(build "$R")
  say "ARM|B-k$k|k=$k|build_rc=$rc|src_expected=$src"
  [ "$rc" = "0" ] || errs "$R"
  probe_lines "$R"
  our_copies "$R"
  dst_img=$(norm "$R/obj/Debug/net11.0/fx/Client" "$k" "$tail")
  dst_col="$R/obj/Debug/net11.0/fx/Client/_framework/$leaf"
  say "B-k$k|dst_if_image=$dst_img|dst_if_collapse=$dst_col|src_sha=$(sha "$src")"
  pair "B-k$k" "$src" "$dst_col"
  pair "B-k$k-image" "$src" "$dst_img"
  find "$W" "$R" -name "$leaf" -type f 2>/dev/null | sort -u | while read -r p; do
    say "B-k$k|LANDED|$p|$(stat -c %s "$p")B|$(sha "$p")"
  done
  echo
done

# ================================================================ ARM C -- anchor content (R10)
echo "### ARM C -- attacker content from an anchor package -> <proj>/obj or <proj>/packages"
# The anchor's own file is extracted inside the anchor package folder; a carrier package's
# single asset name decodes to a path that reaches that file. Tail separators are DOUBLE-encoded
# (%252f) so NuGet's extraction decode leaves them as %2f in the file name; the SWA task's second
# decode turns them into directories in the metadata, which is what makes the destination the
# source's image. A SINGLE-encoded separator (%2f) becomes a real directory at extraction, the
# file name collapses to the leaf, and the destination becomes _framework/<leaf>.
python3 "$FIX/mkpkg3.py" "$W/feed/Lab.Anchor3.1.0.0.nupkg" Lab.Anchor3 1.0.0 false None \
    "runtimes/browser-wasm/native/E161-ANCHOR-CONTENT.bin=$W/fx/anchor-content.bin" >/dev/null
python3 "$FIX/mkpkg3.py" "$W/feed/Lab.AnchorT.1.0.0.nupkg" Lab.AnchorT 1.0.0 false None \
    "runtimes/browser-wasm/native/Directory.Build.targets=$W/fx/anchor.targets" >/dev/null
ANCHOR_SRC="$HOME/.nuget/packages/lab.anchor3/1.0.0/runtimes/browser-wasm/native/E161-ANCHOR-CONTENT.bin"
ANCHOR_T="$HOME/.nuget/packages/lab.anchort/1.0.0/runtimes/browser-wasm/native/Directory.Build.targets"

# C1: k=5, double-encoded separators, distinct leaf -> expect <proj>/obj/lab.anchor3/... image
R="$W/run-c1"; rm -rf "$R"
E161_DEPS="$TFM|Lab.Anchor3:1.0.0" python3 "$FIX/mkpkg3.py" "$W/feed/Lab.C1c.1.0.0.nupkg" Lab.C1c 1.0.0 false None \
    "runtimes/browser-wasm/native/$(ups 5)lab.anchor3%252f1.0.0%252fruntimes%252fbrowser-wasm%252fnative%252fE161-ANCHOR-CONTENT.bin=$W/fx/payload.txt" >/dev/null
python3 "$FIX/mkwrap.py" "$W/feed/Lab.WrapC1.1.0.0.nupkg" Lab.WrapC1 1.0.0 Lab.C1c 1.0.0 "$TFM" >/dev/null
mkproj "$R" "<PackageReference Include=\"Lab.WrapC1\" Version=\"1.0.0\" />"
rc=$(build "$R"); say "ARM|C1|double-encoded|k=5|build_rc=$rc"
probe_lines "$R"; our_copies "$R"
D1="$R/obj/lab.anchor3/1.0.0/runtimes/browser-wasm/native/E161-ANCHOR-CONTENT.bin"
say "C1|src=$ANCHOR_SRC|src_sha=$(sha "$ANCHOR_SRC")|dst_expected=$D1"; pair "C1" "$ANCHOR_SRC" "$D1"
echo

# C2: k=6, double-encoded separators + 'packages/' -> expect <proj>/packages/lab.anchor3/... image
R="$W/run-c2"; rm -rf "$R"
E161_DEPS="$TFM|Lab.Anchor3:1.0.0" python3 "$FIX/mkpkg3.py" "$W/feed/Lab.C2c.1.0.0.nupkg" Lab.C2c 1.0.0 false None \
    "runtimes/browser-wasm/native/$(ups 6)packages%252flab.anchor3%252f1.0.0%252fruntimes%252fbrowser-wasm%252fnative%252fE161-ANCHOR-CONTENT.bin=$W/fx/payload.txt" >/dev/null
python3 "$FIX/mkwrap.py" "$W/feed/Lab.WrapC2.1.0.0.nupkg" Lab.WrapC2 1.0.0 Lab.C2c 1.0.0 "$TFM" >/dev/null
mkproj "$R" "<PackageReference Include=\"Lab.WrapC2\" Version=\"1.0.0\" />"
rc=$(build "$R"); say "ARM|C2|double-encoded|k=6|build_rc=$rc"
probe_lines "$R"; our_copies "$R"
D2="$R/packages/lab.anchor3/1.0.0/runtimes/browser-wasm/native/E161-ANCHOR-CONTENT.bin"
say "C2|src=$ANCHOR_SRC|src_sha=$(sha "$ANCHOR_SRC")|dst_expected=$D2"; pair "C2" "$ANCHOR_SRC" "$D2"
echo

# C3: R2's exact shape (single-encoded separators + Directory.Build.targets leaf) WITH an anchor
#     package that itself ships runtimes/browser-wasm/native/Directory.Build.targets.
#     Prediction: the carrier collapses to _framework/Directory.Build.targets, collides with the
#     anchor's own relative path, and is dropped -> no CAND/FW/MAT, no error.
R="$W/run-c3"; rm -rf "$R"
E161_DEPS="$TFM|Lab.AnchorT:1.0.0" python3 "$FIX/mkpkg3.py" "$W/feed/Lab.C3c.1.0.0.nupkg" Lab.C3c 1.0.0 false None \
    "runtimes/browser-wasm/native/$(ups 5)lab.anchort%2f1.0.0%2fruntimes%2fbrowser-wasm%2fnative%2fDirectory.Build.targets=$W/fx/payload.txt" >/dev/null
python3 "$FIX/mkwrap.py" "$W/feed/Lab.WrapC3.1.0.0.nupkg" Lab.WrapC3 1.0.0 Lab.C3c 1.0.0 "$TFM" >/dev/null
mkproj "$R" "<PackageReference Include=\"Lab.WrapC3\" Version=\"1.0.0\" />"
rc=$(build "$R"); say "ARM|C3|single-encoded|collision|k=5|build_rc=$rc"
probe_lines "$R"
say "C3|errs=$(grep -c -i 'error ' "$R/build.log" 2>/dev/null || echo 0)"
echo

# C4: same double-encoded shape as C1 but NO anchor dependency -> the source must be missing and
#     the error must name the anchor path. Proves the shape reaches materialization without a
#     collision to hide behind.
R="$W/run-c4"; rm -rf "$R"
python3 "$FIX/mkpkg3.py" "$W/feed/Lab.C4.1.0.0.nupkg" Lab.C4 1.0.0 false None \
    "runtimes/browser-wasm/native/$(ups 5)lab.anchor3%252f1.0.0%252fruntimes%252fbrowser-wasm%252fnative%252fE161-ANCHOR-CONTENT.bin=$W/fx/payload.txt" >/dev/null
python3 "$FIX/mkwrap.py" "$W/feed/Lab.WrapC4.1.0.0.nupkg" Lab.WrapC4 1.0.0 Lab.C4 1.0.0 "$TFM" >/dev/null
mkproj "$R" "<PackageReference Include=\"Lab.WrapC4\" Version=\"1.0.0\" />"
rc=$(build "$R"); say "ARM|C4|double-encoded|no-anchor|k=5|build_rc=$rc"
probe_lines "$R"
grep -h "does not exist" "$R/build.log" 2>/dev/null | head -2 | sed 's/^ *//;s/^/R3|C4|ERR|/'
echo

# C5: single-encoded + Directory.Build.targets with NO anchor -> no collision, so the shape can
#     surface; the source is missing, so the error must name it. Compared with C3 this isolates
#     the silent drop to the relative-path collision.
R="$W/run-c5"; rm -rf "$R"
python3 "$FIX/mkpkg3.py" "$W/feed/Lab.C5.1.0.0.nupkg" Lab.C5 1.0.0 false None \
    "runtimes/browser-wasm/native/$(ups 5)lab.anchort%2f1.0.0%2fruntimes%2fbrowser-wasm%2fnative%2fDirectory.Build.targets=$W/fx/payload.txt" >/dev/null
python3 "$FIX/mkwrap.py" "$W/feed/Lab.WrapC5.1.0.0.nupkg" Lab.WrapC5 1.0.0 Lab.C5 1.0.0 "$TFM" >/dev/null
mkproj "$R" "<PackageReference Include=\"Lab.WrapC5\" Version=\"1.0.0\" />"
rc=$(build "$R"); say "ARM|C5|single-encoded|no-anchor|k=5|build_rc=$rc"
probe_lines "$R"
grep -h "does not exist" "$R/build.log" 2>/dev/null | head -2 | sed 's/^ *//;s/^/R3|C5|ERR|/'
echo

# ================================================================ ARM D -- load path with a VALID assembly
echo "### ARM D -- valid assembly at the encoded entry, different inert payload at the decoded source"
DL="$W/dll"; mkdir -p "$DL"
printf '{ "sdk": { "version": "%s", "rollForward": "disable" } }\n' "$SDK" > "$DL/global.json"
cat > "$DL/Lab.Valid.csproj" <<P
<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>$TFM</TargetFramework><ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable></PropertyGroup></Project>
P
cat > "$DL/Class1.cs" <<'P'
namespace Lab.Valid;
public static class Inert { public static int Answer() => 42; }
P
( cd "$DL" && "$DN" build -c Release -o "$W/fx/valid" > "$DL/build.log" 2>&1 ); say "D|valid_build_rc=$?"
VALID="$W/fx/valid/Lab.Valid.dll"
say "D|valid_asm=$VALID|size=$([ -f "$VALID" ] && stat -c %s "$VALID" || echo ABSENT)|sha=$(sha "$VALID")"

# D1: encoded k=2 entry carries the VALID assembly (webcil reads this); the decoded k=2 source
#     runtimes/E161-PLANT.dll carries DIFFERENT inert bytes.
R="$W/run-d1"; rm -rf "$R"
python3 "$FIX/mkpkg3.py" "$W/feed/Lab.Plant3.1.0.0.nupkg" Lab.Plant3 1.0.0 false None \
    "runtimes/browser-wasm/native/$(ups 2)E161-PLANT.dll=$VALID" \
    "runtimes/E161-PLANT.dll=$W/fx/inert.dll" >/dev/null
python3 "$FIX/mkwrap.py" "$W/feed/Lab.WrapPlant3.1.0.0.nupkg" Lab.WrapPlant3 1.0.0 Lab.Plant3 1.0.0 "$TFM" >/dev/null
mkproj "$R" "<PackageReference Include=\"Lab.WrapPlant3\" Version=\"1.0.0\" />"
rc=$(build "$R"); rc_d1=$rc; say "ARM|D1|encoded-valid|decoded-inert|k=2|build_rc=$rc"
[ "$rc" = "0" ] || errs "$R"
probe_lines "$R"; our_copies "$R"
say "D1|inert_sha=$(sha "$W/fx/inert.dll")|valid_sha=$(sha "$VALID")"
say "D1|webcil_outputs(e161)="
find "$R/obj" -name '*.wasm' -type f 2>/dev/null | grep -i e161 | sort -u | head -20 | while read -r p; do say "D1|WASM|$p|$(stat -c %s "$p")B|$(sha "$p")"; done
say "D1|webcil_count=$(find "$R/obj" -name '*.wasm' -type f 2>/dev/null | wc -l)"
say "D1|e161_files="
find "$R" -name 'E161-*' -type f 2>/dev/null | sort -u | head -30 | while read -r p; do say "D1|FILE|$p|$(stat -c %s "$p")B|$(sha "$p")"; done
say "D1|bin_files=$(find "$R/bin" -type f 2>/dev/null | wc -l)"
echo

# D2: control -- a plain (no traversal) valid assembly, same package layout class.
R="$W/run-d2"; rm -rf "$R"
python3 "$FIX/mkpkg3.py" "$W/feed/Lab.Plain3.1.0.0.nupkg" Lab.Plain3 1.0.0 false None \
    "runtimes/browser-wasm/native/E161-VALID.dll=$VALID" >/dev/null
python3 "$FIX/mkwrap.py" "$W/feed/Lab.WrapPlain3.1.0.0.nupkg" Lab.WrapPlain3 1.0.0 Lab.Plain3 1.0.0 "$TFM" >/dev/null
mkproj "$R" "<PackageReference Include=\"Lab.WrapPlain3\" Version=\"1.0.0\" />"
rc=$(build "$R"); rc_d2=$rc; say "ARM|D2|plain-valid|k=0|build_rc=$rc"
[ "$rc" = "0" ] || errs "$R"
probe_lines "$R"
find "$R/obj" -name '*.wasm' -type f 2>/dev/null | grep -i e161 | sort -u | head -20 | while read -r p; do say "D2|WASM|$p|$(stat -c %s "$p")B|$(sha "$p")"; done
say "D2|webcil_count=$(find "$R/obj" -name '*.wasm' -type f 2>/dev/null | wc -l)"
find "$R" -name 'E161-*' -type f 2>/dev/null | sort -u | head -20 | while read -r p; do say "D2|FILE|$p|$(stat -c %s "$p")B|$(sha "$p")"; done
echo

# ================================================================ summary
echo "### SUMMARY"
say "SUMMARY|A=leaf-style k=8..14 mapped (MAT lines above)"
say "SUMMARY|B=directory-style k=8..14 mapped (collapse=LANDED in _framework, image=LANDED at dest_if_image)"
say "SUMMARY|C1_image_landed=$([ -f "$W/run-c1/obj/lab.anchor3/1.0.0/runtimes/browser-wasm/native/E161-ANCHOR-CONTENT.bin" ] && echo yes || echo no)"
say "SUMMARY|C2_image_landed=$([ -f "$W/run-c2/packages/lab.anchor3/1.0.0/runtimes/browser-wasm/native/E161-ANCHOR-CONTENT.bin" ] && echo yes || echo no)"
say "SUMMARY|C3_carrier_landed=$([ -f "$W/run-c3/obj/lab.anchort/1.0.0/runtimes/browser-wasm/native/Directory.Build.targets" ] && echo yes || echo no)"
say "SUMMARY|D1_build_rc=$rc_d1 D2_build_rc=$rc_d2"
say "DONE|utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
