#!/usr/bin/env bash
# H13 R11 (F243) synthetic custody probe.
# Builds two synthetic AppHosts against served Aspire.Hosting.AppHost packages,
# constructs DistributedApplicationBuilder (which generates + persists the
# AppHost OtlpApiKey/DashboardApiKey), then measures the secrets file/dir modes
# and a second-local-user read attempt. No dashboard is started; no real data.
set -uo pipefail

ROOT=/tmp/h13r11
rm -rf "$ROOT"
mkdir -p "$ROOT"
chmod 755 "$ROOT"

echo "===== ENV ====="
date -u +%Y-%m-%dT%H:%M:%SZ
uname -a
dotnet --version
dotnet --list-sdks
echo "ID=$(id)"
echo "UMASK=$(umask)"
echo "HOME=$HOME"
echo "TMPDIR=${TMPDIR:-unset}"

# Second local user for the read-denial observation (no privileges granted).
if ! id h13probe >/dev/null 2>&1; then
  sudo useradd -m -s /bin/bash h13probe 2>/dev/null || true
fi
echo "PROBE_USER=$(id h13probe 2>&1)"

run_train () {
  local ver="$1" home="$2" um="$3" tag
  tag="$(echo "$ver" | tr -d '.')-$um"
  echo "===== TRAIN version=$ver umask=$um home=$home ====="
  mkdir -p "$home/app"
  cat > "$home/app/probe.csproj" <<EOF
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <ImplicitUsings>enable</ImplicitUsings>
    <Nullable>enable</Nullable>
    <IsAspireHost>true</IsAspireHost>
    <UserSecretsId>h13r11-$tag</UserSecretsId>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Aspire.Hosting.AppHost" Version="$ver" />
  </ItemGroup>
</Project>
EOF
  cat > "$home/app/Program.cs" <<'CS'
using System.Security.Cryptography;
using System.Text;
using Aspire.Hosting;

var asm = typeof(DistributedApplication).Assembly;
Console.WriteLine($"ASM {asm.GetName().Name} {asm.GetName().Version} sha256={Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(asm.Location)))}");
Console.WriteLine($"RUNTIME {System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription}");
Console.WriteLine($"OSUSER {Environment.UserName}");

var builder = DistributedApplication.CreateBuilder(args);
Console.WriteLine("BUILDER_CREATED");
foreach (var k in new[] { "AppHost:OtlpApiKey", "AppHost:DashboardApiKey" })
{
    var v = builder.Configuration[k];
    Console.WriteLine(v is null
        ? $"KEY {k} absent"
        : $"KEY {k} len={v.Length} sha256={Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(v)))[..16]}");
}
CS
  (cd "$home/app" && dotnet build -c Release -v q -nologo > "$ROOT/build-$tag.log" 2>&1); echo "BUILD_$tag EXIT=$?"
  ( umask "$um"; HOME="$home" DOTNET_CLI_HOME=/home/runner NUGET_PACKAGES=/home/runner/.nuget/packages DOTNET_NOLOGO=1 timeout 90 dotnet run -c Release --no-build --project "$home/app" > "$ROOT/run-$tag.log" 2>&1 ); echo "RUN_$tag EXIT=$?"
  grep -E "ASM |RUNTIME |OSUSER |BUILDER_CREATED|KEY " "$ROOT/run-$tag.log" || { echo "RUN_LOG_TAIL"; tail -25 "$ROOT/run-$tag.log"; }

  echo "--- nupkg identity ---"
  for p in /home/runner/.nuget/packages/aspire.hosting.apphost/"$ver"/*.nupkg; do
    [ -f "$p" ] && { stat -c 'NUPKG mode=%a size=%s %n' "$p"; sha256sum "$p"; }
  done

  echo "--- secrets files under HOME (excluding app build dir) ---"
  find "$home" -path "$home/app" -prune -o -type f -name '*.json' -print 2>/dev/null | while read -r f; do
    stat -c 'FILE mode=%a owner=%U:%G size=%s %n' "$f"
  done
  echo "--- directories under HOME (excluding app build dir) ---"
  find "$home" -path "$home/app" -prune -o -type d -print 2>/dev/null | while read -r d; do
    stat -c 'DIR mode=%a owner=%U:%G %n' "$d"
  done
  echo "--- JSON key names only (values hashed, never printed) ---"
  find "$home" -path "$home/app" -prune -o -type f -name '*.json' -print 2>/dev/null | while read -r f; do
    python3 - "$f" <<'PY'
import hashlib, json, sys
p = sys.argv[1]
try:
    with open(p) as fh:
        d = json.load(fh)
except Exception as e:
    print(f"PARSE_FAIL {p} {type(e).__name__}")
    raise SystemExit
print(f"JSON count={len(d)} keys={sorted(d.keys())} path={p}")
for k, v in d.items():
    if isinstance(v, str):
        print(f"JSON_KEY {k} len={len(v)} sha256={hashlib.sha256(v.encode()).hexdigest()[:16]}")
    else:
        print(f"JSON_KEY {k} type={type(v).__name__}")
PY
  done
  echo "--- second-user read attempt (same group only where noted) ---"
  find "$home" -path "$home/app" -prune -o -type f -name '*.json' -print 2>/dev/null | head -1 | while read -r f; do
    echo "TARGET=$f"
    sudo -u h13probe bash -c "stat -c 'PROBE_STAT mode=%a' '$f' 2>&1; test -r '$f' && echo PROBE_READABLE=yes || echo PROBE_READABLE=no; cat '$f' >/dev/null 2>/dev/null; echo PROBE_CAT_EXIT=\$?"
  done
  echo "--- second-user directory traversal attempt ---"
  find "$home" -path "$home/app" -prune -o -type d -print 2>/dev/null | tail -2 | while read -r d; do
    sudo -u h13probe bash -c "ls -ld '$d' 2>&1; echo PROBE_LS_EXIT=\$?"
  done
  echo "===== END TRAIN $tag ====="
}

run_train 13.6.5 "$ROOT/home-1365-022" 022
run_train 17.0.1 "$ROOT/home-1701-022" 022
run_train 13.6.5 "$ROOT/home-1365-002" 002
run_train 17.0.1 "$ROOT/home-1701-002" 002

echo "===== DONE $(date -u +%Y-%m-%dT%H:%M:%SZ) ====="
