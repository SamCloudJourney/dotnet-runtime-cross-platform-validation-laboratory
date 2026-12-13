#!/usr/bin/env bash
# H13 R11 (lens F243) synthetic listener-key custody probe — inert, no dashboard, no DCP.
#
# Builds a synthetic AppHost console program against served Aspire.Hosting.AppHost packages.
# Constructing DistributedApplicationBuilder executes the shipped key-generation path
# (DistributedApplicationBuilder.cs GetOrSetSecret -> IUserSecretsManager -> SecretsStore),
# which persists AppHost:OtlpApiKey / AppHost:DashboardApiKey into the .NET user-secrets file.
# We then measure the persisted file's mode/owner, the directory chain, and a second local
# user's read/write attempts. Two arms per train: fresh HOME (file absent) and pre-seeded
# 0644 file (upgrade/no-repair observation). Values printed are SHA-256 prefixes only.
set -uo pipefail

ROOT=/tmp/h13r11v2
rm -rf "$ROOT"; mkdir -p "$ROOT"; chmod 755 "$ROOT"

echo "===== ENV $(date -u +%Y-%m-%dT%H:%M:%SZ) ====="
uname -srm
dotnet --version
dotnet --list-runtimes | head -3
echo "ID=$(id)"
echo "UMASK=$(umask)"
echo "HOME=$HOME"
echo "TMPDIR=${TMPDIR:-unset}"

if ! id h13probe >/dev/null 2>&1; then
  sudo useradd -m -s /bin/bash h13probe 2>/dev/null || true
fi
echo "PROBE_USER=$(id h13probe 2>&1)"

APP_SRC="$ROOT/appsrc"
build_app () {
  local ver="$1"
  rm -rf "$APP_SRC"; mkdir -p "$APP_SRC"
  cat > "$APP_SRC/probe.csproj" <<EOF
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <ImplicitUsings>enable</ImplicitUsings>
    <Nullable>enable</Nullable>
    <IsAspireHost>true</IsAspireHost>
    <UserSecretsId>h13r11v2-$ver</UserSecretsId>
    <EnableDefaultItems>true</EnableDefaultItems>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Aspire.Hosting.AppHost" Version="$ver" />
  </ItemGroup>
</Project>
EOF
  cat > "$APP_SRC/Program.cs" <<'CS'
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using Aspire.Hosting;

var asm = typeof(DistributedApplication).Assembly;
var bytes = File.ReadAllBytes(asm.Location);
string Info(string s) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s)))[..16];
string? Find(string marker)
{
    var text = Encoding.UTF8.GetString(bytes);
    return text.Contains(marker, StringComparison.Ordinal).ToString();
}
Console.WriteLine($"ASM_NAME {asm.GetName().Name}");
Console.WriteLine($"ASM_VERSION {asm.GetName().Version}");
Console.WriteLine($"ASM_INFO {asm.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion}");
Console.WriteLine($"ASM_DLL_SHA256 {Convert.ToHexString(SHA256.HashData(bytes))}");
Console.WriteLine($"IL_HAS_SetUnixFileMode {Find("SetUnixFileMode")}");
Console.WriteLine($"IL_HAS_UnixCreateMode {Find("UnixCreateMode")}");
Console.WriteLine($"IL_HAS_AddInMemoryCollection {Find("AddInMemoryCollection")}");
Console.WriteLine($"OSUSER {Environment.UserName} UID {Environment.GetEnvironmentVariable("UID")}");
var id = asm.GetCustomAttribute<UserSecretsIdAttribute>()?.UserSecretsId
         ?? typeof(DistributedApplication).Assembly.GetCustomAttributes<UserSecretsIdAttribute>().FirstOrDefault()?.UserSecretsId;
Console.WriteLine($"ASM_USER_SECRETS_ID {id ?? "none"}");
Console.WriteLine($"HOME {Environment.GetFolderPath(Environment.SpecialFolder.UserProfile)}");

try
{
    var builder = DistributedApplication.CreateBuilder(args);
    Console.WriteLine("BUILDER_CREATED");
    foreach (var k in new[] { "AppHost:OtlpApiKey", "AppHost:DashboardApiKey" })
    {
        var v = builder.Configuration[k];
        Console.WriteLine(v is null ? $"KEY {k} absent" : $"KEY {k} len={v.Length} sha256_16={Info(v)}");
    }
}
catch (Exception ex)
{
    Console.WriteLine($"BUILDER_FAIL {ex.GetType().Name}: {ex.Message}");
}
CS
  ( cd "$APP_SRC" && dotnet build -c Release -v q -nologo > "$ROOT/build-$ver.log" 2>&1 )
  echo "BUILD_$ver EXIT=$?"
}

run_app () {
  local ver="$1" home="$2" um="$3"
  ( umask "$um"; HOME="$home" DOTNET_CLI_HOME=/home/runner NUGET_PACKAGES=/home/runner/.nuget/packages \
      DOTNET_NOLOGO=1 DOTNET_CLI_TELEMETRY_OPTOUT=1 ASPIRE_CLI_TELEMETRY_OPTOUT=1 \
      dotnet "$APP_SRC/bin/Release/net10.0/probe.dll" ) > "$ROOT/run-$ver-$(basename "$home").log" 2>&1
  echo "RUN_EXIT=$?"
}

dump_chain () {
  local home="$1" id="$2"
  echo "--- directory chain (top to secrets file) ---"
  local p="$home"
  stat -c 'DIR  mode=%a owner=%U:%G %n' "$p" 2>&1
  for seg in .microsoft .microsoft/usersecrets ".microsoft/usersecrets/$id"; do
    p="$home/$seg"
    [ -e "$p" ] && stat -c 'DIR  mode=%a owner=%U:%G %n' "$p" 2>&1 || echo "DIR  absent $p"
  done
  local f="$home/.microsoft/usersecrets/$id/secrets.json"
  if [ -f "$f" ]; then
    stat -c 'FILE mode=%a owner=%U:%G size=%s %n' "$f"
    sha256sum "$f"
    echo "--- JSON key names only (values hashed) ---"
    python3 - "$f" <<'PY'
import hashlib, json, sys
p = sys.argv[1]
try:
    d = json.load(open(p))
except Exception as e:
    print(f"PARSE_FAIL {type(e).__name__}"); raise SystemExit
print(f"JSON count={len(d)} keys={sorted(d.keys())}")
for k, v in d.items():
    if isinstance(v, str):
        print(f"JSON_KEY {k} len={len(v)} sha256_16={hashlib.sha256(v.encode()).hexdigest()[:16]}")
    else:
        print(f"JSON_KEY {k} type={type(v).__name__}")
PY
  else
    echo "FILE absent $f"
  fi
}

probe_user () {
  local f="$1" home="$2"
  echo "--- second-user (uid 1002, no shared group) probes on $f ---"
  sudo -u h13probe bash -c "
    stat -c 'PROBE_STAT mode=%a' '$f' 2>&1; echo PROBE_STAT_EXIT=\$?
    test -r '$f' && echo PROBE_READABLE=yes || echo PROBE_READABLE=no
    cat '$f' >/dev/null 2>&1; echo PROBE_CAT_EXIT=\$?
    printf 'x' >> '$f' 2>/dev/null; echo PROBE_APPEND_EXIT=\$?
    test -w '$(dirname "$f")' && echo PROBE_DIR_WRITABLE=yes || echo PROBE_DIR_WRITABLE=no
    mv '$(dirname "$f")/secrets.json' '$(dirname "$f")/secrets.json.moved' 2>/dev/null; echo PROBE_RENAME_EXIT=\$?
  "
  echo "--- controls: same-home canaries, probe user must read 0644 and fail on 0600 ---"
  printf 'CANARY-OPEN\n' > "$home/ctl-0644.txt"; chmod 644 "$home/ctl-0644.txt"
  printf 'CANARY-CLOSED\n' > "$home/ctl-0600.txt"; chmod 600 "$home/ctl-0600.txt"
  sudo -u h13probe bash -c "cat '$home/ctl-0644.txt' >/dev/null 2>&1; echo CONTROL_0644_READ_EXIT=\$?"
  sudo -u h13probe bash -c "cat '$home/ctl-0600.txt' >/dev/null 2>&1; echo CONTROL_0600_READ_EXIT=\$?"
}

train () {
  local ver="$1" um="$2" arm="$3"
  local tag="$(echo "$ver" | tr -d '.')-$um-$arm"
  local home="$ROOT/home-$tag"
  local id="h13r11v2-$ver"
  echo "===== TRAIN version=$ver umask=$um arm=$arm home=$home ====="
  mkdir -p "$home"
  if [ "$arm" = "preseed0644" ]; then
    mkdir -p "$home/.microsoft/usersecrets/$id"
    printf '{\n  "AppHost:OtlpApiKey": "CANARY-OTLP-KEY-0000-0000-0001",\n  "AppHost:DashboardApiKey": "CANARY-DASH-KEY-0000-0000-0002"\n}\n' > "$home/.microsoft/usersecrets/$id/secrets.json"
    chmod 644 "$home/.microsoft/usersecrets/$id/secrets.json"
    echo "PRESEED mode=644 (synthetic canary keys; pre-existing permissive file arm)"
  fi
  run_app "$ver" "$home" "$um"
  grep -E "ASM_|IL_HAS_|BUILDER_|KEY |HOME |OSUSER" "$ROOT/run-$ver-$(basename "$home").log" || { echo RUN_LOG_TAIL; tail -12 "$ROOT/run-$ver-$(basename "$home").log"; }
  echo "--- nupkg identity ---"
  for p in /home/runner/.nuget/packages/aspire.hosting.apphost/"$ver"/*.nupkg; do
    [ -f "$p" ] && { stat -c 'NUPKG mode=%a size=%s %n' "$p"; sha256sum "$p"; }
  done
  dump_chain "$home" "$id"
  probe_user "$home/.microsoft/usersecrets/$id/secrets.json" "$home"
  echo "===== END TRAIN $tag ====="
}

build_app 13.6.5
build_app 17.0.1

train 13.6.5 022 fresh
train 17.0.1 022 fresh
train 13.6.5 002 fresh
train 17.0.1 002 fresh
train 17.0.1 022 preseed0644

echo "===== DONE $(date -u +%Y-%m-%dT%H:%M:%SZ) ====="
