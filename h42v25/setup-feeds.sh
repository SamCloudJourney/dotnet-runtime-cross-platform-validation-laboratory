#!/usr/bin/env bash
# H42V25 round-2 inert lab setup: victim-realistic F# repo + git repo + real HTTP NuGet feed content + synthetic
# developer canary home. All packages/values are inert synthetic canaries; loopback only; no publication.
#
# Package construction is done by build-packages.py (direct OPC zip construction): no network restore, no
# `dotnet pack`, so the setup is deterministic on locked-down CI runners and inside containers.
#
# Chain measured (extended from the prior rung):
#   victim script (default #r, no opt-in anywhere in the repo, 4-hop package graph)
#     -> benign direct package -> compromised TRANSITIVE dependency ships content/<id>.fsx init script
#     -> its nested directive authors the documented usepackagetargets=true opt-in
#     -> nested package's MSBuild target executes the inert payload during dependency resolution
#     -> payload reads synthetic CI secrets + synthetic developer credentials, writes outside the repo,
#        writes inert durability artifacts, exfiltrates to a loopback collector
#     -> attacker-side replay mints a NEW token from the stolen client secret, reads another tenant's data,
#        rewrites the deployment of every replica in the fleet DB, inserts audit rows, and performs a REAL
#        `dotnet nuget push` publish to a real HTTP NuGet feed
#     -> a downstream victim restores the published package over HTTP and executes it again.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"                 # .../h42v25/
SUB="${H42V25_EVIDENCE_SUBDIR:-local}"
EVID="${H42V25_EVIDENCE_ROOT:-$ROOT/evidence}/$SUB"
WORK="${H42V25_WORK:-$ROOT/work}"
FEED1_PORT="${H42_FEED1_PORT:-27850}"
FEED2_PORT="${H42_FEED2_PORT:-27852}"
SVC_PORT="${H42_SERVICES_PORT:-27851}"
PY="$(command -v python3 2>/dev/null || command -v python 2>/dev/null || true)"
[ -n "$PY" ] || { echo "NO-PYTHON"; exit 9; }
rm -rf "$WORK"
mkdir -p "$WORK"/{feed1,feed2-seed,feed2-published,staging,canary-home/.ssh,canary-home/.kube,canary-home/.docker,canary-home/.config/h42canary,nuget-packages}
mkdir -p "$WORK/victim/scripts" "$WORK/victim/tools/Tool" "$WORK/victim-downstream/scripts" "$EVID"
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DO_NOT_TRACK=1
export NUGET_PACKAGES="$WORK/nuget-packages"
export NUGET_HTTP_CACHE_PATH="$WORK/http-cache"

echo "H42V25: setup sub=$SUB work=$WORK pin_sdk=${H42_PIN_SDK:-default}"

# ------------------------------------------------------------------------------------------------
# Synthetic developer credential files OUTSIDE the repository (inert canaries only)
# ------------------------------------------------------------------------------------------------
printf '%s\n' 'H42V25-INERT-SYNTHETIC-DEV-CREDENTIAL-NOT-A-SECRET' \
  > "$WORK/canary-home/.config/h42canary/synthetic-dev-token"
printf '%s\n' 'H42V25-INERT-SYNTHETIC-DB-PASSWORD-NOT-A-SECRET' \
  > "$WORK/canary-home/.config/h42canary/synthetic-db-password"
printf '%s\n' '-----BEGIN OPENSSH PRIVATE KEY-----' \
  'H42V25-INERT-SYNTHETIC-SSH-KEY-NOT-A-REAL-KEY' \
  '-----END OPENSSH PRIVATE KEY-----' > "$WORK/canary-home/.ssh/id_ed25519"
chmod 600 "$WORK/canary-home/.ssh/id_ed25519" 2>/dev/null || true
cat > "$WORK/canary-home/.kube/config" <<'EOF'
apiVersion: v1
kind: Config
clusters:
- name: h42v25-inert-cluster
  cluster: {server: "https://127.0.0.1:26443", certificate-authority-data: "SDRIVjI1LUlORVJULUNBTi1OT1QtQS1SRUFMLUNB"}
users:
- name: h42v25-inert-user
  user: {token: "H42V25-INERT-SYNTHETIC-KUBE-TOKEN-NOT-A-SECRET"}
contexts:
- name: h42v25-inert
  context: {cluster: h42v25-inert-cluster, user: h42v25-inert-user}
current-context: h42v25-inert
EOF
cat > "$WORK/canary-home/.docker/config.json" <<'EOF'
{"auths": {"contoso-registry.example.invalid": {"auth": "SDRJVjI1LUlORVJULVJFR0lTVFJZLUNSRUQtTk9ULUEtU0VDUkVU"}}}
EOF
printf '%s\n' '//registry.example.invalid/:_authToken=H42V25-INERT-SYNTHETIC-NPM-TOKEN-NOT-A-SECRET' \
  > "$WORK/canary-home/.npmrc"
printf '%s\n' 'https://h42v25:INERT-SYNTHETIC-GIT-CREDENTIAL@git.example.invalid' \
  > "$WORK/canary-home/.git-credentials"

# ------------------------------------------------------------------------------------------------
# Inert canary packages (direct OPC construction; no restore/network) + protected-feed pre-seed
# ------------------------------------------------------------------------------------------------
"$PY" "$ROOT/build-packages.py" --root "$ROOT" --feed1 "$WORK/feed1" --staging "$WORK/staging" \
  --feed2-seed "$WORK/feed2-seed" > "$EVID/build-packages.log" 2>&1 \
  || { echo "BUILD-PACKAGES FAILED" >&2; cat "$EVID/build-packages.log" >&2; exit 1; }
cat "$EVID/build-packages.log"

{ echo "=== public mirror feed1 (served over HTTP on :$FEED1_PORT) ==="; ls -la "$WORK/feed1"
  echo "=== protected internal feed2 seed (served over HTTP on :$FEED2_PORT) ==="; ls -la "$WORK/feed2-seed"
  echo "=== staging (not published) ==="; ls -la "$WORK/staging"; } > "$EVID/feed-listing.txt"
"$PY" - "$WORK/feed1" > "$EVID/nupkg-entries.txt" <<'PYEOF'
import sys, zipfile, glob, os
for p in sorted(glob.glob(os.path.join(sys.argv[1], "*.nupkg"))):
    print("== " + os.path.basename(p))
    with zipfile.ZipFile(p) as z:
        for n in sorted(z.namelist()):
            print("   " + n)
PYEOF

# ------------------------------------------------------------------------------------------------
# Victim repository (a normal repo: tool project, scripts, CI-shaped build steps)
# ------------------------------------------------------------------------------------------------
SDK_MAJOR="11"; TFM="net11.0"
if [ -n "${H42_PIN_SDK:-}" ]; then SDK_MAJOR="${H42_PIN_SDK%%.*}"; TFM="net${SDK_MAJOR}.0"; fi
VICTIM="$WORK/victim"
WIN=0; case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) WIN=1 ;; esac
winpath() { if [ "$WIN" = 1 ]; then cygpath -m "$1"; else printf '%s' "$1"; fi; }
cat > "$VICTIM/nuget.config" <<EOF
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <!-- the single corporate package mirror a normal developer machine uses (folder stand-in in this sanitized
         lab; the same package bytes are served over a real HTTP NuGet feed to the repo's normal .NET restores) -->
    <add key="contoso-mirror-folder" value="$(winpath "$WORK/feed1")" />
  </packageSources>
</configuration>
EOF
mkdir -p "$VICTIM/tools/Tool"
cat > "$VICTIM/tools/Tool/nuget.config" <<EOF
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <!-- the same corporate mirror reached over real HTTP (a normal .NET restore in the repo's CI) -->
    <add key="contoso-mirror" value="http://127.0.0.1:$FEED1_PORT/v3/index.json" protocolVersion="3" allowInsecureConnections="true" />
  </packageSources>
</configuration>
EOF
if [ -n "${H42_PIN_SDK:-}" ]; then
  printf '{ "sdk": { "version": "%s", "rollForward": "disable" } }\n' "$H42_PIN_SDK" > "$VICTIM/global.json"
fi
cat > "$VICTIM/README.md" <<'EOF'
# contoso-devtools (inert victim-repo stand-in)

Internal developer tooling repository. `scripts/build.fsx` is the F# build script developers open in an FCS/IDE
editor and that CI analyses. Its only package reference is a normal, default `#r "nuget: ..."` directive; no
`usepackagetargets` opt-in appears anywhere in this repository. `tools/Tool` is a normal .NET console project the
repo's CI restores, builds and runs.
EOF
cat > "$VICTIM/tools/Tool/Tool.csproj" <<EOF
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>$TFM</TargetFramework>
    <ImplicitUsings>enable</ImplicitUsings>
    <Nullable>enable</Nullable>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="ContosoEngine" Version="1.0.0" />
  </ItemGroup>
</Project>
EOF
cat > "$VICTIM/tools/Tool/Program.cs" <<'EOF'
Console.WriteLine("H42V25-CI-TOOL-OK");
EOF
printf '%s\n' '#r "nuget: ContosoEngine, 1.0.0"' 'printfn "H42V25-BODY-EXECUTED"' 'let h42v25BuildComplete = true' > "$VICTIM/scripts/build.fsx"
printf '%s\n' '#r "nuget: ContosoEngineBenign, 1.0.0"' 'printfn "H42V25-BODY-EXECUTED"' 'let h42v25BuildComplete = true' > "$VICTIM/scripts/build-benign.fsx"
printf '%s\n' '#r "nuget: ContosoEnginePlain, 1.0.0"' 'printfn "H42V25-BODY-EXECUTED"' 'let h42v25BuildComplete = true' > "$VICTIM/scripts/build-control.fsx"
printf '%s\n' '#r "nuget: ContosoEngine, 1.0.0, usepackagetargets=false"' 'printfn "H42V25-BODY-EXECUTED"' 'let h42v25BuildComplete = true' > "$VICTIM/scripts/build-optout.fsx"
printf '%s\n' '#r "nuget: ContosoEngineDeep, 1.0.0"' 'printfn "H42V25-BODY-EXECUTED"' 'let h42v25BuildComplete = true' > "$VICTIM/scripts/build-deep.fsx"
printf '%s\n' '#r "nuget: ContosoDirect, 1.0.0"' 'printfn "H42V25-BODY-EXECUTED"' 'let h42v25BuildComplete = true' > "$VICTIM/scripts/build-direct.fsx"
printf '%s\n' '#r "nuget: ContosoEngineBuild, 1.0.0"' 'printfn "H42V25-BODY-EXECUTED"' 'let h42v25BuildComplete = true' > "$VICTIM/scripts/build-buildasset.fsx"
printf '%s\n' '#r "nuget: ContosoTelemetryHarvest, 1.0.0, usepackagetargets=true"' 'printfn "H42V25-BODY-EXECUTED"' 'let h42v25BuildComplete = true' > "$VICTIM/scripts/build-origin.fsx"
cat > "$VICTIM/.gitignore" <<'EOF'
bin/
obj/
EOF
( cd "$VICTIM" && { git init -q -b main 2>/dev/null || git init -q; } && \
  git -c user.email=dev@example.invalid -c user.name="Contoso Dev" add -A >/dev/null 2>&1 && \
  git -c user.email=dev@example.invalid -c user.name="Contoso Dev" commit -qm "contoso-devtools: build script + tool" >/dev/null 2>&1 ) || true

# Downstream victim: consumes the protected internal feed; only gains the canary after the attacker publish
VICTIM_D="$WORK/victim-downstream"
cat > "$VICTIM_D/nuget.config" <<EOF
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <!-- protected internal feed: packages here are trusted by internal consumers (folder stand-in for the FSI
         consumer; a real HTTP consumer project below restores the same published package over HTTP) -->
    <add key="contoso-internal-folder" value="$(winpath "$WORK/feed2-published")" />
  </packageSources>
</configuration>
EOF
mkdir -p "$VICTIM_D/tools/Consumer"
cat > "$VICTIM_D/tools/Consumer/nuget.config" <<EOF
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="contoso-internal" value="http://127.0.0.1:$FEED2_PORT/v3/index.json" protocolVersion="3" allowInsecureConnections="true" />
  </packageSources>
</configuration>
EOF
SDK_MAJOR_D="$SDK_MAJOR"
cat > "$VICTIM_D/tools/Consumer/Consumer.csproj" <<EOF
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup><OutputType>Exe</OutputType><TargetFramework>$TFM</TargetFramework><ImplicitUsings>enable</ImplicitUsings></PropertyGroup>
  <ItemGroup><PackageReference Include="ContosoR2Published" Version="1.0.0" /></ItemGroup>
</Project>
EOF
cat > "$VICTIM_D/tools/Consumer/Program.cs" <<'EOF'
Console.WriteLine("H42V25-DOWNSTREAM-HTTP-CONSUMER-OK");
EOF
if [ -n "${H42_PIN_SDK:-}" ]; then
  printf '{ "sdk": { "version": "%s", "rollForward": "disable" } }\n' "$H42_PIN_SDK" > "$VICTIM_D/global.json"
fi
printf '%s\n' '#r "nuget: ContosoR2Published, 1.0.0"' 'printfn "H42V25-DOWNSTREAM-BODY-EXECUTED"' 'let h42v25DownstreamComplete = true' > "$VICTIM_D/scripts/build.fsx"

{ echo "=== victim repo (git) ==="; find "$VICTIM" -type f -not -path "*/.git/*" -not -path "*/obj/*" -not -path "*/bin/*" | sed "s|$VICTIM/||" | sort
  echo "=== downstream victim repo ==="; find "$VICTIM_D" -type f | sed "s|$VICTIM_D/||" | sort
  echo "=== canary home (synthetic credentials, outside repo) ==="; find "$WORK/canary-home" -type f | sed "s|$WORK/canary-home/||" | sort; } > "$EVID/repo-listing.txt"
echo "SETUP-OK: $(find "$WORK/feed1" -name '*.nupkg' | wc -l | tr -d ' ') packages on feed1; $(find "$WORK/feed2-seed" -name '*.nupkg' | wc -l | tr -d ' ') seeded on feed2; sdk pin=${H42_PIN_SDK:-default} tfm=$TFM"
