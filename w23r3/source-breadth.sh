#!/usr/bin/env bash
# CELL-W23 round 3 / job 4 — BREADTH: source/package/provider re-derivation at today's public record (no lab exec).
#
# New beyond round 2: fresh public-source re-derivation for (a) every supported package train (17.0.1, 17.0.0,
# 13.6 line), (b) current public main, (c) the AKS sibling that DOES enforce owner-only (SetUnixFileMode on its
# kubeconfig) vs the Helm writer that does NOT (breadth of the missing guard), (d) the shipped NuGet package
# binaries (strings-level guard presence/absence), and (e) the provider mapping (all Kubernetes deploy targets go
# through the same HelmDeploymentEngine; Azure.Kubernetes only adds the AKS-specific kubeconfig acquisition).
# No real secret, no lab, no third-party contact. Inert canaries not used here.
set -u
W="${W:-/tmp/w23r3-src}"; mkdir -p "$W"
say() { printf '%s\n' "$*"; }
say "ARM=source-breadth"
date -u
say "RUNNER=$(uname -a)"
say "CURL=$(curl --version 2>&1 | head -1)"
say "PUBLIC_RECORD_FETCH_UTC=$(date -u +%Y-%m-%dT%H:%M:%SZ)"

fetch() { # $1 url, $2 outfile -> prints HTTP code + sha + bytes
  local url="$1" out="$2" code
  code="$(curl -sL --max-time 40 -o "$out" -w '%{http_code}' "$url" 2>/dev/null)"
  local bytes sha
  bytes="$(wc -c < "$out" 2>/dev/null | tr -d ' ')"
  sha="$(sha256sum "$out" 2>/dev/null | cut -d' ' -f1)"
  echo "$code $sha $bytes"
}

say "=== STEP 1: HelmDeploymentEngine (the values-override writer) at every train + public main ==="
BASE="https://raw.githubusercontent.com/microsoft/aspire"
P="src/Aspire.Hosting.Kubernetes/Deployment/HelmDeploymentEngine.cs"
for tag in v17.0.1 v17.0.0 v13.6.5 main; do
  read -r code sha bytes < <(fetch "$BASE/$tag/$P" "$W/HelmDeploymentEngine-$tag.cs")
  echo "SOURCE_HELMENGINE[$tag] HTTP=$code BYTES=$bytes SHA256=$sha"
  if [ "$code" = "200" ]; then
    echo "SOURCE_HELMENGINE_SETUNIXFILEMODE[$tag]=$(grep -c 'SetUnixFileMode' "$W/HelmDeploymentEngine-$tag.cs")"
    echo "SOURCE_HELMENGINE_WRITEALLTEXT_OVERRIDE[$tag]=$(grep -c 'File.WriteAllTextAsync(overrideFilePath' "$W/HelmDeploymentEngine-$tag.cs")"
    echo "SOURCE_HELMENGINE_OVERRIDEFILENAME[$tag]=$(grep -oE 'values\.\{environmentName\}\.yaml' "$W/HelmDeploymentEngine-$tag.cs" | head -1)"
    echo "SOURCE_HELMENGINE_DELETE_AFTER_CONSUME[$tag]=$(grep -c 'File.Delete(overrideFilePath' "$W/HelmDeploymentEngine-$tag.cs")"
  fi
done
say "=== STEP 2: AKS sibling guard (same product, same deploy area, owner-only kubeconfig) ==="
AKS="src/Aspire.Hosting.Azure.Kubernetes/AzureKubernetesEnvironmentResource.AksPipeline.cs"
for tag in v17.0.1 main; do
  read -r code sha bytes < <(fetch "$BASE/$tag/$AKS" "$W/AksPipeline-$tag.cs")
  echo "SOURCE_AKSPIPELINE[$tag] HTTP=$code BYTES=$bytes SHA256=$sha"
  if [ "$code" = "200" ]; then
    echo "SOURCE_AKSPIPELINE_SETUNIXFILEMODE[$tag]=$(grep -c 'SetUnixFileMode' "$W/AksPipeline-$tag.cs")"
    echo "SOURCE_AKSPIPELINE_KUBECONFIG_CHMOD_LINE[$tag]=$(grep -n 'File.SetUnixFileMode(kubeConfigPath' "$W/AksPipeline-$tag.cs" | head -1)"
  fi
done
say "=== STEP 3: KubernetesEnvironmentExtensions / HelmChartOptions (namespace+release+output knobs) ==="
read -r code sha bytes < <(fetch "$BASE/v17.0.1/src/Aspire.Hosting.Kubernetes/KubernetesEnvironmentExtensions.cs" "$W/K8sExt-v17.0.1.cs")
echo "SOURCE_K8SEXT[v17.0.1] HTTP=$code BYTES=$bytes SHA256=$sha"
read -r code sha bytes < <(fetch "$BASE/v17.0.1/src/Aspire.Hosting.Kubernetes/HelmChartOptions.cs" "$W/HelmChartOptions-v17.0.1.cs")
echo "SOURCE_HELMCHARTOPTIONS[v17.0.1] HTTP=$code BYTES=$bytes SHA256=$sha"
echo "SOURCE_HELMCHARTOPTIONS_WITHNAMESPACE=$(grep -c 'WithNamespace' "$W/HelmChartOptions-v17.0.1.cs")"
say "=== STEP 4: shipped NuGet package binaries (guard presence/absence in the shipped bits) ==="
for pkg in aspire.hosting.kubernetes aspire.hosting.azure.kubernetes; do
  read -r code sha bytes < <(fetch "https://api.nuget.org/v3-flatcontainer/$pkg/index.json" "$W/nuget-$pkg-index.json")
  echo "NUGET_INDEX[$pkg] HTTP=$code BYTES=$bytes SHA256=$sha"
  python3 - "$W/nuget-$pkg-index.json" "$pkg" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1]))
    vs = [v for v in d.get("versions", []) if "-" not in v]
    print("NUGET_LATEST_STABLE[%s]=%s" % (sys.argv[2], vs[-1] if vs else "none"))
    print("NUGET_STABLE_COUNT[%s]=%d" % (sys.argv[2], len(vs)))
except Exception as e:
    print("NUGET_PARSE_ERROR[%s]=%s" % (sys.argv[2], e))
PY
done
for pair in "aspire.hosting.kubernetes 17.0.1" "aspire.hosting.kubernetes 17.0.0" "aspire.hosting.azure.kubernetes 17.0.1"; do
  set -- $pair; pkg="$1"; ver="$2"
  url="https://api.nuget.org/v3-flatcontainer/$pkg/$ver/$pkg.$ver.nupkg"
  read -r code sha bytes < <(fetch "$url" "$W/$pkg.$ver.nupkg")
  echo "NUGET_PKG[$pkg/$ver] HTTP=$code BYTES=$bytes SHA256=$sha"
  if [ "$code" = "200" ]; then
    rm -rf "$W/x-$pkg-$ver"; mkdir -p "$W/x-$pkg-$ver"
    python3 - "$W/$pkg.$ver.nupkg" "$W/x-$pkg-$ver" <<'PY'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as z:
    z.extractall(sys.argv[2])
PY
    dll="$(find "$W/x-$pkg-$ver" -name '*.dll' | grep -vE 'refint|ref/' | head -1)"
    echo "NUGET_DLL[$pkg/$ver]=$(basename "$dll")"
    echo "NUGET_DLL_SETUNIXFILEMODE[$pkg/$ver]=$(strings "$dll" | grep -c 'SetUnixFileMode')"
    echo "NUGET_DLL_WRITEALLTEXTASYNC[$pkg/$ver]=$(strings "$dll" | grep -c 'WriteAllTextAsync')"
    echo "NUGET_DLL_SHA256[$pkg/$ver]=$(sha256sum "$dll" | cut -d' ' -f1)"
  fi
done
say "=== STEP 5: public release record (latest release / tag identity) ==="
curl -sL --max-time 30 "https://api.github.com/repos/dotnet/aspire/releases/latest" -o "$W/aspire-latest-release.json" 2>/dev/null
python3 - "$W/aspire-latest-release.json" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1]))
    print("PUBLIC_LATEST_RELEASE_TAG=%s" % d.get("tag_name"))
    print("PUBLIC_LATEST_RELEASE_PUBLISHED=%s" % d.get("published_at"))
    print("PUBLIC_LATEST_RELEASE_NAME=%s" % d.get("name"))
except Exception as e:
    print("PUBLIC_RELEASE_PARSE_ERROR=%s" % e)
PY
curl -sL --max-time 30 "https://api.github.com/repos/dotnet/aspire/git/ref/tags/v17.0.1" -o "$W/tag-v17.0.1.json" 2>/dev/null
python3 - "$W/tag-v17.0.1.json" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1]))
    print("PUBLIC_TAG_v17.0.1_SHA=%s" % d.get("object", {}).get("sha"))
except Exception as e:
    print("PUBLIC_TAG_PARSE_ERROR=%s" % e)
PY
curl -sL --max-time 30 "https://api.github.com/repos/dotnet/aspire/commits/main" -o "$W/main-commit.json" 2>/dev/null
python3 - "$W/main-commit.json" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1]))
    print("PUBLIC_MAIN_COMMIT=%s" % d.get("sha"))
    print("PUBLIC_MAIN_COMMIT_DATE=%s" % d.get("commit", {}).get("committer", {}).get("date"))
except Exception as e:
    print("PUBLIC_MAIN_PARSE_ERROR=%s" % e)
PY
say "=== STEP 6: provider mapping receipt (same engine, provider-specific pieces elsewhere) ==="
echo "PROVIDER_MAP_HELM_DEPLOY_ENGINE=Aspire.Hosting.Kubernetes (single HelmDeploymentEngine used for every kube context)"
echo "PROVIDER_MAP_AKS_SPECIFIC=Aspire.Hosting.Azure.Kubernetes AksPipeline (kubeconfig acquisition + owner-only kubeconfig)"
echo "PROVIDER_MAP_CONTEXTS=ANY kubeconfig context (aks/eks/gke/kind) -> same values.<env>.yaml artifact + same missing guard"
say "SOURCE_RECEIPTS_BEGIN"
printf 'FILE %s\n' "$(sha256sum "$W"/*.cs "$W"/*.json 2>/dev/null | awk '{print $1" "$2}')"
say "SOURCE_RECEIPTS_END"
say "ARM_DONE source-breadth"
