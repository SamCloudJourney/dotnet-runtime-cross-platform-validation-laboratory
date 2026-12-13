#!/usr/bin/env bash
# Inert lab helpers for the cell-v23 arms (synthetic canaries only; no real secrets, no external services).
# Source from a workflow step; the CANARY_* env vars are supplied by the workflow / job env.
set -u

write_apphost() { # $1 project dir, $2 Aspire.Hosting.* version, $3 Aspire.Hosting.Kubernetes version
  local dir="$1" ver="$2" kver="$3"
  mkdir -p "$dir"
  case "$ver" in
    13.*)
      sed -e "s/@VER@/${ver}/g" -e "s/@KVER@/${kver}/g" v23r3/apphost-sdk.csproj.template > "$dir/apphost.csproj"
      ;;
    *)
      sed -e "s/@VER@/${ver}/g" -e "s/@KVER@/${kver}/g" v23r3/apphost.csproj.template > "$dir/apphost.csproj"
      ;;
  esac
  cp v23r3/Program.cs "$dir/Program.cs"
}

run_product() { # $1 project dir, $2 output dir ("" = product default), $3 operation, $4 step ("" = aggregate),
               # $5 dbpassword, $6 jwt signing key, $7 api key
  local dir="$1" out="$2" op="$3" step="${4:-}" d="$5" j="$6" a="$7"
  local args=(--operation "$op")
  if [ -n "$step" ]; then args+=(--step "$step"); fi
  if [ -n "$out" ]; then args+=(--output-path "$out"); fi
  args+=(--yes)
  ( cd "$dir" && env Parameters__dbpassword="$d" Parameters__jwtsigningkey="$j" Parameters__apikey="$a" \
      dotnet exec bin/Debug/net10.0/apphost.dll "${args[@]}" )
}

build_images() {
  docker build -q -t v23r3/api:1 -f v23r3/api.Dockerfile v23r3 >/dev/null 2>&1
  echo "DOCKER_BUILD_API_EXIT=$?"
  docker build -q -t v23r3/evil:1 -f v23r3/evil.Dockerfile v23r3 >/dev/null 2>&1
  echo "DOCKER_BUILD_EVIL_EXIT=$?"
}

kind_up_multi() { # $1 cluster name; multi-node managed-cluster shape (1 control plane + 2 workers)
  local name="$1"
  cat > "$CELL/kind-$name.yaml" <<'KINDCFG'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes:
  - role: control-plane
  - role: worker
  - role: worker
KINDCFG
  kind create cluster --name "$name" --config "$CELL/kind-$name.yaml" --wait 300s > "$CELL/kind-create.log" 2>&1
  echo "KIND_CREATE_EXIT=$?"
  tail -4 "$CELL/kind-create.log"
  kubectl get nodes -o wide | head -5
  kind load docker-image v23r3/api:1 --name "$name" > "$CELL/kind-load-api.log" 2>&1
  echo "KIND_LOAD_API_EXIT=$?"
  kind load docker-image v23r3/evil:1 --name "$name" > "$CELL/kind-load-evil.log" 2>&1
  echo "KIND_LOAD_EVIL_EXIT=$?"
  docker pull -q postgres:17-alpine >/dev/null 2>&1
  echo "DOCKER_PULL_POSTGRES_EXIT=$?"
  kind load docker-image postgres:17-alpine --name "$name" > "$CELL/kind-load-pg.log" 2>&1
  echo "KIND_LOAD_PG_EXIT=$?"
}

node_ip() {
  kubectl get nodes -o jsonpath='{.items[0].status.addresses[?(@.type=="InternalIP")].address}'
}

expose_service() { # $1 target port; prints "svc nodeport" on the last line
  local port="$1" svc np
  svc="$(kubectl get svc -o jsonpath='{range .items[*]}{.metadata.name} {.spec.ports[0].port}{"\n"}{end}' \
    | awk -v p="$port" '$2==p{print $1; exit}')"
  if [ -z "$svc" ]; then echo "SVC_NOT_FOUND_FOR_PORT=$port"; return 1; fi
  kubectl patch svc "$svc" -p '{"spec":{"type":"NodePort"}}' >/dev/null 2>&1
  echo "PATCH_NODEPORT_EXIT=$?"
  np="$(kubectl get svc "$svc" -o jsonpath='{.spec.ports[0].nodePort}')"
  echo "$svc $np"
}

second_uid_setup() { # $1 username
  sudo useradd -m -s /bin/bash "$1" >/dev/null 2>&1 || true
  id "$1"
}

forge_token() { # $1 signing key, $2 role, $3 tenant
  JWT_KEY="$1" JWT_ROLE="${2:-admin}" JWT_TENANT="${3:-}" python3 - <<'PY'
import base64, hashlib, hmac, json, os, time
key = os.environ["JWT_KEY"].encode()
def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=")
head = b64(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
claims = {"sub": "leak-holder", "role": os.environ.get("JWT_ROLE", "admin"),
          "iat": int(time.time()), "exp": int(time.time()) + 3600}
tenant = os.environ.get("JWT_TENANT", "")
if tenant:
    claims["tenant"] = tenant
payload = b64(json.dumps(claims, separators=(",", ":")).encode())
sig = b64(hmac.new(key, head + b"." + payload, hashlib.sha256).digest())
print((head + b"." + payload + b"." + sig).decode())
PY
}

attacker_receipts() { # $1 values file, $2 api host, $3 api port, $4 db host, $5 db port, $6 attacker script
  echo "=== ATTACKER ARM (second local uid; no cluster credentials; only the leaked values file) ==="
  sudo -u w23sec bash "$6" "$1" "$2" "$3" "$4" "$5"
  echo "=== END ATTACKER ARM ==="
}
