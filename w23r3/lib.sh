#!/usr/bin/env bash
# Inert lab helpers for the cell-w23 round-3 arms (synthetic canaries only; no real secrets, no external
# services, no destructive host action). Source from a workflow step; CANARY_* env vars come from the job.
set -u

write_apphost() { # $1 project dir, $2 Aspire.Hosting.* version, $3 Aspire.Hosting.Kubernetes version
  local dir="$1" ver="$2" kver="$3"
  mkdir -p "$dir"
  case "$ver" in
    13.*)
      sed -e "s/@VER@/${ver}/g" -e "s/@KVER@/${kver}/g" w23r3/apphost-sdk.csproj.template > "$dir/apphost.csproj"
      ;;
    *)
      sed -e "s/@VER@/${ver}/g" -e "s/@KVER@/${kver}/g" w23r3/apphost.csproj.template > "$dir/apphost.csproj"
      ;;
  esac
  cp w23r3/Program.cs "$dir/Program.cs"
}

run_product() { # $1 project dir, $2 output dir ("" = product default), $3 operation, $4 step ("" = aggregate),
               # $5 dbpassword, $6 jwt signing key, $7 api key. Caller sets K8S_ENV/K8S_NAMESPACE/K8S_RELEASE.
  local dir="$1" out="$2" op="$3" step="${4:-}" d="$5" j="$6" a="$7"
  local args=(--operation "$op")
  if [ -n "$step" ]; then args+=(--step "$step"); fi
  if [ -n "$out" ]; then args+=(--output-path "$out"); fi
  args+=(--yes)
  ( cd "$dir" && env Parameters__dbpassword="$d" Parameters__jwtsigningkey="$j" Parameters__apikey="$a" \
      dotnet exec bin/Debug/net10.0/apphost.dll "${args[@]}" )
}

build_images() {
  docker build -q -t w23r3/api:1 -f w23r3/api.Dockerfile w23r3 >/dev/null 2>&1
  echo "DOCKER_BUILD_API_EXIT=$?"
  docker build -q -t w23r3/evil:1 -f w23r3/evil.Dockerfile w23r3 >/dev/null 2>&1
  echo "DOCKER_BUILD_EVIL_EXIT=$?"
}

kind_up_multi() { # $1 cluster name, $2 worker count (default 2) -> 1 control plane + N workers
  local name="$1" workers="${2:-2}" i cfg="$CELL/kind-$1.yaml"
  {
    echo "kind: Cluster"
    echo "apiVersion: kind.x-k8s.io/v1alpha4"
    echo "nodes:"
    echo "  - role: control-plane"
    for ((i = 0; i < workers; i++)); do echo "  - role: worker"; done
  } > "$cfg"
  kind create cluster --name "$name" --config "$cfg" --wait 300s > "$CELL/kind-create-$name.log" 2>&1
  echo "KIND_CREATE_EXIT=$?"
  tail -3 "$CELL/kind-create-$name.log"
  for img in w23r3/api:1 w23r3/evil:1 postgres:17-alpine nginx:1.27-alpine; do
    kind load docker-image "$img" --name "$name" > "$CELL/kind-load.log" 2>&1
    echo "KIND_LOAD_EXIT[$(echo "$img" | tr -c 'a-zA-Z0-9._/-' '_')]=$?"
  done
  kubectl config use-context "kind-$name" >/dev/null 2>&1
  echo "NODE_COUNT=$(kubectl get nodes --no-headers 2>/dev/null | wc -l)"
  kubectl get nodes -o wide 2>&1 | head -5
}

node_ip() { kubectl get nodes -o jsonpath='{.items[0].status.addresses[?(@.type=="InternalIP")].address}'; }

expose_svc_ns() { # $1 namespace, $2 target port -> echoes "<svc> <nodeport>" on the last line
  local ns="$1" port="$2" svc np
  svc="$(kubectl -n "$ns" get svc -o jsonpath='{range .items[*]}{.metadata.name} {.spec.ports[0].port}{"\n"}{end}' \
    | awk -v p="$port" '$2==p{print $1; exit}')"
  if [ -z "$svc" ]; then echo "SVC_NOT_FOUND_FOR_PORT=$port NS=$ns"; return 1; fi
  kubectl -n "$ns" patch svc "$svc" -p '{"spec":{"type":"NodePort"}}' >/dev/null 2>&1
  echo "PATCH_NODEPORT_EXIT=$?"
  np="$(kubectl -n "$ns" get svc "$svc" -o jsonpath='{.spec.ports[0].nodePort}')"
  echo "$svc $np"
}

add_ctx_alias() { # $1 alias context name, $2 kind cluster name
  kubectl config set-context "$1" --cluster="kind-$2" --user="kind-$2" >/dev/null 2>&1
  echo "ADD_CTX_ALIAS[$1]=$?"
}

second_uid_setup() { # shared CI group + second local uid (the "other principal")
  sudo groupadd w23ci >/dev/null 2>&1 || true
  sudo useradd -m -s /bin/bash w23sec >/dev/null 2>&1 || true
  sudo usermod -aG w23ci w23sec >/dev/null 2>&1 || true
  id w23sec
}

forge_token() { # $1 signing key, $2 role, $3 tenant -> prints JWT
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

now_ms() { date +%s%3N; }

http_code() { # $1 url, extra curl args -> prints http code
  local url="$1"; shift
  curl -s -o /dev/null -w '%{http_code}' --max-time 15 "$@" "$url" 2>/dev/null
}

say() { printf '%s\n' "$*"; }
