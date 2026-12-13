#!/usr/bin/env bash
# CELL-W16 round-3 escalation arms: production-shape chain (edge CDN cache -> origin cache
# tier -> load-balancer tier -> 3-replica cluster -> representative services), header-variant
# / repair-variant matrix, browser fleet (3 engines), longest downstream replay chain,
# rolling-update durability, anti-forensics and scale arithmetic. Inert/loopback only.
#
# Usage: arms-r3.sh <probe-root> <app-dll> <label>
#
# Topology (all loopback, inert):
#   application replicas (stock MVC app "Contoso Portal", shared state dir = the app's data layer)
#     5311 REPLICA=app-1 TRUST=loopback   documented trusted-proxy config
#     5314 REPLICA=app-2 TRUST=loopback
#     5315 REPLICA=app-3 TRUST=loopback
#     5312 TRUST=untrusted                negative control (loopback not a known proxy)
#     5313 FIX=naive                      obvious public-guidance-shaped consumer fix
#     5316 FIX=strong                     browser-normalising consumer fix (repair hypothesis)
#     5320 TRUST=none                     raw header echo (proxy pass-through proof)
#     5330 SERVICE=api                    separate service process (API-key auth)
#   representative downstream services (separate PIDs, inert stand-ins; canary artifacts)
#     5401 CI service -> 5402 registry -> 5403 deployer (executes the artifact payload)
#   stock nginx tiers (installed on the runner)
#     8080 stock edge (plain) -> LB      8081 managed-prefix edge (negative)
#     8082 edge cache -> 8086 origin cache -> 5380 LB -> replicas (cross-user carrier)
#     5380 load-balancer tier (round-robin upstream)
#     8083 untrusted -> 5312             8084 naive-fix -> 5313
#     8094 strong-fix -> 5316            8085 echo -> 5320
#     8443 TLS + HTTP/2 edge -> LB       (new transport arm)
#     8088 -> 8089 managed-inner chain   8091 -> 8090 -> echo (multi-hop pass-through proof)
#   inert attacker-selected origin stand-in 5399 (records every request/body with timestamps)
set -uo pipefail

ROOT="$1"
APP="$2"
LABEL="$3"

export DOTNET_CLI_TELEMETRY_OPTOUT=1
export DOTNET_NOLOGO=1
export R3_ROOT="$ROOT"
export STATE_DIR="${ROOT}/state"

API="http://127.0.0.1:5311"
API_SERVICE="http://127.0.0.1:5330"
ATTACKER="http://127.0.0.1:5399"
LB="http://127.0.0.1:5380"
EDGE="http://127.0.0.1:8080"
EDGE_CACHE="http://127.0.0.1:8082"
ORIGIN_CACHE="http://127.0.0.1:8086"
HOSTILE='//127.0.0.1:5399'
H2="https://127.0.0.1:8443"

mkdir -p "${ROOT}/cache" "${ROOT}/client_body" "${ROOT}/proxy_temp" "${ROOT}/fastcgi_temp" \
  "${ROOT}/uwsgi_temp" "${ROOT}/scgi_temp" "${STATE_DIR}" "${ROOT}/registry/blobs" \
  "${ROOT}/deploy/work" "${ROOT}/deploy/canary"
rm -rf "${STATE_DIR:?}"/* "${ROOT}/cache"/* "${ROOT}/attacker.log" "${ROOT}/nginx-access.log" \
  "${ROOT}/nginx-stock-combined.log" "${ROOT}/registry"/* "${ROOT}/deploy"/* "${ROOT}/victim-profile" \
  "${ROOT}"/*.log.json "${ROOT}"/*-journal.log

PIDS=""

track() { PIDS="${PIDS} $1"; }

gen_tls() {
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 \
    -keyout "${ROOT}/tls.key" -out "${ROOT}/tls.crt" \
    -subj "/CN=127.0.0.1" -addext "subjectAltName=IP:127.0.0.1" >/dev/null 2>&1
  echo "TLS_GENERATED=$( [ -f "${ROOT}/tls.crt" ] && echo yes || echo no )"
}

gen_nginx_conf() {
  local app_servers="$1"
  python3 - "${ROOT}" "${ROOT}/nginx.conf.template" "${ROOT}/nginx.conf" "${app_servers}" <<'PYGEN'
import sys
root, tpl, out, servers = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
text = open(tpl).read()
text = text.replace("@@ROOT@@", root)
text = text.replace("@@APP_SERVERS@@", servers)
text = text.replace("@@ORIGIN_UPSTREAM@@", "http://127.0.0.1:8086")
text = text.replace("@@TLS_CERT@@", root + "/tls.crt")
text = text.replace("@@TLS_KEY@@", root + "/tls.key")
open(out, "w").write(text)
PYGEN
}

APP_SERVERS_DEFAULT="        server 127.0.0.1:5311;
        server 127.0.0.1:5314;
        server 127.0.0.1:5315;"

start_app() {
  local port="$1" replica="$2" trust="$3" fix="$4" extra="$5" log="$6"
  env PORT="$port" REPLICA="$replica" TRUST="$trust" FIX="$fix" STATE_DIR="$STATE_DIR" \
    $extra dotnet "$APP" > "${ROOT}/${log}" 2>&1 &
  local pid=$!
  track "${pid}"
  eval "APP_PID_${port}=${pid}"
}

wait_health_any() {
  local url="$1" n="${2:-120}"
  for _ in $(seq 1 "${n}"); do
    code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 1 "${url}/health" 2>/dev/null || true)
    [ "${code}" = "200" ] && return 0
    sleep 1
  done
  return 1
}

NGINX_RUNNING=0
cleanup() {
  for pid in ${PIDS}; do kill "${pid}" 2>/dev/null || true; done
  if [ "${NGINX_RUNNING}" = "1" ]; then
    nginx -s stop -c "${ROOT}/nginx.conf" -p "${ROOT}/" 2>/dev/null || true
  fi
  sleep 1
  wait 2>/dev/null
  true
}
trap cleanup EXIT

echo "ARM_LABEL=${LABEL}"
echo "ARM_ROOT=${ROOT}"
echo "ARM_APP=${APP}"

echo
echo "===== TOOLCHAIN ====="
dotnet --list-runtimes | grep -E 'Microsoft.AspNetCore.App|Microsoft.NETCore.App' || true
(nginx -v || true) 2>&1 | head -1
(python3 -c "import selenium; print('selenium=' + selenium.__version__)" 2>&1 | head -1) || true
(python3 -c "import playwright; print('playwright=present')" 2>&1 | head -1) || true
uname -a
head -2 /etc/os-release 2>/dev/null || true
nproc 2>/dev/null || true

echo
echo "===== START: 3 app replicas, controls, services (sequential for shared data-protection keys) ====="
start_app 5311 app-1 loopback "" "" app-1.log
wait_health_any "http://127.0.0.1:5311" 120 || { echo "ARM_ABORT=app-1"; tail -30 "${ROOT}/app-1.log"; exit 1; }
start_app 5314 app-2 loopback "" "" app-2.log
wait_health_any "http://127.0.0.1:5314" 120 || { echo "ARM_ABORT=app-2"; tail -30 "${ROOT}/app-2.log"; exit 1; }
start_app 5315 app-3 loopback "" "" app-3.log
wait_health_any "http://127.0.0.1:5315" 120 || { echo "ARM_ABORT=app-3"; tail -30 "${ROOT}/app-3.log"; exit 1; }
start_app 5312 untrusted untrusted "" "" app-untrusted.log
start_app 5313 fix-naive loopback "naive" "" app-naive.log
start_app 5316 fix-strong loopback "strong" "" app-strong.log
start_app 5320 echo none "" "" app-echo.log
start_app 5330 api-service none "" "SERVICE=api" app-service.log
python3 "${ROOT}/attacker_origin_r3.py" 5399 > "${ROOT}/attacker.log" 2>&1 &
track $!
python3 "${ROOT}/ci_chain.py" ci 5401 > "${ROOT}/ci.log" 2>&1 &
track $!
python3 "${ROOT}/ci_chain.py" registry 5402 > "${ROOT}/registry.log" 2>&1 &
track $!
python3 "${ROOT}/ci_chain.py" deployer 5403 > "${ROOT}/deployer.log" 2>&1 &
track $!

gen_tls
gen_nginx_conf "${APP_SERVERS_DEFAULT}"
nginx -t -c "${ROOT}/nginx.conf" -p "${ROOT}/" 2>&1 | tail -3
nginx -c "${ROOT}/nginx.conf" -p "${ROOT}/"
NGINX_RUNNING=1

ready=0
for _ in $(seq 1 120); do
  ok=1
  for url in "${API}/health" "http://127.0.0.1:5314/health" "http://127.0.0.1:5315/health" \
             "http://127.0.0.1:5312/health" "http://127.0.0.1:5313/health" "http://127.0.0.1:5316/health" \
             "http://127.0.0.1:5320/health" "${API_SERVICE}/health" "${ATTACKER}/health" \
             "${LB}/health" "${EDGE}/health" "${EDGE_CACHE}/health" "${ORIGIN_CACHE}/health" \
             "http://127.0.0.1:5401/health" "http://127.0.0.1:5402/health" "http://127.0.0.1:5403/health"; do
    code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 "${url}" || true)
    if [ "${code}" != "200" ]; then ok=0; echo "HEALTH_PENDING ${url} code=${code}"; break; fi
  done
  if [ "${ok}" = "1" ]; then ready=1; break; fi
  sleep 1
done
h2code=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 3 "${H2}/health" || true)
echo "HEALTH_READY=${ready} H2_HEALTH=${h2code}"
if [ "${ready}" != "1" ]; then
  echo "ARM_ABORT=health"
  for f in "${ROOT}"/app-*.log "${ROOT}"/attacker.log "${ROOT}"/ci.log "${ROOT}"/registry.log \
           "${ROOT}"/deployer.log "${ROOT}"/nginx-error.log; do
    echo "--- DIAG ${f}"; tail -20 "${f}" 2>/dev/null || true
  done
  exit 1
fi

echo
echo "===== RUNTIME IDS (one per replica; framework identity) ====="
for p in 5311 5314 5315; do
  echo "--- REPLICA_$p"
  curl -sS --max-time 5 "http://127.0.0.1:${p}/ids" | sed -e 's/\r$//'
done
echo "--- API_SERVICE_IDS"
curl -sS --max-time 5 "${API_SERVICE}/ids" | sed -e 's/\r$//' || true

echo
echo "===== NGINX CONFIG (stock tiers; -T dump, first 300 lines) ====="
nginx -T -c "${ROOT}/nginx.conf" -p "${ROOT}/" 2>/dev/null | sed -n '1,300p'

echo
echo "===== PHASE: TRANSACTIONAL READBACKS (variants / consumers / h2) ====="
python3 "${ROOT}/r3_chain.py" variants | sed -e 's/\r$//'

echo
echo "===== PHASE: REAL-BROWSER VARIANT ARMS (stock app, naive fix, strong fix, h2) ====="
python3 "${ROOT}/r3_chain.py" variants_browser | sed -e 's/\r$//'

echo
echo "===== PHASE: CONTROLS (benign / one-factor / untrusted / managed / LB / JSON) ====="
python3 "${ROOT}/r3_chain.py" controls | sed -e 's/\r$//'

echo
echo "===== CACHE RESET BEFORE THE CARRIER + FLEET PHASES ====="
nginx -s stop -c "${ROOT}/nginx.conf" -p "${ROOT}/" 2>/dev/null || true
NGINX_RUNNING=0
sleep 1
rm -rf "${ROOT}/cache"/*
nginx -c "${ROOT}/nginx.conf" -p "${ROOT}/"
NGINX_RUNNING=1
sleep 1

echo
echo "===== PHASE: SHARED-CACHE CARRIER (poison, two tiers, multi-key, anti-forensics) ====="
python3 "${ROOT}/r3_chain.py" carrier | sed -e 's/\r$//'

echo
echo "===== CACHE RESET BEFORE THE FLEET (cold carrier for the one-poison fleet receipt) ====="
nginx -s stop -c "${ROOT}/nginx.conf" -p "${ROOT}/" 2>/dev/null || true
NGINX_RUNNING=0
sleep 1
rm -rf "${ROOT}/cache"/*
nginx -c "${ROOT}/nginx.conf" -p "${ROOT}/"
NGINX_RUNNING=1
sleep 1
echo "FLEET_CACHE_RESET=yes"

echo
echo "===== PHASE: BROWSER FLEET (Chrome x4 + Firefox x2 + WebKit) / TAKEOVERS / API SERVICE ====="
python3 "${ROOT}/r3_chain.py" fleet | sed -e 's/\r$//'

echo
echo "===== PHASE: LONGEST DOWNSTREAM CHAIN (in-origin CI token -> CI -> registry -> deployer) ====="
python3 "${ROOT}/r3_chain.py" downstream | sed -e 's/\r$//'

echo
echo "===== ROLLING FIXED-BUILD UPDATE: replace each replica with the strong-fixed build ====="
for port in 5311 5314 5315; do
  eval "old_pid=\${APP_PID_${port}:-}"
  if [ -n "${old_pid}" ]; then kill "${old_pid}" 2>/dev/null || true; fi
  sleep 1
  case "${port}" in
    5311) replica="app-1" ;;
    5314) replica="app-2" ;;
    5315) replica="app-3" ;;
    *) replica="app-x" ;;
  esac
  start_app "${port}" "${replica}" loopback "strong" "" "app-${replica}-fixed.log"
  ok=0
  for _ in $(seq 1 90); do
    code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 1 "http://127.0.0.1:${port}/health" || true)
    [ "${code}" = "200" ] && { ok=1; break; }
    sleep 1
  done
  cache=$(curl -s -D - -o /dev/null --max-time 5 "${EDGE_CACHE}/" 2>/dev/null | grep -i '^X-Cache-Status:' | tr -d '\r')
  echo "ROLLING_UPDATE port=${port} replica=${replica} health=${ok} edge_status=${cache}"
done
sleep 1

echo
echo "===== PHASE: POST-RESTART / FIX-DEPLOY DURABILITY (cache residue + attacker state) ====="
python3 "${ROOT}/r3_chain.py" post_restart | sed -e 's/\r$//'

echo
echo "===== CACHE PURGE (stop nginx, wipe cache tier, fixed replicas behind it) ====="
nginx -s stop -c "${ROOT}/nginx.conf" -p "${ROOT}/" 2>/dev/null || true
NGINX_RUNNING=0
sleep 1
rm -rf "${ROOT}/cache"/*
nginx -c "${ROOT}/nginx.conf" -p "${ROOT}/"
NGINX_RUNNING=1
sleep 1
echo "CACHE_PURGED_AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)"

echo
echo "===== PHASE: POST-PURGE REPAIR + FLEET NEGATIVE + CREDENTIAL BOUNDARY ====="
python3 "${ROOT}/r3_chain.py" post_purge | sed -e 's/\r$//'

echo
echo "===== PHASE: SCALE / BLAST-RADIUS (measured constants + labelled arithmetic) ====="
python3 "${ROOT}/r3_chain.py" scale | sed -e 's/\r$//'

echo
echo "===== SERVER JOURNALS (app / second service / CI / registry / deployer) ====="
echo "--- APP_JOURNAL"
curl -sS --max-time 5 "${API}/api/journal" | tail -80 | sed -e 's/\r$//'
echo "--- API_SERVICE_JOURNAL"
curl -sS --max-time 5 "${API_SERVICE}/api/v1/journal" | tail -20 | sed -e 's/\r$//' || true
echo "--- CI_JOURNAL"
curl -sS --max-time 5 "http://127.0.0.1:5401/journal" | tail -40 | sed -e 's/\r$//'
echo "--- REGISTRY_JOURNAL"
curl -sS --max-time 5 "http://127.0.0.1:5402/journal" | tail -20 | sed -e 's/\r$//'
echo "--- DEPLOYER_JOURNAL"
curl -sS --max-time 5 "http://127.0.0.1:5403/journal" | tail -20 | sed -e 's/\r$//'
echo "--- DEPLOYER_CANARY"
curl -sS --max-time 5 "http://127.0.0.1:5403/canary" | sed -e 's/\r$//' || true

echo
echo "===== USER STORE / API KEY / TENANT READBACK ====="
echo "--- /api/users"
curl -sS --max-time 5 "${API}/api/users" | sed -e 's/\r$//'
echo "--- /api/keys"
curl -sS --max-time 5 "${API}/api/keys" | sed -e 's/\r$//'
echo "--- /api/state"
curl -sS --max-time 5 "${API}/api/state" | sed -e 's/\r$//'
echo "--- STATE DIRECTORY"
ls -l "${STATE_DIR}" 2>/dev/null | sed -e 's/\r$//' || true
ls -l "${STATE_DIR}/citokens" 2>/dev/null | head -10 | sed -e 's/\r$//' || true

echo
echo "===== ATTACKER-ORIGIN SUMMARY ====="
curl -sS --max-time 5 "${ATTACKER}/summary" | python3 -c '
import json,sys
s=json.load(sys.stdin)
print("ATTACKER_COUNTS=%s" % json.dumps(s.get("counts")))
print("ATTACKER_EXFILS=%d ATTACKER_LOGINS=%d" % (len(s.get("exfils") or []), len(s.get("logins") or [])))
print("ATTACKER_EXFIL_USERS=%s" % json.dumps([e.get("exfil_user") for e in (s.get("exfils") or [])]))
print("ATTACKER_LOGIN_USERS=%s" % json.dumps([e.get("username") for e in (s.get("logins") or [])]))
for e in (s.get("exfils") or []):
    p = e.get("payload") or {}
    print("EXFIL t=%s user=%s ua=%s jsCanary=%s apiKey=%s ciToken=%s adminTenant=%s script_src=%s" % (
        e.get("t_utc"), e.get("exfil_user"), e.get("exfil_ua_family"),
        p.get("jsCanary"), "yes" if p.get("apiKey") else "no", "yes" if p.get("ciToken") else "no",
        p.get("adminTenantCount"), p.get("attackerScriptSrc")))
' 2>/dev/null || true

echo
echo "===== HTTP/2 TRANSPORT RECEIPT (nginx $server_protocol for the TLS edge) ====="
echo "H2_REQUEST_COUNT=$(grep -c 'proto=HTTP/2' "${ROOT}/nginx-access.log" 2>/dev/null || true)"
grep 'proto=HTTP/2' "${ROOT}/nginx-access.log" 2>/dev/null | head -6 | sed -e 's/\r$//' || true

echo
echo "===== NGINX ACCESS LOG (custom: proto/cache/xfp/upstream/replica; tail) ====="
tail -200 "${ROOT}/nginx-access.log" 2>/dev/null | sed -e 's/\r$//' || true

echo
echo "===== NGINX STOCK 'combined' ACCESS LOG (anti-forensics: no header trace; tail) ====="
tail -80 "${ROOT}/nginx-stock-combined.log" 2>/dev/null | sed -e 's/\r$//' || true

echo
echo "===== APP SERVER JOURNAL / LOG LINES ====="
grep -h "SERVER_JOURNAL=" "${ROOT}"/app-*.log 2>/dev/null | tail -60 || true
grep -h "FIX_GUARD_REJECTED_PREFIX" "${ROOT}"/app-*.log 2>/dev/null | tail -30 || true

echo
echo "ARMS COMPLETE"
