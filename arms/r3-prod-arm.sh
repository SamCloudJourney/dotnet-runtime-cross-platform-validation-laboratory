#!/usr/bin/env bash
# CELL-W18 round-3 production-shape arms for the ETag header-parser quadratic (inert, synthetic values only).
#
# Topology (real components, nothing mocked):
#   hostile + tenant clients (host) -> real nginx 1.29 TLS/HTTP2 edge -> 2 real ASP.NET Core replicas (CPU quota)
#   -> real internal downstream service (separate container). All traffic is loopback/docker-network; every
#   header value is a synthetic in-memory string; no egress from the probe; no secrets/customer data.
#
# Modes: prod | ratelimit
# Usage: r3-prod-arm.sh <mode> <hdrfile>
#   env: R3_DOTNET   runtime used to run the client arms (11 preferred, keeps client overhead low)
#        R3_DLL      client probe assembly (net11 build)
#        OUT         evidence output directory
set -uo pipefail
MODE=${1:-prod}
HDR_IN=${2:-}
OUT=${OUT:-$PWD/out/r3}
DOTNET=${R3_DOTNET:-dotnet}
DLL=${R3_DLL:-}
[ -n "$DLL" ] || { echo "## R3_FATAL R3_DLL not set"; exit 2; }
[ -f "$HDR_IN" ] || { echo "## R3_FATAL header file missing: $HDR_IN"; exit 2; }
mkdir -p "$OUT/certs" "$OUT/nginx"
HDR="$OUT/ifmatch.txt"; cp "$HDR_IN" "$HDR"
ETAG_BYTES=$(($(wc -c < "$HDR") - 10))
IMAGE_AFF=${IMAGE_AFF:-r3app10:latest}
IMAGE_FIX=${IMAGE_FIX:-r3app11:latest}
NET=r3net
EDGE_PORT=18443
URL="https://127.0.0.1:$EDGE_PORT"
export V18_INSECURE_TLS=1
export DOTNET_CLI_TELEMETRY_OPTOUT=1

clean() {
  docker rm -f r3-down r3-a1 r3-a2 r3-edge >/dev/null 2>&1
  docker network rm "$NET" >/dev/null 2>&1
}
trap clean EXIT
clean

cpu_usage() { docker exec "$1" sh -c 'awk "/^usage_usec/{print \$2}" /sys/fs/cgroup/cpu.stat' 2>/dev/null; }
cpu_thr() { docker exec "$1" sh -c 'awk "/^nr_throttled/{print \$2}" /sys/fs/cgroup/cpu.stat' 2>/dev/null; }
cpu_thr_us() { docker exec "$1" sh -c 'awk "/^throttled_usec/{print \$2}" /sys/fs/cgroup/cpu.stat' 2>/dev/null; }
cpu_max() { docker exec "$1" sh -c 'cat /sys/fs/cgroup/cpu.max' 2>/dev/null; }
wait_http() { # port
  local p=$1
  for _ in $(seq 1 300); do curl -s -m 1 -o /dev/null "http://127.0.0.1:$p/health" && return 0; sleep 0.1; done
  return 1
}
wait_edge() {
  for _ in $(seq 1 400); do curl -sk -m 2 -o /dev/null "$URL/health" && return 0; sleep 0.1; done
  return 1
}
down_count() { curl -s -m 2 http://127.0.0.1:18080/stats 2>/dev/null | sed -n 's/^count=//p'; }
edge_log() { docker exec r3-edge sh -c 'cat /var/log/nginx/access.log 2>/dev/null'; }
edge_log_lines() { docker exec r3-edge sh -c 'wc -l < /var/log/nginx/access.log 2>/dev/null' | tr -d ' '; }
edge_reset_log() { docker exec r3-edge sh -c ': > /var/log/nginx/access.log 2>/dev/null' 2>/dev/null; }
edge_err_bytes() { docker exec r3-edge sh -c 'wc -c < /var/log/nginx/error.log 2>/dev/null' | tr -d ' '; }

gen_cert() {
  [ -s "$OUT/certs/crt.pem" ] || openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "$OUT/certs/key.pem" -out "$OUT/certs/crt.pem" -days 2 -subj "/CN=r3-lab.local" >/dev/null 2>&1
}
gen_nginx_conf() { # variant: prod | ratelimit | default
  local variant=$1 lr_block="" lr_zone="" fmt="" bufs=""
  if [ "$variant" = "ratelimit" ]; then
    lr_block='      limit_req zone=perip burst=12 nodelay;
      limit_req_status 429;'
    lr_zone="  limit_req_zone \$binary_remote_addr zone=perip:10m rate=6r/s;"
    fmt="  log_format r3fmt '\$status \$upstream_response_time \$request_time \$request_method \$uri \$limit_req_status';"
  else
    fmt="  log_format r3fmt '\$status \$upstream_response_time \$request_time \$request_method \$uri';"
  fi
  # An edge that admits the stock-Kestrel-legal 32 KB header class needs raised nginx buffers (documented knobs;
  # many API gateways/proxies ship larger values). The "default" variant measures stock nginx buffers instead.
  if [ "$variant" != "default" ]; then
    bufs='  client_header_buffer_size 16k;
  large_client_header_buffers 4 32k;'
  fi
  cat > "$OUT/nginx/nginx.conf" <<'NGXEOF'
worker_processes auto;
pid /run/nginx.pid;
error_log /var/log/nginx/error.log warn;
events { worker_connections 8192; }
http {
@FMT@
  access_log /var/log/nginx/access.log r3fmt;
  server_tokens off;
@BUFS@
@LRZONE@
  upstream r3up {
    server r3-a1:8080;
    server r3-a2:8080;
    keepalive 32;
  }
  server {
    listen 8443 ssl;
    http2 on;
    server_name _;
    ssl_certificate /certs/crt.pem;
    ssl_certificate_key /certs/key.pem;
    location /tenant-b/ {
      rewrite ^/tenant-b/(.*)$ /$1 break;
@LRBLOCK@
      proxy_http_version 1.1;
      proxy_set_header Connection "";
      proxy_pass http://r3up;
      proxy_connect_timeout 2s;
      proxy_read_timeout 5s;
    }
    location / {
@LRBLOCK@
      proxy_http_version 1.1;
      proxy_set_header Connection "";
      proxy_pass http://r3up;
      proxy_connect_timeout 2s;
      proxy_read_timeout 5s;
    }
  }
}
NGXEOF
  python3 - "$OUT/nginx/nginx.conf" "$fmt" "$bufs" "$lr_zone" "$lr_block" <<'TPL'
import sys
path, fmt, bufs, lr_zone, lr_block = sys.argv[1:6]
t = open(path).read()
t = t.replace('@FMT@', fmt).replace('@BUFS@', bufs).replace('@LRZONE@', lr_zone).replace('@LRBLOCK@', lr_block)
open(path, 'w').write(t)
TPL
}
reload_nginx() { # variant
  gen_nginx_conf "$1"
  if docker exec r3-edge nginx -t >/dev/null 2>&1; then docker exec r3-edge nginx -s reload >/dev/null 2>&1; sleep 0.6; echo "## R3_NGINX_RELOAD variant=$1 ok"; else echo "## R3_NGINX_RELOAD variant=$1 CONFIG_TEST_FAILED"; docker exec r3-edge nginx -t 2>&1 | tail -3; fi
}

topo_up() { # variant
  local variant=$1 ok=1
  gen_cert
  gen_nginx_conf "$variant"
  docker network create "$NET" >/dev/null 2>&1
  docker run -d --name r3-down --network "$NET" --cpus=1 -p 127.0.0.1:18080:8080 \
      --entrypoint dotnet "$IMAGE_AFF" Ultra10.dll downstream 8080 >/dev/null 2>&1
  for i in 1 2; do
    docker run -d --name "r3-a$i" --network "$NET" --cpus=0.5 \
        -e DOWNSTREAM_URL=http://r3-down:8080/record -e V18_QUIETLOG=0 \
        -p 127.0.0.1:$((18080 + i)):8080 "$IMAGE_AFF" >/dev/null 2>&1
  done
  docker run -d --name r3-edge --network "$NET" -p "$EDGE_PORT":8443 \
      -v "$OUT/nginx/nginx.conf":/etc/nginx/nginx.conf:ro \
      -v "$OUT/certs":/certs:ro nginx:1.29-alpine >/dev/null 2>&1
  wait_http 18081 && echo "## R3_READY replica=a1" || { echo "## R3_FAIL replica=a1 not ready"; ok=0; }
  wait_http 18082 && echo "## R3_READY replica=a2" || { echo "## R3_FAIL replica=a2 not ready"; ok=0; }
  wait_http 18080 && echo "## R3_READY downstream" || { echo "## R3_FAIL downstream not ready"; ok=0; }
  wait_edge && echo "## R3_READY edge variant=$variant" || { echo "## R3_FAIL edge not ready"; docker logs r3-edge 2>&1 | tail -5; ok=0; }
  [ "$ok" = 1 ] || return 1
  echo "## R3_IMAGES $(docker images --format '{{.Repository}}:{{.Tag}} {{.ID}}' | grep r3app | tr '\n' ' ')"
  echo "## R3_NGINX $(docker exec r3-edge nginx -v 2>&1) $(docker exec r3-edge nginx -V 2>&1 | tr ' ' '\n' | grep -c 'with-http_v2_module' | sed 's/^/http_v2_flags=/')"
  echo "## R3_CPUMAX a1=$(cpu_max r3-a1) a2=$(cpu_max r3-a2) down=$(cpu_max r3-down)"
}
topo_down() { clean; }

snapshot() { # tag
  local tag=$1
  echo "## R3_SNAP tag=$tag a1_usage_usec=$(cpu_usage r3-a1) a1_nr_throttled=$(cpu_thr r3-a1) a1_throttled_usec=$(cpu_thr_us r3-a1) a2_usage_usec=$(cpu_usage r3-a2) a2_nr_throttled=$(cpu_thr r3-a2) edge_usage_usec=$(cpu_usage r3-edge) downstream_count=$(down_count)"
}
edge_summary() { # tag
  local tag=$1
  local lines; lines=$(edge_log_lines)
  local hist; hist=$(edge_log 2>/dev/null | awk '{c[$1]++} END {for (k in c) printf "%s:%d ", k, c[k]}')
  local ut; ut=$(edge_log 2>/dev/null | awk '{s+=$2; n++} END {if(n>0) printf "%.2f", s/n; else printf "0"}')
  local lr; lr=$(edge_log 2>/dev/null | awk 'NF>=6 {c[$6]++} END {for (k in c) printf "%s:%d ", (k==""?"-":k), c[k]}')
  echo "## R3_EDGE tag=$tag requests=$lines status_hist=[$hist] avg_upstream_s=$ut limit_status=[$lr] error_log_bytes=$(edge_err_bytes)"
}
edge_probe_bg() { # n intervalMs timeoutMs tag
  local n=$1 iv=$2 to=$3 tag=$4
  : > "$OUT/probe-$tag.txt"
  for _ in $(seq 1 "$n"); do
    curl -sk -m "$to" -o /dev/null -w '%{http_code} %{time_total}\n' "$URL/health" 2>/dev/null >> "$OUT/probe-$tag.txt"
    sleep "$(awk -v ms="$iv" 'BEGIN{printf "%.3f", ms/1000}')"
  done &
}
probe_summary() { # tag
  local tag=$1 f="$OUT/probe-$tag.txt"
  [ -s "$f" ] || { echo "## R3_PROBE tag=$tag no-samples"; return; }
  sleep 0.2
  local ok n p50 p95 mx
  ok=$(awk '$1==200 {c++} END {print c+0}' "$f")
  n=$(wc -l < "$f" | tr -d ' ')
  p50=$(awk '{print $2}' "$f" | sort -n | awk '{a[NR]=$1} END {if(NR>0) printf "%.3f", a[int((NR+1)/2)]}')
  p95=$(awk '{print $2}' "$f" | sort -n | awk '{a[NR]=$1} END {if(NR>0) printf "%.3f", a[int(NR*0.95)]}')
  mx=$(awk '{print $2}' "$f" | sort -n | tail -1)
  echo "## R3_PROBE tag=$tag samples=$n ok=$ok health_pct=$(awk -v o="$ok" -v n="$n" 'BEGIN{printf "%.1f", 100.0*o/n}') p50_s=$p50 p95_s=$p95 max_s=$mx"
}
tenant_run() { # secs path intervalMs tag
  "$DOTNET" "$DLL" tenant "$URL" "$1" "$2" "$3" - 2>&1 | grep '## TENANT' | sed "s/^/## R3_TENANT tag=$4 /" | tee "$OUT/tenant-$4.txt"
}
tenant_run_bg() { # secs path intervalMs tag
  "$DOTNET" "$DLL" tenant "$URL" "$1" "$2" "$3" - 2>&1 | grep '## TENANT' | sed "s/^/## R3_TENANT tag=$4 /" > "$OUT/tenant-$4.txt" 2>&1 &
  echo $!
}
show_tenant() { # tag
  local tag=$1 f="$OUT/tenant-$tag.txt"
  if [ -s "$f" ]; then cat "$f"; else echo "## R3_TENANT tag=$tag no-result"; fi
}

# ======================================================================================
echo "## R3_MODE mode=$MODE start=$(date -u +%FT%TZ) host_cpus=$(nproc) docker=$(docker version --format '{{.Server.Version}}' 2>/dev/null)"
echo "## R3_HDR bytes=$ETAG_BYTES sha256=$(shasum -a 256 "$HDR" | awk '{print $1}')"

if [ "$MODE" = "prod" ]; then
  topo_up prod || { echo "## R3_ABORT topology"; exit 3; }
  edge_reset_log
  echo "## R3_SECTION baseline"
  snapshot baseline
  edge_probe_bg 8 150 2000 base; sleep 1.5; probe_summary base
  tenant_run 8 /tenant-b/business 200 base
  down0=$(down_count)
  echo "## R3_DOWNSTREAM tag=baseline count=${down0:-0}"

  # ---- edge admission surface: stock nginx buffers vs raised buffers ----
  echo "## R3_SECTION edge_default_buffers_negative"
  edge_reset_log
  reload_nginx default
  u0a1=$(cpu_usage r3-a1); u0a2=$(cpu_usage r3-a2)
  t0=$(date +%s)
  "$DOTNET" "$DLL" attackka "$URL" 4 6 /index.html "$HDR" 2>&1 | grep '## ATTACKKA' | sed 's/^/## R3_ATTACK tag=edge_default_buffers /' | tee "$OUT/attack-edge-default.txt"
  t1=$(date +%s); win=$((t1 - t0)); [ "$win" -ge 1 ] || win=1
  u1a1=$(cpu_usage r3-a1); u1a2=$(cpu_usage r3-a2)
  edge_summary edge_default
  awk -v a0="$u0a1" -v a1="$u1a1" -v b0="$u0a2" -v b1="$u1a2" -v w="$win" \
      'BEGIN{printf "## R3_CPU tag=edge_default window_s=%d a1_cores=%.3f a2_cores=%.3f\n", w, (a1-a0)/1e6/w, (b1-b0)/1e6/w}'
  reload_nginx prod
  echo "## R3_EDGE_DEFAULT_NOTE stock_nginx_buffers=client_header_buffer_size_8k/large_client_header_buffers_4_8k raised=16k/4x32k"

  echo "## R3_SECTION attack_h1_through_edge"
  edge_reset_log
  tenant_run_bg 34 /tenant-b/business 200 during >/dev/null
  edge_probe_bg 16 1800 2500 during
  u0a1=$(cpu_usage r3-a1); u0a2=$(cpu_usage r3-a2); u0e=$(cpu_usage r3-edge); u0d=$(down_count)
  t0=$(date +%s)
  "$DOTNET" "$DLL" attackka "$URL" 8 30 /index.html "$HDR" 2>&1 | grep '## ATTACKKA' | sed 's/^/## R3_ATTACK tag=h1_edge /' | tee "$OUT/attack-h1.txt"
  t1=$(date +%s); win=$((t1 - t0)); [ "$win" -ge 1 ] || win=1
  u1a1=$(cpu_usage r3-a1); u1a2=$(cpu_usage r3-a2); u1e=$(cpu_usage r3-edge); u1d=$(down_count)
  wait
  edge_summary h1_edge
  probe_summary during
  show_tenant during
  awk -v a0="$u0a1" -v a1="$u1a1" -v b0="$u0a2" -v b1="$u1a2" -v e0="$u0e" -v e1="$u1e" -v w="$win" \
      'BEGIN{printf "## R3_CPU tag=h1_edge window_s=%d a1_cores=%.3f a2_cores=%.3f edge_cores=%.3f\n", w, (a1-a0)/1e6/w, (b1-b0)/1e6/w, (e1-e0)/1e6/w}'
  awk -v d0="${u0d:-0}" -v d1="${u1d:-0}" -v w="$win" 'BEGIN{printf "## R3_DOWNSTREAM tag=attack delta=%d rate_per_s=%.2f window_s=%d\n", d1-d0, (d1-d0)/w, w}'
  echo "## R3_APPTHROTTLE tag=h1_edge a1_nr_throttled=$(cpu_thr r3-a1) a2_nr_throttled=$(cpu_thr r3-a2) a1_throttled_ms=$(awk -v x="$(cpu_thr_us r3-a1)" 'BEGIN{printf "%.0f", x/1000}')"

  sleep 1
  echo "## R3_SECTION recovery"
  snapshot recovery
  edge_probe_bg 8 150 2000 recov; sleep 1.5; probe_summary recov
  tenant_run 8 /tenant-b/business 200 recov
  down_r=$(down_count); echo "## R3_DOWNSTREAM tag=recovery count=${down_r:-0}"

  echo "## R3_SECTION attack_h2_single_connection"
  edge_reset_log
  u0a1=$(cpu_usage r3-a1); u0a2=$(cpu_usage r3-a2); u0e=$(cpu_usage r3-edge)
  t0=$(date +%s)
  "$DOTNET" "$DLL" attackh2 "$URL" 64 20 /index.html "$HDR" 2>&1 | grep '## ATTACKH2' | sed 's/^/## R3_ATTACK tag=h2_single /' | tee "$OUT/attack-h2.txt"
  t1=$(date +%s); win=$((t1 - t0)); [ "$win" -ge 1 ] || win=1
  u1a1=$(cpu_usage r3-a1); u1a2=$(cpu_usage r3-a2); u1e=$(cpu_usage r3-edge)
  awk -v a0="$u0a1" -v a1="$u1a1" -v b0="$u0a2" -v b1="$u1a2" -v e0="$u0e" -v e1="$u1e" -v w="$win" \
      'BEGIN{printf "## R3_CPU tag=h2_single window_s=%d a1_cores=%.3f a2_cores=%.3f edge_cores=%.3f\n", w, (a1-a0)/1e6/w, (b1-b0)/1e6/w, (e1-e0)/1e6/w}'
  edge_summary h2_single
  curl -sk -m 3 -o /dev/null -w '## R3_H2_POST_HEALTH code=%{http_code} t=%{time_total}\n' "$URL/health" 2>/dev/null

  echo "## R3_SECTION durability_restart_mid_attack"
  edge_reset_log
  ( "$DOTNET" "$DLL" attackka "$URL" 8 40 /index.html "$HDR" 2>&1 | grep '## ATTACKKA' | sed 's/^/## R3_ATTACK tag=durability /' > "$OUT/attack-durability.txt" ) &
  ATKPID=$!
  sleep 8
  tu0=$(date +%s)
  u0a1=$(cpu_usage r3-a1); u0a2=$(cpu_usage r3-a2)
  down0=$(down_count)
  RNOTES=""
  for i in 1 2; do
    docker restart "r3-a$i" >/dev/null 2>&1
    for _ in $(seq 1 300); do curl -s -m 1 -o /dev/null "http://127.0.0.1:$((18080 + i))/health" && break; sleep 0.1; done
    RNOTES="$RNOTES a$i_up=$(date -u +%H:%M:%S)"
  done
  sleep 10
  tu1=$(date +%s); wr=$((tu1 - tu0)); [ "$wr" -ge 1 ] || wr=1
  u1a1=$(cpu_usage r3-a1); u1a2=$(cpu_usage r3-a2); down1=$(down_count)
  edge_probe_bg 6 300 2500 dur; sleep 2.5; probe_summary dur
  wait $ATKPID 2>/dev/null
  cat "$OUT/attack-durability.txt" 2>/dev/null
  echo "## R3_RESTART replicas_restarted=2${RNOTES} window_s=$wr post_restart_a1_cores=$(awk -v a0="$u0a1" -v a1="$u1a1" -v w="$wr" 'BEGIN{printf "%.3f", (a1-a0)/1e6/w}') post_restart_a2_cores=$(awk -v b0="$u0a2" -v b1="$u1a2" -v w="$wr" 'BEGIN{printf "%.3f", (b1-b0)/1e6/w}')"
  echo "## R3_RESTART_DOWNSTREAM delta=$(( ${down1:-0} - ${down0:-0} ))"
  edge_summary durability

  echo "## R3_SECTION replay_from_other_source"
  docker restart r3-a1 r3-a2 >/dev/null 2>&1
  wait_http 18081; wait_http 18082; wait_edge
  snapshot replay_baseline
  u0a1=$(cpu_usage r3-a1); u0a2=$(cpu_usage r3-a2)
  t0=$(date +%s)
  "$DOTNET" "$DLL" atk-src "$URL" 1 6 15 /index.html "$HDR" 127.0.0.9 2>&1 | grep '## ATKSRC' | sed 's/^/## R3_REPLAY /' | tee "$OUT/replay.txt"
  t1=$(date +%s); win=$((t1 - t0)); [ "$win" -ge 1 ] || win=1
  u1a1=$(cpu_usage r3-a1); u1a2=$(cpu_usage r3-a2)
  awk -v a0="$u0a1" -v a1="$u1a1" -v b0="$u0a2" -v b1="$u1a2" -v w="$win" \
      'BEGIN{printf "## R3_CPU tag=replay window_s=%d a1_cores=%.3f a2_cores=%.3f\n", w, (a1-a0)/1e6/w, (b1-b0)/1e6/w}'
  snapshot replay_after
  curl -sk -m 3 -o /dev/null -w '## R3_REPLAY_HEALTH code=%{http_code} t=%{time_total}\n' "$URL/health" 2>/dev/null

  echo "## R3_SECTION forensics"
  A1LOG="$OUT/apps-a1.log"; A2LOG="$OUT/apps-a2.log"
  docker logs r3-a1 > "$A1LOG" 2>&1; docker logs r3-a2 > "$A2LOG" 2>&1
  for f in "$A1LOG" "$A2LOG"; do
    b=$(wc -c < "$f" | tr -d ' '); l=$(wc -l < "$f" | tr -d ' ')
    hdr_hits=$(grep -c 'If-Match' "$f" 2>/dev/null); exc=$(grep -cE 'Exception|fail:|Error' "$f" 2>/dev/null)
    ten_hits=$(grep -c 'tenant-b' "$f" 2>/dev/null)
    echo "## R3_FORENSICS file=$(basename "$f") bytes=$b lines=$l header_value_logged=${hdr_hits:-0} exception_or_error_lines=${exc:-0} tenant_path_lines=${ten_hits:-0}"
  done
  echo "## R3_FORENSICS edge_access_format='status upstream_time request_time method uri' header_values_logged=0"

  echo "## R3_SECTION repair_fixed_runtime"
  docker rm -f r3-a1 r3-a2 >/dev/null 2>&1
  for i in 1 2; do
    docker run -d --name "r3-a$i" --network "$NET" --cpus=0.5 \
        -e DOWNSTREAM_URL=http://r3-down:8080/record -e V18_QUIETLOG=0 \
        -p 127.0.0.1:$((18080 + i)):8080 "$IMAGE_FIX" >/dev/null 2>&1
  done
  wait_http 18081; wait_http 18082; wait_edge
  edge_reset_log
  snapshot fixed_baseline
  u0a1=$(cpu_usage r3-a1); u0a2=$(cpu_usage r3-a2); u0e=$(cpu_usage r3-edge)
  t0=$(date +%s)
  "$DOTNET" "$DLL" attackka "$URL" 8 10 /index.html "$HDR" 2>&1 | grep '## ATTACKKA' | sed 's/^/## R3_REPAIR_ATTACK tag=fixed /' | tee "$OUT/repair.txt"
  t1=$(date +%s); win=$((t1 - t0)); [ "$win" -ge 1 ] || win=1
  u1a1=$(cpu_usage r3-a1); u1a2=$(cpu_usage r3-a2); u1e=$(cpu_usage r3-edge)
  awk -v a0="$u0a1" -v a1="$u1a1" -v b0="$u0a2" -v b1="$u1a2" -v e0="$u0e" -v e1="$u1e" -v w="$win" \
      'BEGIN{printf "## R3_CPU tag=fixed_runtime window_s=%d a1_cores=%.3f a2_cores=%.3f edge_cores=%.3f\n", w, (a1-a0)/1e6/w, (b1-b0)/1e6/w, (e1-e0)/1e6/w}'
  edge_summary fixed_runtime
  edge_probe_bg 6 150 2000 fixedhealth; sleep 1; probe_summary fixedhealth
  tenant_run 6 /tenant-b/business 150 fixedtenant
  topo_down

elif [ "$MODE" = "ratelimit" ]; then
  topo_up ratelimit || { echo "## R3_ABORT topology"; exit 3; }
  edge_reset_log
  echo "## R3_SECTION ratelimit_single_source"
  snapshot rl_base
  tenant_run_bg 34 /tenant-b/business 200 rl_single >/dev/null
  edge_probe_bg 12 1500 2500 rl_single
  u0a1=$(cpu_usage r3-a1); u0a2=$(cpu_usage r3-a2)
  t0=$(date +%s)
  "$DOTNET" "$DLL" atk-src "$URL" 1 8 20 /index.html "$HDR" 127.0.0.2 2>&1 | grep '## ATKSRC' | sed 's/^/## R3_RL_ATTACK tag=single /' | tee "$OUT/rl-single.txt"
  t1=$(date +%s); win=$((t1 - t0)); [ "$win" -ge 1 ] || win=1
  u1a1=$(cpu_usage r3-a1); u1a2=$(cpu_usage r3-a2)
  wait
  awk -v a0="$u0a1" -v a1="$u1a1" -v b0="$u0a2" -v b1="$u1a2" -v w="$win" \
      'BEGIN{printf "## R3_RL_CPU tag=single window_s=%d a1_cores=%.3f a2_cores=%.3f\n", w, (a1-a0)/1e6/w, (b1-b0)/1e6/w}'
  show_tenant rl_single
  probe_summary rl_single
  edge_summary rl_single

  echo "## R3_SECTION ratelimit_multi_source"
  edge_reset_log
  tenant_run_bg 34 /tenant-b/business 200 rl_multi >/dev/null
  edge_probe_bg 12 1500 2500 rl_multi
  u0a1=$(cpu_usage r3-a1); u0a2=$(cpu_usage r3-a2)
  t0=$(date +%s)
  "$DOTNET" "$DLL" atk-src "$URL" 4 2 20 /index.html "$HDR" 127.0.0.2 2>&1 | grep -E '## ATKSRC' | sed 's/^/## R3_RL_ATTACK tag=multi /' | tee "$OUT/rl-multi.txt"
  t1=$(date +%s); win=$((t1 - t0)); [ "$win" -ge 1 ] || win=1
  u1a1=$(cpu_usage r3-a1); u1a2=$(cpu_usage r3-a2)
  wait
  awk -v a0="$u0a1" -v a1="$u1a1" -v b0="$u0a2" -v b1="$u1a2" -v w="$win" \
      'BEGIN{printf "## R3_RL_CPU tag=multi window_s=%d a1_cores=%.3f a2_cores=%.3f\n", w, (a1-a0)/1e6/w, (b1-b0)/1e6/w}'
  show_tenant rl_multi
  probe_summary rl_multi
  edge_summary rl_multi
  topo_down
else
  echo "## R3_FATAL unknown mode $MODE"; exit 2
fi
echo "## R3_DONE mode=$MODE at=$(date -u +%FT%TZ)"
