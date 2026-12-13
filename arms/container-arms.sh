#!/usr/bin/env bash
# CELL-V18 round-2 container ceiling / fleet / multi-tenant arms (inert; loopback+hdr values only).
# Runs against real Linux containers (Docker, cgroup v2) with CFS CPU quotas.
# Args: <dotnet> <probe10-dll> <probe11-dll> <mode> [args]
#   mode = quota | mem | restart | fleet | tenant
set -uo pipefail
DOTNET=$1; DLL10=$2; DLL11=$3; MODE=$4; shift 4 || true
HDRDIR=${HDRDIR:-/tmp/v18hdr}
mkdir -p "$HDRDIR"
if [ ! -s "$HDRDIR/ifmatch.txt" ]; then
  python3 - "$HDRDIR" <<'PY'
import sys, os
d = sys.argv[1]
et = '"' + '\\"' * 14500 + '\\'
open(os.path.join(d, 'ifmatch.txt'), 'w').write('If-Match: ' + et)
print('## HDR ifmatch_bytes', os.path.getsize(os.path.join(d, 'ifmatch.txt')))
PY
fi
HDR="$HDRDIR/ifmatch.txt"
C=$(date -u +%FT%TZ)
echo "## CONTAINER_ARMS mode=$MODE start=$C docker=$(docker version --format '{{.Server.Version}}' 2>/dev/null) host_cpus=$(docker info --format '{{.NCPU}}' 2>/dev/null)"
running() { docker ps --format '{{.Names}}' | grep -c "^v18-" 2>/dev/null; }
clean() { docker ps -aq --filter "name=^cv18-" | xargs -r docker rm -f >/dev/null 2>&1; docker network rm v18net >/dev/null 2>&1; }
trap clean EXIT
clean
docker network create v18net >/dev/null 2>&1

cstat() { # container name -> cpu.stat + cpu.max
  docker exec "$1" sh -c 'cat /sys/fs/cgroup/cpu.stat 2>/dev/null | tr "\n" " "; echo "MAX="; cat /sys/fs/cgroup/cpu.max 2>/dev/null' 2>/dev/null
}
cstat_usage() { docker exec "$1" sh -c 'awk "/^usage_usec/{print \$2}" /sys/fs/cgroup/cpu.stat' 2>/dev/null; }
cstat_thr() { docker exec "$1" sh -c 'awk "/^nr_throttled/{print \$2}" /sys/fs/cgroup/cpu.stat' 2>/dev/null; }
cstat_thr_us() { docker exec "$1" sh -c 'awk "/^throttled_usec/{print \$2}" /sys/fs/cgroup/cpu.stat' 2>/dev/null; }
wait_ready() { # port
  for _ in $(seq 1 200); do
    if curl -s -m 1 "http://127.0.0.1:$1/health" >/dev/null 2>&1; then return 0; fi
    sleep 0.1
  done
  return 1
}

case "$MODE" in
quota)
  CONNS=${CONNS:-8}; SECS=${SECS:-20}
  for train in 10 11; do
    img="v18-app$train:latest"; dll="$DLL10"; [ "$train" = 11 ] && dll="$DLL11"
    for q in ${QUOTAS:-0.25 0.5 1.0 2.0}; do
      name="cv18-q$train-${q//./_}"; port=$((6400 + train*100 + ${q/./}))
      port=$((6400 + train*10 + (${q//./} % 10)))
      docker run -d --name "$name" --network v18net --cpus="$q" -p "127.0.0.1:$port:8080" "$img" >/dev/null 2>&1 || { echo "## Q SKIP train=$train quota=$q docker-failed"; continue; }
      if ! wait_ready "$port"; then echo "## Q SKIP train=$train quota=$q not-ready"; docker rm -f "$name" >/dev/null 2>&1; continue; fi
      sleep 0.4
      for _w in 1 2 3; do curl -s -m 2 "http://127.0.0.1:$port/api/values" >/dev/null 2>&1; curl -s -m 2 "http://127.0.0.1:$port/health" >/dev/null 2>&1; done
      "$DOTNET" "$dll" probe "http://127.0.0.1:$port" 5 1000 /health 2>/dev/null | grep '## PROBE ' | sed "s/^/## Q_BASE train=$train quota=$q /"
      u0=$(cstat_usage "$name"); t0=$(cstat_thr "$name"); tu0=$(cstat_thr_us "$name")
      "$DOTNET" "$dll" attackka "http://127.0.0.1:$port" "$CONNS" "$SECS" /index.html "$HDR" > "/tmp/v18q-$train-$q-attack.log" 2>&1 &
      ATK=$!
      sleep 2
      "$DOTNET" "$dll" probe "http://127.0.0.1:$port" 6 1000 /health 2>/dev/null | grep -E '## PROBE ' | sed "s/^/## Q_ATTACK_READINESS train=$train quota=$q /"
      wait "$ATK" 2>/dev/null
      u1=$(cstat_usage "$name"); t1=$(cstat_thr "$name"); tu1=$(cstat_thr_us "$name")
      grep '## ATTACKKA' "/tmp/v18q-$train-$q-attack.log" | sed "s/^/## Q_ATTACK train=$train quota=$q /"
      awk -v u0="$u0" -v u1="$u1" -v t0="$t0" -v t1="$t1" -v tu0="$tu0" -v tu1="$tu1" -v q="$q" -v train="$train" -v secs="$SECS" 'BEGIN{printf "## Q_CGROUP train=%s quota=%s cpu_used_s=%.3f cpu_cores=%.3f nr_throttled=%d throttled_ms=%.1f\n", train, q, (u1-u0)/1e6, (u1-u0)/1e6/secs, t1-t0, (tu1-tu0)/1000}'
      "$DOTNET" "$dll" probe "http://127.0.0.1:$port" 5 1000 /health 2>/dev/null | grep '## PROBE ' | sed "s/^/## Q_RECOVERY train=$train quota=$q /"
      docker rm -f "$name" >/dev/null 2>&1
    done
  done
  ;;
mem)
  SECS=${SECS:-20}
  for train in 10 11; do
    img="v18-app$train:latest"; dll="$DLL10"; [ "$train" = 11 ] && dll="$DLL11"
    name="cv18-mem$train"; port=$((6500 + train))
    docker run -d --name "$name" --network v18net --cpus=2 --memory=256m -p "127.0.0.1:$port:8080" "$img" >/dev/null 2>&1 || { echo "## MEM SKIP train=$train"; continue; }
    wait_ready "$port" || { echo "## MEM SKIP train=$train not-ready"; docker rm -f "$name" >/dev/null 2>&1; continue; }
    docker exec "$name" sh -c 'cat /sys/fs/cgroup/memory.max' | sed "s/^/## MEM_LIMIT train=$train bytes=/"
    "$DOTNET" "$dll" sysinfo 2>/dev/null | grep -E 'SYSINFO' | sed "s/^/## MEM_HOST /"
    ( while docker inspect -f '{{.State.Running}}' "$name" 2>/dev/null | grep -q true; do docker exec "$name" sh -c 'cat /sys/fs/cgroup/memory.current' 2>/dev/null; sleep 0.5; done ) > "/tmp/v18mem-$train-poll.txt" 2>/dev/null &
    POLL=$!
    "$DOTNET" "$dll" attackka "http://127.0.0.1:$port" 128 "$SECS" /index.html "$HDR" > "/tmp/v18mem-$train-attack.log" 2>&1 &
    ATK=$!
    sleep 3
    "$DOTNET" "$dll" probe "http://127.0.0.1:$port" 6 1000 /health 2>/dev/null | grep '## PROBE ' | sed "s/^/## MEM_ATTACK_READINESS train=$train /"
    wait "$ATK" 2>/dev/null; kill "$POLL" 2>/dev/null
    grep '## ATTACKKA' "/tmp/v18mem-$train-attack.log" | sed "s/^/## MEM_ATTACK train=$train /"
    maxmem=$(sort -n "/tmp/v18mem-$train-poll.txt" 2>/dev/null | tail -1)
    docker inspect -f '{{.State.Running}} {{.State.OOMKilled}} {{.State.ExitCode}}' "$name" 2>/dev/null | sed "s/^/## MEM_STATE train=$train running_oomkilled_exit=/"
    echo "## MEM_PEAK train=$train memory_current_max_bytes=${maxmem:-0}"
    docker exec "$name" sh -c 'cat /sys/fs/cgroup/memory.peak 2>/dev/null' | sed "s/^/## MEM_PEAK_CGROUP train=$train memory_peak_bytes=/"
    docker stop "$name" >/dev/null 2>&1; docker rm -f "$name" >/dev/null 2>&1
  done
  ;;
restart)
  # durability: the effect returns identically on fresh processes/containers, 3 cycles
  for train in 10 11; do
    img="v18-app$train:latest"; dll="$DLL10"; [ "$train" = 11 ] && dll="$DLL11"
    name="cv18-rs$train"; port=$((6600 + train))
    docker run -d --name "$name" --network v18net --cpus=1 -p "127.0.0.1:$port:8080" "$img" >/dev/null 2>&1 || { echo "## RESTART SKIP train=$train"; continue; }
    for cycle in 1 2 3; do
      wait_ready "$port" || { echo "## RESTART SKIP train=$train cycle=$cycle"; break; }
      u0=$(cstat_usage "$name")
      "$DOTNET" "$dll" attackka "http://127.0.0.1:$port" 6 8 /index.html "$HDR" > "/tmp/v18rs-$train-$cycle.log" 2>&1
      u1=$(cstat_usage "$name")
      reqs=$(grep -o 'completed=[0-9]*' "/tmp/v18rs-$train-$cycle.log" | head -1 | cut -d= -f2)
      awk -v u0="$u0" -v u1="$u1" -v r="${reqs:-0}" -v train="$train" -v cycle="$cycle" 'BEGIN{cpu=(u1-u0)/1e6; printf "## RESTART train=%s cycle=%s requests=%s cpu_s=%.3f cpu_per_req_ms=%.2f\n", train, cycle, r, cpu, (r>0? cpu*1000/r : 0)}'
      grep '## ATTACKKA' "/tmp/v18rs-$train-$cycle.log" | sed "s/^/## RESTART_ATTACK train=$train cycle=$cycle /"
      docker restart "$name" >/dev/null 2>&1
      sleep 0.5
    done
    docker rm -f "$name" >/dev/null 2>&1
  done
  ;;
fleet)
  # 3-replica fleet behind a real nginx reverse proxy; per-replica CPU quota 0.5 core.
  SECS=${SECS:-25}; CONNS=${CONNS:-24}
  for train in 10 11; do
    img="v18-app$train:latest"; dll="$DLL10"; [ "$train" = 11 ] && dll="$DLL11"
    base=$((6700 + train*20)); names=(); ok=1
    for i in 1 2 3; do
      n="cv18-f$train-$i"; p=$((base+i))
      docker run -d --name "$n" --network v18net --cpus=0.5 -p "127.0.0.1:$p:8080" "$img" >/dev/null 2>&1 || ok=0
      wait_ready "$p" || ok=0
      names+=("$n:$p")
    done
    [ "$ok" = 1 ] || { echo "## FLEET SKIP train=$train"; for n in "${names[@]}"; do docker rm -f "${n%%:*}" >/dev/null 2>&1; done; continue; }
    W=/tmp/v18fleet-$train; mkdir -p "$W"
    cat > "$W/nginx.conf" <<NGX
worker_processes auto;
pid /tmp/nginx.pid;
error_log /tmp/error.log warn;
events { worker_connections 4096; }
http { access_log off; client_header_buffer_size 32k; large_client_header_buffers 4 32k;
  upstream fleet { server cv18-f$train-1:8080; server cv18-f$train-2:8080; server cv18-f$train-3:8080; keepalive 64; }
  server { listen 8080;
    location / { proxy_pass http://fleet; proxy_http_version 1.1; proxy_set_header Connection ""; proxy_read_timeout 60s; proxy_connect_timeout 5s; }
  }
}
NGX
    docker run -d --name "cv18-ngx$train" --network v18net --cpus=1 -v "$W/nginx.conf:/etc/nginx/nginx.conf:ro" -p "127.0.0.1:$((base+9)):8080" nginx:1.29-alpine >/dev/null 2>&1
    LB="http://127.0.0.1:$((base+9))"
    for _ in $(seq 1 100); do curl -s -m 1 "$LB/health" >/dev/null 2>&1 && break; sleep 0.1; done
    echo "## FLEET train=$train replicas=3 quota=0.5 lb=$LB"
    "$DOTNET" "$dll" bench "$LB" 10 /health - 2>/dev/null | sed "s/^/## FLEET_BASE train=$train /"
    "$DOTNET" "$dll" bench "$LB" 10 /api/values - 2>/dev/null | sed "s/^/## FLEET_BASE_BENIGN train=$train /"
    u0s=(); t0s=(); for n in "${names[@]}"; do u0s+=("$(cstat_usage "${n%%:*}")"); t0s+=("$(cstat_thr "${n%%:*}")"); done
    "$DOTNET" "$dll" attackka "$LB" "$CONNS" "$SECS" /index.html "$HDR" > "/tmp/v18fleet-$train-attack.log" 2>&1 &
    ATK=$!
    sleep 3
    "$DOTNET" "$dll" probe "$LB" 8 1000 /health 2>/dev/null | grep -E '## PROBE' | sed "s/^/## FLEET_LB_READINESS train=$train /"
    "$DOTNET" "$dll" bench "$LB" 8 /api/values - 2>/dev/null | sed "s/^/## FLEET_LB_BENIGN_ATTACK train=$train /"
    j=0
    for n in "${names[@]}"; do
      "$DOTNET" "$dll" probe "http://127.0.0.1:${n##*:}" 3 1000 /health 2>/dev/null | grep -E '## PROBE ' | sed "s/^/## FLEET_REPLICA_READINESS train=$train replica=$((j+1)) /"
      j=$((j+1))
    done
    wait "$ATK" 2>/dev/null
    grep '## ATTACKKA' "/tmp/v18fleet-$train-attack.log" | sed "s/^/## FLEET_ATTACK train=$train /"
    j=0
    for n in "${names[@]}"; do
      cn="${n%%:*}"
      u1=$(cstat_usage "$cn"); u0=${u0s[$j]}; t1=$(cstat_thr "$cn"); t0=${t0s[$j]}
      awk -v u0="$u0" -v u1="$u1" -v t0="$t0" -v t1="$t1" -v tr="$train" -v r="$((j+1))" 'BEGIN{printf "## FLEET_REPLICA_CPU train=%s replica=%s cpu_cores_avg=%.3f nr_throttled=%d\n", tr, r, (u1-u0)/1e6/25.0, t1-t0}'
      j=$((j+1))
    done
    "$DOTNET" "$dll" probe "$LB" 8 2000 /health 2>/dev/null | grep -E '## PROBE ' | sed "s/^/## FLEET_RECOVERY train=$train /"
    docker rm -f "cv18-ngx$train" >/dev/null 2>&1
    for n in "${names[@]}"; do docker rm -f "${n%%:*}" >/dev/null 2>&1; done
  done
  ;;
tenant)
  # multi-tenant co-tenancy at scale: N tenants on one host, each with a CFS CPU quota; one attacker
  # rotates hostile traffic over every tenant. Per-tenant readiness measured during the rotation.
  NT=${TENANTS:-8}; Q=${QUOTA:-0.5}; SECS=${SECS:-25}
  for train in 10 11; do
    img="v18-app$train:latest"; dll="$DLL10"; [ "$train" = 11 ] && dll="$DLL11"
    base=$((6800 + train*30)); urls=(); names=(); ok=1
    for i in $(seq 1 "$NT"); do
      n="cv18-t$train-$i"; p=$((base+i))
      docker run -d --name "$n" --network v18net --cpus="$Q" -p "127.0.0.1:$p:8080" "$img" >/dev/null 2>&1 || ok=0
      wait_ready "$p" || ok=0
      names+=("$n:$p"); urls+=("http://127.0.0.1:$p")
    done
    [ "$ok" = 1 ] || { echo "## TENANT SKIP train=$train"; for n in "${names[@]}"; do docker rm -f "${n%%:*}" >/dev/null 2>&1; done; continue; }
    echo "## TENANT train=$train tenants=$NT quota=$Q host_cpus=$(docker info --format '{{.NCPU}}' 2>/dev/null)"
    for n in "${names[@]}"; do "$DOTNET" "$dll" probe "http://127.0.0.1:${n##*:}" 3 1000 /health 2>/dev/null | grep '## PROBE ' | sed "s/^/## TENANT_BASE train=$train tenant=${n%%:*} /"; done
    u0s=(); t0s=(); for n in "${names[@]}"; do u0s+=("$(cstat_usage "${n%%:*}")"); t0s+=("$(cstat_thr "${n%%:*}")"); done
    "$DOTNET" "$dll" rotate "$SECS" /index.html "$HDR" "${urls[@]}" > "/tmp/v18tenant-$train-attack.log" 2>&1 &
    ATK=$!
    sleep 3
    notready=0; total=0
    j=0
    for n in "${names[@]}"; do
      out=$("$DOTNET" "$dll" probe "http://127.0.0.1:${n##*:}" 3 1000 /health 2>/dev/null | grep '## PROBE ' | tail -1)
      echo "## TENANT_ATTACK_READINESS train=$train tenant=$((j+1)) $out"
      okc=$(echo "$out" | grep -o 'ok=[0-9]*' | cut -d= -f2)
      total=$((total+3)); notready=$((notready + 3 - ${okc:-0}))
      j=$((j+1))
    done
    echo "## TENANT_ATTACK_READINESS_SUMMARY train=$train probe_total=$total not_ok=$notready"
    wait "$ATK" 2>/dev/null
    grep -E '## ROTATE ' "/tmp/v18tenant-$train-attack.log" | sed "s/^/## TENANT_ATTACK train=$train /"
    j=0; down=0
    for n in "${names[@]}"; do
      cn="${n%%:*}"
      u1=$(cstat_usage "$cn"); u0=${u0s[$j]}; t1=$(cstat_thr "$cn"); t0=${t0s[$j]}
      awk -v u0="$u0" -v u1="$u1" -v t0="$t0" -v t1="$t1" -v tr="$train" -v r="$((j+1))" 'BEGIN{printf "## TENANT_CPU train=%s tenant=%s cpu_cores_avg=%.3f nr_throttled=%d\n", tr, r, (u1-u0)/1e6/'"$SECS"'.0, t1-t0}'
      j=$((j+1))
    done
    j=0
    for n in "${names[@]}"; do
      out=$("$DOTNET" "$dll" probe "http://127.0.0.1:${n##*:}" 3 1000 /health 2>/dev/null | grep '## PROBE ' | tail -1)
      echo "## TENANT_RECOVERY train=$train tenant=$((j+1)) $out"
      j=$((j+1))
    done
    for n in "${names[@]}"; do docker rm -f "${n%%:*}" >/dev/null 2>&1; done
  done
  ;;
esac
echo "## CONTAINER_ARMS mode=$MODE end=$(date -u +%FT%TZ)"
