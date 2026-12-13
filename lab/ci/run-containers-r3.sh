#!/usr/bin/env bash
# H10 round-3 production-shape durability chain (inert synthetic bytes only):
#   client containers -> real nginx reverse proxy with response cache -> real static origin (stored bytes)
# Measures: cache-poisoning by one served hostile response; replay after origin repair; replay after proxy
# restart; recovery after cache-instance destroy; re-poison; small fleet; client-recreate durability.
# Every docker lifecycle call is bounded so one stuck container cannot hang the job.
# Usage: PUB_DIR=/abs/publish OUT=... bash run-containers-r3.sh
set -uo pipefail
PUB_DIR="${PUB_DIR:?PUB_DIR must be set}"
OUT="${OUT:?OUT must be set}"
mkdir -p "$OUT"
WORKSPACE="${GITHUB_WORKSPACE:-$(pwd)}"
IMAGE="mcr.microsoft.com/dotnet/aspnet:10.0"
NET="r3net"
APP=/app/r3probe.dll
APP_DIR=/app

section() { echo; echo "################ $* ################"; }
cleanup() {
    local ids
    ids=$(docker ps -aq --filter "name=r3c-" 2>/dev/null || true)
    [ -n "$ids" ] && docker rm -f $ids >/dev/null 2>&1
    docker network rm "$NET" >/dev/null 2>&1
}
trap cleanup EXIT

wait_container() {
    local name="$1" max="$2" i=0 st
    while [ "$i" -lt "$max" ]; do
        st=$(docker inspect -f '{{.State.Status}}' "$name" 2>/dev/null || echo missing)
        case "$st" in
            exited|dead|missing) return 0 ;;
        esac
        sleep 2
        i=$((i + 2))
    done
    echo "WAIT_TIMEOUT|$name|killed_after=${max}s"
    docker kill "$name" >/dev/null 2>&1
    return 1
}

origin_up() {
    # Verify the origin alias resolves and answers with the stored body (busybox wget inside the proxy image).
    local out
    out=$(timeout 20 docker exec r3c-cache wget -qO- "http://origin:8080/healthz" 2>/dev/null | wc -c || true)
    echo "ORIGIN_PROBE|${out:-NO_RESPONSE}|bytes"
}

# run_client <label> <served-body-arm> <url> [docker args...]
run_client() {
    local label="$1" servedArm="$2" url="$3"; shift 3
    section "CACHE CHAIN CLIENT $label (served body=$servedArm url=$url)"
    local name="r3c-client-$RANDOM"
    local log="$OUT/client-$label.log"
    docker rm -f "$name" >/dev/null 2>&1 || true
    local createLog="$OUT/create-$label.log"
    if ! timeout 120 docker create --name "$name" --network "$NET" -v "$PUB_DIR/probe:$APP_DIR:ro" \
        -e U29_ARM="EX_$label" -e H10_EXTERNAL_URL="$url" -e H10_EXTERNAL_ARM="$servedArm" \
        -e H10_RSS_SAMPLE=1 "$@" "$IMAGE" dotnet "$APP" >"$createLog" 2>&1; then
        echo "ARM_END|$label|DOCKER_CREATE_FAILED"
        tail -3 "$createLog" | sed -e 's/^/  /'
        return 0
    fi
    timeout 60 docker start "$name" >/dev/null 2>&1 || { echo "ARM_END|$label|DOCKER_START_FAILED"; docker rm -f "$name" >/dev/null 2>&1; return 0; }
    wait_container "$name" 200
    local state
    state=$(docker inspect -f 'OOMKilled={{.State.OOMKilled}} ExitCode={{.State.ExitCode}} Status={{.State.Status}}' "$name" 2>/dev/null || echo "inspect-failed")
    timeout 60 docker logs "$name" >"$log" 2>&1
    grep -E "U29R2\||OutOfMemoryException" "$log" | sed -e 's/^/  /' || true
    echo "ARM_END|$label|$state"
    docker rm -f "$name" >/dev/null 2>&1 || true
}

start_origin() {
    # start_origin <tag> <stored-file> <content-type> <encoding-or-empty>
    local tag="$1" file="$2" ctype="$3" enc="$4"
    docker rm -f r3c-origin >/dev/null 2>&1 || true
    timeout 60 docker run -d --name r3c-origin --network "$NET" --network-alias origin \
        -v "$OUT/static:/srv:ro" python:3-alpine \
        python3 /srv/static_origin.py "/srv/$file" 8080 "$ctype" "$enc" >/dev/null 2>&1
    sleep 3
    echo "ORIGIN|$tag|$(timeout 20 docker logs r3c-origin 2>&1 | grep -E 'STATIC_ORIGIN\|START' | head -1)"
}

start_cache() {
    docker rm -f r3c-cache >/dev/null 2>&1 || true
    timeout 60 docker run -d --name r3c-cache --network "$NET" --network-alias cache \
        -v "$WORKSPACE/lab/nginx/nginx-r3-cache.conf:/etc/nginx/nginx.conf:ro" nginx:alpine >/dev/null 2>&1
    sleep 4
    timeout 20 docker logs r3c-cache 2>&1 | tail -2
}

cache_log() {
    echo "CACHE_LOG_TAIL|"
    timeout 30 docker logs r3c-cache 2>&1 | grep -E '"POST|"GET|emerg|cache=' | tail -14 | sed -e 's/^/  /' || true
}

section "PREP"
mkdir -p "$OUT/static"
python3 "$WORKSPACE/lab/static/make_payloads.py" "$OUT/static"
cp "$WORKSPACE/lab/static/static_origin.py" "$OUT/static/"
for img in "$IMAGE" nginx:alpine python:3-alpine; do
    echo "PULL|$img"
    timeout 180 docker pull -q "$img" >/dev/null 2>&1 || echo "PULL_FAILED|$img"
done
docker network rm "$NET" >/dev/null 2>&1 || true
docker network create "$NET" >/dev/null 2>&1 || true
echo "DOCKER|$(docker --version)"

# Hostile stored body: 14-byte response declaring a 1,000,000,000-byte trailer.
# Compressed stored body: ~518 KiB gzip trailer expanding to 512 MiB.
section "PHASE 0: hostile origin + cold proxy cache"
start_origin hostile-d d14.bin application/grpc-web ""
start_cache
origin_up
cache_log

section "PHASE 1: one hostile response poisons the proxy cache (MISS -> stored)"
run_client P1_MISS_D D_trailer_len_1GB_default "http://cache:8080/a/D_trailer_len_1GB_default/greet.Greeter/SayHello"
cache_log

section "PHASE 2: cache replay of the stored hostile response (HIT, no origin access)"
run_client P2_HIT_D D_trailer_len_1GB_default "http://cache:8080/a/D_trailer_len_1GB_default/greet.Greeter/SayHello"
cache_log

section "PHASE 3: ORIGIN REPAIR (hostile origin destroyed; benign origin takes the alias)"
start_origin benign a_benign.bin application/grpc-web ""
origin_up
section "PHASE 3a: fresh client after origin repair -> compressed/HIT hostile replay"
run_client P3_AFTER_REPAIR_D D_trailer_len_1GB_default "http://cache:8080/a/D_trailer_len_1GB_default/greet.Greeter/SayHello"
cache_log

section "PHASE 4: PROXY RESTART (container restart; cache survives on disk) -> HIT replay"
docker restart r3c-cache >/dev/null 2>&1
sleep 5
run_client P4_AFTER_PROXY_RESTART_D D_trailer_len_1GB_default "http://cache:8080/a/D_trailer_len_1GB_default/greet.Greeter/SayHello"
cache_log

section "PHASE 5: CLEANUP (destroy the cache instance) + repaired origin -> benign control succeeds"
start_cache
run_client P5_CLEAN_D D_trailer_len_1GB_default "http://cache:8080/a/D_trailer_len_1GB_default/greet.Greeter/SayHello"
run_client P5_CLEAN_A A_benign_plain "http://cache:8080/a/A_benign_plain/greet.Greeter/SayHello"
cache_log

section "PHASE 6: RE-POISON with the compressed bomb (MISS -> 1.6 GiB, then HIT -> 1.6 GiB)"
start_origin hostile-e e518k.bin application/grpc-web gzip
run_client P6_MISS_E E_compressed_trailer_bomb_default "http://cache:8080/a/E_compressed_trailer_bomb_default/greet.Greeter/SayHello"
run_client P6_HIT_E E_compressed_trailer_bomb_default "http://cache:8080/a/E_compressed_trailer_bomb_default/greet.Greeter/SayHello"
cache_log

section "PHASE 7: FLEET - 4 client replica containers replay one cached hostile response"
for i in 1 2 3 4; do
    docker rm -f "r3c-fleet-$i" >/dev/null 2>&1 || true
    timeout 60 docker run -d --name "r3c-fleet-$i" --network "$NET" --memory=1g --memory-swap=1g \
        -v "$PUB_DIR/probe:$APP_DIR:ro" \
        -e U29_ARM=EX_FLEET_E -e H10_EXTERNAL_ARM=E_compressed_trailer_bomb_default \
        -e H10_EXTERNAL_URL="http://cache:8080/a/E_compressed_trailer_bomb_default/greet.Greeter/SayHello" \
        -e H10_RSS_SAMPLE=0 "$IMAGE" dotnet "$APP" >/dev/null 2>&1
done
failed=0; survived=0
for i in 1 2 3 4; do
    wait_container "r3c-fleet-$i" 180
    st=$(docker inspect -f 'OOMKilled={{.State.OOMKilled}} ExitCode={{.State.ExitCode}}' "r3c-fleet-$i" 2>/dev/null || echo inspect-failed)
    out=$(timeout 30 docker logs "r3c-fleet-$i" 2>&1 | grep -E "U29R2\|RESULT" | tail -1)
    echo "FLEET_INSTANCE|$i|$st|$out"
    echo "$out" | grep -q "OUTCOME=SUCCESS" || failed=$((failed + 1))
    echo "$out" | grep -q "OUTCOME=SUCCESS" && survived=$((survived + 1))
done
echo "FLEET_SUMMARY|procs=4|call_failed=$failed|call_succeeded=$survived"
cache_log

echo
echo "CONTAINERS_R3_DONE"
