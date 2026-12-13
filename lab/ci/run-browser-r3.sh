#!/usr/bin/env bash
# H10 round-3 browser variant: ONE real headless Chromium, a hostile gRPC-Web app tab and a benign app tab
# in the same browser. Measures the benign tab's availability (heartbeat stalls / completion) and the
# browser process-tree memory while the hostile tab decompresses a server-declared trailer.
# SYNTHETIC LOOPBACK BYTES ONLY. Usage: APP_DIR=... SERVER_DLL=... OUT=... bash run-browser-r3.sh
set -uo pipefail
APP="${APP_DIR:?APP_DIR must be set}"
SERVER="${SERVER_DLL:?SERVER_DLL must be set}"
OUT="${OUT:?OUT must be set}"
mkdir -p "$OUT"
CHROME="${CHROME_BIN:-/usr/bin/google-chrome}"
PORT_APP=43100
PORT_HOSTILE=43111
PORT_BENIGN=43112
HOST=127.0.0.1
CDP_PORT=9333

section() { echo; echo "################ $* ################"; }

pkill -f "fakeserver.dll" 2>/dev/null || true
pkill -f "http.server $PORT_APP" 2>/dev/null || true
pkill -f "chrome-r3" 2>/dev/null || true
sleep 1

(cd "$APP" && python3 -m http.server "$PORT_APP" --bind 127.0.0.1 > "$OUT/http.log" 2>&1) &
HTTP_PID=$!
sleep 2
curl -s -m 5 -o /dev/null -w "APP_HTTP=%{http_code}\n" "http://$HOST:$PORT_APP/" || echo "APP_HTTP=FAILED"

start_server() {
    local arm="$1" port="$2" tag="$3"
    dotnet "$SERVER" --arm "$arm" --port "$port" > "$OUT/server-$tag.log" 2>&1 &
    local n=0
    while [ "$n" -lt 30 ]; do
        if grep -q "FAKESERVER|START" "$OUT/server-$tag.log" 2>/dev/null; then return 0; fi
        sleep 0.5
        n=$((n + 1))
    done
    echo "SERVER_FAILED|$tag"
    tail -5 "$OUT/server-$tag.log"
    return 1
}

stop_servers() {
    pkill -f "fakeserver.dll" 2>/dev/null || true
    sleep 1
}

heartbeat_stats() {
    # parse heartbeat report gaps from the loopback collector log
    local log="$1" tag="$2"
    python3 - "$log" "$tag" <<'PY'
import sys, datetime
log, tag = sys.argv[1], sys.argv[2]
stamps = []
done = 0
served = 0
try:
    lines = open(log, errors="replace").read().splitlines()
except Exception:
    lines = []
for line in lines:
    if line.startswith("FAKESERVER|SERVED|"):
        served += 1
    if not line.startswith("REPORT|"):
        continue
    parts = line.strip().split("|", 2)
    if len(parts) < 3:
        continue
    try:
        ts = datetime.datetime.fromisoformat(parts[1])
    except Exception:
        continue
    stamps.append(ts)
    if "stage=done" in parts[2]:
        done += 1
gap = 0.0
for a, b in zip(stamps, stamps[1:]):
    gap = max(gap, (b - a).total_seconds() * 1000.0)
last_gap = 0.0
if len(stamps) >= 2:
    last_gap = (stamps[-1] - stamps[-2]).total_seconds() * 1000.0
print("BROWSER_R3_HEARTBEAT|%s|max_report_gap_ms=%.1f|reports=%d|done_reports=%d|served=%d" % (tag, gap, len(stamps), done, served))
PY
}

tree_rss_mb() {
    local root="$1"
    ps -eo pid=,ppid=,rss= 2>/dev/null | awk -v root="$root" '
        { pid[NR]=$1; ppid[NR]=$2; rss[NR]=$3; n=NR }
        END {
            if (root == 0) { print 0; exit }
            want[root]=1
            changed=1
            while (changed) { changed=0; for (i=1;i<=n;i++) { if ((ppid[i] in want) && !(pid[i] in want)) { want[pid[i]]=1; changed=1 } } }
            s=0; for (i=1;i<=n;i++) { if (pid[i] in want) s+=rss[i] }
            print int(s/1024)
        }'
}

open_tab() {
    local enc="$1"
    curl -s -m 5 -X PUT "http://$HOST:$CDP_PORT/json/new?$enc" -o /dev/null || echo "TAB_OPEN_FAILED"
}

run_scenario() {
    local label="$1" hostileArm="$2" hostileTabs="$3" benignTabs="$4" timeout="${5:-170}"
    section "BROWSER R3 $label hostile=$hostileArm hostileTabs=$hostileTabs benignTabs=$benignTabs"
    stop_servers
    if [ "$hostileTabs" -gt 0 ]; then start_server "$hostileArm" "$PORT_HOSTILE" hostile || return 0; fi
    start_server A_benign_plain "$PORT_BENIGN" benign || return 0
    local page_benign="http://$HOST:$PORT_APP/?arm=A_benign_plain&server=$HOST:$PORT_BENIGN"
    local page_hostile="http://$HOST:$PORT_APP/?arm=$hostileArm&server=$HOST:$PORT_HOSTILE"
    local enc_b enc_h
    enc_b=$(python3 -c "import urllib.parse,sys; print(urllib.parse.quote(sys.argv[1], safe=''))" "$page_benign")
    enc_h=$(python3 -c "import urllib.parse,sys; print(urllib.parse.quote(sys.argv[1], safe=''))" "$page_hostile")
    local profile
    profile=$(mktemp -d /tmp/chrome-r3.XXXXXX)
    "$CHROME" --headless=new --no-sandbox --disable-gpu --disable-dev-shm-usage \
        --no-first-run --no-default-browser-check --user-data-dir="$profile" \
        --remote-debugging-port="$CDP_PORT" --enable-logging=stderr --v=0 "about:blank" > "$OUT/chrome-$label.log" 2>&1 &
    local cpid=$!
    sleep 3
    local i
    for i in $(seq 1 "$hostileTabs"); do open_tab "$enc_h"; sleep 1; done
    for i in $(seq 1 "$benignTabs"); do open_tab "$enc_b"; sleep 1; done
    if [ "$hostileTabs" -eq 0 ]; then
        # control: the benign tab is the only application tab
        :
    fi
    local peak=0
    local start
    start=$(date +%s)
    while :; do
        local mb
        mb=$(tree_rss_mb "$cpid")
        [ "$mb" -gt "$peak" ] && peak=$mb
        local doneb
        doneb=$(grep -c "stage=done" "$OUT/server-benign.log" 2>/dev/null || true)
        if [ "${doneb:-0}" -ge "$benignTabs" ]; then
            # give the hostile tab time to finish decompressing / be killed
            sleep 3
            break
        fi
        [ $(( $(date +%s) - start )) -ge "$timeout" ] && break
        if ! kill -0 "$cpid" 2>/dev/null; then break; fi
        sleep 0.5
    done
    kill "$cpid" 2>/dev/null
    sleep 1
    pkill -f "$profile" 2>/dev/null
    rm -rf "$profile"
    local doneh
    doneh=$(grep -c "stage=done" "$OUT/server-hostile.log" 2>/dev/null || true)
    grep "REPORT|" "$OUT/server-benign.log" | grep -v "hb|" | head -3 || true
    heartbeat_stats "$OUT/server-benign.log" "$label-benign"
    heartbeat_stats "$OUT/server-hostile.log" "$label-hostile"
    echo "BROWSER_R3_RESULT|$label|hostile_arm=$hostileArm|hostile_tabs=$hostileTabs|benign_tabs=$benignTabs|hostile_done=$doneh|benign_done=$doneb|peak_tree_rss_mb=$peak|chrome_alive_after=$(kill -0 "$cpid" 2>/dev/null && echo yes || echo no)"
}

run_scenario S1_control_benign_only NONE 0 1 120
run_scenario S2_D_plus_benign D_trailer_len_1GB_default 1 1 170
run_scenario S3_E_plus_benign E_compressed_trailer_bomb_default 1 1 170
run_scenario S4_2xE_plus_benign E_compressed_trailer_bomb_default 2 1 200

echo
echo "BROWSER_R3_DONE"
