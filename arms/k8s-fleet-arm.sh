#!/usr/bin/env bash
# CELL-V18 round-2 real-Kubernetes fleet outage arm (kind, real kubelet readiness probes, real CFS CPU
# limits, real EndpointSlice removal). Inert synthetic headers; no egress beyond the cluster.
# Args: <dotnet> <probe-dll> <hdrfile> [attack_conns] [attack_secs] [hpa(yes|no)]
set -uo pipefail
DOTNET=$1; DLL=$2; HDR=$3; CONNS=${4:-48}; SECS=${5:-45}; HPA_ARM=${6:-no}
NS=kv18
NODE_IP=$(docker inspect kv18-control-plane --format '{{.NetworkSettings.Networks.kind.IPAddress}}' 2>/dev/null)
[ -z "$NODE_IP" ] && NODE_IP=127.0.0.1
LB="http://$NODE_IP:30080"
K="kubectl -n $NS"
echo "## K8S_ARM start=$(date -u +%FT%TZ) node_ip=$NODE_IP lb=$LB conns=$CONNS secs=$SECS hpa=$HPA_ARM"
$K get nodes -o wide 2>/dev/null | tail -n +2 | sed 's/^/## K8S_NODE /'
$K get pods -o wide 2>/dev/null | sed 's/^/## K8S_POD_INITIAL /'
ready_count() { $K get pods -l "app=kv18-app$1" -o jsonpath='{range .items[*]}{range .status.containerStatuses[*]}{.ready}{"\n"}{end}{end}' 2>/dev/null | grep -cx true; }
total_count() { $K get pods -l "app=kv18-app$1" --no-headers 2>/dev/null | wc -l | tr -d ' '; }
endpoints_ready() { $K get endpointslices -l "kubernetes.io/service-name=kv18-app$1" -o jsonpath='{range .items[*]}{range .endpoints[*]}{.conditions.ready}{"\n"}{end}{end}' 2>/dev/null | grep -cx true; }
cgroup_usage() { $K exec "$1" -- sh -c 'awk "/^usage_usec|^nr_throttled/{print \$2}" /sys/fs/cgroup/cpu.stat 2>/dev/null | tr "\n" " "' 2>/dev/null; }
pod_cpu() { $K exec "$1" -- sh -c 'cat /sys/fs/cgroup/cpu.max 2>/dev/null' 2>/dev/null; }
wait_ready_n() { for _ in $(seq 1 240); do r=$(ready_count "$1"); [ "${r:-0}" -ge "$2" ] && return 0; sleep 0.5; done; return 1; }
LB_CHOSEN=0
for train in 10 11; do
  echo "## K8S_TRAIN train=$train wait_ready"
  wait_ready_n "$train" 4 || { echo "## K8S_SKIP train=$train pods_not_ready"; $K get pods -o wide; continue; }
  if [ "$LB_CHOSEN" = 0 ]; then
    LB_CHOSEN=1
    if ! curl -s -m 3 -o /dev/null "$LB/t10/health" 2>/dev/null; then
      LB="http://127.0.0.1:30080"
      echo "## K8S_LB node_ip_unreachable_from_host fallback=$LB"
      for _ in $(seq 1 60); do curl -s -m 2 -o /dev/null "$LB/t10/health" && break; sleep 1; done
    fi
  fi
  sleep 2
  pods=($($K get pods -l "app=kv18-app$train" -o jsonpath='{.items[*].metadata.name}' 2>/dev/null))
  echo "## K8S_TRAIN train=$train pods=${pods[*]}"
  for p in "${pods[@]}"; do echo "## K8S_POD_CGROUP train=$train pod=$p cpu_max=$(pod_cpu "$p") cgroup=$(cgroup_usage "$p")"; done
  echo "## K8S_PHASE train=$train phase=baseline"
  "$DOTNET" "$DLL" probe "$LB" 8 2000 "/t$train/health" 2>/dev/null | grep '## PROBE ' | sed "s/^/## K8S_BASE_HEALTH train=$train /"
  "$DOTNET" "$DLL" bench "$LB" 10 "/t$train/api/values" - 2>/dev/null | sed "s/^/## K8S_BASE_BENIGN train=$train /"
  U0=(); T0=()
  for p in "${pods[@]}"; do read -r u t <<<"$(cgroup_usage "$p")"; U0+=("${u:-0}"); T0+=("${t:-0}"); done
  "$DOTNET" "$DLL" attackka "$LB" "$CONNS" "$SECS" "/t$train/index.html" "$HDR" > "/tmp/v18k8s-$train-attack.log" 2>&1 &
  ATK=$!
  sleep 2
  echo "## K8S_PHASE train=$train phase=attack_start"
  t0=$(date +%s)
  while kill -0 "$ATK" 2>/dev/null; do
    now=$(date +%s); rel=$((now - t0))
    r=$(ready_count "$train"); tot=$(total_count "$train"); ep=$(endpoints_ready "$train")
    hb=$("$DOTNET" "$DLL" probe "$LB" 1 1000 "/t$train/health" 2>/dev/null | grep -o 'kind=[a-z]* code=[-0-9]* ms=[0-9.]*' | head -1)
    bn=$(curl -s -o /dev/null -m 3 -w '%{http_code}:%{time_total}' "$LB/t$train/api/values" 2>/dev/null || echo "ERR")
    echo "## K8S_TIMELINE train=$train t=${rel}s pods_ready=${r:-0}/${tot:-0} endpoints_ready=${ep:-0} lb_health='${hb}' benign='$bn'"
    sleep 1
  done
  wait "$ATK" 2>/dev/null
  echo "## K8S_PHASE train=$train phase=attack_end"
  grep '## ATTACKKA' "/tmp/v18k8s-$train-attack.log" | sed "s/^/## K8S_ATTACK train=$train /"
  idx=0
  for p in "${pods[@]}"; do
    read -r u t <<<"$(cgroup_usage "$p")"
    awk -v u0="${U0[$idx]}" -v u1="${u:-0}" -v t0="${T0[$idx]}" -v t1="${t:-0}" -v tr="$train" -v pod="$p" -v s="$SECS" 'BEGIN{printf "## K8S_POD_CPU train=%s pod=%s cpu_cores_avg=%.3f nr_throttled=%d\n", tr, pod, (u1-u0)/1e6/s, t1-t0}'
    idx=$((idx+1))
  done
  echo "## K8S_PHASE train=$train phase=recovery"
  sleep 3
  r=$(ready_count "$train"); ep=$(endpoints_ready "$train"); tot=$(total_count "$train")
  echo "## K8S_RECOVERY train=$train pods_ready=${r:-0}/${tot:-0} endpoints_ready=${ep:-0}"
  "$DOTNET" "$DLL" probe "$LB" 8 2000 "/t$train/health" 2>/dev/null | grep '## PROBE ' | sed "s/^/## K8S_RECOVERY_HEALTH train=$train /"
  "$DOTNET" "$DLL" bench "$LB" 10 "/t$train/api/values" - 2>/dev/null | sed "s/^/## K8S_RECOVERY_BENIGN train=$train /"
done
if [ "$HPA_ARM" = yes ]; then
  echo "## K8S_HPA_PHASE start=$(date -u +%FT%TZ)"
  kubectl -n "$NS" delete hpa kv18-app10 >/dev/null 2>&1
  kubectl get apiservice v1beta1.metrics.k8s.io >/dev/null 2>&1 && echo "## K8S_HPA metrics_api=present" || echo "## K8S_HPA metrics_api=absent"
  kubectl -n "$NS" scale deploy/kv18-app10 --replicas=4 >/dev/null 2>&1
  kubectl -n "$NS" apply -f "$(dirname "$0")/k8s/15-hpa.yaml" >/dev/null 2>&1
  sleep 3
  "$DOTNET" "$DLL" attackka "$LB" "$CONNS" "$SECS" "/t10/index.html" "$HDR" > /tmp/v18k8s-hpa-attack.log 2>&1 &
  ATK=$!
  sleep 2
  t0=$(date +%s)
  while kill -0 "$ATK" 2>/dev/null; do
    now=$(date +%s); rel=$((now - t0))
    hpa=$(kubectl -n "$NS" get hpa kv18-app10 --no-headers 2>/dev/null | awk '{print $2"/"$3"/"$4"/"$5"/"$6"/"$7}')
    reps=$(kubectl -n "$NS" get deploy kv18-app10 -o jsonpath='{.spec.replicas}/{.status.readyReplicas}' 2>/dev/null)
    r=$(ready_count 10); tot=$(total_count 10); ep=$(endpoints_ready 10)
    bn=$(curl -s -o /dev/null -m 3 -w '%{http_code}:%{time_total}' "$LB/t10/api/values" 2>/dev/null || echo ERR)
    echo "## K8S_HPA_TIMELINE t=${rel}s hpa='$hpa' replicas_ready='$reps' pods_ready=${r:-0}/${tot:-0} endpoints_ready=${ep:-0} benign='$bn'"
    sleep 1
  done
  wait "$ATK" 2>/dev/null
  grep '## ATTACKKA' /tmp/v18k8s-hpa-attack.log | sed 's/^/## K8S_HPA_ATTACK /'
  kubectl -n "$NS" delete hpa kv18-app10 >/dev/null 2>&1
  echo "## K8S_HPA_PHASE end=$(date -u +%FT%TZ)"
fi
echo "## K8S_ARM end=$(date -u +%FT%TZ)"
