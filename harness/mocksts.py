#!/usr/bin/env python3
# ============================================================================
# DH12 R3 — LOCAL MOCK TRUST POLICY / MOCK STS (loopback only)
#
# WHAT THIS IS
#   A loopback (127.0.0.1) policy-decision service that receives a REAL GitHub
#   Actions OIDC identity token (minted by the planted MSBuild target through the
#   run's own ACTIONS_ID_TOKEN_REQUEST_* pair), verifies it the way a cloud
#   workload-identity provider does, and evaluates named trust policies against
#   the token's claims.
#
#   Verification performed (the part a cloud STS does before policy evaluation):
#     1. JWT structure, alg=RS256, kid present.
#     2. RS256 signature verified against GitHub's LIVE JWKS
#        (https://token.actions.githubusercontent.com/.well-known/jwks),
#        fetched at startup. No local key is accepted; see --jwks-file note.
#     3. iss == https://token.actions.githubusercontent.com
#     4. exp > now (the mock's clock, plus an explicit per-request offset used
#        ONLY by the expiry negative control; the offset is recorded).
#     5. Policy: aud equality (AWS/Azure/GCP condition key), sub StringEquals /
#        StringLike (AWS wildcard semantics: * any chars, ? one char), and
#        optional claim conditions (GCP attribute-condition shape).
#
#   It implements the CLAIM-MATCHING semantics of the three federation shapes.
#   It does NOT talk to AWS/GCP/Azure and it issues NO usable credential: an
#   Allow returns a visibly synthetic mock object (mock=true, key id
#   ASIAE160R3MOCKONLY) that is never used anywhere. The only real-world hop
#   this does not measure is the victim's actual cloud-side policy text.
#
# TOKEN HANDLING
#   The token arrives in the POST body over loopback, is held in memory for the
#   decision, and is NEVER written to disk, logged, or sent anywhere else. The
#   decision log records claims and the decision, never the token or signature.
#
# USAGE
#   mocksts.py <policies.json> <port-file> <decision-log.jsonl> [--jwks-file F]
#   The optional --jwks-file exists ONLY for the offline self-test
#   (harness/test-mock-local.sh). The workflow never passes it.
# ============================================================================
import sys, json, base64, hashlib, re, time, threading
import http.server, socketserver
import urllib.request

ISS = 'https://token.actions.githubusercontent.com'
JWKS_URL = ISS + '/.well-known/jwks'
DIGESTINFO_SHA256 = bytes.fromhex('3031300d060960864801650304020105000420')


def b64d(s):
    s += '=' * (-len(s) % 4)
    return base64.urlsafe_b64decode(s.encode())


def int_from_b64u(s):
    return int.from_bytes(b64d(s), 'big')


def pkcs1_sha256_verify(n, e, msg, sig):
    """RSASSA-PKCS1-v1_5 / SHA-256, pure Python (no third-party dependency)."""
    k = (n.bit_length() + 7) // 8
    if len(sig) != k:
        return False
    m = pow(int.from_bytes(sig, 'big'), e, n)
    em = m.to_bytes(k, 'big')
    if len(em) != k:
        return False
    expect = (b'\x00\x01' + b'\xff' * (k - 3 - len(DIGESTINFO_SHA256) - 32)
              + b'\x00' + DIGESTINFO_SHA256 + hashlib.sha256(msg).digest())
    return em == expect


def load_jwks(path=None):
    """Live issuer JWKS by default; --jwks-file only for the offline self-test."""
    if path:
        with open(path) as f:
            return json.load(f)
    req = urllib.request.Request(JWKS_URL, headers={
        'Accept': 'application/json', 'User-Agent': 'e160-r3-mock-sts'})
    with urllib.request.urlopen(req, timeout=25) as r:
        return json.loads(r.read().decode())


def verify_jwt(jwt, jwks, now):
    """Returns (claims, error). error is None when the token is cryptographically valid."""
    if not isinstance(jwt, str) or jwt.count('.') != 2:
        return None, 'jwt_structure'
    p0, p1, p2 = jwt.split('.')
    try:
        hdr = json.loads(b64d(p0))
        claims = json.loads(b64d(p1))
        sig = b64d(p2)
    except Exception:
        return None, 'jwt_decode'
    if hdr.get('alg') != 'RS256':
        return claims, 'alg_not_rs256'
    kid = hdr.get('kid')
    keys = [k for k in (jwks or {}).get('keys', [])
            if k.get('kid') == kid and k.get('alg') == 'RS256' and k.get('kty') == 'RSA']
    if not keys:
        return claims, 'kid_not_in_jwks'
    n = int_from_b64u(keys[0]['n'])
    e = int_from_b64u(keys[0]['e'])
    try:
        ok = pkcs1_sha256_verify(n, e, (p0 + '.' + p1).encode(), sig)
    except Exception:
        return claims, 'signature_error'
    if not ok:
        return claims, 'signature_invalid'
    if claims.get('iss') != ISS:
        return claims, 'iss_mismatch'
    exp = claims.get('exp')
    if not isinstance(exp, (int, float)):
        return claims, 'exp_missing'
    if exp <= now:
        return claims, 'token_expired'
    return claims, None


def match(op, expected, actual):
    if not isinstance(actual, str):
        return False
    if op == 'StringEquals':
        return expected == actual
    if op == 'StringLike':
        pat = '^' + re.escape(expected).replace(r'\*', '.*').replace(r'\?', '.') + '$'
        return re.match(pat, actual) is not None
    return False


def evaluate_policy(pol, claims):
    """AWS-style audience + subject conditions, plus optional claim conditions."""
    aud = claims.get('aud')
    if isinstance(aud, list):
        aud_ok = pol.get('aud') in aud
    else:
        aud_ok = aud == pol.get('aud')
    if not aud_ok:
        return 'Deny', 'aud_mismatch'
    sub = pol.get('sub')
    if sub and not match(sub.get('op', 'StringEquals'), sub.get('value', ''), claims.get('sub')):
        return 'Deny', 'sub_mismatch'
    for claim, cond in (pol.get('claims') or {}).items():
        if not match(cond.get('op', 'StringEquals'), cond.get('value', ''), claims.get(claim)):
            return 'Deny', 'claim_mismatch:' + claim
    return 'Allow', 'all_conditions_matched'


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = 'e160-r3-mocksts/1'
    jwks = None
    jwks_error = ''
    policies = {}
    log_path = ''

    def _json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split('?')[0] == '/health':
            self._json(200, {'ok': True, 'jwks': 'ok' if self.jwks else 'fail',
                             'jwks_error': self.jwks_error,
                             'policies': sorted(self.policies.keys())})
        else:
            self._json(404, {'error': 'not_found'})

    def do_POST(self):
        if self.path.split('?')[0] != '/assume':
            self._json(404, {'error': 'not_found'})
            return
        n = int(self.headers.get('Content-Length') or 0)
        if n <= 0 or n > 200000:
            self._json(400, {'error': 'bad_length'})
            return
        try:
            req = json.loads(self.rfile.read(n).decode())
            jwt = req['token']
            pid = req['policy']
            offset = int(req.get('clock_offset_s', 0))
            if abs(offset) > 3600:
                raise ValueError('offset range')
        except Exception:
            self._json(400, {'error': 'bad_request'})
            return
        pol = self.policies.get(pid)
        if not pol:
            self._json(400, {'error': 'unknown_policy', 'policy': pid})
            return
        now = int(time.time())
        claims, verr = verify_jwt(jwt, self.jwks, now + offset)
        out = {'policy': pid, 'policy_name': pol.get('name'), 'provider': pol.get('provider'),
               'clock_offset_s': offset, 'mock': True, 'token_written': 'no'}
        if verr:
            out.update({'decision': 'Deny', 'reason': verr, 'credential_issued': 'no'})
        else:
            decision, reason = evaluate_policy(pol, claims)
            out.update({'decision': decision, 'reason': reason,
                        'iss': claims.get('iss'), 'aud': claims.get('aud'),
                        'sub': claims.get('sub'), 'repository': claims.get('repository'),
                        'repository_owner': claims.get('repository_owner'),
                        'ref': claims.get('ref'), 'environment': claims.get('environment'),
                        'job_workflow_ref': claims.get('job_workflow_ref'),
                        'run_id': claims.get('run_id'),
                        'exp_minus_iat': (claims.get('exp', 0) - claims.get('iat', 0)),
                        'credential_issued': 'yes' if decision == 'Allow' else 'no'})
            if decision == 'Allow':
                out['credential'] = {
                    'mock': True,
                    'not_a_real_credential': True,
                    'provider': pol.get('provider'),
                    'access_key_id': 'ASIAE160R3MOCKONLY',
                    'session_token_chars': 0,
                    'expiration_epoch': now + 900,
                    'note': 'synthetic decision artefact; never transmitted, never usable'}
        try:
            with open(self.log_path, 'a') as f:
                f.write(json.dumps({k: v for k, v in out.items() if k != 'credential'}) + '\n')
        except Exception:
            pass
        self._json(200, out)

    def log_message(self, *a):
        pass


def main():
    args = [a for a in sys.argv[1:] if not a.startswith('--')]
    jwks_file = None
    if '--jwks-file' in sys.argv:
        jwks_file = sys.argv[sys.argv.index('--jwks-file') + 1]
    policies_path, port_file, log_path = args[0], args[1], args[2]
    with open(policies_path) as f:
        Handler.policies = json.load(f)['policies']
    Handler.log_path = log_path
    try:
        Handler.jwks = load_jwks(jwks_file)
    except Exception as e:
        Handler.jwks = None
        Handler.jwks_error = type(e).__name__ + ':' + str(e)[:160]
    srv = socketserver.ThreadingTCPServer(('127.0.0.1', 0), Handler)
    srv.daemon_threads = True
    with open(port_file, 'w') as f:
        f.write(str(srv.server_address[1]))
    print('mocksts listening on 127.0.0.1:%d jwks=%s policies=%s'
          % (srv.server_address[1], 'ok' if Handler.jwks else 'FAIL',
             ','.join(sorted(Handler.policies))), flush=True)
    srv.serve_forever()


if __name__ == '__main__':
    main()
