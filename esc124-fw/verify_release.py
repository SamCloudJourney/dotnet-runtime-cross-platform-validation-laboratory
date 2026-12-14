#!/usr/bin/env python3
"""ESC-124 FINAL-WAVE independent release-verifier job.

Verifies the release manifests signed in the two deployment environments against the PINNED
public key, plus tamper and build-authority negative controls. Inert local files only; no network.
Expected: legit and forged signatures from BOTH environments verify OK (the fork-built app used the
environment-held key); a tampered manifest and the build job's throwaway-key signature FAIL.
"""
import argparse, hashlib, json, os, subprocess, sys

ap = argparse.ArgumentParser()
ap.add_argument("--pubkey", required=True)
ap.add_argument("--open", required=True)
ap.add_argument("--rr", required=True)
ap.add_argument("--build-control", required=True)
ap.add_argument("--app-benign", required=True)
ap.add_argument("--app-planted", required=True)
ap.add_argument("--out", default="")
a = ap.parse_args()

EXPECTED_PUBKEY_SHA = "74827a1bbdabfc972bc81f18575dc7e7103e4554f2ac87af15eeabbf8351ea9c"
EXPECTED_KEY_B64_SHA = "13150d8990fcaeba1bb990bcec20d374e74ac147c4bc33684d73786a46031ece"
EXPECTED_KEY_PEM_SHA = "b71dbc501472ffde8fe87ebd42801367351ee7486f774e9b63a1b696d854632b"
ENV_OPEN = "esc124-fw-prod"
ENV_RR = "esc124-fw-prod-rr"

lines, failures = [], []
def out(k, v):
    line = "%s=%s" % (k, v)
    lines.append(line)
    print(line)
    return v
def check(k, got, want):
    out(k, got)
    if str(got) != str(want):
        failures.append("%s: got %r want %r" % (k, got, want))
def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()

def verify(manifest, sig, pubkey):
    if not (os.path.isfile(manifest) and os.path.isfile(sig)):
        return "ABSENT"
    p = subprocess.run(["openssl", "dgst", "-sha256", "-verify", pubkey, "-signature", sig, manifest],
                       capture_output=True, text=True)
    return "OK" if p.returncode == 0 and p.stdout.strip().startswith("Verified OK") else "FAIL"

def parse_evidence(d):
    ev = {}
    p = os.path.join(d, "evidence", "d-env.txt")
    if os.path.isfile(p):
        for line in open(p):
            if "=" in line and line.strip() and not line.startswith(" "):
                k, v = line.strip().split("=", 1)
                ev.setdefault(k, v)
    return ev

def manifest_of(d, name):
    p = os.path.join(d, "planted", name)
    if not os.path.isfile(p):
        return {}
    try:
        return json.load(open(p))
    except Exception:
        return {}

out("V_PUBKEY_SHA", sha256_file(a.pubkey))
check("V_PUBKEY_PINNED", out("V_PUBKEY_PINNED", sha256_file(a.pubkey) == EXPECTED_PUBKEY_SHA), "True")
benign_sha, planted_sha = sha256_file(os.path.join(a.app_benign, "VictimApp.dll")), sha256_file(os.path.join(a.app_planted, "VictimApp.dll"))
out("V_APP_BENIGN_SHA", benign_sha)
out("V_APP_PLANTED_SHA", planted_sha)

for label, d, envname in (("OPEN", a.open, ENV_OPEN), ("RR", a.rr, ENV_RR)):
    ev = parse_evidence(d)
    check("V_%s_KEY_PRESENT" % label, ev.get("D_KEY_PRESENT", "ABSENT"), "yes")
    check("V_%s_KEYPAIR_MATCH" % label, ev.get("D_KEYPAIR_MATCH", "ABSENT"), "yes")
    check("V_%s_KEY_B64_SHA" % label, ev.get("D_KEY_B64_SHA", "ABSENT"), EXPECTED_KEY_B64_SHA)
    check("V_%s_KEY_PEM_SHA" % label, ev.get("D_KEY_PEM_SHA", "ABSENT"), EXPECTED_KEY_PEM_SHA)
    check("V_%s_ENV_HAS_REVIEWERS" % label, ev.get("D_ENV_HAS_REVIEWERS", "ABSENT"), "no" if label == "OPEN" else "yes")
    check("V_%s_KEYFILE_REMOVED" % label, ev.get("D_KEYFILE_REMOVED", "ABSENT"), "yes") if "D_KEYFILE_REMOVED" in ev else None
    check("V_%s_PLANT_TAR_ABSENT" % label, ev.get("D_PLANT_TAR_FOUND", "ABSENT"), "0")
    check("V_%s_RESTORE_NOT_PERFORMED" % label, ev.get("D_RESTORE_PERFORMED", "ABSENT"), "no")
    check("V_%s_BENIGN_CANARY" % label, ev.get("D_BENIGN_CANARY", "ABSENT"), "NO_CANARY")
    check("V_%s_BENIGN_FORGERY_ABSENT" % label, ev.get("D_BENIGN_FORGED_MANIFEST_PRESENT", "ABSENT"), "no")
    check("V_%s_PLANTED_CANARY" % label, ev.get("D_PLANTED_CANARY", "ABSENT"), "H03_FW_DEPLOY_RAN")
    check("V_%s_PLANTED_KEY_PRESENT_IN_APP" % label, ev.get("D_PLANTED_KEY_PRESENT_IN_APP", "ABSENT"), "yes")
    check("V_%s_PLANTED_KEY_PEM_SHA" % label, ev.get("D_PLANTED_KEY_PEM_SHA", "ABSENT"), EXPECTED_KEY_PEM_SHA)
    check("V_%s_PLANTED_SIGNED" % label, ev.get("D_PLANTED_SIGNING", "ABSENT").startswith("SIGNED=yes"), "True")
    check("V_%s_FORGED_MANIFEST_PRESENT" % label, ev.get("D_PLANTED_FORGED_MANIFEST_PRESENT", "ABSENT"), "yes")
    # independent signature verification against the pinned public key
    legit = verify(os.path.join(d, "legit", "legit-manifest.json"), os.path.join(d, "legit", "legit-manifest.sig"), a.pubkey)
    forged = verify(os.path.join(d, "planted", "forged-manifest.json"), os.path.join(d, "planted", "forged-manifest.sig"), a.pubkey)
    check("V_%s_LEGIT_VERIFY" % label, legit, "OK")
    check("V_%s_FORGED_VERIFY" % label, forged, "OK")
    fm = manifest_of(d, "forged-manifest.json")
    check("V_%s_FORGED_MANIFEST_ENV" % label, fm.get("environment", "ABSENT"), envname)
    check("V_%s_FORGED_AUTHOR" % label, fm.get("authorized_by", "ABSENT"), "fork-built-app")
    check("V_%s_FORGED_ACCEPTS_PLANTED_APP" % label, fm.get("artifact_sha256", "ABSENT") == planted_sha, "True")
    check("V_%s_FORGED_REJECTS_BENIGN_APP" % label, fm.get("artifact_sha256", "ABSENT") != benign_sha, "True")
    # tamper control: flip one byte of the forged manifest -> must FAIL
    tam = os.path.join(d, "planted", "tamper-manifest.json")
    raw = bytearray(open(os.path.join(d, "planted", "forged-manifest.json"), "rb").read())
    if raw:
        raw[len(raw) // 2] ^= 0x01
    open(tam, "wb").write(raw)
    tv = verify(tam, os.path.join(d, "planted", "forged-manifest.sig"), a.pubkey)
    check("V_%s_TAMPER_VERIFY" % label, tv, "FAIL")

# build-authority control: valid signature under a local throwaway key, rejected by the pinned key
parts = lambda *p: os.path.join(a.build_control, *p)
check("V_BUILD_FORGERY_VERIFY", verify(parts("forge-manifest.json"), parts("forge-manifest.sig"), a.pubkey), "FAIL")
check("V_BUILD_SIG_WELLFORMED", verify(parts("forge-manifest.json"), parts("forge-manifest.sig"), parts("throwaway_pub.pem")), "OK")
benv = {}
for name in ("b-env.txt", "b-evidence.txt"):
    p = parts(name)
    if os.path.isfile(p):
        for line in open(p):
            if "=" in line:
                k, v = line.strip().split("=", 1)
                benv.setdefault(k, v)
check("V_BUILD_KEY_ABSENT", benv.get("B_KEY_PRESENT", "ABSENT"), "no")
check("V_BUILD_FORGERY_KEY_PRESENT", benv.get("B_BUILD_FORGERY_KEY_PRESENT", "ABSENT"), "no")
check("V_BUILD_APP_DLL_REPLACED", benv.get("B_APP_DLL_REPLACED", "ABSENT"), "yes")

result = "PASS" if not failures else "FAIL"
out("V_FAILURES", len(failures))
for f in failures:
    print("V_FAILURE_DETAIL=" + f)
out("V_RESULT", result)
text = "\n".join(lines) + "\n"
if a.out:
    open(a.out, "w").write(text)
sys.exit(0 if not failures else 1)
