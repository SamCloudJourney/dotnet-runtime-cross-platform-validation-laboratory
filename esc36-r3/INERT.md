# E143 R3 — INERTNESS STATEMENT (esc36-r3)

Everything under `esc36-r3/` is a **synthetic, inert laboratory probe** for the submitted
H04-DELEGATED-VERIFIER decision. It is safe to run on the public Aeora runner and it is safe for
anyone to replay.

- **Certificates** (synthetic CA, publisher A, publisher B, attacker self-signed S) are generated
  inside the job with `openssl`, live for 2 days, and are throwaway. No real CA, publisher key or
  organisation is represented.
- **Packages** are built in-job from a 9-line C# program. Their only behaviour is: print one canary
  line, print one payload tag, write one marker file. No network, no filesystem writes outside the
  job work directory and the marker path the harness sets.
- **Feed** is a loopback v3 file feed on `127.0.0.1:18836` serving in-job packages. Nothing leaves
  the runner; no public feed, credential or package is used.
- **Trust bundle**: the synthetic CA root is appended to the *job-local* SDK copy's
  `trustedroots/codesignctl.pem` and restored to its original bytes in-run on both trains; the
  served SDK on the host is not modified.
- **Configs** (parent policy, attacker config, victim-shaped configs, layout trees) are generated
  in-job. No real feed URL, credential or signing identity appears in any of them.
- **P4 layout arms** write `NuGet.Config` files only inside the job work directory (including an
  "above the repo root" synthetic directory). The runner-image user/machine config probe reads
  **key-presence booleans and hashes only** — never a value, never a credential line.
- **Local-tool arms** create a manifest and a local tool inside the job work directory; nothing is
  committed and no manifest is pushed.
- **Population census** reads public repositories through the GitHub REST API (one recursive tree per
  repo plus only the `NuGet.Config` blobs, to test for signature-policy keys). It installs nothing and
  writes nothing to those repos. It uses the workflow's **automatic read-only `GITHUB_TOKEN`**
  (`GH_TOKEN` in that job only) for those public reads; the token is never printed, hashed, stored or
  transmitted, and no other job receives it.
- **CI step-channel arms**: the payload appends one benign canary value to `$GITHUB_ENV` and one
  job-local directory to `$GITHUB_PATH`, then a later benign step prints the value and runs the PATH
  entry. No secret is requested by the workflow. The only ambient credential touched is the
  checkout-persisted `GITHUB_TOKEN` extraheader, and it is used **only** for a throwaway empty-tree
  ref create+delete in the `contents: write` job (RC recorded; the ref is deleted in the same step
  and the teardown verifies 404). The read-permission job is the control and is expected to be
  denied. No token is read, printed, hashed or transmitted.
- **Teardown**: the branch and every run created by the push are deleted and verified 404 after the
  single log capture; the two throwaway probe refs are verified absent
  (receipts in `evidence/teardown/TEARDOWN-R3.txt`).

If any of this looks unsafe to a reviewer, stop: the arms are designed to be boring on purpose.
