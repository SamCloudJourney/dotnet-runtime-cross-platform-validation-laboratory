# E151 R3 — non-destructive credential sink without sshd (collect-linux root write)

Owner-authorized Aeora public runner only. One workflow run, one factor (the traced
process's `comm`), the R1/R2 controls plus three sink shapes aimed at the R2 bound
("the /etc/shadow write is a destructive full-file replacement").

| Arm | comm | operator arg | sink | expected |
|---|---|---|---|---|
| control0 | `dotnet` | (none) | — | output in `/root`; no attacker-path write; `su` with the injected password denied |
| control1 | `/tmp/dhcC1/x` | `-o /root/explicit.nettrace` | — | explicit path honoured; no attacker-path write; `su` denied |
| passwd | `/tmp/dhcP/x` | (none) | `/etc/passwd` | constructive rewrite: every original entry + ONE new uid-0 line; `su r3root`/`login r3root`; root-only token readback; pipeline artifact tamper |
| sudoers | `/tmp/dhcS/x` | (none) | `/etc/sudoers.d/e151r3` | NEW drop-in file; strict parser rejects the binary prelude; no rule applied |
| shadow | `/tmp/dhcD/x` | (none) | `/etc/shadow` | R2 destructive replacement, then the root command repairs it from `/etc/shadow-`: residual diff = root's line only |

Why the passwd arm is the round's point: `/etc/passwd` is world-readable, so the
attacker process knows its exact content before the attack. It appends one line
and maps the complete file back through the perf mmap filename (multi-part), so
the root recorder writes a **valid, complete** passwd file — the original entries
are not lost, `/etc/shadow` is untouched, and the new account is non-shadowed
(the hash sits in the passwd field; `pam_unix` uses `get_pwd_hash()`'s
`pw_passwd` branch). The net change is +/- 0 original lines and +1 new uid-0
line.

`repro.sh` modes: `setup`, `env`, `arms`, `verdict`, `teardown`.
The runner is an ephemeral GitHub-hosted VM; the modified `/etc/passwd`,
`/etc/shadow` and the sudoers drop-in are restored/removed by the armed root
watchdogs and by `repro.sh teardown`. The token/artifact fixtures are synthetic
files generated in-run under `/root/r3` and `/tmp/r3/stage`; no repository secret
is read. The downstream job downloads the uploaded artifact from a fresh VM and
reports whether the root-context tamper reached the pipeline output.
