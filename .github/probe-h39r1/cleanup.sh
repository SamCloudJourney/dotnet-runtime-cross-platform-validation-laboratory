#!/usr/bin/env bash
# H39 R1 teardown — remove the ephemeral second principal and the lab directory.
set -u
P() { printf 'H39R1|%s\n' "$*"; }
sudo userdel -r h39att >/dev/null 2>&1
P "TEARDOWN_USERDEL_RC=$?"
id h39att >/dev/null 2>&1
P "TEARDOWN_USER_PRESENT_RC=$? (1 = removed)"
rm -rf "$HOME/h39r1" "$HOME/.microsoft/usersecrets" "$HOME/.aspnet/dev-certs" 2>/dev/null
P "TEARDOWN_WORK_PRESENT=$([ -d "$HOME/h39r1" ] && echo 1 || echo 0)"
P "TEARDOWN_DONE=1"
