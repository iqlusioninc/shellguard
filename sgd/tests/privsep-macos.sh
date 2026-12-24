#!/bin/bash
# Exercise `sgd supervise` with three real accounts on macOS.
#   sudo sgd/tests/privsep-macos.sh SG SGD
# SG and SGD are the two built programs. This creates the accounts
# sglab-guard, sglab-timer and sglab-job, the group sglab-tty and the
# directory /Library/ShellGuardLab, and removes them again at the end.
# Prefer a disposable VM. See privsep-platforms.md.
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
lab=/Library/ShellGuardLab addr=127.0.0.1:51711
names=(sglab-guard sglab-timer sglab-job sglab-tty)

die() { echo "FAILED: $*" >&2; exit 1; }
[[ $(uname) == Darwin && $EUID == 0 && $# == 2 ]] || die "usage: sudo $0 SG SGD (macOS only)"
[[ -x $1 && -x $2 ]] || die "expected two programs"
[[ ! -e $lab ]] || die "$lab already exists"
for name in "${names[@]}"; do
    for kind in Users Groups; do
        ! dscl . -read "/$kind/$name" >/dev/null 2>&1 || die "$name already exists"
    done
done
id=7311
for i in 0 1 2 3; do
    ! dscl . -list /Users UniqueID | awk '{print $2}' | grep -qx $((id + i)) || die "UID in use"
    ! dscl . -list /Groups PrimaryGroupID | awk '{print $2}' | grep -qx $((id + i)) || die "GID in use"
done

supervisor=
cleanup() {
    status=$?
    trap - EXIT
    if [[ -n $supervisor ]]; then
        kill "$supervisor" 2>/dev/null || true
        wait "$supervisor" 2>/dev/null || true
    fi
    if ((status)) && [[ -e $lab/log ]]; then cat "$lab/log" >&2; fi
    for name in "${names[@]}"; do
        dscl . -delete "/Users/$name" 2>/dev/null || true
        dscl . -delete "/Groups/$name" 2>/dev/null || true
    done
    rm -rf "$lab"
    exit "$status"
}
trap cleanup EXIT

mkdir -m 755 "$lab"
install -o root -g wheel -m 755 "$1" "$lab/sg"
install -o root -g wheel -m 755 "$2" "$lab/sgd"
for i in 0 1 2 3; do
    name=${names[i]}
    dscl . -create "/Groups/$name" PrimaryGroupID $((id + i))
    [[ $name != sglab-tty ]] || continue
    dscl . -create "/Users/$name"
    dscl . -create "/Users/$name" UniqueID $((id + i))
    dscl . -create "/Users/$name" PrimaryGroupID $((id + i))
    dscl . -create "/Users/$name" UserShell /bin/sh
    dscl . -create "/Users/$name" NFSHomeDirectory "$lab/$name"
    dscl . -create "/Users/$name" IsHidden 1
    install -d -o "$((id + i))" -g "$((id + i))" -m 700 "$lab/$name"
done

# The client runs as root here only to keep the script short.
"$lab/sg" --config-dir "$lab/client" init >/dev/null
"$lab/sg" --config-dir "$lab/server" init >/dev/null
cp "$lab/client/public.key" "$lab/server/peer.pub"
cp "$lab/server/public.key" "$lab/client/peer.pub"
ssh-keygen -q -t ed25519 -N '' -f "$lab/ca"
ssh-keygen -q -t ed25519 -N '' -f "$lab/client/id"
ssh-keygen -q -s "$lab/ca" -I lab -n sglab-job -V -1m:+30m "$lab/client/id.pub"
cp "$lab/ca.pub" "$lab/server/user_ca.pub"
chown -R "$id:$id" "$lab/server"
subject=$(ssh-keygen -lf "$lab/client/id.pub" | awk '{print $2}')

start() {
    : > "$lab/log"
    "$lab/sgd" supervise --listener sglab-guard --monitor sglab-timer --login sglab-job \
        --tty-gid $((id + 3)) --subject "$subject" --max-seconds "$1" \
        -- --config-dir "$lab/server" --listen "$addr" 2>"$lab/log" &
    supervisor=$!
    for ((n = 0; n < 100; n++)); do
        ! grep -q '^Listening' "$lab/log" || return 0
        kill -0 "$supervisor" 2>/dev/null || break
        sleep 0.1
    done
    die "the listener did not start"
}
# Bound every client. macOS has no timeout(1).
sg() { perl -e 'alarm 40; exec @ARGV' "$lab/sg" --config-dir "$lab/client" -i "$lab/client/id" "$addr" "$@" </dev/null; }
ended() { wait "$supervisor" || true; supervisor=; }
job_processes() { ps -axo user=,command= | awk '$1 == "sglab-job"'; }
no_job() {
    for ((n = 0; n < 100; n++)); do
        [[ -n $(job_processes) ]] || return 0
        sleep 0.1
    done
    job_processes >&2
    die "$1"
}

start 120
[[ $(sg -- /usr/bin/id -un) == sglab-job ]] || die "a command runs under the wrong account"
ended; no_job "a finished slot left processes"
echo "ok 1 - a command runs under the login account"

start 120
! sg -- /bin/cat "$lab/server/private.key" >/dev/null 2>&1 || die "the job read the listener's key"
ended
echo "ok 2 - the job cannot read the listener's key"

start 120
sg -- /bin/sh -c 'sleep 600 & sleep 600 >/dev/null 2>&1 & exit 3' >/dev/null && code=0 || code=$?
[[ $code == 3 ]] || die "expected exit code 3, got $code"
ended; no_job "background processes outlived the slot"
echo "ok 3 - background processes end with the slot"

for role in slot-monitor privsep; do
    start 120
    sg -- /bin/sh -c 'sleep 600 & sleep 600' >/dev/null 2>&1 &
    client=$!
    for ((n = 0; n < 100; n++)); do
        job_processes | grep -q 'sleep 600' && break
        sleep 0.1
    done
    job_processes | grep -q 'sleep 600' || die "the job did not start"
    signal=KILL; [[ $role != slot-monitor ]] || signal=STOP
    pid=$(ps -axo pid=,ppid=,command= | awk -v p="$supervisor" -v r="$role" '$2 == p && index($0, r) {print $1}')
    [[ $pid =~ ^[0-9]+$ ]] || die "cannot identify the $role process"
    kill -"$signal" "$pid"
    no_job "the job survived the loss of its $role"
    kill "$client" 2>/dev/null || true
    wait "$client" 2>/dev/null || true
    kill "$supervisor" 2>/dev/null || true
    ended
    echo "ok - the job ends when its $role is sent SIG$signal"
done

start 120
perl -e 'alarm 40; exec @ARGV' /usr/bin/expect -c "
    set timeout 20
    spawn $lab/sg --config-dir $lab/client -i $lab/client/id $addr
    expect {\\$ } {} timeout {exit 2}
    send \"id -un; tty; stty size; test -r \\\$(tty) && echo reopen-ok\r\"
    expect {sglab-job} {} timeout {exit 3}
    expect -re {/dev/ttys[0-9]+} {} timeout {exit 4}
    expect {reopen-ok} {} timeout {exit 5}
    send \"exit\r\"
    expect eof" || die "interactive shell, step $?"
ended; no_job "the shell left processes"
echo "ok - an interactive shell runs on a terminal of the login account"

start 3
sleep 5
no_job "an idle worker outlived its ceiling"
echo "ok - the ceiling ends an idle worker"
echo "PASSED: macOS privilege separation"
