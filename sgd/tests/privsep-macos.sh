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
host=sglab-job@$addr
names=(sglab-guard sglab-timer sglab-job sglab-tty)

die() {
    echo "FAILED: $*" >&2
    if [[ -e $lab/log ]]; then
        # Cleanup adds to the same log. Show first what was there before it.
        echo "--- supervisor log and processes at the failure" >&2
        cat "$lab/log" >&2
        ps -axo pid=,ppid=,stat=,user=,command= | grep -E 'sglab|ShellGuardLab' | grep -v grep >&2
        echo "--- cleanup" >&2
    fi
    exit 1
}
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

supervisor= client=
cleanup() {
    status=$?
    trap - EXIT
    set +e
    for pid in $client $supervisor; do
        kill "$pid" 2>/dev/null
        wait "$pid" 2>/dev/null
    done
    if ((status)) && [[ -e $lab/log ]]; then tail -n 5 "$lab/log" >&2; fi
    for i in 0 1 2 3; do
        # Nothing used these numbers before this script.
        pkill -KILL -U $((id + i))
        dscl . -delete "/Users/${names[i]}" >/dev/null 2>&1
        dscl . -delete "/Groups/${names[i]}" >/dev/null 2>&1
        for kind in Users Groups; do
            if dscl . -read "/$kind/${names[i]}" >/dev/null 2>&1; then
                echo "FAILED: ${names[i]} was not removed" >&2
                status=1
            fi
        done
    done
    rm -rf "$lab" || status=1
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
# Bound every client. macOS has no timeout(1). A bare host would log in as
# the user running this script, and the default command limit of a day would
# exceed the slot's ceiling.
sg=("$lab/sg" --config-dir "$lab/client" -i "$lab/client/id")
bounded=(perl -e 'alarm 40; exec @ARGV or exit 126')
job() { "${bounded[@]}" "${sg[@]}" --timeout 30 "$host" -- "$@" </dev/null; }
# The listener ends once the client has confirmed the result.
ended() {
    for ((n = 0; n < 300; n++)); do
        if ! kill -0 "$supervisor" 2>/dev/null; then
            wait "$supervisor" || true
            supervisor=
            return 0
        fi
        sleep 0.1
    done
    die "the supervisor did not end"
}
job_processes() { ps -axo user=,pid=,command= | awk '$1 == "sglab-job"'; }
no_job() {
    for ((n = 0; n < 100; n++)); do
        [[ -n $(job_processes) ]] || return 0
        sleep 0.1
    done
    job_processes >&2
    die "$1"
}
job_shows() {
    for ((n = 0; n < 100; n++)); do
        ! job_processes | grep "$1" >/dev/null || return 0
        sleep 0.1
    done
    die "no login process shows '$1'"
}

start 120
[[ $(job /usr/bin/id -un) == sglab-job ]] || die "a command runs under the wrong account"
ended; no_job "a finished slot left processes"
echo "ok - a command runs under the login account"

# Tell a refusal from a missing file or a failed connection. Count what
# arrives on stdout and never print it.
[[ -s $lab/server/private.key ]] || die "there is no key to protect"
start 120
code=0
job /bin/cat "$lab/server/private.key" 2>"$lab/errors" | wc -c >"$lab/count" || code=$?
[[ $(tr -d ' ' <"$lab/count") == 0 ]] || die "the job read the listener's key"
[[ $code == 1 ]] && grep -q 'private.key: Permission denied' "$lab/errors" || {
    cat "$lab/errors" >&2
    die "expected an explicit refusal, got code $code"
}
ended; no_job "a finished slot left processes"
echo "ok - the job cannot read the listener's key"

start 120
code=0
job /bin/sh -c 'sleep 600 & sleep 600 >/dev/null 2>&1 & exit 3' >/dev/null || code=$?
[[ $code == 3 ]] || die "expected exit code 3, got $code"
ended; no_job "background processes outlived the slot"
echo "ok - background processes end with the slot"

for role in slot-monitor privsep; do
    start 120
    # The job itself counts its launches in a file of the login account.
    launches=$lab/sglab-job/launches-$role
    # sg closes its own stderr at the end of the remote one. Later messages
    # only reach a log file.
    messages=$lab/client/messages-$role
    # Run it directly, so that $! is the client and not a subshell.
    "${bounded[@]}" "${sg[@]}" --timeout 30 --log-file "$messages" "$host" -- \
        /bin/sh -c 'echo x >>"$0"; sleep 600 & sleep 600' "$launches" \
        </dev/null >/dev/null 2>"$lab/errors" &
    client=$! began=$SECONDS
    # Not just the shell, whose arguments contain the same text.
    job_shows ' sleep 600$'
    [[ $(cat "$launches") == x ]] || die "the job did not record its launch"
    account=sglab-timer signal=STOP
    [[ $role == slot-monitor ]] || account=sglab-guard signal=KILL
    pid=$(ps -axo pid=,ppid=,user=,command= |
        awk -v p="$supervisor" -v u="$account" -v r=" $role " '$2 == p && $3 == u && index($0, r) {print $1}')
    [[ $pid =~ ^[0-9]+$ ]] || die "cannot identify the $role process"
    kill -"$signal" "$pid"
    # All waits together stay below the command's own limit.
    no_job "the job survived the loss of its $role"
    if [[ $role == slot-monitor ]]; then
        # The listener is alive and must report the lost command. A failed
        # connection gives 255 as well, so check the reason and the time.
        code=0; wait "$client" || code=$?
        client=
        if [[ $code != 255 ]] || ! grep -q 'remote pipe I/O failed' "$messages"; then
            cat "$messages" "$lab/errors" >&2
            die "a lost monitor gave code $code"
        fi
        ((SECONDS - began < 30)) || die "the job may have reached its own limit"
        # Losing the monitor must end the job promptly, by either route.
        # macOS reports a stopped child to waitid even when asked only for
        # exited ones, so the supervisor usually acts before its watchdog.
        # A unit test in supervisor.rs covers the missed heartbeats.
        grep -q 'supervise: monitor ended, signal: 9' "$lab/log" || die "the supervisor kept its monitor"
        ! kill -0 "$pid" 2>/dev/null || die "the stopped monitor is still there"
    else
        kill "$client" 2>/dev/null || true
        wait "$client" 2>/dev/null || true
    fi
    client=
    [[ $(cat "$launches") == x ]] || die "expected exactly one launch"
    ended
    echo "ok - the job ends when its $role is sent SIG$signal"
done

# A headless runner has no terminal whose size expect could copy. Print
# results without spaces, which a repaint may replace with cursor moves.
cat > "$lab/shell.exp" <<'EXPECT'
set timeout 20
set env(TERM) xterm-256color
set stty_init "rows 40 columns 120"
proc want {pattern code} {
    expect {
        -re $pattern {}
        timeout {exit $code}
        eof {exit [expr {$code + 1}]}
    }
}
spawn {*}$argv
want {\$} 10
send -- "echo who=\$(id -un)\r"
want {who=sglab-job} 20
send -- "echo size=\$(stty size | tr ' ' x)\r"
want {size=40x120} 30
send -- "echo tty=\$(tty)\r"
want {tty=/dev/ttys[0-9]+} 40
send -- "test -r \$(tty) && test -w \$(tty) && echo reopen-\$((40 + 2))\r"
want {reopen-42} 50
send -- "exit\r"
expect {
    eof {}
    timeout {exit 60}
}
exit [lindex [wait] 3]
EXPECT
start 120
code=0
"${bounded[@]}" /usr/bin/expect "$lab/shell.exp" "${sg[@]}" "$host" </dev/null || code=$?
[[ $code == 0 ]] || die "interactive shell, step $code"
ended; no_job "the shell left processes"
echo "ok - an interactive shell runs on a terminal of the login account"

start 8
job_shows slot-worker
sleep 8
no_job "an idle worker outlived its ceiling"
kill "$supervisor" 2>/dev/null || true
ended
echo "ok - the ceiling ends an idle worker"
echo "PASSED: macOS privilege separation"
