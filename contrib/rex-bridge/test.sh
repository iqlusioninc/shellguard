#!/bin/bash
# Drive the bridge with the real `rex` program and a streaming client, using
# throwaway keys, a throwaway sgd and a throwaway Rex server for comparison.
# Usage: B=<dir with sg and sgd> test.sh
set -u; umask 077; HERE=$(dirname "$(readlink -f "$0")"); B=${B:?}; REX=${REX:-$HOME/.local/bin/rex}
for v in $(env | grep '^REX_' | cut -d= -f1); do unset "$v"; done
D=$(mktemp -d -p "${LAB:-$HOME/.cache}" rexbridge.XXXX); cd "$D" || exit 1; mkdir home run socks
P=$((53000+RANDOM%900)); caps=(setpriv --inh-caps=-all --ambient-caps=-all)
e=(env -i PATH=/usr/bin:/bin HOME="$D/home" USER="$USER" XDG_RUNTIME_DIR="$D/run" XDG_CONFIG_HOME="$D/home/c" XDG_STATE_HOME="$D/home/s" SHELL=/bin/sh TERM=xterm-256color REX_AUTOSTART=0)
R=$D/run/rex/server.sock
cleanup() { kill "${bridge:-}" 2>/dev/null; sleep 1; "${e[@]}" "$REX" -S "unix://$R" server stop >/dev/null 2>&1; sleep 1; kill $(jobs -p) 2>/dev/null; wait 2>/dev/null; cd /; rm -rf "$D"; }
trap cleanup EXIT
{ "${caps[@]}" "$B/sg" --config-dir a init; "${caps[@]}" "$B/sgd" --config-dir b init; } >/dev/null
cp a/public.key b/peer.pub; cp b/public.key a/peer.pub
ssh-keygen -q -t ed25519 -N '' -f ca; cp ca.pub b/ca.pub; ssh-keygen -q -t ed25519 -N '' -f a/sign
ssh-keygen -q -s ca -I bridge -n "$USER" -V +30m -O clear -O permit-pty a/sign.pub
# A background job ignores Ctrl-C, and sgd before #72 passes that on to shells.
"${caps[@]}" env --default-signal=INT,QUIT "${e[@]}" "$B/sgd" --config-dir "$D/b" --user-ca "$D/b/ca.pub" --listen 127.0.0.1:$P --scrollback-lines 1000 2>sgd.log &
sleep .5; S=$D/socks/rex.sock
start() { "${caps[@]}" "${e[@]}" python3 -I "$HERE/rex_bridge.py" --listen "$S" --name lab "$@" "$USER@127.0.0.1" -- "$B/sg" --config-dir "$D/a" -i "$D/a/sign" -p $P 2>>bridge.log & bridge=$!; for _ in {1..150}; do grep -q "serving" bridge.log && return; sleep .1; done; echo "bridge did not start"; cat bridge.log sgd.log; exit 1; }
start
rex() { timeout 15 "${e[@]}" "$REX" -S "unix://$S" "$@" 2>&1; }
ok() { if [[ "$2" == *"$3"* ]]; then echo "PASS $1"; else echo "FAIL $1: wanted [$3] got [$2]"; fi; }
echo "== the real rex command line"
ok "ls" "$(rex ls)" lab
ok "server status" "$(rex server status)" "revision 64"
ok "block ls" "$(rex block ls -s lab)" running
rex send -s lab 'echo sum-$((40+2))'; rex send-key -s lab Enter; sleep .5; ok "send, send-key, capture" "$(rex capture -s lab)" $'\nsum-42\n'
rex send -s lab --submit 'echo "pasted-$((1+2))"'; sleep .5; ok "send --submit" "$(rex capture -s lab)" pasted-3
ok "an unsupported command is refused" "$(rex split -s lab)" "ShellGuard's Rex bridge has no"
ok "ls still works afterwards" "$(rex ls)" lab
"${e[@]}" "$REX" -S "unix://$R" server run --restore=false --state-dir "$D/home/state" >rexsrv.log 2>&1 &
for _ in {1..50}; do [[ -S $R ]] && break; sleep .1; done
SGPID() { pgrep -P $bridge -f "$B/sg "; }; export -f SGPID; 
echo "== Rex over real SSH, as from another machine"
ssh-keygen -q -t ed25519 -N '' -f host; ssh-keygen -q -t ed25519 -N '' -f user; cp user.pub authorized; Q=$((P+1000))
printf '%s\n' "ListenAddress 127.0.0.1:$Q" "HostKey $D/host" "AuthorizedKeysFile $D/authorized" "PidFile none" "UsePAM no" "StrictModes no" "PasswordAuthentication no" >sshd.conf
/usr/sbin/sshd -D -f "$D/sshd.conf" 2>sshd.log & mkdir bin
printf '#!/bin/sh\nexec /usr/bin/ssh -F none -i %s -o IdentitiesOnly=yes -o UserKnownHostsFile=%s -o StrictHostKeyChecking=accept-new "$@"\n' "$D/user" "$D/known" >bin/ssh; chmod 700 bin/ssh; sleep .5
over() { timeout 20 "${e[@]}" PATH="$D/bin:/usr/bin:/bin" "$REX" -S "ssh://$USER@127.0.0.1:$Q$S" "$@" 2>&1; }
ok "ls over ssh" "$(over ls)" lab
over send -s lab --submit 'echo ssh-$((4+5))'; sleep .5; ok "send and capture over ssh" "$(over capture -s lab)" ssh-9
echo "== a streaming client"; timeout 200 "${e[@]}" python3 -I "$HERE/stream_test.py" "$S" "$R" "$bridge" "$B/sg" "$REX"
echo "== stop and resume the bridge"
rex send -s lab --submit 'marker=kept-$$; echo $marker'; sleep .5; m=$(rex capture -s lab | grep -o 'kept-[0-9]*$' | tail -1)
kill $bridge; wait $bridge; [[ -e $S ]] && echo "FAIL socket left behind"; : >bridge.log
start --resume; rex send -s lab --submit 'clear; echo again-$marker'; sleep .5; ok "same shell after a restart ($m)" "$(rex capture -s lab)" "again-$m"
rex send -s lab --submit 'exit 0'; sleep 2; ok "ended shell refuses input" "$(rex send -s lab x)" ended
echo "-- bridge log"; tail -5 bridge.log
