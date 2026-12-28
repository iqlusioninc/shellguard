# Rex client to ShellGuard server (prototype)

Use one ShellGuard shell from an unmodified Rex client,
with no Rex server on the remote machine. **This is an experiment. It is not
packaged, reviewed or supported.**

```text
rex client -> local Unix socket -> rex_bridge.py -> sg -> sgd
```

`sgd` and the ShellGuard protocol are unchanged. The bridge drives the shell
with `sg --json` and holds its only attachment. Login, expiry, idle timeout
and `no_new_privs` work as they do without it.

```sh
mkdir -m 700 -p ~/.cache/rex-bridge
python3 rex_bridge.py --listen ~/.cache/rex-bridge/sock --name work alice@host -- sg
rex -S unix://$HOME/.cache/rex-bridge/sock capture -s work
```

Stop the bridge to detach. Add `--resume` to come back to the same shell.
Start the listener with `sgd --scrollback-lines 1000` to have scrollback.

## From another machine

Rex can reach a socket over ordinary SSH. Run the bridge on a machine that
stays on and has `sshd`. It does not need Rex:

```sh
rex -S ssh://alice@bridge-host/home/alice/.cache/rex-bridge/sock ls
```

Rex runs `ssh -L` to that socket. The test does this with a real `sshd`.
Rex for iPhone and iPad also connects over SSH, but **it has not been tried**.
It may not accept a socket path in the address, or may call methods that the
bridge does not have.

The bridge machine holds the ShellGuard signing key and sees the terminal in
the clear. Whoever can log in there as that user can use the shell.

## How it works

A Rex terminal stream begins with a snapshot in Ghostty's format. The bridge
always sends the same blank one, recorded from Rex 1.1.0-preview.2, followed
by the terminal's size. It scrolls retained rows off the top as plain text,
so they land in the client's own scrollback, then draws the newest image. A
slow or returning client needs only the rows it missed and that image.

Anyone who can open the socket can use the shell. It is mode `0600` in a
directory that must be `0700`, and the bridge checks the caller's UID.

## Limits

- One shell. No new sessions, windows or splits.
- Scrollback has no colors. A resize, a clear or a full-screen program
  replaces it with what the server still keeps.
- At most 200 columns by 80 rows. Larger requests are capped.
- No clipboard, links, images, mouse, titles, file transfer or bell.
- If `sg` is killed, resuming takes about 15 seconds while the server waits
  out the old attachment. Input is refused meanwhile and never queued.
- Linux only. It speaks API revision 64 and implements only the methods the
  `rex` commands and a small streaming client needed. **The Rex apps have not
  been tried** and may call others. The log names each refused method.

## Test

`B=DIR test.sh` uses throwaway keys, a throwaway `sgd`, a throwaway `sshd` and
a throwaway Rex server. It replays the bridge's stream in a real Rex terminal
and compares the text. `DIR` holds release builds of `sg` and `sgd`.
