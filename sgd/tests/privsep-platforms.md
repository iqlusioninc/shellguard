# Exercise privilege separation on macOS and Windows

Ordinary tests run every role under one account. They cover the exchange,
the deadlines and the cleanup, but not the boundary between accounts. These
two scripts use three real accounts. **Run them in a disposable VM, or on a
machine whose owner agreed to temporary test accounts.** Both pass
on the disposable runners of `.github/workflows/privsep-platforms.yml`.

Each script refuses to start if one of its names is taken, and at the end
removes only what it created. Both use loopback and disposable keys.

## macOS

```sh
cargo build --release --locked -p shellguard -p sgd
sudo sgd/tests/privsep-macos.sh target/release/sg target/release/sgd
```

It creates the hidden users `sglab-guard`, `sglab-timer` and `sglab-job`, the
group `sglab-tty` and `/Library/ShellGuardLab`.

## Windows

From an elevated prompt, with `sg.exe`, `sgd.exe` and `console.exe` in one
directory. The last is the `console` example of the `shellguard` crate.

```powershell
powershell -ExecutionPolicy Bypass -File sgd\tests\privsep-windows.ps1 -Programs C:\path\to\bin
```

It creates the same three local users, a scheduled task named `sglab` that
runs as SYSTEM, and a `ShellGuardLab` directory under each of
`%ProgramFiles%`, `%ProgramData%` and `%TEMP%`.

## What they check

| Check | macOS | Windows |
| --- | --- | --- |
| A command runs under the login account | yes | yes |
| The job cannot read the listener's key | yes | yes |
| Background processes end with the slot | yes | yes |
| The job ends when the monitor is lost | stopped with `SIGSTOP` | killed |
| The job ends when the listener is killed | yes | yes |
| An interactive shell gets a usable terminal | yes | yes, and resizes it |
| The ceiling ends an idle worker | yes | yes |
| Every role ends with the supervisor | no | yes |
