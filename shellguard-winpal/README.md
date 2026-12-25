# shellguard-winpal

Safe wrappers for the Win32 calls that ShellGuard needs on Windows. Every
other ShellGuard crate forbids unsafe code. This crate holds the exception
and contains no protocol, authorization or session logic. It is empty on
other platforms.

| Module | Purpose |
| --- | --- |
| `dir` | Open, stage and publish files relative to one checked directory |
| `fs` | Open a trusted file without following links. Create owner-only files and directories |
| `security` | Check the owner and access list of an open handle |
| `identity` | Name the account of the current process token and detect elevation |
| `console` | Save and restore console modes, read keys, handle Ctrl-C and close events |
| `stdio` | Wait on standard input and replace standard handles |
| `pipe` | Create private pipes whose service end never blocks |
| `channel` | Exchange whole records with another process over a private pipe |
| `logon` | Obtain the token of a local account, load its profile |
| `process` | Start a native program inside a job object with only the handles it needs |
| `pty` | Create, resize and close a pseudoconsole |
| `wait` | Wait for events, timers and process exits. Read a clock that includes sleep |
| `net` | Stop Windows from reporting ICMP errors as UDP receive failures |
