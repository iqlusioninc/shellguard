# cap-async

Small Unix file capabilities for a host that already runs Tokio. The
caller chooses a trusted, open `cap_std::fs::Dir` and a single literal
filename. The library has no path walker, credential store or networking
dependency. It accepts a byte count up front and uses 16 KiB blocks.

- Create a `Pool` inside the runtime with a check that can run on any
  thread. Every selected file retains that check for its lifetime. Use it
  for deadlines and revocation. Configure the blocking thread limit on
  the runtime and bound the number of transfers in the application.
- Open a `Source` to read a regular file in order. Each `read` returns
  the same capability with the next block. Read through the empty block
  that confirms EOF at the agreed length.
- Open a `Target` to select a destination. Call `stage`, fill the whole
  slice returned by `block`, and call `write` until no bytes remain.
  `finish` flushes the file and returns a single-use `Publication`.
- Keep that publication on the owner thread. `commit` checks the
  directory and original policy, then runs the owner's final check
  immediately before linking the file without replacing an existing name.

Cancelling queued work requests its removal. A running write can still
finish on the private staging file. The write task receives only the open
file and buffer. It cannot publish a result. Dropping an unfinished stage
or publication requests removal of the temporary name.

Keep the parent directory private for the whole operation. Mode checks
cannot exclude a writer with the same UID, and a pinned source can still
change in place. Revocation cannot undo an effect already in progress.
Cleanup is best effort and publication provides no crash durability.
See [the tests](tests/files.rs) for a complete copy and cancellation.
