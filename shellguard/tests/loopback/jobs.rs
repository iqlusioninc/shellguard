//! Lose a signed job decision, forget the transport entirely and recover
//! through a fresh sg process with only the previously saved operation ID.

use super::*;
use shellguard_client::{
    jobs::Upload,
    login::{Admission, Login},
};
use shellguard_protocol::{
    Delivery, Hash, Link, LoginReply, Msg, SessionRequest, TestAction, account,
    auth::Identity as Signer,
    jobs::{JobRef, OperationId, Reply, Request, State, Summary},
    keys, parse_jobs, pipe,
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

impl Pair {
    fn jobs_listener(&self) -> Result<(Process, String)> {
        let mut daemon = Command::new(support::server());
        daemon.arg("--jobs");
        self.start_with(daemon)
    }

    fn jobs_client(&self, target: &str, key: &str) -> Command {
        let mut c = Command::new(SG);
        c.env_clear()
            .env("HOME", &self.client)
            .current_dir(&self.client)
            .args(["--config-dir", ".", "jobs", "-i", key, target]);
        c
    }

    fn jobs(&self, target: &str, args: &[&str]) -> Result<String> {
        let out = self.jobs_client(target, self.key).args(args).output()?;
        ensure!(out.status.success(), "{args:?} failed: {out:?}");
        Ok(String::from_utf8(out.stdout)?.trim().to_owned())
    }

    fn reject(&self, target: &str, key: &str, args: &[&str], reason: &str) -> Result<()> {
        let out = self.jobs_client(target, key).args(args).output()?;
        ensure!(
            !out.status.success()
                && out.stdout.is_empty()
                && String::from_utf8_lossy(&out.stderr).contains(reason),
            "{args:?}: {out:?}"
        );
        Ok(())
    }

    fn lose_decision(&self, target: &str, request: Request) -> Result<()> {
        self.lose_reply(target, request, None)
    }

    // With argv, let the Stage decision through and lose the last upload ACK.
    fn lose_reply(&self, target: &str, request: Request, argv: Option<Vec<u8>>) -> Result<()> {
        let mut link = Link::new(
            UdpSocket::bind(LOCAL)?,
            Some(target.parse()?),
            keys::secret(&self.client)?,
            keys::peer(&self.client)?,
        )?;
        let user = account()?;
        let identity = Signer::load(
            &self.client.join(self.key),
            &self.client.join(format!("{}-cert.pub", self.key)),
        )?;
        let attempt = keys::random()?;
        let login = Login::new(
            attempt,
            (0, 0),
            SessionRequest::Jobs(request),
            Duration::ZERO,
        )?;
        let lose_login = argv.is_none();
        let lost = drop_reply(&mut link, move |_, msg| {
            let Msg::Login(id, LoginReply::Jobs(reply)) = msg else {
                return false;
            };
            lose_login
                && *id == attempt
                && matches!(
                    (request, reply),
                    (Request::Stage(..), Reply::Upload(..))
                        | (
                            Request::Shell(..) | Request::Reserve(..) | Request::Start(..),
                            Reply::Known(_)
                        )
                )
        });
        if let Some(admission) = exchange(&mut link, login, &identity, &user, &lost)? {
            return lose_final_ack(link, admission, argv.context("expected lost decision")?);
        }
        if let Request::Start(job, _) = request {
            // Neither the lost decision nor a rekey supplies authority to
            // inspect. Require a fresh signed query on the third binding.
            let a = link.sending_binding().context("missing original binding")?;
            let b = rekey(&mut link, a)?;
            // Lose the read-only decision on B as its binding changes.
            // Only a fresh attempt and proof on C can return a snapshot.
            let first = keys::random()?;
            link.test_filter(move |outbound, path, msg| {
                if !outbound
                    && path == b
                    && matches!(msg, Msg::Login(id, LoginReply::Jobs(Reply::Status(j, _)))
                        if *id == first && *j == job)
                {
                    TestAction::DropAndRekey
                } else {
                    TestAction::Pass
                }
            });
            let inspect = Login::new(
                first,
                (0, 0),
                SessionRequest::Jobs(Request::Inspect(job)),
                Duration::ZERO,
            )?;
            let result = exchange(
                &mut link,
                inspect,
                &identity,
                &user,
                &AtomicBool::new(false),
            )?;
            let Some(Admission::Jobs {
                binding: c,
                reply: Reply::Status(id, State::Command(_, [0, 0], _, _)),
            }) = result
            else {
                anyhow::bail!("missing job after two rekeys")
            };
            ensure!(id == job && c != a && c != b, "inspect crossed bindings");
        }
        Ok(())
    }
}

fn rekey(link: &mut Link, previous: Hash) -> Result<Hash> {
    link.test_filter(|outbound, _, msg| {
        if outbound && matches!(msg, Msg::Ping(_)) {
            TestAction::DropAndRekey
        } else {
            TestAction::Pass
        }
    });
    ensure!(Msg::Ping(keys::random()?).send(link)? == Some(previous));
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(10) {
        link.tick()?;
        link.recv()?;
        if let Some(current) = link.sending_binding()
            && current != previous
        {
            return Ok(current);
        }
        thread::sleep(Duration::from_millis(3));
    }
    anyhow::bail!("job rekey timed out")
}

fn exchange(
    link: &mut Link,
    mut login: Login,
    identity: &Signer,
    user: &str,
    lost: &AtomicBool,
) -> Result<Option<Admission>> {
    let start = Instant::now();
    while !lost.load(Ordering::Relaxed) {
        link.tick()?;
        let packet = link.recv()?;
        login.refresh_query(|| link.sending_binding(), keys::random)?;
        if let Some((binding, bytes)) = packet
            && let Some(result) = login.accept(
                start.elapsed(),
                binding,
                parse_jobs(&bytes).context("job message")?,
                || link.sending_binding(),
                |path, nonce, req| identity.sign(path, nonce, user, req),
            )?
        {
            return Ok(Some(result));
        }
        login.transmit(start.elapsed(), |binding, msg| match binding {
            Some(hash) => msg.send_on(link, hash),
            None => Ok(msg.send(link)?.map_or(Delivery::Retry, Delivery::Sent)),
        })?;
        thread::sleep(Duration::from_millis(3));
    }
    Ok(None)
}

fn drop_reply(
    link: &mut Link,
    matches: impl Fn(Hash, &Msg<'_>) -> bool + Send + 'static,
) -> Arc<AtomicBool> {
    let lost = Arc::new(AtomicBool::new(false));
    let observed = lost.clone();
    link.test_filter(move |outbound, path, msg| {
        if !outbound && matches(path, msg) {
            observed.store(true, Ordering::Relaxed);
            TestAction::Drop
        } else {
            TestAction::Pass
        }
    });
    lost
}

fn lose_final_ack(mut link: Link, admission: Admission, argv: Vec<u8>) -> Result<()> {
    let Admission::Jobs {
        binding,
        reply: Reply::Upload(job, id, 1),
    } = admission
    else {
        anyhow::bail!("expected a fresh upload");
    };
    let end = argv.len() as u32;
    let mut upload = Upload::new(job, id, binding, argv.into())?;
    let lost = drop_reply(&mut link, move |path, msg| {
        path == binding && matches!(msg, Msg::JobAck(j, u, n) if (*j, *u, *n) == (job, id, end))
    });
    let start = Instant::now();
    while !lost.load(Ordering::Relaxed) {
        link.tick()?;
        upload.transmit(start.elapsed(), |path, msg| msg.send_on(&mut link, path))?;
        if let Some((path, bytes)) = link.recv()? {
            let msg = parse_jobs(&bytes).context("upload message")?;
            ensure!(
                !upload.accept(start.elapsed(), path, link.sending_binding(), msg)?,
                "unexpected upload completion"
            );
        }
        thread::sleep(Duration::from_millis(3));
    }
    Ok(())
}

#[test]
fn recover_after_losing_reservation_final_upload_ack_and_start_reply() -> Result<()> {
    if Uid::effective().is_root() {
        return Ok(());
    }
    let p = Pair::new()?;
    let (daemon, addr) = p.jobs_listener()?;
    let op = p.jobs(&addr, &["prepare"])?;
    let id = op.parse::<OperationId>().unwrap();
    p.reject(&addr, p.key, &["lookup", &op], "unseen")?;
    // Fill the entire staging budget and exceed one pipe output window.
    // Only a real worker can write the external witness.
    let mut argv = [
        "sh",
        "-c",
        r#"printf x >> witness; cat; printf '%s' "$1"; printf log >&2; exit 23"#,
        "job",
        "",
    ];
    let overhead: usize = argv.iter().map(|s| s.len() + 1).sum();
    let arg = "a".repeat(pipe::MAX_ARGS - overhead);
    argv[4] = &arg;
    let args = argv.map(|s| s.as_bytes());
    let (spec, encoded) = pipe::Command::encode_bytes("build".parse().unwrap(), &args, 60)?;
    assert_eq!(encoded.len(), pipe::MAX_ARGS);
    p.lose_decision(&addr, Request::Reserve(id, spec))?;
    let job = p.jobs(&addr, &["lookup", &op])?;
    let reference = job.parse::<JobRef>().unwrap();
    let reserve = [
        &["reserve", &op, "--job", "build", "--timeout", "60", "--"][..],
        &argv,
    ]
    .concat();
    assert_eq!(p.jobs(&addr, &reserve)?, job);
    let mut conflict = reserve.clone();
    *conflict.last_mut().unwrap() = "different";
    p.reject(&addr, p.key, &conflict, "conflict")?;
    assert!(
        p.jobs(&addr, &["inspect", &job])?
            .starts_with("reserved 0 ")
    );
    p.lose_reply(
        &addr,
        Request::Stage(reference, 0, spec.length, spec.digest),
        Some(encoded),
    )?;
    let ready = p.jobs(&addr, &["inspect", &job])?;
    let token = ready
        .strip_prefix("ready ")
        .and_then(|s| s.split_once(' '))
        .context("ready token")?
        .0;
    let nonce = shellguard_protocol::jobs::parse_id(token).unwrap();
    let wrong = format!("{:032x}", u128::from_be_bytes(nonce) ^ 1);
    p.reject(&addr, p.key, &["start", &job, &wrong], "unavailable")?;
    let witness = p.server.join("witness");
    assert!(!witness.exists());
    p.lose_decision(&addr, Request::Start(reference, nonce))?;
    p.reject(&addr, p.key, &["start", &job], &format!("recover {job}"))?;
    assert_eq!(p.jobs(&addr, &["lookup", &op])?, job);
    assert_eq!(p.jobs(&addr, &["start", &job, token])?, job);
    let status = p.jobs(&addr, &["inspect", &job])?;
    ensure!(
        status.starts_with("command ") && status.contains("closed=true base=[0, 0] sent=[0, 0]"),
        "{status}"
    );
    // A legacy recovery by name cannot release either prefix.
    let denied = p.client(&addr).args(["--recover", "build"]).output()?;
    assert!(!denied.status.success() && denied.stdout.is_empty());
    let out = p
        .jobs_client(&addr, p.key)
        .args(["recover", &job])
        .output()?;
    assert_eq!(out.status.code(), Some(23), "{out:?}");
    assert_eq!(out.stdout, arg.as_bytes());
    assert_eq!(out.stderr, b"log");
    assert_eq!(p.jobs(&addr, &reserve)?, job);
    assert_eq!(p.jobs(&addr, &["inspect", &job])?, "retired");
    assert_eq!(fs::read(&witness)?, b"x");
    drop(daemon);
    let (_replacement, addr) = p.jobs_listener()?;
    let fresh = p.jobs(&addr, &["prepare"])?.parse::<OperationId>().unwrap();
    assert_ne!(fresh.window, id.window);
    p.reject(&addr, p.key, &["lookup", &op], "unknown")?;
    p.reject(&addr, p.key, &reserve, "unknown")?;
    assert_eq!(fs::read(witness)?, b"x");
    Ok(())
}

// Cross a rekey with a fresh proof. On the new binding, lose the answer,
// require a successful cached retry, then lose that answer and revoke.
// The next identical retry must return a denial without a new challenge.
fn revoke_after_lost_status(p: &Pair, addr: &str, daemon: &Process, job: JobRef) -> Result<()> {
    use nix::{
        sys::signal::{Signal, kill},
        unistd::Pid,
    };
    let pid = Pid::from_raw(daemon.0.process_id().context("daemon PID")?.try_into()?);
    let mut link = Link::new(
        UdpSocket::bind(LOCAL)?,
        Some(addr.parse()?),
        keys::secret(&p.client)?,
        keys::peer(&p.client)?,
    )?;
    let signer = Signer::load(&p.client.join("reader"), &p.client.join("reader-cert.pub"))?;
    let attempt = keys::random()?;
    let login = Login::new(
        attempt,
        (0, 0),
        SessionRequest::Jobs(Request::Status(job)),
        Duration::ZERO,
    )?;
    let revoked = Arc::new(AtomicBool::new(false));
    let signaled = revoked.clone();
    let mut first = None;
    let mut proof = None;
    let mut awaiting = false;
    let mut cached = false;
    link.test_filter(move |outbound, path, msg| {
        if cached {
            assert!(!matches!(msg, Msg::Hello(..) | Msg::Challenge(..)));
        }
        // The Ed25519 fixture fits in a single datagram. Compare in
        // memory without printing the proof on an assertion failure.
        if let Msg::Proof(id, bytes) = msg
            && *id != attempt
        {
            assert!(outbound);
            let (query, binding, original) =
                proof.get_or_insert_with(|| (*id, path, zeroize::Zeroizing::new(bytes.to_vec())));
            assert!(*query == *id && *binding == path && original.as_slice() == *bytes);
            // Keep at most one response in flight even on a slow runner.
            if std::mem::replace(&mut awaiting, true) {
                return TestAction::Drop;
            }
        }
        let Msg::Login(id, reply) = msg else {
            return TestAction::Pass;
        };
        assert!(!outbound);
        if *id != attempt {
            assert!(std::mem::take(&mut awaiting));
            assert!(
                proof
                    .as_ref()
                    .is_some_and(|(q, b, _)| q == id && *b == path)
            );
            if signaled.load(Ordering::SeqCst) {
                assert!(matches!(reply, LoginReply::Denied));
                return TestAction::Pass;
            }
        }
        assert!(
            matches!(reply, LoginReply::Jobs(Reply::Summary(j, Summary::Complete)) if *j == job)
        );
        if *id == attempt {
            // Retransmissions may already be in flight. Inject exactly
            // one rekey even when the original decision arrives twice.
            if first.is_some() {
                return TestAction::Drop;
            }
            first = Some(path);
            return TestAction::DropAndRekey;
        }
        assert_ne!(first.expect("first response"), path);
        if cached {
            kill(pid, Signal::SIGUSR1).unwrap();
            signaled.store(true, Ordering::SeqCst);
        }
        cached = true;
        TestAction::Drop
    });
    let result = exchange(
        &mut link,
        login,
        &signer,
        &account()?,
        &AtomicBool::new(false),
    )?;
    ensure!(
        revoked.load(Ordering::SeqCst),
        "no live cached status response"
    );
    ensure!(
        matches!(result, Some(Admission::Reply(LoginReply::Denied))),
        "retry was not denied"
    );
    Ok(())
}

#[test]
fn status_reader_cannot_claim_or_collect_and_revocation_preserves_the_result() -> Result<()> {
    if Uid::effective().is_root() || Command::new("ssh-keygen").arg("-?").output().is_err() {
        return Ok(());
    }
    let p = Pair::with_identity(&Identity::Ed25519)?;
    let keygen = |args: &[&str]| run(&p.client, "ssh-keygen", args);
    let pin = |file: &str| -> Result<String> {
        Ok(keygen(&["-E", "sha256", "-lf", file])?
            .split_whitespace()
            .nth(1)
            .context("fingerprint")?
            .to_owned())
    };
    let user = account()?;
    keygen(&["-q", "-t", "ed25519", "-N", "", "-f", "reader"])?;
    keygen(&[
        "-q",
        "-s",
        "../server/user_ca",
        "-I",
        "observer",
        "-n",
        &format!("shellguard-status:{user}"),
        "-O",
        "clear",
        "-V",
        "-1m:+5m",
        "reader.pub",
    ])?;
    // Even a separate full login certificate for this very same reader
    // key cannot select the owner, including before a window exists.
    for suffix in ["", ".pub"] {
        fs::copy(
            p.client.join(format!("reader{suffix}")),
            p.client.join(format!("full{suffix}")),
        )?;
    }
    keygen(&[
        "-q",
        "-s",
        "../server/user_ca",
        "-I",
        "full",
        "-n",
        &user,
        "-V",
        "-1m:+5m",
        "full.pub",
    ])?;
    let mut listener = Command::new(support::server());
    listener.args([
        "--jobs",
        "--job-owner",
        &pin(&format!("{}.pub", p.key))?,
        "--status-reader",
        &pin("reader.pub")?,
        "--status-seconds",
        "120",
    ]);
    let (daemon, addr) = p.start_with(listener)?;
    let wrong = "00".repeat(16);
    for key in ["reader", "full"] {
        p.reject(&addr, key, &["prepare"], "denied")?;
        p.reject(&addr, key, &["status", &wrong, "--json"], "denied")?;
    }
    let op = p.jobs(&addr, &["prepare"])?;
    let cmd = "printf x >> witness; printf retained; printf diagnostic >&2; exit 23";
    let job = p.jobs(
        &addr,
        &[
            "reserve",
            &op,
            "--job",
            "demo",
            "--timeout",
            "90",
            "--",
            "sh",
            "-c",
            cmd,
        ],
    )?;
    let status = || -> Result<serde_json::Value> {
        let out = p
            .jobs_client(&addr, "reader")
            .args(["status", &job, "--json"])
            .output()?;
        ensure!(out.status.success(), "{out:?}");
        Ok(serde_json::from_slice(&out.stdout)?)
    };
    let expected = |state: &str| serde_json::json!({"version":1, "result":"summary", "job":job, "state":state});
    assert_eq!(status()?, expected("pending"));
    p.reject(&addr, "reader", &["status", &wrong], "denied")?;
    p.reject(&addr, p.key, &["status", &job], "denied")?;
    p.reject(&addr, "full", &["status", &job], "denied")?;
    p.jobs(&addr, &["stage", &job, "0", "--", "sh", "-c", cmd])?;
    let ready = p.jobs(&addr, &["inspect", &job])?;
    let token = ready.split_whitespace().nth(1).context("ready")?;
    assert_eq!(status()?, expected("pending"));
    for args in [
        &["lookup", &op][..],
        &["inspect", &job, "--json"],
        &["start", &job, token],
        &["stage", &job, "1", "--", "sh", "-c", cmd],
        &["stop", &job],
        &["discard", &job],
    ] {
        p.reject(&addr, "reader", args, "denied")?;
    }
    p.reject(&addr, "full", &["start", &job, token], "denied")?;
    assert_eq!(p.jobs(&addr, &["start", &job])?, job);
    let started = Instant::now();
    while status()? != expected("complete") {
        ensure!(
            started.elapsed() < Duration::from_secs(10),
            "completion timeout"
        );
    }
    p.reject(&addr, "reader", &["recover", &job], "refused")?;
    p.reject(&addr, "reader", &["discard", &job], "denied")?;
    revoke_after_lost_status(&p, &addr, &daemon, job.parse().unwrap())?;
    p.reject(&addr, "reader", &["status", &job], "denied")?;
    p.reject(&addr, "full", &["inspect", &job], "denied")?;
    let out = p
        .jobs_client(&addr, p.key)
        .args(["recover", &job, "--log-file", "owner.log"])
        .output()?;
    assert_eq!(out.status.code(), Some(23), "{out:?}");
    assert_eq!(out.stdout, b"retained");
    assert_eq!(out.stderr, b"diagnostic");
    assert_eq!(fs::read(p.server.join("witness"))?, b"x");

    // Removing the reader for future jobs can keep the owner pin in place.
    drop(daemon);
    let mut solo = Command::new(support::server());
    solo.args(["--jobs", "--job-owner", &pin(&format!("{}.pub", p.key))?]);
    let (_daemon, addr) = p.start_with(solo)?;
    p.reject(&addr, "full", &["prepare"], "denied")?;
    let next = p.jobs(&addr, &["prepare"])?;
    let new_job = p.jobs(&addr, &["reserve", &next, "--job", "new", "--", "true"])?;
    p.reject(&addr, "reader", &["status", &new_job], "denied")?;
    p.jobs(&addr, &["stop", &new_job])?;
    Ok(())
}

#[test]
fn a_lost_shell_decision_is_scoped_to_the_certified_owner() -> Result<()> {
    if Uid::effective().is_root() || Command::new("ssh-keygen").arg("-?").output().is_err() {
        return Ok(());
    }
    let p = Pair::with_identity(&Identity::Ed25519)?;
    run(
        &p.client,
        "ssh-keygen",
        &["-q", "-t", "ed25519", "-N", "", "-f", "other"],
    )?;
    run(
        &p.client,
        "ssh-keygen",
        &[
            "-q",
            "-s",
            "../server/user_ca",
            "-I",
            "other",
            "-n",
            &account()?,
            "-V",
            "-1m:+5m",
            "other.pub",
        ],
    )?;
    let (_daemon, addr) = p.jobs_listener()?;
    let op = p.jobs(&addr, &["prepare"])?;
    p.lose_decision(
        &addr,
        Request::Shell(op.parse().unwrap(), Some("work".parse().unwrap()), 80, 24),
    )?;
    let job = p.jobs(&addr, &["lookup", &op])?;
    assert_eq!(p.jobs(&addr, &["shell", &op, "work"])?, job);
    assert!(p.jobs(&addr, &["inspect", &job])?.starts_with("shell 1 "));
    // Same WireGuard pairing, CA, account, and both selectors. A different
    // certified subject still cannot inspect, collide with, or stop the job.
    for args in [
        &["lookup", &op][..],
        &["inspect", &job],
        &["shell", &op, "other"],
        &["stop", &job],
        &["discard", &job],
    ] {
        p.reject(&addr, "other", args, "denied")?;
    }
    p.reject(&addr, p.key, &["shell", &op, "other"], "conflict")?;
    assert!(p.jobs(&addr, &["inspect", &job])?.starts_with("shell 1 "));
    // A variable that was never exported can only survive in this PTY.
    let attach = ["jobs", &addr, "attach"];
    for (line, marker) in [
        ("token=live; echo first-$token\r", "first-live"),
        ("echo resumed-$token\r", "resumed-live"),
    ] {
        let status =
            interactive::connect(&p.client, &job, &attach, &[("$", line), (marker, "\x1d")])?;
        ensure!(status.success(), "immutable attach failed: {status}");
        assert_eq!(p.jobs(&addr, &["inspect", &job])?, "shell 1 false");
        assert_eq!(p.jobs(&addr, &["shell", &op, "work"])?, job);
    }
    p.jobs(&addr, &["stop", &job])?;
    Ok(())
}

#[test]
fn replacing_a_lost_upload_then_cancelling_never_starts_the_command() -> Result<()> {
    if Uid::effective().is_root() {
        return Ok(());
    }
    let p = Pair::new()?;
    let (_daemon, addr) = p.jobs_listener()?;
    let op = p.jobs(&addr, &["prepare"])?;
    let job = p.jobs(
        &addr,
        &["reserve", &op, "--job", "small", "--", "touch", "witness"],
    )?;
    let (spec, _) = pipe::Command::encode_bytes(
        "small".parse().unwrap(),
        &[b"touch", b"witness"],
        pipe::MAX_SECONDS,
    )?;
    p.lose_decision(
        &addr,
        Request::Stage(job.parse().unwrap(), 0, spec.length, spec.digest),
    )?;
    assert!(
        p.jobs(&addr, &["inspect", &job])?
            .starts_with("reserved 1 ")
    );
    let mut stage = ["stage", &job, "0", "--", "touch", "witness"];
    p.reject(&addr, p.key, &stage, "unavailable")?;
    stage[2] = "1";
    // Neither a different length nor an equal-length substitution may
    // displace the pending upload or advance its generation.
    for bad in ["x", "changed"] {
        p.reject(
            &addr,
            p.key,
            &["stage", &job, "1", "--", "touch", bad],
            "unavailable",
        )?;
    }
    assert_eq!(p.jobs(&addr, &stage)?, "staged");
    let ready = p.jobs(&addr, &["inspect", &job])?;
    let token = ready.split_whitespace().nth(1).context("ready token")?;
    for _ in 0..2 {
        assert_eq!(p.jobs(&addr, &["stop", &job])?, "cancelled");
    }
    p.reject(&addr, p.key, &["start", &job, token], "unavailable")?;
    assert_eq!(p.jobs(&addr, &["inspect", &job])?, "cancelled");
    assert!(!p.server.join("witness").exists());
    Ok(())
}

impl Pair {
    fn inspect_until(
        &self,
        target: &str,
        job: &str,
        ready: impl Fn(&serde_json::Value) -> bool,
    ) -> Result<serde_json::Value> {
        let start = Instant::now();
        loop {
            let status: serde_json::Value =
                serde_json::from_str(&self.jobs(target, &["inspect", job, "--json"])?)?;
            ensure!(
                status["version"] == 1 && status["result"] == "status" && status["job"] == job,
                "{status}"
            );
            if ready(&status) {
                return Ok(status);
            }
            ensure!(start.elapsed() < Duration::from_secs(10), "{status}");
            thread::sleep(Duration::from_millis(20));
        }
    }
}

#[test]
fn repeated_stop_preserves_a_completed_command_and_both_unread_streams() -> Result<()> {
    if Uid::effective().is_root() {
        return Ok(());
    }
    let p = Pair::new()?;
    let (_daemon, addr) = p.jobs_listener()?;
    let op = p.jobs(&addr, &["prepare"])?;
    let lookup = || -> Result<serde_json::Value> {
        Ok(serde_json::from_str(
            &p.jobs(&addr, &["lookup", &op, "--json"])?,
        )?)
    };
    assert_eq!(
        lookup()?,
        serde_json::json!({"version":1,"operation":op,"result":"unseen"})
    );
    let submit = [
        "submit",
        &op,
        "--job",
        "demo",
        "--timeout",
        "120",
        "--",
        "sh",
        "-c",
        "printf x >> witness; printf hello; printf stderr >&2; exit 23",
    ];
    let job = p.jobs(&addr, &submit)?;
    assert_eq!(
        lookup()?,
        serde_json::json!({"version":1,"operation":op,"result":"known","job":job})
    );
    let ready = p.inspect_until(&addr, &job, |s| s["state"] == "ready")?;
    assert_eq!(p.jobs(&addr, &submit)?, job);
    let token = ready["ready"].as_str().context("ready token")?;
    let mut conflict = submit;
    *conflict.last_mut().unwrap() = "exit 0";
    p.reject(&addr, p.key, &conflict, "conflict")?;
    p.reject(&addr, p.key, &["discard", &job], "unavailable")?;
    assert!(!p.server.join("witness").exists());
    assert_eq!(p.jobs(&addr, &["start", &job])?, job);
    let observed = p.inspect_until(&addr, &job, |s| {
        s["exit"] == serde_json::json!({"kind":"code","value":23})
            && s["stdout"]["eof"] == 5
            && s["stderr"]["eof"] == 6
    })?;
    assert_eq!(
        observed["stdout"],
        serde_json::json!({"base":0,"sent":0,"end":5,"eof":5})
    );
    assert_eq!(
        observed["stderr"],
        serde_json::json!({"base":0,"sent":0,"end":6,"eof":6})
    );
    assert!(observed["termination"].is_null());
    for _ in 0..2 {
        assert!(p.jobs(&addr, &["stop", &job])?.starts_with("command "));
        assert_eq!(p.inspect_until(&addr, &job, |_| true)?, observed);
        assert_eq!(p.jobs(&addr, &["start", &job, token])?, job);
    }
    let out = p
        .jobs_client(&addr, p.key)
        .args(["recover", &job])
        .output()?;
    assert_eq!(out.status.code(), Some(23), "{out:?}");
    assert_eq!(out.stdout, b"hello");
    assert_eq!(out.stderr, b"stderr");
    assert_eq!(p.jobs(&addr, &["inspect", &job])?, "retired");
    assert_eq!(fs::read(p.server.join("witness"))?, b"x");
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn failed_local_write_releases_only_the_reader() -> Result<()> {
    if Uid::effective().is_root() {
        return Ok(());
    }
    let p = Pair::new()?;
    let (_daemon, addr) = p.jobs_listener()?;
    let op = p.jobs(&addr, &["prepare"])?;
    let job = p.jobs(
        &addr,
        &[
            "submit",
            &op,
            "--job",
            "sink",
            "--",
            "sh",
            "-c",
            "printf hello; exit 23",
        ],
    )?;
    p.jobs(&addr, &["start", &job])?;
    let full = fs::OpenOptions::new().write(true).open("/dev/full")?;
    let failed = p
        .jobs_client(&addr, p.key)
        .args(["recover", &job])
        .stdout(full)
        .output()?;
    ensure!(failed.status.code() == Some(255), "{failed:?}");
    let status = p.inspect_until(&addr, &job, |s| s["stdout"]["sent"] == 5)?;
    assert_eq!(status["stdout"]["base"], 0);
    let out = p
        .jobs_client(&addr, p.key)
        .args(["recover", &job])
        .output()?;
    assert_eq!(out.status.code(), Some(23), "{out:?}");
    assert_eq!(out.stdout, b"hello");
    Ok(())
}

#[test]
fn stop_freezes_the_prefix_and_only_discard_relinquishes_unread_results() -> Result<()> {
    if Uid::effective().is_root() {
        return Ok(());
    }
    let p = Pair::new()?;
    for discard in [false, true] {
        let (_daemon, addr) = p.jobs_listener()?;
        let op = p.jobs(&addr, &["prepare"])?;
        let job = p.jobs(
            &addr,
            &[
                "submit",
                &op,
                "--job",
                "demo",
                "--",
                "sh",
                "-c",
                "printf hello; printf stderr >&2; exec sleep 60",
            ],
        )?;
        assert_eq!(p.jobs(&addr, &["start", &job])?, job);
        let before = p.inspect_until(&addr, &job, |s| {
            s["stdout"]["end"] == 5 && s["stderr"]["end"] == 6
        })?;
        p.reject(&addr, p.key, &["discard", &job], "unavailable")?;
        assert!(p.jobs(&addr, &["stop", &job])?.starts_with("command "));
        let after = p.inspect_until(&addr, &job, |_| true)?;
        assert_eq!(after["termination"], "stopped");
        assert!(after["exit"].is_null());
        assert_eq!(before["stdout"], after["stdout"]);
        assert_eq!(before["stderr"], after["stderr"]);
        if discard {
            for _ in 0..2 {
                assert_eq!(p.jobs(&addr, &["discard", &job])?, "retired");
            }
            p.reject(&addr, p.key, &["recover", &job], "unavailable")?;
        } else {
            let out = p
                .jobs_client(&addr, p.key)
                .args(["recover", &job, "--log-file", "diagnostic"])
                .output()?;
            assert_eq!(out.status.code(), Some(255), "{out:?}");
            assert_eq!(out.stdout, b"hello");
            assert_eq!(out.stderr, b"stderr");
        }
        assert_eq!(p.jobs(&addr, &["lookup", &op])?, job);
        assert_eq!(p.jobs(&addr, &["inspect", &job])?, "retired");
    }
    Ok(())
}

fn observer_pins(p: &Pair) -> Result<(String, String)> {
    let keygen = |args: &[&str]| run(&p.client, "ssh-keygen", args);
    let pin = |file: &str| -> Result<String> {
        Ok(keygen(&["-E", "sha256", "-lf", file])?
            .split_whitespace()
            .nth(1)
            .context("fingerprint")?
            .to_owned())
    };
    let user = account()?;
    let owner_fp = pin(&format!("{}.pub", p.key))?;
    keygen(&["-q", "-t", "ed25519", "-N", "", "-f", "observer"])?;
    keygen(&[
        "-q",
        "-s",
        "../server/user_ca",
        "-I",
        "obs",
        "-n",
        &format!("shellguard-observe:{user}"),
        "-O",
        "clear",
        "-V",
        "-1m:+5m",
        "observer.pub",
    ])?;
    let observer_fp = pin("observer.pub")?;
    Ok((owner_fp, observer_fp))
}

#[test]
fn output_observer_is_scoped_independent_and_revocable() -> Result<()> {
    if Uid::effective().is_root() || Command::new("ssh-keygen").arg("-?").output().is_err() {
        return Ok(());
    }
    let p = Pair::with_identity(&Identity::Ed25519)?;
    let keygen = |args: &[&str]| run(&p.client, "ssh-keygen", args);
    let user = account()?;
    let (owner_fp, observer_fp) = observer_pins(&p)?;
    for suffix in ["", ".pub"] {
        fs::copy(
            p.client.join(format!("observer{suffix}")),
            p.client.join(format!("observer-full{suffix}")),
        )?;
    }
    keygen(&[
        "-q",
        "-s",
        "../server/user_ca",
        "-I",
        "obs-full",
        "-n",
        &user,
        "-V",
        "-1m:+5m",
        "observer-full.pub",
    ])?;
    keygen(&["-q", "-t", "ed25519", "-N", "", "-f", "status-only"])?;
    keygen(&[
        "-q",
        "-s",
        "../server/user_ca",
        "-I",
        "status-only",
        "-n",
        &format!("shellguard-status:{user}"),
        "-O",
        "clear",
        "-V",
        "-1m:+5m",
        "status-only.pub",
    ])?;

    let mut daemon = Command::new(support::server());
    daemon.args([
        "--jobs",
        "--job-owner",
        &owner_fp,
        "--output-observer",
        &observer_fp,
        "--observe-seconds",
        "300",
    ]);
    let (daemon, addr) = p.start_with(daemon)?;
    let wrong = "00".repeat(16);
    p.reject(&addr, "observer", &["prepare"], "denied")?;
    p.reject(&addr, "observer", &["observe", &wrong], "refused")?;

    let op = p.jobs(&addr, &["prepare"])?;
    let job = p.jobs(
        &addr,
        &[
            "submit",
            &op,
            "--job",
            "obs-demo",
            "--",
            "sh",
            "-c",
            "printf hello; printf err >&2; exit 7",
        ],
    )?;
    assert_eq!(p.jobs(&addr, &["start", &job])?, job);
    p.inspect_until(&addr, &job, |s| {
        s["exit"] == serde_json::json!({"kind":"code","value":7})
            && s["stdout"]["eof"] == 5
            && s["stderr"]["eof"] == 3
    })?;

    // Privilege escalation rejections.
    for args in [
        &["inspect", &job][..],
        &["status", &job],
        &["recover", &job],
        &["stop", &job],
        &["discard", &job],
    ] {
        p.reject(&addr, "observer", args, "refused")
            .or_else(|_| p.reject(&addr, "observer", args, "denied"))?;
    }
    p.reject(&addr, "observer-full", &["observe", &job], "refused")?;
    p.reject(&addr, "status-only", &["observe", &job], "refused")?;
    p.reject(&addr, p.key, &["observe", &job], "refused")?;

    // Observer reads full stdout/stderr independently without retiring the job.
    let obs = p
        .jobs_client(&addr, "observer")
        .args(["observe", &job, "--log-file", "obs.log"])
        .output()?;
    assert!(obs.status.success(), "{obs:?}");
    assert_eq!(obs.stdout, b"hello");
    assert_eq!(obs.stderr, b"err");

    // Failed local sink (/dev/full) leaves job and owner output intact.
    #[cfg(target_os = "linux")]
    {
        let full = fs::OpenOptions::new().write(true).open("/dev/full")?;
        let failed = p
            .jobs_client(&addr, "observer")
            .args(["observe", &job])
            .stdout(full)
            .output()?;
        ensure!(!failed.status.success(), "{failed:?}");
    }

    // Revoke with SIGUSR1: observer is denied immediately, owner still recovers.
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(daemon.0.process_id().context("daemon PID")?.try_into()?),
        nix::sys::signal::Signal::SIGUSR1,
    )?;
    p.reject(&addr, "observer", &["observe", &job], "refused")?;
    let out = p
        .jobs_client(&addr, p.key)
        .args(["recover", &job, "--log-file", "owner.log"])
        .output()?;
    assert_eq!(out.status.code(), Some(7), "{out:?}");
    assert_eq!(out.stdout, b"hello");
    assert_eq!(out.stderr, b"err");
    Ok(())
}

#[test]
fn output_observer_enforces_live_floor_rekey_and_retention_gaps() -> Result<()> {
    if Uid::effective().is_root() || Command::new("ssh-keygen").arg("-?").output().is_err() {
        return Ok(());
    }
    let p = Pair::with_identity(&Identity::Ed25519)?;
    let (owner_fp, observer_fp) = observer_pins(&p)?;
    let user = account()?;

    // Part A: bounded FIFO retention (960 B) without --observe-live.
    let mut daemon_a = Command::new(support::server());
    daemon_a.args([
        "--jobs",
        "--job-owner",
        &owner_fp,
        "--output-observer",
        &observer_fp,
        "--observe-seconds",
        "300",
        "--observe-bytes",
        "960",
    ]);
    let (daemon_a, addr_a) = p.start_with(daemon_a)?;
    let op_a = p.jobs(&addr_a, &["prepare"])?;
    let job_a = p.jobs(
        &addr_a,
        &[
            "submit",
            &op_a,
            "--job",
            "gap-demo",
            "--",
            "sh",
            "-c",
            "i=0; while [ $i -lt 200 ]; do printf 0123456789; i=$((i+1)); done",
        ],
    )?;
    assert_eq!(p.jobs(&addr_a, &["start", &job_a])?, job_a);
    p.inspect_until(&addr_a, &job_a, |s| {
        s["stdout"]["end"] == 2000 && s["stdout"]["eof"] == 2000
    })?;
    let gap_out = p
        .jobs_client(&addr_a, "observer")
        .args(["observe", &job_a, "--stdout-offset", "0"])
        .output()?;
    ensure!(!gap_out.status.success(), "{gap_out:?}");
    let stderr = String::from_utf8_lossy(&gap_out.stderr);
    let avail: u64 = stderr
        .split("stdout=")
        .nth(1)
        .and_then(|s| s.split_whitespace().next())
        .context("missing available offset in gap error")?
        .parse()?;
    ensure!(
        avail > 0 && avail < 2000,
        "unexpected avail={avail}: {stderr}"
    );

    // Re-subscribe at the exact reported offset and read the remaining tail.
    let tail = p
        .jobs_client(&addr_a, "observer")
        .args(["observe", &job_a, "--stdout-offset", &avail.to_string()])
        .output()?;
    ensure!(tail.status.success(), "{tail:?}");
    assert_eq!(tail.stdout.len(), (2000 - avail) as usize);

    // Owner still recovers all 2,000 bytes intact.
    let full_a = p
        .jobs_client(&addr_a, p.key)
        .args(["recover", &job_a])
        .output()?;
    assert_eq!(full_a.status.code(), Some(0), "{full_a:?}");
    assert_eq!(full_a.stdout.len(), 2000);
    drop(daemon_a);

    // Part B: live-only join floor + WireGuard rekey mid-stream.
    let mut daemon_b = Command::new(support::server());
    daemon_b.args([
        "--jobs",
        "--job-owner",
        &owner_fp,
        "--output-observer",
        &observer_fp,
        "--observe-seconds",
        "300",
        "--observe-live",
        "--observe-bytes",
        "4096",
    ]);
    let (_daemon_b, addr_b) = p.start_with(daemon_b)?;
    let op_b = p.jobs(&addr_b, &["prepare"])?;
    let gate = p.server.join("gate");
    let job_b = p.jobs(
        &addr_b,
        &[
            "submit",
            &op_b,
            "--job",
            "live-demo",
            "--",
            "sh",
            "-c",
            "printf 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'; while [ ! -f gate ]; do sleep 0.02; done; printf 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB'",
        ],
    )?;
    assert_eq!(p.jobs(&addr_b, &["start", &job_b])?, job_b);
    p.inspect_until(&addr_b, &job_b, |s| s["stdout"]["end"] == 50)?;

    // Open live observer via Link to latch floor at 50 and perform a real rekey.
    let mut link = Link::new(
        UdpSocket::bind(LOCAL)?,
        Some(addr_b.parse()?),
        keys::secret(&p.client)?,
        keys::peer(&p.client)?,
    )?;
    let obs_signer = Signer::load(
        &p.client.join("observer"),
        &p.client.join("observer-cert.pub"),
    )?;
    let job_ref: JobRef = job_b.parse().unwrap();
    let login = Login::new(
        keys::random()?,
        (0, 0),
        SessionRequest::Jobs(Request::Observe(job_ref, [None, None])),
        Duration::ZERO,
    )?;
    let Some(Admission::Attached {
        binding: bind_a,
        session: obs_id,
        number: shellguard_protocol::jobs::OBSERVE_SLOT,
        key: obs_key,
    }) = exchange(
        &mut link,
        login,
        &obs_signer,
        &user,
        &AtomicBool::new(false),
    )?
    else {
        anyhow::bail!("expected observer welcome");
    };
    let mut obs = shellguard_client::jobs::Observer::new([None, None]);
    let scope_a = shellguard_protocol::Scope {
        id: obs_id,
        epoch: 0,
    };
    // Confirm the attachment with an initial poll and await initial status.
    obs.pump(Duration::ZERO, |m| {
        Ok(matches!(
            Msg::Observe(scope_a, m).send_on(&mut link, bind_a)?,
            Delivery::Sent(_)
        ))
    })?;
    let wait_start = Instant::now();
    while !obs.outputs_ready() {
        ensure!(
            wait_start.elapsed() < Duration::from_secs(5),
            "observer initial status timeout"
        );
        link.tick()?;
        if let Some((path, bytes)) = link.recv()?
            && path == bind_a
            && let Some(Msg::Observe(s, m)) = parse_jobs(&bytes)
            && s == scope_a
        {
            obs.receive(m)?;
        }
        thread::sleep(Duration::from_millis(3));
    }

    // Rekey and perform handover on the live observer attachment.
    let bind_b = rekey(&mut link, bind_a)?;
    let move_attempt = keys::random()?;
    let move_start = Instant::now();
    Msg::MoveHello(move_attempt).send_on(&mut link, bind_b)?;
    let mut nonce = None;
    while nonce.is_none() {
        ensure!(
            move_start.elapsed() < Duration::from_secs(5),
            "move challenge timeout"
        );
        link.tick()?;
        if let Some((path, bytes)) = link.recv()?
            && path == bind_b
            && let Some(Msg::MoveChallenge(id, n)) = parse_jobs(&bytes)
            && id == move_attempt
        {
            nonce = Some(n);
        }
        thread::sleep(Duration::from_millis(3));
    }
    let proof = shellguard_protocol::handover::Claim {
        id: obs_id,
        from: shellguard_protocol::handover::Point {
            binding: bind_a,
            epoch: 0,
        },
        alternate: None,
    }
    .sign(&obs_key, move_attempt, nonce.unwrap(), bind_b)?;
    Msg::MovePart(move_attempt, proof.len() as u16, 0, &proof).send_on(&mut link, bind_b)?;
    let mut moved = false;
    while !moved {
        ensure!(
            move_start.elapsed() < Duration::from_secs(5),
            "moved ack timeout"
        );
        link.tick()?;
        if let Some((path, bytes)) = link.recv()?
            && path == bind_b
            && let Some(Msg::Moved(id, _, 1)) = parse_jobs(&bytes)
            && id == move_attempt
        {
            moved = true;
        }
        thread::sleep(Duration::from_millis(3));
    }
    let scope_b = shellguard_protocol::Scope {
        id: obs_id,
        epoch: 1,
    };
    obs.resend();

    // Release the second 50-byte chunk after handover!
    fs::write(&gate, b"go")?;
    let mut collected = Vec::new();
    let collect_start = Instant::now();
    while obs.finished().is_none() {
        ensure!(
            collect_start.elapsed() < Duration::from_secs(10),
            "observer live stream timeout"
        );
        link.tick()?;
        if let Some((path, bytes)) = link.recv()?
            && path == bind_b
            && let Some(Msg::Observe(s, m)) = parse_jobs(&bytes)
            && s == scope_b
        {
            obs.receive(m)?;
        }
        let mut wrote = 0usize;
        obs.queue_output(pipe::Output::Stdout, |chunk| {
            collected.extend_from_slice(chunk);
            wrote += chunk.len();
            Ok(true)
        })?;
        if wrote > 0 {
            obs.written(pipe::Output::Stdout, wrote)?;
        }
        obs.pump(collect_start.elapsed(), |m| {
            Ok(matches!(
                Msg::Observe(scope_b, m).send_on(&mut link, bind_b)?,
                Delivery::Sent(_)
            ))
        })?;
        thread::sleep(Duration::from_millis(3));
    }
    // Live-only observer saw ONLY the B's after byte 50!
    assert_eq!(collected, vec![b'B'; 50]);
    Msg::Observe(scope_b, shellguard_protocol::jobs::ObserveMessage::Leave)
        .send_on(&mut link, bind_b)?;

    // Fresh login requesting offset 0 is refused even though [0, 50) is retained.
    p.reject(
        &addr_b,
        "observer",
        &["observe", &job_b, "--stdout-offset", "0"],
        "refused",
    )?;
    // Owner still collects all 100 bytes (50 A's + 50 B's).
    let full_b = p
        .jobs_client(&addr_b, p.key)
        .args(["recover", &job_b])
        .output()?;
    assert_eq!(full_b.status.code(), Some(0), "{full_b:?}");
    let mut expected = vec![b'A'; 50];
    expected.extend([b'B'; 50]);
    assert_eq!(full_b.stdout, expected);
    Ok(())
}

#[test]
fn refused_observer_join_preserves_the_first_live_cutoff() -> Result<()> {
    if Uid::effective().is_root() || Command::new("ssh-keygen").arg("-?").output().is_err() {
        return Ok(());
    }
    let p = Pair::with_identity(&Identity::Ed25519)?;
    let (owner_fp, observer_fp) = observer_pins(&p)?;
    // Reject an offset on one stream after both have collected data.
    let mut daemon = Command::new(support::server());
    daemon.args([
        "--jobs",
        "--job-owner",
        &owner_fp,
        "--output-observer",
        &observer_fp,
        "--observe-seconds",
        "300",
        "--observe-live",
    ]);
    let (_daemon, addr) = p.start_with(daemon)?;
    let op = p.jobs(&addr, &["prepare"])?;
    let job = p.jobs(
        &addr,
        &[
            "submit",
            &op,
            "--job",
            "live-demo",
            "--",
            "sh",
            "-c",
            "printf first; printf err >&2; while [ ! -f gate ]; do sleep 0.02; done; printf second; printf more >&2",
        ],
    )?;
    assert_eq!(p.jobs(&addr, &["start", &job])?, job);
    p.inspect_until(&addr, &job, |s| {
        s["stdout"]["end"] == 5 && s["stderr"]["end"] == 3
    })?;
    p.reject(
        &addr,
        "observer",
        &["observe", &job, "--stderr-offset", "0"],
        "observer login refused",
    )?;
    // Neither stream can be read back at the first successful admission.
    fs::write(p.server.join("gate"), b"")?;
    p.inspect_until(&addr, &job, |s| {
        s["stdout"]["eof"] == 11 && s["stderr"]["eof"] == 7
    })?;
    let actual = p
        .jobs_client(&addr, "observer")
        .args(["observe", &job, "--log-file", "observer.log"])
        .output()?;
    ensure!(actual.status.success(), "{actual:?}");
    assert!(
        actual.stdout.is_empty() && actual.stderr.is_empty(),
        "{actual:?}"
    );
    Ok(())
}

#[test]
fn revocation_blocks_cached_observer_unavailable() -> Result<()> {
    revoked_observer_retry(false)
}

#[test]
fn revocation_blocks_cached_observer_busy() -> Result<()> {
    revoked_observer_retry(true)
}

fn completed_observer_job(p: &Pair) -> Result<(Process, JobRef, Link, Signer)> {
    let (owner, observer) = observer_pins(p)?;
    let mut daemon = Command::new(support::server());
    daemon.args([
        "--jobs",
        "--job-owner",
        &owner,
        "--output-observer",
        &observer,
        "--observe-seconds",
        "300",
    ]);
    let (daemon, addr) = p.start_with(daemon)?;
    let op = p.jobs(&addr, &["prepare"])?;
    let job = p.jobs(
        &addr,
        &[
            "submit",
            &op,
            "--job",
            "observer-retry",
            "--",
            "sh",
            "-c",
            "printf hello",
        ],
    )?;
    p.jobs(&addr, &["start", &job])?;
    p.inspect_until(&addr, &job, |s| s["stdout"]["eof"] == 5)?;
    let job: JobRef = job.parse().unwrap();
    let link = Link::new(
        UdpSocket::bind(LOCAL)?,
        Some(addr.parse()?),
        keys::secret(&p.client)?,
        keys::peer(&p.client)?,
    )?;
    let signer = Signer::load(
        &p.client.join("observer"),
        &p.client.join("observer-cert.pub"),
    )?;
    Ok((daemon, job, link, signer))
}

fn revoked_observer_retry(busy: bool) -> Result<()> {
    use nix::{
        sys::signal::{Signal, kill},
        unistd::Pid,
    };
    if Uid::effective().is_root() || Command::new("ssh-keygen").arg("-?").output().is_err() {
        return Ok(());
    }
    let p = Pair::with_identity(&Identity::Ed25519)?;
    let (daemon, job, mut link, signer) = completed_observer_job(&p)?;
    let pid = Pid::from_raw(daemon.0.process_id().context("daemon PID")?.try_into()?);
    let user = account()?;
    let cancel = AtomicBool::new(false);
    let open = |attempt, offset| {
        Login::new(
            attempt,
            (0, 0),
            SessionRequest::Jobs(Request::Observe(job, [offset, None])),
            Duration::ZERO,
        )
    };
    if busy {
        let login = open(keys::random()?, None)?;
        ensure!(matches!(
            exchange(&mut link, login, &signer, &user, &cancel)?,
            Some(Admission::Attached { .. })
        ));
    }
    let attempt = keys::random()?;
    let offset = (!busy).then_some(6);
    let login = open(attempt, offset)?;
    let revoked = Arc::new(AtomicBool::new(false));
    let flag = revoked.clone();
    let mut proof = None;
    let mut awaiting = false;
    link.test_filter(move |outbound, path, msg| {
        if let Msg::Proof(id, bytes) = msg
            && *id == attempt
        {
            assert!(outbound);
            let (binding, original) =
                proof.get_or_insert_with(|| (path, zeroize::Zeroizing::new(bytes.to_vec())));
            assert!(path == *binding && *bytes == original.as_slice());
            if std::mem::replace(&mut awaiting, true) {
                return TestAction::Drop;
            }
        }
        if let Msg::Login(id, reply) = msg
            && *id == attempt
        {
            assert!(!outbound && std::mem::take(&mut awaiting));
            if !flag.load(Ordering::SeqCst) {
                assert_eq!(
                    *reply,
                    if busy {
                        LoginReply::Busy
                    } else {
                        LoginReply::Unavailable
                    }
                );
                kill(pid, Signal::SIGUSR1).unwrap();
                flag.store(true, Ordering::SeqCst);
                return TestAction::Drop;
            }
        }
        TestAction::Pass
    });
    let retry = exchange(&mut link, login, &signer, &user, &cancel)?;
    ensure!(revoked.load(Ordering::SeqCst), "no original reply");
    let fresh = open(keys::random()?, offset)?;
    ensure!(
        matches!(
            exchange(&mut link, fresh, &signer, &user, &cancel)?,
            Some(Admission::Reply(LoginReply::Denied))
        ),
        "fresh request still permitted"
    );
    let Some(Admission::Reply(reply)) = retry else {
        anyhow::bail!("no cached reply")
    };
    assert_eq!(reply, LoginReply::Denied);
    Ok(())
}

/// The observer and owner deliberately use the same authenticated channel.
/// Reject cross-role records even when the sending binding is correct.
#[test]
fn observer_scope_cannot_release_owner_output_on_the_same_link() -> Result<()> {
    use nix::{
        sys::signal::{Signal, kill},
        unistd::Pid,
    };
    use shellguard_protocol::{
        Scope,
        jobs::{OBSERVE_SLOT, ObserveMessage},
        pipe::{Message, Output::Stdout},
    };
    if Uid::effective().is_root() || Command::new("ssh-keygen").arg("-?").output().is_err() {
        return Ok(());
    }
    let p = Pair::with_identity(&Identity::Ed25519)?;
    let (daemon, job, mut link, observer) = completed_observer_job(&p)?;
    let owner = Signer::load(
        &p.client.join(p.key),
        &p.client.join(format!("{}-cert.pub", p.key)),
    )?;
    let user = account()?;
    let login = |link: &mut Link, signer: &Signer, request| {
        let login = Login::new(
            keys::random()?,
            (0, 0),
            SessionRequest::Jobs(request),
            Duration::ZERO,
        )?;
        exchange(link, login, signer, &user, &AtomicBool::new(false))
    };
    let Some(Admission::Attached {
        binding,
        session: id,
        number: 0,
        ..
    }) = login(&mut link, &owner, Request::Recover(job, [None; 2]))?
    else {
        anyhow::bail!("missing owner welcome")
    };
    let Some(Admission::Attached {
        binding: other,
        session: viewer,
        number: OBSERVE_SLOT,
        ..
    }) = login(&mut link, &observer, Request::Observe(job, [None; 2]))?
    else {
        anyhow::bail!("missing observer welcome")
    };
    ensure!(binding == other && id != viewer);
    let driver = Scope { id, epoch: 0 };
    let view = Scope {
        id: viewer,
        epoch: 0,
    };

    // Retry until a matching response. Either stream can be retransmitting.
    let mut expect = |request: Msg<'_>, accept: &dyn Fn(Msg<'_>) -> bool| -> Result<()> {
        let start = Instant::now();
        let mut next = start;
        while start.elapsed() < Duration::from_secs(5) {
            link.tick()?;
            if Instant::now() >= next {
                ensure!(matches!(
                    request.send_on(&mut link, binding)?,
                    Delivery::Sent(_)
                ));
                next = Instant::now() + Duration::from_millis(150);
            }
            if let Some((path, packet)) = link.recv()? {
                ensure!(path == binding && link.sending_binding() == Some(binding));
                if accept(parse_jobs(&packet).context("invalid jobs message")?) {
                    return Ok(());
                }
            }
            thread::sleep(Duration::from_millis(2));
        }
        anyhow::bail!("no matching attachment reply")
    };
    let owner_poll = || Msg::Pipe(driver, Message::Poll([0; 2], None));
    let owner_output =
        |m: Msg<'_>| matches!(m, Msg::Pipe(s, Message::Output(Stdout, 0, b"hello")) if s == driver);
    expect(owner_poll(), &owner_output)?;
    expect(
        Msg::Observe(view, ObserveMessage::Poll([0; 2])),
        &|m| matches!(m, Msg::Observe(s, ObserveMessage::Output(Stdout, 0, b"hello")) if s == view),
    )?;

    // An observer ACK advances only its own cursor. It must not be
    // possible to replay it as an owner ACK, final receipt or cancel.
    let acknowledged = || Msg::Observe(view, ObserveMessage::Poll([5, 0]));
    let observer_status = |m: Msg<'_>| matches!(m, Msg::Observe(s, ObserveMessage::Status(status)) if s == view && status.base == [5, 0]);
    expect(acknowledged(), &observer_status)?;
    for message in [
        Message::Poll([5, 0], None),
        Message::Finish([5, 0]),
        Message::Cancel,
    ] {
        expect(
            Msg::Pipe(view, message),
            &|m| matches!(m, Msg::Unavailable(s) if s == view),
        )?;
    }
    expect(
        Msg::Observe(driver, ObserveMessage::Leave),
        &|m| matches!(m, Msg::Unavailable(s) if s == driver),
    )?;

    // The invalid records must leave both attachments usable.
    expect(acknowledged(), &observer_status)?;
    expect(owner_poll(), &owner_output)?;
    let pid = Pid::from_raw(daemon.0.process_id().context("daemon PID")?.try_into()?);
    kill(pid, Signal::SIGUSR1)?;
    expect(
        acknowledged(),
        &|m| matches!(m, Msg::Unavailable(s) if s == view),
    )?;
    expect(owner_poll(), &owner_output)?;

    let Some(Admission::Jobs {
        reply: Reply::Status(actual, State::Command(status, sent, ends, _)),
        ..
    }) = login(&mut link, &owner, Request::Inspect(job))?
    else {
        anyhow::bail!("missing owner inspection")
    };
    assert_eq!(actual, job);
    assert_eq!((status.base, sent, ends), ([0, 0], [5, 0], [5, 0]));
    Ok(())
}
