//! A PTY keeps its environment across detach. Only its current, confirmed
//! driver owns a listener, and each accepted connection has one fixed target.

use super::Validity;
use anyhow::{Result, ensure};
use rustix::{net, process::geteuid};
use shellguard_network::ShellAgentSocket;
use shellguard_protocol::SessionName;
use std::{
    fs,
    io::{self, ErrorKind},
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::{UnixListener, UnixStream},
    sync::watch,
    task::JoinSet,
};
use zeroize::Zeroizing;

const STREAMS: usize = 8;

#[derive(Default)]
pub(crate) struct Agents {
    fixed: Option<ShellAgentSocket>,
    workspaces: Vec<(SessionName, Arc<ShellAgentSocket>)>,
}

impl Agents {
    pub(crate) fn new(fixed: Option<PathBuf>, mappings: Vec<String>) -> Result<Self> {
        ensure!(
            fixed.is_none() || mappings.is_empty(),
            "choose one shell agent mode"
        );
        let mut workspaces = Vec::new();
        for mapping in mappings {
            let (name, path) = mapping
                .split_once('=')
                .ok_or_else(|| anyhow::anyhow!("expected NAME=PATH"))?;
            let name = name.parse::<SessionName>().map_err(anyhow::Error::msg)?;
            ensure!(
                !workspaces.iter().any(|(existing, _)| *existing == name),
                "duplicate shell agent workspace"
            );
            workspaces.push((name, Arc::new(ShellAgentSocket::select(path.into())?)));
        }
        Ok(Self {
            fixed: fixed.map(ShellAgentSocket::select).transpose()?,
            workspaces,
        })
    }

    pub(super) fn target(&self, name: SessionName) -> Option<Arc<ShellAgentSocket>> {
        self.workspaces
            .iter()
            .find(|(label, _)| *label == name)
            .map(|(_, target)| target.clone())
    }

    pub(super) fn shell(&self) -> Result<(Option<PathBuf>, Option<Directory>)> {
        if self.workspaces.is_empty() {
            let path = self
                .fixed
                .as_ref()
                .map(ShellAgentSocket::path)
                .transpose()?;
            return Ok((path.map(ToOwned::to_owned), None));
        }
        let dir = tempfile::Builder::new()
            .prefix("sg-pty-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(fs::canonicalize("/tmp")?)?;
        let path = dir.path().join("agent");
        let socket = ShellAgentSocket::select(path.clone())?;
        Ok((
            Some(path),
            Some(Directory {
                socket,
                path: dir.keep(),
            }),
        ))
    }
}

pub(super) struct Directory {
    socket: ShellAgentSocket,
    path: PathBuf,
}

impl Drop for Directory {
    fn drop(&mut self) {
        // Never walk a directory a shell could have populated.
        let _ = fs::remove_dir(&self.path);
    }
}

pub(super) struct Route {
    target: Arc<ShellAgentSocket>,
    active: Option<(PathBuf, watch::Sender<()>)>,
}

impl Route {
    pub(super) fn new(target: Arc<ShellAgentSocket>) -> Self {
        Self {
            target,
            active: None,
        }
    }

    pub(super) fn confirm(&mut self, dir: &Directory, validity: &Validity) -> Result<()> {
        if self.active.is_some() {
            return Ok(());
        }
        ensure!(validity.live(), "expired shell agent grant");
        self.target.path()?;
        let path = dir.socket.path()?;
        let listener = UnixListener::bind(path)?;
        let (guard, cancelled) = watch::channel(());
        self.active = Some((path.to_owned(), guard));
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        tokio::spawn(serve(
            listener,
            self.target.clone(),
            validity.clone(),
            cancelled,
        ));
        Ok(())
    }
}

impl Drop for Route {
    fn drop(&mut self) {
        if let Some((path, guard)) = self.active.take() {
            // The single-threaded reactor cannot poll a relay in this turn.
            // All future polls see cancellation before accepting or copying.
            drop(guard);
            let _ = fs::remove_file(path);
        }
    }
}

fn same_user(stream: &UnixStream) -> bool {
    stream
        .peer_cred()
        .is_ok_and(|cred| cred.uid() == geteuid().as_raw())
}

async fn serve(
    listener: UnixListener,
    target: Arc<ShellAgentSocket>,
    validity: Validity,
    mut cancelled: watch::Receiver<()>,
) {
    let mut streams = JoinSet::new();
    while validity.live() {
        tokio::select! {
            biased;
            _ = cancelled.changed() => break,
            _ = streams.join_next(), if !streams.is_empty() => {}
            next = listener.accept(), if streams.len() < STREAMS => {
                let Ok((local, _)) = next else { break };
                if !same_user(&local) || !validity.live() {
                    continue;
                }
                let target = target.clone();
                let validity = validity.clone();
                let mut stop = cancelled.clone();
                streams.spawn(async move {
                    tokio::select! {
                        biased;
                        _ = stop.changed() => {}
                        _ = relay(local, target, &validity) => {}
                    }
                });
            }
        }
    }
}

async fn relay(
    local: UnixStream,
    target: Arc<ShellAgentSocket>,
    validity: &Validity,
) -> Result<()> {
    ensure!(validity.live(), "expired shell agent grant");
    let remote =
        tokio::time::timeout(Duration::from_secs(5), UnixStream::connect(target.path()?)).await??;
    ensure!(same_user(&remote), "wrong agent owner");
    tokio::try_join!(
        copy(&local, &remote, validity),
        copy(&remote, &local, validity)
    )?;
    Ok(())
}

async fn copy(from: &UnixStream, to: &UnixStream, validity: &Validity) -> Result<()> {
    let mut buf = Zeroizing::new([0; 4096]);
    loop {
        from.readable().await?;
        ensure!(validity.live(), "expired shell agent grant");
        let n = match from.try_read(&mut *buf) {
            Ok(0) => return Ok(net::shutdown(to, net::Shutdown::Write)?),
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e.into()),
        };
        let mut data = &buf[..n];
        while !data.is_empty() {
            to.writable().await?;
            ensure!(validity.live(), "expired shell agent grant");
            match to.try_write(data) {
                Ok(0) => return Err(io::Error::from(ErrorKind::WriteZero).into()),
                Ok(n) => data = &data[n..],
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(e) => return Err(e.into()),
            }
        }
        tokio::task::yield_now().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        time::timeout,
    };

    #[tokio::test(flavor = "current_thread")]
    async fn queued_connection_never_reaches_the_next_workspace() -> Result<()> {
        let root = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let backend = |name: &str| -> Result<_> {
            let path = root.path().canonicalize()?.join(name);
            let listener = UnixListener::bind(&path)?;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
            Ok((format!("{name}={}", path.display()), listener))
        };
        let (first, blue) = backend("blue")?;
        let (second, green) = backend("green")?;
        let agents = Agents::new(None, vec![first, second])?;
        let (path, dir) = agents.shell()?;
        let (path, dir) = (path.unwrap(), dir.unwrap());
        let route = |label: &str| Route::new(agents.target(label.parse().unwrap()).unwrap());
        let validity = Validity(0..u64::MAX);
        let mut old = route("blue");
        assert!(old.confirm(&dir, &Validity(0..1)).is_err());
        assert!(!path.try_exists()?);
        old.confirm(&dir, &validity)?;

        let mut active = Vec::new();
        for _ in 0..STREAMS {
            let local = UnixStream::connect(&path).await?;
            let (remote, _) = timeout(Duration::from_secs(3), blue.accept()).await??;
            active.push((local, remote));
        }
        let mut queued = UnixStream::connect(&path).await?;
        queued.write_all(b"old").await?;
        assert!(
            timeout(Duration::from_millis(20), blue.accept())
                .await
                .is_err()
        );
        drop(old);
        let mut new = route("green");
        new.confirm(&dir, &validity)?;
        let mut local = UnixStream::connect(&path).await?;
        local.write_all(b"new").await?;
        local.shutdown().await?;
        let deadline = Duration::from_secs(3);
        let (mut remote, _) = timeout(deadline, green.accept()).await??;
        let mut buf = [0; 3];
        timeout(deadline, remote.read_exact(&mut buf)).await??;
        assert_eq!(&buf, b"new");
        assert_eq!(timeout(deadline, remote.read(&mut buf)).await??, 0);
        // A half-close must still allow a final reply.
        remote.write_all(b"!").await?;
        assert_eq!(timeout(deadline, local.read_u8()).await??, b'!');
        match timeout(deadline, queued.read(&mut buf)).await? {
            Ok(0) => {}
            Err(e) if e.kind() == ErrorKind::ConnectionReset => {}
            _ => anyhow::bail!("old connection survived the route change"),
        }
        Ok(())
    }
}
