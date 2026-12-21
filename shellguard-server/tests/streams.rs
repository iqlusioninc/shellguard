//! Run the V0.1 `cat` example over an in-memory attachment.

use anyhow::Result;
use core::time::Duration;
use shellguard_client::pipe::Streams;
use shellguard_protocol::{
    MAX_PAYLOAD, Msg, Scope, SessionRequest, parse,
    pipe::{Command, Exit, Message, Output},
};
use shellguard_server::pipe::{Job, Process, Receipt, Transfer};
use zeroize::Zeroizing;

#[derive(Default)]
struct Cat {
    data: Vec<u8>,
    closed: bool,
}

impl Process for Cat {
    fn write(&mut self, bytes: &[u8]) -> Result<Transfer> {
        self.data.push(bytes[0]);
        Ok(Transfer::Progress(1))
    }

    fn close_input(&mut self) {
        self.closed = true;
    }

    fn read(&mut self, stream: Output, buf: &mut [u8]) -> Result<Transfer> {
        if !self.closed {
            return Ok(Transfer::Pending);
        }
        if stream == Output::Stderr || self.data.is_empty() {
            return Ok(Transfer::Closed);
        }
        let n = self.data.len();
        buf[..n].copy_from_slice(&self.data);
        self.data.clear();
        Ok(Transfer::Progress(n))
    }

    fn try_wait(&mut self) -> Result<Option<Exit>> {
        Ok(self.closed.then_some(Exit::Code(0)))
    }
}

fn packet<'a>(msg: Message<'_>, wire: &'a mut [u8]) -> Result<Message<'a>> {
    let scope = Scope {
        id: [4; 16],
        epoch: 0,
    };
    let Some(Msg::Pipe(received, msg)) = parse(Msg::Pipe(scope, msg).encode(wire)?) else {
        panic!("invalid pipe packet");
    };
    assert_eq!(received, scope);
    Ok(msg)
}

#[test]
fn short_writes_and_lost_stdout_delay_finish() -> Result<()> {
    let (spec, argv) = Command::encode_bytes("demo".parse().unwrap(), &[b"cat"], 60)?;
    let mut client = Streams::new(SessionRequest::Exec(spec), argv)?;
    let mut server = Job::new(spec, Duration::ZERO)?;
    let mut wire = Zeroizing::new([0; MAX_PAYLOAD]);
    let upload = |client: &mut Streams, server: &mut Job<Cat>, now| {
        let mut wire = Zeroizing::new([0; MAX_PAYLOAD]);
        client.pump(now, |msg| {
            assert_eq!(
                server.receive(packet(msg, &mut wire[..])?),
                Receipt::Contact
            );
            Ok(true)
        })
    };

    upload(&mut client, &mut server, Duration::ZERO)?;
    server.poll(
        || Ok(Duration::ZERO),
        || true,
        |_, _, _| Ok(Some(Cat::default())),
    );
    server.send(Duration::ZERO, |msg| {
        client.receive(packet(msg, &mut wire[..])?)?;
        Ok(true)
    })?;
    client.input(b"A\0B")?;
    client.input(b"")?;
    upload(&mut client, &mut server, Duration::ZERO)?;
    // Only the four argument bytes are acknowledged until all three
    // one-byte writes complete the stdin frame.
    for offset in [4, 4, 7] {
        server.poll(
            || Ok(Duration::ZERO),
            || true,
            |_, _, _| panic!("second launch"),
        );
        assert_eq!(server.status().input, offset);
    }

    // Drop the first stdout packet while delivering the exit status.
    let mut lost = false;
    server.send(Duration::ZERO, |msg| {
        let msg = packet(msg, &mut wire[..])?;
        if matches!(msg, Message::Output(Output::Stdout, 0, b"A\0B")) {
            lost = true;
        } else {
            client.receive(msg)?;
        }
        Ok(true)
    })?;
    assert!(lost);
    assert!(client.input_closed());
    assert!(client.finished().is_none());
    server.send(Duration::from_millis(149), |_| panic!("early retry"))?;
    let retry = Duration::from_millis(150);
    server.send(retry, |msg| {
        client.receive(packet(msg, &mut wire[..])?)?;
        Ok(true)
    })?;
    client.queue_output(Output::Stdout, |bytes| {
        assert_eq!(bytes, b"A\0B");
        Ok(true)
    })?;
    client.written(Output::Stdout, 2)?;
    upload(&mut client, &mut server, retry)?;
    assert_eq!(server.status().base, [2, 0]);
    assert!(client.finished().is_none());
    client.written(Output::Stdout, 1)?;
    let (acks, exit) = client.finished().unwrap();
    assert_eq!((acks, exit), ([3, 0], Exit::Code(0)));
    let finish = packet(Message::Finish(acks), &mut wire[..])?;
    assert_eq!(server.receive(finish), Receipt::Close);
    Ok(())
}
