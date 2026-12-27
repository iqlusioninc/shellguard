//! Winsock behavior that differs from Unix UDP.

use std::{
    io,
    os::windows::io::{AsRawSocket, AsSocket},
    ptr,
};
use windows_sys::Win32::Networking::WinSock::{
    SIO_UDP_CONNRESET, SIO_UDP_NETRESET, SO_EXCLUSIVEADDRUSE, SOCKET_ERROR, SOL_SOCKET, WSAIoctl,
    setsockopt,
};

/// Do not fail a later receive because an earlier datagram drew an ICMP
/// reply: port unreachable, or time exceeded on the way. Anyone on the path
/// can forge either.
pub fn ignore_icmp_errors(socket: impl AsSocket) -> io::Result<()> {
    disable(&socket, SIO_UDP_CONNRESET)?;
    // Older versions of Windows lack this option. The callers also treat
    // WSAENETRESET as packet loss.
    let _ = disable(&socket, SIO_UDP_NETRESET);
    Ok(())
}

fn disable(socket: &impl AsSocket, option: u32) -> io::Result<()> {
    let (disabled, mut returned) = (0i32, 0u32);
    // SAFETY: the socket is borrowed for the call. The input is a BOOL with
    // its exact size, there is no output buffer and the call is synchronous.
    let result = unsafe {
        WSAIoctl(
            socket.as_socket().as_raw_socket() as usize,
            option,
            (&raw const disabled).cast(),
            size_of::<i32>() as u32,
            ptr::null_mut(),
            0,
            &mut returned,
            ptr::null_mut(),
            None,
        )
    };
    if result == SOCKET_ERROR {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Refuse to share this address with any other socket. Call it before bind.
pub fn exclusive_address(socket: impl AsSocket) -> io::Result<()> {
    let enabled = 1i32;
    // SAFETY: the socket is borrowed for the call. The option is a BOOL and
    // the length is its exact size.
    let result = unsafe {
        setsockopt(
            socket.as_socket().as_raw_socket() as usize,
            SOL_SOCKET,
            SO_EXCLUSIVEADDRUSE,
            (&raw const enabled).cast(),
            size_of::<i32>() as i32,
        )
    };
    if result == SOCKET_ERROR {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::UdpSocket, time::Duration};

    #[test]
    fn a_closed_peer_looks_like_packet_loss() -> io::Result<()> {
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        ignore_icmp_errors(&socket)?;
        let closed = UdpSocket::bind("127.0.0.1:0")?.local_addr()?;
        socket.send_to(b"x", closed)?;
        socket.set_read_timeout(Some(Duration::from_millis(300)))?;
        let error = socket.recv_from(&mut [0; 8]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        Ok(())
    }
}
