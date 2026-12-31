use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::Arc;

use tokio::io::unix::AsyncFd;

use crate::{PacketReader, PacketWriter};

/// Owns a nonblocking, packet-oriented TUN descriptor configured for bare IP.
pub struct UnixTun(AsyncFd<OwnedFd>);

impl UnixTun {
    /// The caller sets up a TUN with no packet-info header or virtual-network header.
    pub fn from_owned_fd(fd: OwnedFd) -> io::Result<Self> {
        // SAFETY: fd is an open descriptor owned by this call.
        let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
        if flags == -1 {
            return Err(io::Error::last_os_error());
        }
        if flags & libc::O_NONBLOCK == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TUN must be nonblocking",
            ));
        }
        // SAFETY: AsyncFd takes ownership of an OwnedFd, which keeps this
        // descriptor open and cannot replace it through a shared reference.
        let registered = unsafe { AsyncFd::register(fd) }.map_err(io::Error::other)?;
        Ok(Self(registered))
    }

    pub fn split(self) -> (impl PacketReader + Send, impl PacketWriter + Send) {
        let fd = Arc::new(self.0);
        (TunRead(Arc::clone(&fd)), TunWrite(fd))
    }
}

struct TunRead(Arc<AsyncFd<OwnedFd>>);
struct TunWrite(Arc<AsyncFd<OwnedFd>>);

impl PacketReader for TunRead {
    async fn read_packet(&mut self, packet: &mut [u8]) -> io::Result<usize> {
        loop {
            let mut ready = self.0.readable().await?;
            if let Ok(result) = ready.try_io(|fd| {
                // SAFETY: packet is writable for its length and fd is open.
                let count = unsafe {
                    libc::read(
                        fd.get_ref().as_raw_fd(),
                        packet.as_mut_ptr().cast(),
                        packet.len(),
                    )
                };
                count_result(count)
            }) {
                match result {
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    result => return result,
                }
            }
        }
    }
}

impl PacketWriter for TunWrite {
    async fn write_packet(&mut self, packet: &[u8]) -> io::Result<()> {
        loop {
            let mut ready = self.0.writable().await?;
            if let Ok(result) = ready.try_io(|fd| {
                // SAFETY: packet is readable for its length and fd is open.
                let count = unsafe {
                    libc::write(
                        fd.get_ref().as_raw_fd(),
                        packet.as_ptr().cast(),
                        packet.len(),
                    )
                };
                count_result(count)
            }) {
                match result {
                    Ok(count) if count == packet.len() => return Ok(()),
                    Ok(_) => {
                        return Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "partial TUN packet write",
                        ));
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error),
                }
            }
        }
    }
}

fn count_result(count: libc::ssize_t) -> io::Result<usize> {
    usize::try_from(count).map_err(|_| io::Error::last_os_error())
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixDatagram;

    use super::*;

    #[tokio::test]
    async fn forwards_whole_packets_through_the_descriptor_in_both_directions() {
        let (local, peer) = UnixDatagram::pair().unwrap();
        local.set_nonblocking(true).unwrap();
        peer.set_nonblocking(true).unwrap();
        let peer = tokio::net::UnixDatagram::from_std(peer).unwrap();
        let (mut reader, mut writer) = UnixTun::from_owned_fd(local.into()).unwrap().split();
        let mut buffer = [0; 32];
        peer.send(b"outbound packet").await.unwrap();
        let received = reader.read_packet(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..received], b"outbound packet");
        writer.write_packet(b"inbound packet").await.unwrap();
        let received = peer.recv(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..received], b"inbound packet");
    }
}
