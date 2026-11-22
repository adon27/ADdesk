//! LAN signaling: the viewer connects to the host's IP over TCP, and
//! [`PeerMessage`]s travel as length-prefixed JSON frames.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

use super::{PeerMessage, SignalLink};

/// The TCP port the host listens on for LAN signaling.
pub const DEFAULT_PORT: u16 = 9000;

/// Largest signaling frame accepted (an SDP is a few KB).
const MAX_FRAME: usize = 1024 * 1024;

/// Host side: waits for one viewer on `listener`.
pub async fn accept(listener: &TcpListener) -> std::io::Result<SignalLink> {
    let (stream, peer) = listener.accept().await?;
    tracing::info!("lan signaling: viewer connected from {peer}");
    Ok(spawn(stream))
}

/// Viewer side: connects to the host.
pub async fn connect(host: std::net::SocketAddr) -> std::io::Result<SignalLink> {
    Ok(spawn(TcpStream::connect(host).await?))
}

/// Runs the TCP connection in two tasks, one per direction. When the
/// connection ends, the link's `rx` ends; dropping the link closes it.
fn spawn(stream: TcpStream) -> SignalLink {
    let _ = stream.set_nodelay(true);
    let (mut read, mut write) = stream.into_split();
    let (in_tx, in_rx) = mpsc::unbounded_channel();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<PeerMessage>();

    tokio::spawn(async move {
        loop {
            match read_frame(&mut read).await {
                Ok(bytes) => match serde_json::from_slice::<PeerMessage>(&bytes) {
                    Ok(msg) => {
                        if in_tx.send(msg).is_err() {
                            return;
                        }
                    }
                    Err(e) => tracing::warn!("lan signaling: bad message ignored: {e}"),
                },
                Err(_) => return, // closed
            }
        }
    });
    tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            let bytes = serde_json::to_vec(&msg).expect("peer messages serialize");
            if write_frame(&mut write, &bytes).await.is_err() {
                return;
            }
        }
        let _ = write.shutdown().await;
    });
    SignalLink { tx: out_tx, rx: in_rx, ice_servers: Vec::new(), policy: Default::default(), peer: None }
}

/// Writes a length-prefixed frame (u32 little-endian length, then bytes).
async fn write_frame<W: AsyncWriteExt + Unpin>(w: &mut W, data: &[u8]) -> std::io::Result<()> {
    w.write_all(&(data.len() as u32).to_le_bytes()).await?;
    w.write_all(data).await?;
    w.flush().await
}

/// Reads a length-prefixed frame written by [`write_frame`].
async fn read_frame<R: AsyncReadExt + Unpin>(r: &mut R) -> std::io::Result<Vec<u8>> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len).await?;
    let n = u32::from_le_bytes(len) as usize;
    if n > MAX_FRAME {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "signaling frame too large"));
    }
    let mut buf = vec![0u8; n];
    r.read_exact(&mut buf).await?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn messages_cross_both_ways_and_closing_ends_the_other_side() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (host, viewer) = tokio::join!(accept(&listener), connect(addr));
        let (mut host, mut viewer) = (host.unwrap(), viewer.unwrap());

        let offer = PeerMessage::Offer { sdp: "v=0\r\n".into(), ice_restart: false };
        host.tx.send(offer.clone()).unwrap();
        assert_eq!(viewer.rx.recv().await, Some(offer));
        viewer.tx.send(PeerMessage::EndOfCandidates).unwrap();
        assert_eq!(host.rx.recv().await, Some(PeerMessage::EndOfCandidates));

        drop(viewer);
        assert_eq!(host.rx.recv().await, None, "host did not notice the viewer leaving");
    }
}
