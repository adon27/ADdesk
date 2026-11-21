//! A small TURN server for tests, on 127.0.0.1, built on the sans-IO
//! `turn-server-proto` (so no coturn or WSL is needed). One listening UDP
//! socket for clients, plus one relay UDP socket per allocation.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use turn_server_proto::api::{TurnServerApi, TurnServerPollRet};
use turn_server_proto::server::TurnServer;
use turn_server_proto::stun::agent::Transmit;
use turn_server_proto::stun::types::TransportType;

pub struct TestTurnServer {
    pub addr: SocketAddr,
    /// Datagrams forwarded between clients and peers (both directions).
    pub relayed: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for TestTurnServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub async fn start(username: &str, password: &str) -> TestTurnServer {
    let listen = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = listen.local_addr().unwrap();
    let mut server = TurnServer::new(TransportType::Udp, addr, "addesk-test".into());
    server.add_user(username.into(), password.into());
    let relayed = Arc::new(AtomicUsize::new(0));
    let counter = relayed.clone();

    let task = tokio::spawn(async move {
        let epoch = Instant::now();
        let t = |now: Instant| turn_server_proto::stun::Instant::from_nanos((now - epoch).as_nanos() as i64);
        let mut relays: HashMap<SocketAddr, Arc<UdpSocket>> = HashMap::new();
        // Datagrams that arrived on relay sockets: (relay address, peer, data).
        let (peer_tx, mut peer_rx) = mpsc::unbounded_channel::<(SocketAddr, SocketAddr, Vec<u8>)>();
        let mut buf = vec![0u8; 2048];

        loop {
            let now = Instant::now();
            let mut wake = now + Duration::from_millis(50);
            loop {
                match server.poll(t(now)) {
                    TurnServerPollRet::WaitUntil(w) => {
                        let w = epoch + Duration::from_nanos(w.as_nanos().max(0) as u64);
                        wake = wake.min(w.max(now));
                        break;
                    }
                    TurnServerPollRet::AllocateSocket { transport, listen_addr, client_addr, allocation_transport, family } => {
                        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                        let relay = sock.local_addr().unwrap();
                        relays.insert(relay, sock.clone());
                        let tx = peer_tx.clone();
                        tokio::spawn(async move {
                            let mut b = vec![0u8; 2048];
                            while let Ok((n, from)) = sock.recv_from(&mut b).await {
                                if tx.send((relay, from, b[..n].to_vec())).is_err() {
                                    return;
                                }
                            }
                        });
                        server.allocated_socket(transport, listen_addr, client_addr, allocation_transport, family, Ok(relay), t(now));
                    }
                    TurnServerPollRet::SocketClose { listen_addr, .. } => {
                        relays.remove(&listen_addr);
                    }
                    _ => {}
                }
            }
            while let Some(tx) = server.poll_transmit(t(now)) {
                send(&listen, addr, &relays, tx.from, tx.to, &tx.data, &counter).await;
            }

            tokio::select! {
                _ = tokio::time::sleep_until(tokio::time::Instant::from_std(wake)) => {}
                r = listen.recv_from(&mut buf) => {
                    let Ok((n, from)) = r else { continue };
                    let reply = server.recv(Transmit::new(&buf[..n], TransportType::Udp, from, addr), t(Instant::now()));
                    if let Some(out) = reply {
                        let out = out.build();
                        send(&listen, addr, &relays, out.from, out.to, &out.data, &counter).await;
                    }
                }
                Some((relay, peer, data)) = peer_rx.recv() => {
                    let reply = server.recv(Transmit::new(&data[..], TransportType::Udp, peer, relay), t(Instant::now()));
                    if let Some(out) = reply {
                        let out = out.build();
                        send(&listen, addr, &relays, out.from, out.to, &out.data, &counter).await;
                    }
                }
            }
        }
    });
    TestTurnServer { addr, relayed, task }
}

async fn send(
    listen: &UdpSocket,
    listen_addr: SocketAddr,
    relays: &HashMap<SocketAddr, Arc<UdpSocket>>,
    from: SocketAddr,
    to: SocketAddr,
    data: &[u8],
    counter: &AtomicUsize,
) {
    if from == listen_addr {
        let _ = listen.send_to(data, to).await;
    } else if let Some(sock) = relays.get(&from) {
        counter.fetch_add(1, Ordering::Relaxed);
        let _ = sock.send_to(data, to).await;
    }
    // Server -> client data sent from the listening socket that carries a
    // peer's packet also counts as relayed.
    if from == listen_addr && data.first().is_some_and(|b| (0x40..=0x7f).contains(b)) {
        counter.fetch_add(1, Ordering::Relaxed);
    }
}
