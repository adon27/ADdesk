//! Asks a STUN server what address this PC's UDP socket appears as, through
//! the same `Gatherer` the transport uses (phase 2, task 6.1).
//!
//! ```text
//! cargo run -p addesk-core --example stun_query [stun:host:port]
//! ```
//!
//! Default server: `stun:stun.cloudflare.com:3478`.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use addesk_core::nat::{self, CandidatePolicy, Gatherer, Received};
use addesk_core::signal::IceServer;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let url = std::env::args().nth(1).unwrap_or_else(|| "stun:stun.cloudflare.com:3478".into());
    // Bind on the LAN address the OS routes from (as the host does).
    let probe = std::net::UdpSocket::bind("0.0.0.0:0")?;
    probe.connect("8.8.8.8:53")?;
    let ip = probe.local_addr()?.ip();
    let udp = tokio::net::UdpSocket::bind(SocketAddr::new(ip, 0)).await?;
    let base = udp.local_addr()?;
    println!("local socket (host candidate): {base}");

    let servers = nat::resolve(&[IceServer { urls: vec![url.clone()], username: None, credential: None }], base).await;
    println!("resolved {url} -> {servers:?}");
    let start = Instant::now();
    let mut g = Gatherer::new(base, &servers, CandidatePolicy::All, start);
    let mut buf = [0u8; 1500];
    while !g.is_done() {
        while let Some((to, data)) = g.poll_transmit() {
            udp.send_to(&data, to).await?;
        }
        if let Some(c) = g.poll_candidate() {
            println!("server-reflexive candidate after {:?}: {}", start.elapsed(), c.to_sdp_string());
        }
        let wake = g.next_timeout(Instant::now()).unwrap_or_else(|| Instant::now() + Duration::from_secs(1));
        tokio::select! {
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(wake)) => g.handle_timeout(Instant::now()),
            r = udp.recv_from(&mut buf) => {
                let (n, from) = r?;
                if g.receive(from, &buf[..n], Instant::now()) != Received::Consumed {
                    println!("(ignored a datagram from {from})");
                }
            }
        }
    }
    while let Some(c) = g.poll_candidate() {
        println!("server-reflexive candidate after {:?}: {}", start.elapsed(), c.to_sdp_string());
    }
    println!("done after {:?}", start.elapsed());
    Ok(())
}
