//! TURN relaying (phase 2, task 6.2), against a local test TURN server.

mod common {
    pub mod turn_server;
}

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use addesk_capture::Frame;
use addesk_codec::{H264Encoder, VideoEncoder};
use addesk_core::auth::HostAuth;
use addesk_core::nat::{CandidatePolicy, Gatherer, Outgoing, Received, Server};
use addesk_core::proto::{ControlMessage, InputEvent};
use addesk_core::signal::{IceServer, SignalLink};
use addesk_core::transport::{run_host, run_viewer, HostHandles, ViewerHandles};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

const USER: &str = "addesk";
const PASS: &str = "relay-secret";

/// Runs the gatherer's socket I/O until `until` holds or `limit` passes.
async fn drive(
    g: &mut Gatherer,
    udp: &UdpSocket,
    limit: Duration,
    mut until: impl FnMut(&mut Gatherer, Option<Received>) -> bool,
) -> bool {
    let end = Instant::now() + limit;
    let mut buf = [0u8; 2048];
    loop {
        while let Some((to, data)) = g.poll_transmit() {
            udp.send_to(&data, to).await.unwrap();
        }
        if until(g, None) {
            return true;
        }
        let now = Instant::now();
        if now >= end {
            return false;
        }
        let wake = g.next_timeout(now).unwrap_or(end).min(end).max(now);
        tokio::select! {
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(wake)) => g.handle_timeout(Instant::now()),
            r = udp.recv_from(&mut buf) => {
                let (n, from) = r.unwrap();
                let got = g.receive(from, &buf[..n], Instant::now());
                if until(g, Some(got)) {
                    return true;
                }
            }
        }
    }
}

#[tokio::test]
async fn the_gatherer_allocates_a_relay_and_carries_data_both_ways() {
    let turn = common::turn_server::start(USER, PASS).await;
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let base = udp.local_addr().unwrap();
    let servers = [Server::Turn { addr: turn.addr, username: USER.into(), credential: PASS.into() }];
    let mut g = Gatherer::new(base, &servers, CandidatePolicy::All, Instant::now());

    // A relayed candidate appears.
    let mut relay_cand = None;
    assert!(
        drive(&mut g, &udp, Duration::from_secs(5), |g, _| {
            relay_cand = relay_cand.take().or_else(|| g.poll_candidate());
            relay_cand.is_some()
        })
        .await,
        "no relayed candidate"
    );
    let relay = g.relay_address().unwrap();
    assert_eq!(relay_cand.unwrap().addr(), relay);
    assert!(g.is_done());
    assert_ne!(relay, base);

    // A peer elsewhere; permit it, then send to it through the relay.
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer_addr: SocketAddr = peer.local_addr().unwrap();
    g.permit(peer_addr.ip(), Instant::now());
    drive(&mut g, &udp, Duration::from_millis(300), |_, _| false).await; // let the permission land
    let wrapped = match g.outgoing(relay, peer_addr, b"to the peer", Instant::now()) {
        Outgoing::ViaTurn { server, data } => {
            assert_eq!(server, turn.addr);
            data
        }
        other => panic!("expected a relayed send, got {other:?}"),
    };
    udp.send_to(&wrapped, turn.addr).await.unwrap();
    let mut b = [0u8; 2048];
    let (n, from) = tokio::time::timeout(Duration::from_secs(3), peer.recv_from(&mut b)).await.expect("peer got nothing").unwrap();
    assert_eq!(&b[..n], b"to the peer");
    assert_eq!(from, relay, "the peer should see the relay address, not ours");
    // Data from str0m that is not from the relay address goes direct.
    assert_eq!(g.outgoing(base, peer_addr, b"x", Instant::now()), Outgoing::Direct);

    // The peer answers the relay address; it comes back unwrapped.
    peer.send_to(b"to you", relay).await.unwrap();
    let mut got = None;
    assert!(
        drive(&mut g, &udp, Duration::from_secs(3), |_, r| {
            if let Some(Received::Relayed { peer, relay: at, data }) = r {
                got = Some((peer, at, data));
            }
            got.is_some()
        })
        .await,
        "nothing came back through the relay"
    );
    assert_eq!(got, Some((peer_addr, relay, b"to you".to_vec())));
}

#[tokio::test]
async fn wrong_turn_credentials_give_no_relay_and_gathering_still_ends() {
    let turn = common::turn_server::start(USER, PASS).await;
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let servers = [Server::Turn { addr: turn.addr, username: USER.into(), credential: "wrong".into() }];
    let mut g = Gatherer::new(udp.local_addr().unwrap(), &servers, CandidatePolicy::All, Instant::now());
    assert!(drive(&mut g, &udp, Duration::from_secs(10), |g, _| g.is_done()).await, "gathering never ended");
    assert!(g.relay_address().is_none());
    assert!(g.poll_candidate().is_none());
}

fn frame(w: u32, h: u32) -> Frame {
    let mut data = vec![0u8; (w * h * 4) as usize];
    for (i, px) in data.chunks_exact_mut(4).enumerate() {
        let on = (i / 16) % 2 == 0;
        px.copy_from_slice(&[if on { 200 } else { 40 }, 60, if on { 40 } else { 200 }, 255]);
    }
    Frame { width: w, height: h, stride: w * 4, data }
}

/// Both ends offer only relayed candidates, so the only path is through the
/// TURN server: the session (password check, screen size, video, input)
/// must still work, and the server must have relayed it.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_works_with_only_relayed_candidates() {
    let turn = common::turn_server::start(USER, PASS).await;
    let ice = vec![IceServer {
        urls: vec![format!("turn:{}?transport=udp", turn.addr)],
        username: Some(USER.into()),
        credential: Some(PASS.into()),
    }];
    let (mut host_link, mut viewer_link) = SignalLink::pair();
    for l in [&mut host_link, &mut viewer_link] {
        l.ice_servers = ice.clone();
        l.policy = CandidatePolicy::RelayOnly;
    }
    let ip = "127.0.0.1".parse().unwrap();

    let (video_tx, video_rx) = mpsc::channel::<Vec<u8>>(32);
    let (input_tx, mut input_rx) = mpsc::unbounded_channel::<InputEvent>();
    let (estimate_tx, _e) = tokio::sync::watch::channel(0u32);
    let host = tokio::spawn(run_host(
        host_link,
        ip,
        (320, 240),
        HostHandles {
            video_rx,
            force_keyframe_tx: mpsc::unbounded_channel().0,
            input_tx,
            control_out_rx: mpsc::unbounded_channel().1,
            control_in_tx: mpsc::unbounded_channel().0,
            estimate_tx,
            max_bitrate_bps: 2_000_000,
            auth: HostAuth::new("k7m2p9xq"),
            identity: std::sync::Arc::new(addesk_core::identity::DeviceIdentity::ephemeral().unwrap()),
            peer_check: addesk_core::auth::accept_any_peer(),
            approval: None,
            login: None,
        },
    ));
    let (vtx, mut vrx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (ctx, mut crx) = mpsc::unbounded_channel::<ControlMessage>();
    let (itx, irx) = mpsc::unbounded_channel::<InputEvent>();
    let (net_tx, net_rx) = mpsc::unbounded_channel();
    let viewer = tokio::spawn(run_viewer(
        viewer_link,
        ip,
        ViewerHandles {
            video_tx: vtx,
            control_tx: ctx,
            input_rx: irx,
            net_tx: mpsc::unbounded_channel().0,
            control_out_rx: mpsc::unbounded_channel().1,
            password: "k7m2p9xq".into(),
            network_change_rx: net_rx,
            identity: std::sync::Arc::new(addesk_core::identity::DeviceIdentity::ephemeral().unwrap()),
            peer_check: addesk_core::auth::accept_any_peer(),
            login: None,
        },
    ));
    tokio::spawn(async move {
        let mut enc = H264Encoder::new(1_000_000, 30.0).unwrap();
        let f = frame(320, 240);
        for i in 0..1500u32 {
            let _ = itx.send(InputEvent::Key { hid_usage: 0x04, pressed: i % 2 == 0 });
            if video_tx.send(enc.encode(&f, i % 30 == 0).unwrap().data).await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });

    let screen = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            match crx.recv().await {
                Some(ControlMessage::ScreenInfo { width, height }) => return Some((width, height)),
                Some(_) => continue,
                None => return None,
            }
        }
    })
    .await
    .expect("no ScreenInfo: the session did not come up through the relay");
    assert_eq!(screen, Some((320, 240)));
    let video = tokio::time::timeout(Duration::from_secs(10), vrx.recv()).await.expect("no video through the relay");
    assert!(video.is_some_and(|v| !v.is_empty()));
    let input = tokio::time::timeout(Duration::from_secs(10), input_rx.recv()).await.expect("no input through the relay");
    assert!(input.is_some());
    let relayed = turn.relayed.load(Ordering::Relaxed);
    println!("datagrams relayed by the TURN server: {relayed}");
    assert!(relayed > 50, "only {relayed} datagrams went through the relay");

    // The viewer switches networks while relayed: its new socket needs a new
    // allocation, and the host must permit and use the new relay address.
    let switched = Instant::now();
    net_tx.send("127.0.0.2".parse().unwrap()).unwrap();
    // Frames that were already queued may still arrive; count fresh ones.
    tokio::time::sleep(Duration::from_millis(100)).await;
    while vrx.try_recv().is_ok() {}
    let mut after = 0;
    let first_after = tokio::time::timeout(Duration::from_secs(15), async {
        let mut first = None;
        while after < 30 {
            match vrx.recv().await {
                Some(_) => {
                    after += 1;
                    first.get_or_insert(switched.elapsed());
                }
                None => break,
            }
        }
        first
    })
    .await
    .expect("video did not carry on through the relay after the switch");
    println!("relayed session: first frame {first_after:?} after the switch; 30 frames since");
    assert_eq!(after, 30);
    assert!(!host.is_finished() && !viewer.is_finished());

    host.abort();
    viewer.abort();
}
