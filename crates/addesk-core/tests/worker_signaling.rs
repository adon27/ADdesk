//! Host and viewer meet by device ID through the signaling Worker, then run a
//! real WebRTC session (phase 2, task 4).
//!
//! Needs the Worker running: in `server/`, `npm run migrate:local` once, then
//! `npm run dev`. Then:
//!
//! ```text
//! cargo test -p addesk-core --test worker_signaling -- --ignored
//! ```
//!
//! `ADDESK_TEST_SERVER` points it elsewhere (default `http://127.0.0.1:8787`).

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use addesk_capture::Frame;
use addesk_codec::{H264Encoder, VideoEncoder};
use addesk_core::identity::DeviceIdentity;
use addesk_core::proto::signal::{DeviceId, ErrorCode};
use addesk_core::proto::{ControlMessage, InputEvent};
use addesk_core::signal::worker::{self, HostSignaling, SignalError};
use addesk_core::transport::{run_host, run_viewer, HostHandles, NetStats, ViewerHandles};
use tokio::sync::mpsc;

fn server() -> String {
    std::env::var("ADDESK_TEST_SERVER").unwrap_or_else(|_| "http://127.0.0.1:8787".into())
}

/// A new identity in a fresh temporary folder, registered with the server.
async fn new_device() -> (Arc<DeviceIdentity>, DeviceId) {
    let n: u64 = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos() as u64;
    let dir = std::env::temp_dir().join(format!("addesk-ws-test-{n:x}-{}", std::process::id()));
    let id = DeviceIdentity::load_or_create(&dir).unwrap();
    let device = worker::register(&server(), &id)
        .await
        .unwrap_or_else(|e| panic!("register failed ({e}); is `npm run dev` running in server/?"));
    let again = worker::register(&server(), &id).await.unwrap();
    assert_eq!(device, again, "the same key got a different ID");
    let _ = std::fs::remove_dir_all(&dir);
    (Arc::new(id), device)
}

fn frame(w: u32, h: u32) -> Frame {
    let mut data = vec![0u8; (w * h * 4) as usize];
    for (i, px) in data.chunks_exact_mut(4).enumerate() {
        let on = (i / 16) % 2 == 0;
        px.copy_from_slice(&[if on { 200 } else { 40 }, 60, if on { 40 } else { 200 }, 255]);
    }
    Frame { width: w, height: h, stride: w * 4, data }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Worker: `npm run dev` in server/"]
async fn host_and_viewer_meet_by_id_and_stream() {
    let ip: IpAddr = "127.0.0.1".parse().unwrap();
    let (host_identity, host_id) = new_device().await;
    let (viewer_identity, viewer_id) = new_device().await;

    // A viewer can't reach a host that isn't online.
    match worker::connect_viewer(&server(), &viewer_identity, &viewer_id, &host_id).await {
        Err(SignalError::Refused { code: ErrorCode::HostOffline, .. }) => {}
        other => panic!("expected host_offline, got {other:?}"),
    }

    let mut host = HostSignaling::connect(&server(), host_identity.clone(), host_id.clone()).await.unwrap();
    assert_eq!(host.device_id(), &host_id);

    let viewer_link = worker::connect_viewer(&server(), &viewer_identity, &viewer_id, &host_id).await.unwrap();
    let host_link = tokio::time::timeout(Duration::from_secs(10), host.next_session())
        .await
        .expect("the host never heard of the viewer")
        .expect("host signaling ended");
    // Both ends get the session's ICE servers (STUN only without a TURN key).
    assert!(!viewer_link.ice_servers.is_empty());
    assert_eq!(viewer_link.ice_servers, host_link.ice_servers);

    // A second viewer is turned away while the first is connected.
    let (third_identity, third_id) = new_device().await;
    match worker::connect_viewer(&server(), &third_identity, &third_id, &host_id).await {
        Err(SignalError::Refused { code: ErrorCode::Busy, .. }) => {}
        other => panic!("expected busy, got {other:?}"),
    }

    // The real session, set up through the Worker.
    let (video_tx, video_rx) = mpsc::channel::<Vec<u8>>(32);
    let (fk_tx, _fk_rx) = mpsc::unbounded_channel::<()>();
    let (input_tx, _input_rx) = mpsc::unbounded_channel::<InputEvent>();
    let (estimate_tx, _estimate_rx) = tokio::sync::watch::channel(0u32);
    let host_task = tokio::spawn(run_host(
        host_link,
        ip,
        (320, 240),
        HostHandles {
            video_rx,
            force_keyframe_tx: fk_tx,
            input_tx,
            control_out_rx: mpsc::unbounded_channel().1,
            control_in_tx: mpsc::unbounded_channel().0,
            estimate_tx,
            max_bitrate_bps: 4_000_000,
            auth: addesk_core::auth::HostAuth::new("k7m2p9xq"),
            // The key the server knows for this ID: the viewer is told it and checks it.
            identity: host_identity.clone(),
            peer_check: addesk_core::auth::accept_any_peer(),
            approval: None,
            login: None,
        },
    ));
    let (vtx, mut vrx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (ctx, mut crx) = mpsc::unbounded_channel::<ControlMessage>();
    let (_itx, irx) = mpsc::unbounded_channel::<InputEvent>();
    let (ntx, _nrx) = mpsc::unbounded_channel::<NetStats>();
    let viewer_task = tokio::spawn(run_viewer(
        viewer_link,
        ip,
        ViewerHandles { video_tx: vtx, control_tx: ctx, input_rx: irx, net_tx: ntx, control_out_rx: mpsc::unbounded_channel().1, password: "k7m2p9xq".into(), network_change_rx: mpsc::unbounded_channel().1, identity: viewer_identity.clone(), peer_check: addesk_core::auth::accept_any_peer(), login: None },
    ));
    tokio::spawn(async move {
        let mut enc = H264Encoder::new(2_000_000, 30.0).unwrap();
        let f = frame(320, 240);
        for i in 0..1500u32 {
            if video_tx.send(enc.encode(&f, i % 30 == 0).unwrap().data).await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });

    let screen = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            match crx.recv().await {
                Some(ControlMessage::ScreenInfo { width, height }) => return Some((width, height)),
                Some(_) => continue,
                None => return None,
            }
        }
    })
    .await
    .expect("no ScreenInfo: the session did not come up through the Worker");
    assert_eq!(screen, Some((320, 240)));
    let video = tokio::time::timeout(Duration::from_secs(15), vrx.recv()).await.expect("no video");
    assert!(video.is_some_and(|v| !v.is_empty()));

    // The host's session ends while the old viewer is still connected: the
    // host tells the server (end_session), so the slot is free for the next
    // viewer (review finding 5) and the host stays online.
    host_task.abort();
    tokio::time::sleep(Duration::from_millis(800)).await;
    let (next_identity, next_id) = new_device().await;
    let next = worker::connect_viewer(&server(), &next_identity, &next_id, &host_id).await;
    assert!(next.is_ok(), "the slot was not freed after the host's session ended: {:?}", next.err());
    let again = tokio::time::timeout(Duration::from_secs(10), host.next_session()).await;
    assert!(again.is_ok_and(|s| s.is_some()), "the host did not get the next viewer");
    viewer_task.abort();
}

/// This PC's LAN address (what the OS routes from), so sockets can reach the
/// internet's TURN servers.
fn routed_ip() -> IpAddr {
    let s = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    s.connect("8.8.8.8:53").unwrap();
    s.local_addr().unwrap().ip()
}

/// Both ends offer only relayed candidates, so the whole session must go
/// through the TURN servers the Worker hands out (Cloudflare Realtime TURN
/// when deployed with a TURN key). The independent check of our TURN client
/// against a server it was not built with.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a Worker with a TURN key: ADDESK_TEST_SERVER=<deployed URL>"]
async fn a_relay_only_session_through_the_workers_turn() {
    let ip = routed_ip();
    let (host_identity, host_id) = new_device().await;
    let (viewer_identity, viewer_id) = new_device().await;
    let mut host = HostSignaling::connect(&server(), host_identity.clone(), host_id.clone()).await.unwrap();
    let mut viewer_link = worker::connect_viewer(&server(), &viewer_identity, &viewer_id, &host_id).await.unwrap();
    let mut host_link = tokio::time::timeout(Duration::from_secs(10), host.next_session())
        .await
        .expect("the host never heard of the viewer")
        .expect("host signaling ended");
    let turn_urls: Vec<&String> = viewer_link
        .ice_servers
        .iter()
        .filter(|s| s.username.is_some())
        .flat_map(|s| s.urls.iter())
        .filter(|u| u.starts_with("turn:") && u.ends_with("transport=udp"))
        .collect();
    assert!(!turn_urls.is_empty(), "the Worker gave no UDP TURN server (is the TURN key set?)");
    println!("TURN servers offered: {turn_urls:?}");
    viewer_link.policy = addesk_core::nat::CandidatePolicy::RelayOnly;
    host_link.policy = addesk_core::nat::CandidatePolicy::RelayOnly;

    let started = std::time::Instant::now();
    let (video_tx, video_rx) = mpsc::channel::<Vec<u8>>(32);
    let (input_tx, mut input_rx) = mpsc::unbounded_channel::<InputEvent>();
    let (estimate_tx, _estimate_rx) = tokio::sync::watch::channel(0u32);
    let host_task = tokio::spawn(run_host(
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
            auth: addesk_core::auth::HostAuth::new("k7m2p9xq"),
            // The key the server knows for this ID: the viewer is told it and checks it.
            identity: host_identity.clone(),
            peer_check: addesk_core::auth::accept_any_peer(),
            approval: None,
            login: None,
        },
    ));
    let (vtx, mut vrx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (ctx, mut crx) = mpsc::unbounded_channel::<ControlMessage>();
    let (itx, irx) = mpsc::unbounded_channel::<InputEvent>();
    let (ntx, mut nrx) = mpsc::unbounded_channel::<NetStats>();
    let viewer_task = tokio::spawn(run_viewer(
        viewer_link,
        ip,
        ViewerHandles {
            video_tx: vtx,
            control_tx: ctx,
            input_rx: irx,
            net_tx: ntx,
            control_out_rx: mpsc::unbounded_channel().1,
            password: "k7m2p9xq".into(),
            network_change_rx: mpsc::unbounded_channel().1,
            identity: viewer_identity.clone(),
            peer_check: addesk_core::auth::accept_any_peer(),
            login: None,
        },
    ));
    tokio::spawn(async move {
        let mut enc = H264Encoder::new(1_000_000, 30.0).unwrap();
        let f = frame(320, 240);
        for i in 0..3000u32 {
            let _ = itx.send(InputEvent::Key { hid_usage: 0x04, pressed: i % 2 == 0 });
            if video_tx.send(enc.encode(&f, i % 30 == 0).unwrap().data).await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });

    let screen = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            match crx.recv().await {
                Some(ControlMessage::ScreenInfo { width, height }) => return Some((width, height)),
                Some(_) => continue,
                None => return None,
            }
        }
    })
    .await
    .expect("no ScreenInfo: the session did not come up through TURN");
    assert_eq!(screen, Some((320, 240)));
    let video = tokio::time::timeout(Duration::from_secs(15), vrx.recv()).await.expect("no video through TURN");
    assert!(video.is_some_and(|v| !v.is_empty()));
    println!("first video through TURN {:?} after the session started", started.elapsed());
    let input = tokio::time::timeout(Duration::from_secs(10), input_rx.recv()).await.expect("no input through TURN");
    assert!(input.is_some());
    // The round trip goes out to the TURN server and back (twice, as both
    // ends are relayed), so it is far above loopback's.
    let rtt = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match nrx.recv().await {
                Some(NetStats { rtt_ms: Some(r), .. }) => return Some(r),
                Some(_) => continue,
                None => return None,
            }
        }
    })
    .await
    .ok()
    .flatten();
    println!("round trip through TURN: {rtt:?} ms");

    viewer_task.abort();
    host_task.abort();
}

/// Phase 6: a multi-viewer host gets one link per viewer, at the same time,
/// and each link carries only its own viewer's messages.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the Worker: `npm run dev` in server/"]
async fn a_multi_viewer_host_keeps_each_viewer_apart() {
    use addesk_core::signal::PeerMessage;
    let (host_identity, host_id) = new_device().await;
    let mut host = HostSignaling::connect_multi(&server(), host_identity, host_id.clone()).await.unwrap();
    let wait = Duration::from_secs(10);

    let (a_identity, a_id) = new_device().await;
    let mut a = worker::connect_viewer(&server(), &a_identity, &a_id, &host_id).await.unwrap();
    let mut host_a = tokio::time::timeout(wait, host.next_session()).await.unwrap().unwrap();
    let (b_identity, b_id) = new_device().await;
    let mut b = worker::connect_viewer(&server(), &b_identity, &b_id, &host_id).await.expect("a second viewer gets in");
    let mut host_b = tokio::time::timeout(wait, host.next_session()).await.unwrap().unwrap();
    assert_eq!(host_a.peer.as_ref().unwrap().device_id, a_id);
    assert_eq!(host_b.peer.as_ref().unwrap().device_id, b_id);

    let offer = |s: &str| PeerMessage::Offer { sdp: s.into(), ice_restart: false };
    host_b.tx.send(offer("to b")).unwrap();
    host_a.tx.send(offer("to a")).unwrap();
    assert_eq!(tokio::time::timeout(wait, a.rx.recv()).await.unwrap(), Some(offer("to a")));
    assert_eq!(tokio::time::timeout(wait, b.rx.recv()).await.unwrap(), Some(offer("to b")));
    b.tx.send(PeerMessage::Answer { sdp: "from b".into() }).unwrap();
    assert_eq!(tokio::time::timeout(wait, host_b.rx.recv()).await.unwrap(), Some(PeerMessage::Answer { sdp: "from b".into() }));
    assert!(tokio::time::timeout(Duration::from_millis(300), host_a.rx.recv()).await.is_err(), "a's link got b's message");

    // The host ending a's session ends a alone.
    drop(host_a);
    assert_eq!(tokio::time::timeout(wait, a.rx.recv()).await.unwrap(), None, "a was not told");
    host_b.tx.send(offer("still b")).unwrap();
    assert_eq!(tokio::time::timeout(wait, b.rx.recv()).await.unwrap(), Some(offer("still b")));
}
