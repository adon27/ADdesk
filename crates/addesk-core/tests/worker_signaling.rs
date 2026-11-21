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

    let mut host = HostSignaling::connect(&server(), host_identity, host_id.clone()).await.unwrap();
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
        },
    ));
    let (vtx, mut vrx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (ctx, mut crx) = mpsc::unbounded_channel::<ControlMessage>();
    let (_itx, irx) = mpsc::unbounded_channel::<InputEvent>();
    let (ntx, _nrx) = mpsc::unbounded_channel::<NetStats>();
    let viewer_task = tokio::spawn(run_viewer(
        viewer_link,
        ip,
        ViewerHandles { video_tx: vtx, control_tx: ctx, input_rx: irx, net_tx: ntx, control_out_rx: mpsc::unbounded_channel().1, password: "k7m2p9xq".into(), network_change_rx: mpsc::unbounded_channel().1 },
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

    // The host stays online for the next viewer after this one.
    viewer_task.abort();
    host_task.abort();
}
