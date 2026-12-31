// This integration test owns its process-wide socket protector.
#[cfg(unix)]
#[tokio::test(flavor = "current_thread")]
async fn local_socket_denial_defers_retries_but_handover_restarts_immediately() {
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;
    use tokio::net::UdpSocket;
    use tokio::sync::{Notify, mpsc};
    use tokio::time::timeout;
    use vela_awg::{
        AwgControlEvent, AwgI1Preset, AwgTunnelConfig, WarpDegradationCache,
        generate_x25519_keypair, set_log_sink, set_socket_protector,
        spawn_awg_tunnel_on_current_runtime,
    };

    static ALLOW: AtomicBool = AtomicBool::new(false);
    static DENIED: AtomicUsize = AtomicUsize::new(0);
    static FIRST_BATCH: Notify = Notify::const_new();

    fn protect(_: i32) -> bool {
        if ALLOW.load(Ordering::Acquire) {
            return true;
        }
        if DENIED.fetch_add(1, Ordering::AcqRel) == 3 {
            FIRST_BATCH.notify_one();
        }
        false
    }

    struct ResetProtector;
    impl Drop for ResetProtector {
        fn drop(&mut self) {
            set_socket_protector(None);
            set_log_sink(None);
        }
    }

    let mut peers = Vec::new();
    for _ in 0..4 {
        peers.push(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
    }
    let cfg = AwgTunnelConfig {
        endpoints: peers.iter().map(|p| p.local_addr().unwrap()).collect(),
        local_private_key: generate_x25519_keypair().0,
        peer_public_key: generate_x25519_keypair().1,
        preshared_key: [0; 32],
        warp_reserved: [0; 3],
        address_v4: Ipv4Addr::new(172, 16, 0, 2),
        address_v6: None,
        network_key: "cell_91".into(),
        is_cloudflare_anycast: false,
        allow_endpoint_fallback: false,
        multiple_profile_endpoints: true,
        s1: 0,
        s2: 0,
        s3: 0,
        s4: 0,
        jc: 0,
        jmin: 0,
        jmax: 0,
        h1: 1,
        h1_max: 1,
        h2: 2,
        h2_max: 2,
        h3: 3,
        h3_max: 3,
        h4: 4,
        h4_max: 4,
        dns_v4: None,
        screen_on: true,
        i1_preset: AwgI1Preset::Off,
        custom_i_packets: Vec::new(),
        disable_i1_decoy: true,
        disable_junk: true,
    };
    let cache = Arc::new(WarpDegradationCache::default());
    let (inbound, _rx) = mpsc::channel(1);
    set_socket_protector(Some(protect));
    let _reset = ResetProtector;
    let handle = spawn_awg_tunnel_on_current_runtime(
        cfg.clone(),
        Arc::clone(&cache),
        inbound,
        Arc::new(Notify::new()),
    );
    timeout(Duration::from_secs(3), FIRST_BATCH.notified())
        .await
        .expect("all four local socket attempts must reach the protector");
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(DENIED.load(Ordering::Acquire), 4);
    let telemetry = &handle.telemetry;
    assert_eq!(telemetry.tx_bytes.load(Ordering::Acquire), 0);
    assert!(!telemetry.escalated_phase2_h2.load(Ordering::Acquire));
    assert_eq!(telemetry.phase_code.load(Ordering::Acquire), 0);
    assert!(!cache.should_start_with_phase1("cell_91"));
    let mut buf = [0; 2048];
    for peer in &peers {
        assert_eq!(
            peer.try_recv_from(&mut buf).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    // The remaining local retry delay exceeds this deadline. Only a handover
    // should wake the tunnel soon enough to send the first initiation.
    ALLOW.store(true, Ordering::Release);
    handle.notify_control(AwgControlEvent::Handover {
        network_key: "cell_92".into(),
    });
    let (size, source) = timeout(Duration::from_millis(220), peers[0].recv_from(&mut buf))
        .await
        .expect("handover must interrupt the local retry delay")
        .unwrap();
    assert!(source.ip().is_loopback());
    assert!(size > 0);
    assert_eq!(buf[0], 1);
    assert_eq!(telemetry.sample_snapshot().network, "cell_92");
    assert!(!cache.should_start_with_phase1("cell_91"));
    handle.stop();

    // A cold mobile retry needs the original pool, not the already reordered
    // first four. Keep all sockets denied before connect for this entire case.
    static RETRIES: AtomicUsize = AtomicUsize::new(0);
    static REPEATED: Notify = Notify::const_new();
    fn observe(_: i32, msg: &str) {
        if msg == "vela-awg: mobile_select candidates=4"
            && RETRIES.fetch_add(1, Ordering::AcqRel) == 1
        {
            REPEATED.notify_one();
        }
    }
    set_socket_protector(Some(|_| false));
    set_log_sink(Some(observe));
    let mut automatic = cfg;
    automatic.endpoints.clear();
    automatic.network_key = "cell_93".into();
    automatic.is_cloudflare_anycast = true;
    automatic.allow_endpoint_fallback = true;
    automatic.multiple_profile_endpoints = false;
    let (inbound, _rx) = mpsc::channel(1);
    let automatic_handle = spawn_awg_tunnel_on_current_runtime(
        automatic,
        Arc::clone(&cache),
        inbound,
        Arc::new(Notify::new()),
    );
    timeout(Duration::from_millis(1300), REPEATED.notified())
        .await
        .expect("first local retry lost mobile selection");
    assert!(!cache.should_start_with_phase1("cell_93"));
    assert_eq!(
        automatic_handle.telemetry.tx_bytes.load(Ordering::Acquire),
        0
    );
    automatic_handle.stop();
}
