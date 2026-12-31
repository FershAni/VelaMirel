// Included inside tcp_stack::tests. The listener consumes handshake packets but
// never replies. Only readiness is simulated. Both paths use the real AWG queue.
async fn exercise_full_awg_dns(tcp: bool, initial_network: &str) {
    tokio::time::timeout(Duration::from_secs(3), async {
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut cfg = handover_test_config();
        cfg.endpoints = vec![peer.local_addr().unwrap()];
        cfg.network_key = initial_network.into();
        cfg.disable_junk = true;
        cfg.disable_i1_decoy = true;
        let ctx = Arc::new(TunSharedContext::new(TunRouterConfig::default()));
        ctx.configure_warp(TunWarpMode::FullTunnel, Some(cfg), vec![]);
        let (input, inbound) = mpsc::channel(4);
        let (outbound, mut output) = mpsc::channel(4);
        let (shutdown, shutdown_rx) = watch::channel(false);
        let router = tokio::spawn(run_tun_packet_router(
            inbound,
            outbound.clone(),
            Arc::clone(&ctx),
            shutdown_rx,
        ));

        let mut buf = [0; 2048];
        peer.recv_from(&mut buf).await.unwrap();
        let telemetry = Arc::clone(&ctx.warp_handle.lock().as_ref().unwrap().telemetry);
        assert_eq!(telemetry.sample_snapshot().network, initial_network);
        if initial_network == "wifi_19" {
            telemetry.connected.store(true, Ordering::Release);
            ctx.notify_warp_control(AwgControlEvent::Handover {
                network_key: "cell_20".into(),
            });
            // Wait for the worker itself to consume the handover.
            while telemetry.sample_snapshot().network != "cell_20" {
                tokio::task::yield_now().await;
            }
        }
        assert_eq!(telemetry.sample_snapshot().network, "cell_20");
        assert!(!ctx.is_awg_connected());
        assert_eq!(telemetry.handshakes_ok.load(Ordering::Acquire), 0);
        let query = vela_dns::build_dns_query(87, "standard.test", vela_dns::DNS_QTYPE_A).unwrap();
        let tcp_worker = if tcp {
            let (requests, rx) = mpsc::channel(1);
            let worker_ctx = Arc::clone(&ctx);
            let worker = tokio::spawn(async move {
                serve_virtual_tcp_dns(
                    rx,
                    outbound,
                    &worker_ctx,
                    &Notify::new(),
                    &Semaphore::new(1),
                )
                .await;
            });
            let mut frame = (query.len() as u16).to_be_bytes().to_vec();
            frame.extend_from_slice(&query);
            requests.send(frame).await.unwrap();
            // A free slot proves the handler consumed the only frame.
            drop(requests.reserve().await.unwrap());
            drop(requests);
            Some(worker)
        } else {
            drop(outbound);
            for (client, port, server) in [
                (
                    IpAddr::V4(Ipv4Addr::new(172, 16, 0, 2)),
                    19000,
                    IpAddr::V4(vela_dns::VIRTUAL_TUN_DNS_V4),
                ),
                (
                    IpAddr::V6("fd00:7761:7270::2".parse().unwrap()),
                    19001,
                    IpAddr::V6(vela_dns::VIRTUAL_TUN_DNS_V6),
                ),
            ] {
                let mut wire = query.clone();
                wire[..2].copy_from_slice(&u16::to_be_bytes(port));
                let packet = build_l3_udp_packet(client, port, server, 53, &wire).unwrap();
                input.send(packet).await.unwrap();
            }
            while ctx.tun_telemetry.tun_rx_packets.load(Ordering::Acquire) < 2 {
                tokio::task::yield_now().await;
            }
            None
        };
        let routed = &ctx.tun_telemetry.warp_routed_packets;
        // A stale connected flag alone and a handshake on a disconnected
        // socket must both leave the original requests pending.
        for (connected, handshakes) in [(false, 0), (true, 0), (false, 1)] {
            telemetry.connected.store(connected, Ordering::Release);
            telemetry.handshakes_ok.store(handshakes, Ordering::Release);
            assert!(
                tokio::time::timeout(Duration::from_millis(100), output.recv())
                    .await
                    .is_err(),
                "premature DNS reply with connected={connected} handshakes={handshakes}"
            );
            assert_eq!(routed.load(Ordering::Acquire), 0);
        }

        // Do not resend the request. The original UDP queries or the TCP
        // resolver's initial SYN must now reach the AWG outbound queue.
        telemetry.connected.store(true, Ordering::Release);
        let expected = if tcp { 1 } else { 2 };
        tokio::time::timeout(Duration::from_millis(700), async {
            while routed.load(Ordering::Acquire) < expected {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("DNS was dropped instead of being forwarded after AWG became ready");
        assert_eq!(routed.load(Ordering::Acquire), expected);
        assert!(matches!(
            output.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        shutdown.send(true).unwrap();
        drop(output);
        if let Some(worker) = tcp_worker {
            worker.await.unwrap();
        }
        router.await.unwrap();
    })
    .await
    .expect("loopback AWG readiness and DNS checks should finish promptly");
}

#[tokio::test]
async fn full_awg_dns_handover_waits_then_routes_both_udp_families() {
    exercise_full_awg_dns(false, "wifi_19").await;
}

#[tokio::test]
async fn full_awg_dns_handover_waits_then_routes_virtual_tcp() {
    exercise_full_awg_dns(true, "wifi_19").await;
}

#[tokio::test]
async fn full_awg_dns_start_waits_then_routes_both_udp_families() {
    exercise_full_awg_dns(false, "cell_20").await;
}

#[tokio::test]
async fn full_awg_dns_start_waits_then_routes_virtual_tcp() {
    exercise_full_awg_dns(true, "cell_20").await;
}
