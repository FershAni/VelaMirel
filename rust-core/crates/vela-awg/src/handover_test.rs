mod handover_loopback {
    use super::*;

    async fn listener(host: u8) -> UdpSocket {
        let local = SocketAddr::from(([127, 0, 0, host], 0));
        UdpSocket::bind(local).await.unwrap_or_else(|err| {
            panic!("AWG loopback test needs distinct local IPs, bind {local} failed: {err}")
        })
    }

    async fn receive(socket: &UdpSocket) -> (Vec<u8>, SocketAddr) {
        let mut wire = vec![0; 2048];
        let (size, from) = socket.recv_from(&mut wire).await.unwrap();
        wire.truncate(size);
        (wire, from)
    }

    // Prove the winning server can decrypt a SYN and return its matching SYN-ACK.
    async fn accept(
        socket: &UdpSocket,
        (init, from): (Vec<u8>, SocketAddr),
        peer: &mut MockWgResponder,
        handle: &AwgTunnelHandle,
        inbound: &mut mpsc::Receiver<Vec<u8>>,
        slot: u8,
    ) {
        let response = peer.handle_initiation(&init).unwrap();
        socket.send_to(&response, from).await.unwrap();
        let (syn, ack) = https_retry_pair(false, slot);
        assert!(handle.try_send_outbound(syn.clone()));
        let (wire, src) = receive(socket).await;
        assert_eq!(src, from);
        assert_eq!(peer.decapsulate_from_client(&wire).unwrap(), syn);
        socket
            .send_to(&peer.encapsulate_to_client(&ack), from)
            .await
            .unwrap();
        assert_eq!(inbound.recv().await.unwrap(), ack);
    }

    async fn unanswered_wave(
        socket: &UdpSocket,
        peer: &MockWgResponder,
        handle: &AwgTunnelHandle,
        base: u8,
    ) {
        let syns = [0, 1, 2].map(|n| https_retry_pair(false, base + n).0);
        for syn in &syns {
            assert!(handle.try_send_outbound(syn.clone()));
        }
        let mut received = [false; 3];
        for _ in 0..3 {
            let (wire, _) = receive(socket).await;
            let syn = peer.decapsulate_from_client(&wire).unwrap();
            let index = syns
                .iter()
                .position(|p| *p == syn)
                .expect("unexpected packet on stalled peer");
            assert!(!received[index], "duplicate SYN in one wave");
            received[index] = true;
        }
    }

    pub(super) enum Traffic {
        Https,
        Relay,
        CallSetup,
    }

    pub(super) async fn exercise(two_failures: bool, traffic: Traffic) {
        let relay_outage = !matches!(traffic, Traffic::Https);
        let setup = matches!(traffic, Traffic::CallSetup);
        let primary = listener(1).await;
        let backup = listener(2).await;
        let third = if two_failures {
            Some(listener(3).await)
        } else {
            None
        };
        let mut endpoints = vec![primary.local_addr().unwrap(), backup.local_addr().unwrap()];
        if let Some(socket) = &third {
            endpoints.push(socket.local_addr().unwrap());
        }
        let (client_private, client_public) = generate_x25519_keypair();
        let (server_private, server_public) = generate_x25519_keypair();
        let responder = || MockWgResponder::new(server_private, client_public, 0, 0, 1, 2, 4);
        let cfg = AwgTunnelConfig {
            endpoints,
            network_key: "wifi_841".into(),
            local_private_key: client_private,
            peer_public_key: server_public,
            disable_i1_decoy: true,
            disable_junk: true,
            ..cloudflare_test_config()
        };
        let (tx, mut inbound) = mpsc::channel(8);
        let handle = spawn_awg_tunnel_on_current_runtime(cfg, Arc::default(), tx, Arc::default());

        // Drain *every* losing initiation before answering. A subsequent race must
        // open a new session, never consume an initiation left in a loopback queue.
        let mut peer = responder();
        for (slot, network) in [(7, "wifi_841"), (11, "cell_842")] {
            if slot == 11 {
                handle.notify_control(AwgControlEvent::Handover {
                    network_key: network.into(),
                });
                peer = responder();
            }
            let init = receive(&primary).await;
            assert_eq!(receive(&backup).await.0[0], 1);
            if let Some(socket) = &third {
                assert_eq!(receive(socket).await.0[0], 1);
            }
            accept(&primary, init, &mut peer, &handle, &mut inbound, slot).await;
            let sample = handle.telemetry.sample_snapshot();
            assert_eq!(sample.network, network);
            assert_eq!(sample.issue_count, 0);
        }

        let mut last_request = None;
        let started = Instant::now();
        if relay_outage {
            let end = if setup { 2 } else { 8 };
            for step in 0..=end {
                if step != 0 {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                let count = if step == end {
                    1
                } else if setup {
                    8
                } else {
                    4
                };
                for n in 0..count {
                    let dst = [192, 0, 2, 1 + n % 2];
                    let mut udp = vec![0u8; 32];
                    udp[0] = 0x45;
                    udp[3] = 32;
                    udp[9] = 17;
                    udp[12..16].copy_from_slice(&[10, 0, 0, 1]);
                    udp[16..20].copy_from_slice(&dst);
                    udp[20..26].copy_from_slice(&[0x90, 1, 5, 120, 0, 12]);
                    if setup {
                        udp.resize(48, 0);
                        udp[3] = 48;
                        udp[25] = 28;
                        udp[29] = if n < 2 { 3 } else { 1 };
                        udp[32..36].copy_from_slice(&vela_proto::STUN_MAGIC_COOKIE.to_be_bytes());
                        udp[47] = n;
                        last_request = Some((udp.clone(), dst));
                    }
                    assert!(handle.try_send_routed(udp.clone(), Some(dst.into())));
                    let (wire, _) = receive(&primary).await;
                    assert_eq!(peer.decapsulate_from_client(&wire).unwrap(), udp);
                }
            }
        } else {
            for delay in [0, 1, 2] {
                if delay != 0 {
                    tokio::time::sleep(Duration::from_secs(delay)).await;
                }
                unanswered_wave(&primary, &peer, &handle, 0).await;
            }
        }

        let mut second = responder();
        let backup_client = tokio::time::timeout_at(
            (started
                + Duration::from_secs(if setup {
                    5
                } else if relay_outage {
                    13
                } else {
                    7
                }))
            .into(),
            async {
                let init = tokio::select! {
                    biased;
                    _ = receive(&primary) => panic!("stalled primary was selected again"),
                    init = receive(&backup) => init,
                };
                assert!(
                    started.elapsed() >= Duration::from_millis(if setup { 2_000 } else { 4_500 })
                );
                if let Some(socket) = &third {
                    assert_eq!(receive(socket).await.0[0], 1);
                }
                let from = init.1;
                accept(&backup, init, &mut second, &handle, &mut inbound, 15).await;
                from
            },
        )
        .await
        .expect("no working backup within the LTE handover window");
        if let Some((mut request, dst)) = last_request {
            request[46] = 1;
            assert!(handle.try_send_routed(request.clone(), Some(dst.into())));
            let (wire, from) = receive(&backup).await;
            assert_eq!(second.decapsulate_from_client(&wire).unwrap(), request);
            let mut reply = request;
            reply[12..20].rotate_left(4);
            reply[20..24].rotate_left(2);
            reply[28] = 1;
            backup
                .send_to(&second.encapsulate_to_client(&reply), from)
                .await
                .unwrap();
            assert_eq!(inbound.recv().await.unwrap(), reply);
        }
        assert_eq!(handle.telemetry.handshakes_ok.load(Ordering::Acquire), 3);
        let sample = handle.telemetry.sample_snapshot();
        assert_eq!(sample.network, "cell_842");
        if relay_outage {
            assert!(started.elapsed() >= Duration::from_secs(if setup { 2 } else { 8 }));
            assert_eq!(sample.issue_count, 0, "UDP must not report a TCP failure");
        } else {
            assert_eq!(sample.issue, "tcp_unanswered");
            assert_eq!(sample.issue_count, 1);
        }

        if let Some(third) = third {
            let second_start = Instant::now();
            tokio::time::timeout(Duration::from_secs(15), async {
                // A disjoint set of client ports and ISNs. A DNS reply breaks total
                // silence, so only fresh HTTPS retries can justify a second rotation.
                for delay in [0, 1_000, 2_000, 3_900, 3_500] {
                    if delay != 0 {
                        tokio::time::sleep(Duration::from_millis(delay)).await;
                    }
                    unanswered_wave(&backup, &second, &handle, 4).await;
                    if delay == 2_000 {
                        let mut dns = ranking_reply(false, 17, 12);
                        dns[20..22].copy_from_slice(&53u16.to_be_bytes());
                        backup
                            .send_to(&second.encapsulate_to_client(&dns), backup_client)
                            .await
                            .unwrap();
                        assert_eq!(inbound.recv().await.unwrap(), dns);
                    }
                }
                tokio::select! {
                    biased;
                    _ = receive(&primary) => panic!("first failed IP re-entered the race"),
                    _ = receive(&backup) => panic!("second failed IP re-entered the race"),
                    () = async {
                        let init = receive(&third).await;
                        assert!(second_start.elapsed() >= Duration::from_secs(12));
                        accept(&third, init, &mut responder(), &handle, &mut inbound, 19).await;
                        // Give concurrently spawned racers an opportunity to reveal themselves.
                        tokio::time::sleep(Duration::from_millis(80)).await;
                    } => {}
                }
            })
            .await
            .expect("no working third server during the first reserve cooldown");
            assert_eq!(handle.telemetry.handshakes_ok.load(Ordering::Acquire), 4);
            let final_sample = handle.telemetry.sample_snapshot();
            assert_eq!(final_sample.network, "cell_842");
            assert_eq!(final_sample.issue, "tcp_unanswered");
            assert_eq!(final_sample.issue_count, 2);
        }
        assert!(!handle.telemetry.escalated_phase2_h2.load(Ordering::Acquire));
        handle.stop();
    }
}

#[tokio::test]
async fn awg_wifi_to_cell_recovers_three_stalled_https_flows_on_loopback() {
    tokio::time::timeout(
        Duration::from_secs(12),
        handover_loopback::exercise(false, handover_loopback::Traffic::Https),
    )
    .await
    .expect("local AWG handover stalled");
}

#[tokio::test]
async fn awg_wifi_to_cell_recovers_through_third_loopback_peer_before_cooldown() {
    tokio::time::timeout(
        Duration::from_secs(27),
        handover_loopback::exercise(true, handover_loopback::Traffic::Https),
    )
    .await
    .expect("local AWG handover and second recovery stalled");
}

#[tokio::test]
async fn awg_lte_relay_outage_moves_to_backup_and_receives_reply() {
    tokio::time::timeout(
        Duration::from_secs(20),
        handover_loopback::exercise(false, handover_loopback::Traffic::Relay),
    )
    .await
    .expect("local AWG relay recovery stalled");
}

#[tokio::test]
async fn awg_lte_unanswered_call_setup_recovers_before_generic_udp_timeout() {
    tokio::time::timeout(
        Duration::from_secs(10),
        handover_loopback::exercise(false, handover_loopback::Traffic::CallSetup),
    )
    .await
    .expect("local AWG call setup recovery stalled");
}
