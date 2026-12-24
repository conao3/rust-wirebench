use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use wirebench::{
    CableStats, Direction, GuestBinary, Lab, PacketAction, SnapshotOrigin, SpawnOptions,
};

fn example_manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("examples")
        .join("reconnecting-app")
}

fn build_example_binaries() -> (GuestBinary, GuestBinary) {
    let dir = example_manifest_dir();
    let server = GuestBinary::cargo_build(&dir, "echo-server").expect("build echo-server");
    let client =
        GuestBinary::cargo_build(&dir, "reconnecting-client").expect("build reconnecting-client");
    (server, client)
}

fn parse_pongs(stdout: &str) -> Vec<(u64, u64)> {
    stdout
        .lines()
        .filter_map(|line| {
            if !line.starts_with("PONG ") {
                return None;
            }
            let mut seq = None;
            let mut rtt = None;
            for tok in line.split_whitespace() {
                if let Some(v) = tok.strip_prefix("seq=") {
                    seq = v.parse().ok();
                } else if let Some(v) = tok.strip_prefix("rtt_ms=") {
                    rtt = v.parse().ok();
                }
            }
            Some((seq?, rtt?))
        })
        .collect()
}

#[test]
fn e2e_normal_cut_reconnect_delay_drop_and_pcap() {
    let t_test = Instant::now();
    let (server_bin, client_bin) = build_example_binaries();

    let tmp_dir = tempfile::tempdir().expect("tempdir");
    let pcap_path = tmp_dir.path().join("e2e.pcapng");

    let lab = Lab::builder()
        .seed(42)
        .snapshot_cache(true)
        .pcap(&pcap_path)
        .node("server", |n| n.ip("10.0.0.2/24"))
        .node("client", |n| n.ip("10.0.0.1/24"))
        .cable("link", "client", "server")
        .build()
        .expect("build 2-node lab");

    eprintln!("[bench:2-node] {:?}", lab.timings());

    let cable = lab.cable("link");

    // 1. Spawn unmodified Tokio server & reconnecting client
    let server = lab
        .node("server")
        .spawn_binary(&server_bin, ["0.0.0.0:8080"])
        .expect("spawn echo-server");
    server
        .wait_for_stdout("LISTENING 0.0.0.0:8080", Duration::from_secs(10))
        .expect("server listening");

    let client = lab
        .node("client")
        .spawn_binary(
            &client_bin,
            [
                "10.0.0.2:8080",
                "--interval-ms",
                "100",
                "--io-timeout-ms",
                "600",
            ],
        )
        .expect("spawn reconnecting-client");

    // Verify normal communication
    client
        .wait_for_stdout("CONNECTED count=1", Duration::from_secs(10))
        .expect("client connected");
    let out_norm = client
        .wait_for_stdout("PONG seq=3 ", Duration::from_secs(10))
        .expect("normal pongs");
    let baseline_pongs = parse_pongs(&out_norm);
    assert!(
        baseline_pongs.len() >= 3,
        "expected >= 3 baseline pongs, got {baseline_pongs:?}"
    );
    let baseline_min_rtt = baseline_pongs.iter().map(|(_, r)| *r).min().unwrap();
    eprintln!(
        "[e2e:normal] baseline pongs={:?}, min_rtt={}ms",
        baseline_pongs, baseline_min_rtt
    );
    assert!(
        baseline_min_rtt < 120,
        "expected low baseline RTT, got {baseline_min_rtt}ms"
    );

    // 2. Cut cable -> client detects disconnect; reconnect -> client automatically reconnects!
    cable.cut();
    client
        .wait_for_stdout("DISCONNECTED", Duration::from_secs(10))
        .expect("client disconnected after cable.cut()");
    assert!(
        cable.stats().dropped_cut > 0,
        "expected dropped_cut > 0 while cable is cut"
    );

    let seq_before_reconnect = parse_pongs(&client.stdout())
        .last()
        .map(|(s, _)| *s)
        .unwrap_or(0);

    cable.reconnect();
    client
        .wait_for_stdout("RECONNECTED count=2", Duration::from_secs(10))
        .expect("client reconnected after cable.reconnect()");
    let out_after = client
        .wait_for_stdout_match(
            |s| {
                parse_pongs(s)
                    .iter()
                    .any(|(seq, _)| *seq > seq_before_reconnect + 1)
            },
            "post-reconnect PONG",
            Duration::from_secs(10),
        )
        .expect("pongs resumed after reconnect");
    eprintln!(
        "[e2e:cut+reconnect] recovered! total pongs={}",
        parse_pongs(&out_after).len()
    );

    // 3. Inject 80ms one-way delay (~160ms RTT) and assert measured TCP RTT reflects it
    let pongs_before_delay = parse_pongs(&client.stdout()).len();
    cable.set_delay(Duration::from_millis(80));
    let out_delayed = client
        .wait_for_stdout_match(
            |s| parse_pongs(s).len() >= pongs_before_delay + 3,
            "3 delayed pongs",
            Duration::from_secs(10),
        )
        .expect("delayed pongs");
    let delayed_pongs = parse_pongs(&out_delayed);
    let recent_rtts: Vec<u64> = delayed_pongs[pongs_before_delay..]
        .iter()
        .map(|(_, r)| *r)
        .collect();
    let max_delayed_rtt = *recent_rtts.iter().max().unwrap_or(&0);
    eprintln!(
        "[e2e:delay] one-way=80ms -> measured TCP RTTs={:?}ms (max={}ms)",
        recent_rtts, max_delayed_rtt
    );
    assert!(
        max_delayed_rtt >= 140,
        "expected TCP RTT >= 140ms with 80ms one-way delay, got {recent_rtts:?}"
    );
    cable.set_delay(Duration::ZERO);

    // 4. Inject probabilistic packet drop (30% per direction -> ~51% RTT loss) and verify
    //    real packet drops occur while traffic is NOT 100% cut.
    cable.set_drop_rate(0.30);
    let stats_before_drop = cable.stats();
    let ping_lossy = lab
        .node("client")
        .ping("10.0.0.2", 5, 1)
        .expect("ping under 30% loss");
    let stats_lossy: CableStats = cable.stats();
    let new_drops = stats_lossy.dropped_loss - stats_before_drop.dropped_loss;
    let new_forwarded = stats_lossy.total_frames() - stats_before_drop.total_frames();
    eprintln!(
        "[e2e:drop] 30% drop -> new_drops={}, new_forwarded={}, ping_summary={}",
        new_drops,
        new_forwarded,
        ping_lossy.stdout_lossy().lines().last().unwrap_or("")
    );
    assert!(
        new_drops > 0,
        "expected dropped_loss > 0 with 30% drop rate, stats={stats_lossy:?}"
    );
    assert!(
        new_forwarded > 0,
        "expected some frames to still pass under 30% drop rate, stats={stats_lossy:?}"
    );
    cable.set_drop_rate(0.0);

    // Shut down processes & verify PCAPng captured real TCP frames
    drop(client);
    drop(server);
    lab.flush_pcap().expect("flush pcapng capture");
    lab.shutdown();

    let pcap_bytes = std::fs::read(&pcap_path).expect("read pcapng");
    assert_eq!(
        &pcap_bytes[0..4],
        &0x0a0d_0d0au32.to_le_bytes(),
        "valid PCAPng SHB magic"
    );
    assert!(
        pcap_bytes.windows(4).any(|w| w == b"PONG"),
        "expected real TCP 'PONG' payload captured in PCAPng ({} bytes)",
        pcap_bytes.len()
    );
    eprintln!(
        "[e2e:done] pcap={} bytes, total test elapsed={}ms",
        pcap_bytes.len(),
        t_test.elapsed().as_millis()
    );
}

#[test]
fn e2e_packet_filter_and_mtu_pmtud() {
    let (server_bin, client_bin) = build_example_binaries();

    let lab = Lab::builder()
        .seed(100)
        .snapshot_cache(true)
        .node("server", |n| n.ip("10.0.1.2/24"))
        .node("client", |n| n.ip("10.0.1.1/24"))
        .cable("link", "client", "server")
        .build()
        .expect("build 2-node lab");

    let cable = lab.cable("link");

    let server = lab
        .node("server")
        .spawn_binary(&server_bin, ["0.0.0.0:8081"])
        .expect("spawn server");
    server
        .wait_for_stdout("LISTENING 0.0.0.0:8081", Duration::from_secs(10))
        .expect("server ready");

    // 1. Custom `on_packet` filter blocking TCP SYN to port 8081
    let syn_drops = Arc::new(AtomicU64::new(0));
    let syn_drops_cb = Arc::clone(&syn_drops);
    cable.on_packet(move |pkt| {
        if let Some(ip) = &pkt.ipv4
            && ip.is_tcp()
            && ip.is_tcp_syn()
            && !ip.is_tcp_ack()
            && ip.dst_port == Some(8081)
        {
            syn_drops_cb.fetch_add(1, Ordering::Relaxed);
            return PacketAction::Drop;
        }
        PacketAction::Forward
    });

    let client = lab
        .node("client")
        .spawn_binary(
            &client_bin,
            [
                "10.0.1.2:8081",
                "--interval-ms",
                "100",
                "--io-timeout-ms",
                "500",
                "--payload-bytes",
                "1200",
            ],
        )
        .expect("spawn client");

    client
        .wait_for_stdout("CONNECT_TIMEOUT", Duration::from_secs(10))
        .expect("SYN drop should cause connect timeout");
    assert!(
        syn_drops.load(Ordering::Relaxed) >= 1,
        "expected on_packet to drop >= 1 TCP SYN"
    );
    assert!(cable.stats().dropped_filter >= 1);

    // Clear filter -> client connects and exchanges 1200-byte payload
    cable.clear_packet_filter();
    client
        .wait_for_stdout("CONNECTED count=1", Duration::from_secs(10))
        .expect("client connects once SYN filter removed");
    client
        .wait_for_stdout("PONG seq=1 ", Duration::from_secs(10))
        .expect("initial 1200-byte payload succeeded at MTU 1500");

    // 2. Enforce MTU 700 with real ICMP Fragmentation Needed (PMTUD)
    let pongs_before = parse_pongs(&client.stdout()).len();
    cable.set_mtu_with_pmtud(700);
    client
        .wait_for_stdout_match(
            |s| parse_pongs(s).len() >= pongs_before + 3,
            "1200-byte TCP messages succeed after Linux PMTUD lowers path MTU to 700",
            Duration::from_secs(10),
        )
        .expect("Linux PMTUD should adapt to 700-byte MTU");
    let st = cable.stats();
    eprintln!(
        "[e2e:pmtud] dropped_mtu={}, icmp_frag_needed_sent={}",
        st.dropped_mtu, st.icmp_frag_needed_sent
    );
    assert!(
        st.dropped_mtu > 0,
        "expected oversized frames dropped by MTU"
    );
    assert!(
        st.icmp_frag_needed_sent > 0,
        "expected ICMP Type 3 Code 4 Fragmentation Needed sent"
    );

    drop(client);
    drop(server);
}

#[test]
fn e2e_three_node_linux_router_and_stateful_nat() {
    let (server_bin, client_bin) = build_example_binaries();

    // Client (10.10.0.2/24) --[lan]-- Linux Router (10.10.0.1 + 10.20.0.1) --[wan+NAT]-- Server (10.20.0.2/24)
    // Notice: Server has NO route to 10.10.0.0/24: communication only works because SNAT rewrites src IP to 10.20.0.1!
    let lab = Lab::builder()
        .seed(777)
        .snapshot_cache(true)
        .node("client", |n| n.ip("10.10.0.2/24").gateway("10.10.0.1"))
        .router("router", |r| r.ip("10.10.0.1/24").ip("10.20.0.1/24"))
        .node("server", |n| n.ip("10.20.0.2/24"))
        .cable("lan", "client", "router")
        .cable("wan", "router", "server")
        .build()
        .expect("build 3-node routed lab");

    eprintln!("[bench:3-node] {:?}", lab.timings());

    let nat = lab
        .attach_nat("wan", "10.20.0.1", Direction::AtoB)
        .expect("attach stateful SNAT");

    let server = lab
        .node("server")
        .spawn_binary(&server_bin, ["0.0.0.0:9000"])
        .expect("spawn server");
    server
        .wait_for_stdout("LISTENING 0.0.0.0:9000", Duration::from_secs(10))
        .expect("server listening");

    let client = lab
        .node("client")
        .spawn_binary(
            &client_bin,
            [
                "10.20.0.2:9000",
                "--interval-ms",
                "120",
                "--io-timeout-ms",
                "700",
            ],
        )
        .expect("spawn client");

    client
        .wait_for_stdout("PONG seq=2 ", Duration::from_secs(10))
        .expect("client reached server through Linux router + SNAT");

    // 1. Verify server saw NAT WAN IP (10.20.0.1), NOT client's LAN IP (10.10.0.2)
    let srv_out = server.stdout();
    eprintln!("[e2e:nat] server stdout:\n{srv_out}");
    assert!(
        srv_out.contains("ACCEPTED peer=10.20.0.1:"),
        "expected server to see SNAT WAN IP 10.20.0.1, got: {srv_out}"
    );
    assert!(
        !srv_out.contains("10.10.0.2"),
        "server should never observe private LAN IP 10.10.0.2 behind SNAT"
    );

    // 2. Verify live host NAT conntrack table AND real Linux 7.x IP forwarding + ARP on Router VM
    let entries = nat.entries();
    eprintln!("[e2e:nat] host NAT conntrack entries={entries:?}");
    assert!(
        entries
            .iter()
            .any(|e| e.lan_ip.to_string() == "10.10.0.2" && e.wan_ip.to_string() == "10.20.0.1"),
        "expected active SNAT conntrack entry for 10.10.0.2 -> 10.20.0.1"
    );
    let router_info = lab
        .node("router")
        .exec("ip neigh && grep '^Ip:' /proc/net/snmp")
        .expect("inspect router neigh & snmp");
    let router_out = router_info.stdout_lossy();
    eprintln!("[e2e:router] Linux 7.x router ARP + IP SNMP:\n{router_out}");
    assert!(
        router_out.contains("10.10.0.2") && router_out.contains("10.20.0.2"),
        "expected router Linux ARP table to contain both LAN (10.10.0.2) and WAN (10.20.0.2) peers"
    );
    // Extract Ip: ForwDatagrams (column 6 in /proc/net/snmp Ip: values line)
    let forw_datagrams: u64 = router_out
        .lines()
        .filter(|l| l.starts_with("Ip:"))
        .nth(1)
        .and_then(|vals| vals.split_whitespace().nth(6))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    eprintln!("[e2e:router] Linux kernel Ip.ForwDatagrams={forw_datagrams}");
    assert!(
        forw_datagrams > 0,
        "expected Linux kernel Ip.ForwDatagrams > 0 on router VM"
    );

    // 3. Flush NAT conntrack (simulates NAT reboot / idle timeout) -> existing TCP fails, client reconnects!
    nat.flush_conntrack();
    client
        .wait_for_stdout("DISCONNECTED", Duration::from_secs(10))
        .expect("flushing NAT conntrack should drop active TCP stream");
    client
        .wait_for_stdout("RECONNECTED count=2", Duration::from_secs(10))
        .expect("client should automatically establish a new NAT-mapped TCP session");
    assert!(
        !nat.entries().is_empty(),
        "expected active NAT mapping after reconnect"
    );

    // 4. Cut WAN cable only -> client can still ping router (LAN), proving true L2 segment isolation!
    lab.cable("wan").cut();
    let lan_ping = lab
        .node("client")
        .ping("10.10.0.1", 1, 1)
        .expect("ping router over LAN");
    assert_eq!(
        lan_ping.exit_code,
        Some(0),
        "client->router over LAN must still work when WAN is cut"
    );
    let wan_ping = lab
        .node("client")
        .ping("10.20.0.2", 1, 1)
        .expect("ping server while WAN cut");
    assert_ne!(
        wan_ping.exit_code,
        Some(0),
        "client->server must fail when WAN cable is cut"
    );

    drop(client);
    drop(server);
}

#[test]
fn e2e_snapshot_cache_vs_cold_boot_benchmark() {
    // 1. Cold boot (no snapshot)
    let cold_lab = Lab::builder()
        .snapshot_cache(false)
        .node("a", |n| n.ip("10.0.9.1/24"))
        .node("b", |n| n.ip("10.0.9.2/24"))
        .cable("c", "a", "b")
        .build()
        .expect("cold boot 2-node lab");
    let cold = cold_lab.timings().clone();
    assert_eq!(
        cold_lab.node("a").ping("10.0.9.2", 1, 2).unwrap().exit_code,
        Some(0)
    );
    cold_lab.shutdown();

    // 2. Warm snapshot (in-memory or disk cache)
    let warm_lab_1 = Lab::builder()
        .snapshot_cache(true)
        .node("a", |n| n.ip("10.0.9.1/24"))
        .node("b", |n| n.ip("10.0.9.2/24"))
        .cable("c", "a", "b")
        .build()
        .expect("warm boot #1 2-node lab");
    let warm1 = warm_lab_1.timings().clone();
    assert_eq!(
        warm_lab_1
            .node("a")
            .ping("10.0.9.2", 1, 2)
            .unwrap()
            .exit_code,
        Some(0)
    );
    warm_lab_1.shutdown();

    // 3. Second warm snapshot in same process (guaranteed MemoryCache hit)
    let warm_lab_2 = Lab::builder()
        .snapshot_cache(true)
        .node("a", |n| n.ip("10.0.9.1/24"))
        .node("b", |n| n.ip("10.0.9.2/24"))
        .cable("c", "a", "b")
        .build()
        .expect("warm boot #2 2-node lab");
    let warm2 = warm_lab_2.timings().clone();
    assert_eq!(
        warm_lab_2
            .node("a")
            .ping("10.0.9.2", 1, 2)
            .unwrap()
            .exit_code,
        Some(0)
    );
    warm_lab_2.shutdown();

    eprintln!("=== 2-NODE BOOT BENCHMARK ===");
    eprintln!("  cold_boot:        {cold:?}");
    eprintln!("  warm_snapshot_1:  {warm1:?}");
    eprintln!("  warm_snapshot_2:  {warm2:?}");

    assert!(warm2.used_snapshot, "expected warm2 to use base snapshot");
    assert_eq!(
        warm2.snapshot_origin,
        Some(SnapshotOrigin::MemoryCache),
        "expected second warm restore in same process to hit MemoryCache"
    );
    assert!(
        warm2.total_ms < cold.total_ms,
        "expected warm RamSnapshot restore ({}ms) to be faster than cold boot ({}ms)",
        warm2.total_ms,
        cold.total_ms
    );
}

#[test]
fn e2e_virtual_switch_per_leg_fault_isolation() {
    let lab = Lab::builder()
        .seed(123)
        .snapshot_cache(true)
        .switch("sw0")
        .node("client1", |n| n.ip("10.0.5.1/24"))
        .node("client2", |n| n.ip("10.0.5.2/24"))
        .node("server", |n| n.ip("10.0.5.10/24"))
        .cable("leg-c1", "client1", "sw0")
        .cable("leg-c2", "client2", "sw0")
        .cable("leg-srv", "server", "sw0")
        .build()
        .expect("build 3-node switch lab");

    eprintln!("[bench:3-node+switch] {:?}", lab.timings());

    // Both clients reach server
    assert_eq!(
        lab.node("client1")
            .ping("10.0.5.10", 1, 2)
            .unwrap()
            .exit_code,
        Some(0)
    );
    assert_eq!(
        lab.node("client2")
            .ping("10.0.5.10", 1, 2)
            .unwrap()
            .exit_code,
        Some(0)
    );

    // Cut ONLY client1's cable -> client1 fails, client2 continues unaffected
    lab.cable("leg-c1").cut();
    assert_ne!(
        lab.node("client1")
            .ping("10.0.5.10", 1, 1)
            .unwrap()
            .exit_code,
        Some(0)
    );
    assert_eq!(
        lab.node("client2")
            .ping("10.0.5.10", 1, 2)
            .unwrap()
            .exit_code,
        Some(0)
    );

    // Reconnect client1 -> recovers
    lab.cable("leg-c1").reconnect();
    assert_eq!(
        lab.node("client1")
            .ping("10.0.5.10", 1, 2)
            .unwrap()
            .exit_code,
        Some(0)
    );
}

#[test]
fn e2e_invalid_interface_configuration_fails_the_build() {
    // An off-link default gateway is well-formed input, so only the guest kernel can reject it.
    let builder = Lab::builder()
        .node("invalid", |n| n.ip("192.0.2.1/24").gateway("198.51.100.1"))
        .node("peer", |n| n.ip("192.0.2.2/24"))
        .cable("link", "invalid", "peer");
    builder.validate().expect("the topology itself is valid");
    let err = builder
        .build()
        .err()
        .expect("the guest kernel should reject an unreachable gateway");
    assert!(
        err.to_string()
            .contains("[invalid] guest network setup exited"),
        "{err}"
    );
}

#[test]
fn e2e_guest_process_streams_keep_stdout_stderr_and_status_separate() {
    let lab = Lab::builder()
        .node("guest", |n| n)
        .build()
        .expect("boot guest");
    let process = lab
        .node("guest")
        .spawn_shell("printf 'ready\\n'; printf 'note\\n' >&2; exit 7")
        .expect("spawn local guest process");

    let timeout = Duration::from_secs(5);
    assert_eq!(
        process.wait_for_stdout("ready", timeout).unwrap(),
        "ready\n"
    );
    assert_eq!(process.wait_for_stderr("note", timeout).unwrap(), "note\n");
    let status = process.wait(timeout).unwrap();
    assert_eq!(status.exit_code, Some(7));
    assert_eq!(status.signal, None);

    let guest = lab.node("guest");
    assert!(guest.upload_file("", b"x", 0o644).is_err());
    let tricky_path = "/tmp/wirebench space/quote's file.txt";
    guest
        .upload_file(tricky_path, b"payload-ok\n", 0o640)
        .expect("upload path containing spaces and single quote");
    let check = guest
        .exec(r#"cat "/tmp/wirebench space/quote's file.txt""#)
        .expect("read uploaded file");
    assert_eq!(check.stdout_lossy(), "payload-ok\n");

    // An open stdin feeds the process, and the capture keeps only the newest bytes.
    let echo = guest
        .spawn_options(
            &SpawnOptions::new("cat", [] as [&str; 0])
                .close_stdin(false)
                .max_capture_bytes(8),
        )
        .expect("spawn cat with open stdin");
    echo.write_stdin(b"0123456789abcdef\n")
        .expect("write stdin");
    echo.wait_for_stdout("abcdef\n", timeout)
        .expect("stdin echoed back");
    echo.close_stdin().expect("close stdin");
    assert!(echo.wait(timeout).unwrap().success());
    assert_eq!(echo.stdout(), "9abcdef\n");
}
