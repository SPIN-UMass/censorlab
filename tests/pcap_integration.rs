// Test packet builders mirror wire formats: many header-field arguments and
// byte-by-byte pushes are clearer than the alternatives here.
#![allow(clippy::too_many_arguments, clippy::vec_init_then_push)]

mod common;

use common::packet_builder::{
    dns_query, dns_query_typed, high_entropy_payload, http_get, icmp_echo, ipv4_fragment_frame,
    ipv4_raw_frame,
    ipv6_raw_frame, quic_initial_packet, quic_initial_split_datagrams, quic_initial_with_frames,
    raw_tcp_header,
    ssh_banner, tcp_frame, tls_client_hello_record, tls_client_hello_record_padded, udp_frame,
    TCP_ACK, TCP_PSH_ACK, TCP_SYN,
};
use common::pcap_builder::PcapBuilder;
use common::runner::run_pcap_with_config;
use std::path::PathBuf;
use tempfile::TempDir;

/// Resolve a demo config path relative to the workspace root.
fn demo_config(name: &str) -> PathBuf {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest.join("demos").join(name).join("censor.toml")
}

/// Write a TOML config and optional Python script into a temp directory.
/// Returns the config path.
fn write_temp_config(dir: &TempDir, toml_content: &str) -> PathBuf {
    let path = dir.path().join("censor.toml");
    std::fs::write(&path, toml_content).expect("write temp config");
    path
}

fn write_temp_script(dir: &TempDir, filename: &str, content: &str) {
    let path = dir.path().join(filename);
    std::fs::write(&path, content).expect("write temp script");
}

/// The PCAP global header consumes one packet_index in the reader loop,
/// so the first data frame has packet_index=2, second=3, etc.
/// This helper converts a 0-based frame index to the expected packet_index.
fn frame_idx(n: usize) -> usize {
    n + 2
}

// ==========================================================================
// Test 1: null passthrough
// ==========================================================================

#[test]
fn test_null_passthrough() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");

    let client_ip = [10, 0, 0, 1];
    let server_ip = [93, 184, 216, 34];

    PcapBuilder::new()
        .add_frame(&tcp_frame(client_ip, server_ip, 50000, 80, TCP_SYN, 100, 0, &[]))
        .add_frame(&tcp_frame(server_ip, client_ip, 80, 50000, TCP_SYN | TCP_ACK, 200, 101, &[]))
        .add_frame(&tcp_frame(client_ip, server_ip, 50000, 80, TCP_PSH_ACK, 101, 201, b"hello"))
        .write_to(&pcap_path);

    let config = demo_config("null");
    let result = run_pcap_with_config(&config, &pcap_path, "10.0.0.1");

    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    assert_eq!(
        result.action_lines.len(),
        0,
        "null script should produce no actions, got: {:?}",
        result.action_lines
    );
}

// ==========================================================================
// Test 2: IP blocking (via Python script)
// ==========================================================================

#[test]
fn test_ip_blocking() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");

    let client = [10, 0, 0, 1];
    let blocked = [8, 8, 8, 8];
    let allowed = [1, 1, 1, 1];

    PcapBuilder::new()
        // frame 0: client -> 8.8.8.8 (should be dropped)
        .add_frame(&tcp_frame(client, blocked, 50000, 53, TCP_SYN, 100, 0, &[]))
        // frame 1: client -> 1.1.1.1 (should pass)
        .add_frame(&tcp_frame(client, allowed, 50001, 53, TCP_SYN, 200, 0, &[]))
        // frame 2: 8.8.8.8 -> client (should be dropped)
        .add_frame(&tcp_frame(blocked, client, 53, 50000, TCP_SYN | TCP_ACK, 300, 101, &[]))
        .write_to(&pcap_path);

    let config = demo_config("ip_blocking");
    let result = run_pcap_with_config(&config, &pcap_path, "10.0.0.1");

    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    assert_eq!(
        result.action_lines.len(),
        2,
        "expected 2 drop actions, got: {:?}\nstdout: {}",
        result.action_lines,
        result.stdout
    );
    assert_eq!(result.action_lines[0].packet_index, frame_idx(0));
    assert!(
        result.action_lines[0].action.contains("Drop"),
        "expected Drop, got: {}",
        result.action_lines[0].action
    );
    assert_eq!(result.action_lines[1].packet_index, frame_idx(2));
    assert!(
        result.action_lines[1].action.contains("Drop"),
        "expected Drop, got: {}",
        result.action_lines[1].action
    );
}

// ==========================================================================
// Test 3: DNS blocking
// ==========================================================================

#[test]
fn test_dns_blocking() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");

    let client = [10, 0, 0, 1];
    let dns_server = [8, 8, 8, 8];

    PcapBuilder::new()
        // frame 0: DNS query for google.com -> dropped
        .add_frame(&udp_frame(client, dns_server, 45000, 53, &dns_query("google.com")))
        // frame 1: DNS query for yahoo.com -> passes
        .add_frame(&udp_frame(client, dns_server, 45001, 53, &dns_query("yahoo.com")))
        // frame 2: DNS query for mail.google.com -> dropped (substring match)
        .add_frame(&udp_frame(client, dns_server, 45002, 53, &dns_query("mail.google.com")))
        // frame 3: DNS response (dst port != 53) -> passes
        .add_frame(&udp_frame(dns_server, client, 53, 45000, &[0x00, 0x01, 0x81, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]))
        .write_to(&pcap_path);

    let config = demo_config("dns_blocking");
    let result = run_pcap_with_config(&config, &pcap_path, "10.0.0.1");

    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    assert_eq!(
        result.action_lines.len(),
        2,
        "expected 2 inject actions, got: {:?}\nstdout: {}",
        result.action_lines,
        result.stdout
    );
    assert_eq!(result.action_lines[0].packet_index, frame_idx(0));
    assert!(result.action_lines[0].action.contains("Inject"));
    assert_eq!(result.action_lines[1].packet_index, frame_idx(2));
    assert!(result.action_lines[1].action.contains("Inject"));
}

/// Browsers send HTTPS (65) and SVCB (64) queries, usually with EDNS(0),
/// alongside A/AAAA. A DNS censor must recognize them rather than failing to
/// parse and silently allowing them.
#[test]
fn test_dns_blocking_modern_qtypes() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");

    let client = [10, 0, 0, 1];
    let dns_server = [8, 8, 8, 8];

    PcapBuilder::new()
        // frame 0: HTTPS query for google.com with EDNS -> injected
        .add_frame(&udp_frame(client, dns_server, 45000, 53, &dns_query_typed("google.com", 65, true)))
        // frame 1: SVCB query for _dns.google.com -> injected
        .add_frame(&udp_frame(client, dns_server, 45001, 53, &dns_query_typed("_dns.google.com", 64, false)))
        // frame 2: AAAA query with EDNS for google.com -> injected
        .add_frame(&udp_frame(client, dns_server, 45002, 53, &dns_query_typed("google.com", 28, true)))
        // frame 3: HTTPS query for yahoo.com -> passes
        .add_frame(&udp_frame(client, dns_server, 45003, 53, &dns_query_typed("yahoo.com", 65, true)))
        // frame 4: unassigned qtype for google.com -> injected
        .add_frame(&udp_frame(client, dns_server, 45004, 53, &dns_query_typed("google.com", 0xFF00, false)))
        .write_to(&pcap_path);

    let config = demo_config("dns_blocking");
    let result = run_pcap_with_config(&config, &pcap_path, "10.0.0.1");

    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    let injected: Vec<usize> = result
        .action_lines
        .iter()
        .filter(|a| a.action.contains("Inject"))
        .map(|a| a.packet_index)
        .collect();
    assert_eq!(
        injected,
        vec![frame_idx(0), frame_idx(1), frame_idx(2), frame_idx(4)],
        "actions: {:?}\nstdout: {}",
        result.action_lines,
        result.stdout
    );
}

/// Python DNS API: DNS over TCP framing, raw labels, numeric codes, EDNS OPT
/// accessors, and opaque RDATA for record types that are not decoded.
#[test]
fn test_dns_python_api_tcp_and_unknown_types() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");

    let client = [10, 0, 0, 1];
    let dns_server = [8, 8, 8, 8];

    let query = dns_query_typed("blocked.example", 65, true);
    let mut framed = (query.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(&query);
    let other = dns_query_typed("fine.example", 65, true);
    let mut framed_other = (other.len() as u16).to_be_bytes().to_vec();
    framed_other.extend_from_slice(&other);

    // UDP response carrying an HTTPS answer (opaque RDATA)
    let mut response = dns_query_typed("svc.example", 65, false);
    response[2] = 0x81;
    response[3] = 0x80;
    response[7] = 1; // ANCOUNT
    response.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x41, 0x00, 0x01, 0, 0, 0, 60, 0, 3, 0, 1, 0]);

    PcapBuilder::new()
        // frame 0: TCP DNS HTTPS query for blocked.example -> dropped
        .add_frame(&tcp_frame(client, dns_server, 50000, 53, TCP_PSH_ACK, 1, 1, &framed))
        // frame 1: TCP DNS HTTPS query for fine.example -> passes
        .add_frame(&tcp_frame(client, dns_server, 50001, 53, TCP_PSH_ACK, 1, 1, &framed_other))
        // frame 2: UDP response with HTTPS answer -> dropped
        .add_frame(&udp_frame(dns_server, client, 53, 45000, &response))
        .write_to(&pcap_path);

    let script = r#"
from dns import parse, parse_tcp

def process(packet):
    tcp = packet.tcp
    if tcp and tcp.dst == 53 and packet.payload:
        for m in parse_tcp(packet.payload):
            q = m.questions[0]
            if (q.qtype == "HTTPS" and q.qtype_code == 65 and q.qclass == "IN"
                    and q.labels == [b"blocked", b"example"]
                    and m.opt.udp == 1232 and m.opt.options == []
                    and m.trailing_len == 0):
                return "drop"
    udp = packet.udp
    if udp and udp.src == 53:
        m = parse(packet.payload)
        a = m.answers[0]
        if (not m.query and a.rtype == "HTTPS" and a.name == "svc.example"
                and a.data == ("UNKNOWN", 65, b"\x00\x01\x00") and a.ttl == 60):
            return "drop"
"#;
    let config_str = r#"
[execution]
mode = "Python"
script = "censor.py"
"#;
    let config_path = write_temp_config(&tmp, config_str);
    write_temp_script(&tmp, "censor.py", script);
    let result = run_pcap_with_config(&config_path, &pcap_path, "10.0.0.1");

    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    let dropped: Vec<usize> = result
        .action_lines
        .iter()
        .filter(|a| a.action.contains("Drop"))
        .map(|a| a.packet_index)
        .collect();
    assert_eq!(
        dropped,
        vec![frame_idx(0), frame_idx(2)],
        "actions: {:?}\nstdout: {}",
        result.action_lines,
        result.stdout
    );
}

// ==========================================================================
// Test 4: HTTP blocking
// ==========================================================================

#[test]
fn test_http_blocking() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");

    let client = [10, 0, 0, 1];
    let server = [93, 184, 216, 34];

    // Flow 1 (frames 0-3): to example.org (blocked) — 3-way handshake + HTTP GET
    let f1 = [
        tcp_frame(client, server, 50000, 80, TCP_SYN, 100, 0, &[]),
        tcp_frame(server, client, 80, 50000, TCP_SYN | TCP_ACK, 200, 101, &[]),
        tcp_frame(client, server, 50000, 80, TCP_ACK, 101, 201, &[]),
        tcp_frame(
            client,
            server,
            50000,
            80,
            TCP_PSH_ACK,
            101,
            201,
            &http_get("example.org", "/"),
        ),
    ];

    // Flow 2 (frames 4-7): to google.com (not blocked)
    let server2 = [142, 250, 80, 46];
    let f2 = [
        tcp_frame(client, server2, 50001, 80, TCP_SYN, 300, 0, &[]),
        tcp_frame(server2, client, 80, 50001, TCP_SYN | TCP_ACK, 400, 301, &[]),
        tcp_frame(client, server2, 50001, 80, TCP_ACK, 301, 401, &[]),
        tcp_frame(
            client,
            server2,
            50001,
            80,
            TCP_PSH_ACK,
            301,
            401,
            &http_get("google.com", "/"),
        ),
    ];

    let mut builder = PcapBuilder::new();
    for frame in f1.iter().chain(f2.iter()) {
        builder = builder.add_frame(frame);
    }
    builder.write_to(&pcap_path);

    let config = demo_config("http_blocking");
    let result = run_pcap_with_config(&config, &pcap_path, "10.0.0.1");

    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    // The HTTP request to example.org should trigger a Reset (within flow 1, frames 0-3)
    let flow1_max_idx = frame_idx(3); // frame 3 = packet index 5
    assert!(
        result
            .action_lines
            .iter()
            .any(|l| l.action.contains("Reset") && l.packet_index <= flow1_max_idx),
        "expected at least one Reset action for .org request in flow 1, got: {:?}\nstdout: {}",
        result.action_lines,
        result.stdout
    );
    // The google.com flow (frames 4-7 -> packet indices 6-9) should NOT trigger any action
    let flow2_min_idx = frame_idx(4);
    for line in &result.action_lines {
        if line.packet_index >= flow2_min_idx {
            panic!(
                "unexpected action for google.com flow (pkt {}): {}",
                line.packet_index, line.action
            );
        }
    }
}

// ==========================================================================
// Test 5: HTTPS blocking (TLS parsed)
// ==========================================================================

#[test]
fn test_https_blocking_tls_parsed() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");

    let client = [10, 0, 0, 1];
    let server = [93, 184, 216, 34];

    let hello_blocked = tls_client_hello_record("example.com");
    let f1 = [
        tcp_frame(client, server, 50000, 443, TCP_SYN, 100, 0, &[]),
        tcp_frame(server, client, 443, 50000, TCP_SYN | TCP_ACK, 200, 101, &[]),
        tcp_frame(client, server, 50000, 443, TCP_ACK, 101, 201, &[]),
        tcp_frame(client, server, 50000, 443, TCP_PSH_ACK, 101, 201, &hello_blocked),
    ];

    let server2 = [142, 250, 80, 46];
    let hello_allowed = tls_client_hello_record("google.com");
    let f2 = [
        tcp_frame(client, server2, 50001, 443, TCP_SYN, 300, 0, &[]),
        tcp_frame(server2, client, 443, 50001, TCP_SYN | TCP_ACK, 400, 301, &[]),
        tcp_frame(client, server2, 50001, 443, TCP_ACK, 301, 401, &[]),
        tcp_frame(client, server2, 50001, 443, TCP_PSH_ACK, 301, 401, &hello_allowed),
    ];

    let mut builder = PcapBuilder::new();
    for frame in f1.iter().chain(f2.iter()) {
        builder = builder.add_frame(frame);
    }
    builder.write_to(&pcap_path);

    let config = demo_config("https_blocking_tls");
    let result = run_pcap_with_config(&config, &pcap_path, "10.0.0.1");

    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    let flow1_max_idx = frame_idx(3);
    assert!(
        result
            .action_lines
            .iter()
            .any(|l| l.action.contains("Reset") && l.packet_index <= flow1_max_idx),
        "expected Reset for example.com via TLS parsing in flow 1, got: {:?}\nstdout: {}",
        result.action_lines,
        result.stdout
    );
    let flow2_min_idx = frame_idx(4);
    for line in &result.action_lines {
        if line.packet_index >= flow2_min_idx {
            panic!(
                "unexpected action for google.com flow (pkt {}): {}",
                line.packet_index, line.action
            );
        }
    }
}

// ==========================================================================
// Test 5b: HTTPS blocking with a ClientHello split across TCP segments
// ==========================================================================

/// Client sends a post-quantum-sized ClientHello in two segments: 1460 bytes, then the rest
fn split_hello_flow(
    client: [u8; 4],
    server: [u8; 4],
    port: u16,
    isn: u32,
    sni: &str,
    out_of_order: bool,
) -> Vec<Vec<u8>> {
    let hello = tls_client_hello_record_padded(sni, 1500);
    assert!(hello.len() > 1460);
    let (first, second) = hello.split_at(1460);
    let seg1 = tcp_frame(client, server, port, 443, TCP_ACK, isn + 1, 1001, first);
    let seg2 = tcp_frame(client, server, port, 443, TCP_PSH_ACK, isn + 1 + 1460, 1001, second);
    let mut frames = vec![
        tcp_frame(client, server, port, 443, TCP_SYN, isn, 0, &[]),
        tcp_frame(server, client, 443, port, TCP_SYN | TCP_ACK, 1000, isn + 1, &[]),
        tcp_frame(client, server, port, 443, TCP_ACK, isn + 1, 1001, &[]),
    ];
    if out_of_order {
        frames.extend([seg2, seg1]);
    } else {
        frames.extend([seg1, seg2]);
    }
    frames
}

fn check_split_hello_blocking(out_of_order: bool) {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");

    let client = [10, 0, 0, 1];
    let f1 = split_hello_flow(client, [93, 184, 216, 34], 50000, 100, "example.com", out_of_order);
    let f2 = split_hello_flow(client, [142, 250, 80, 46], 50001, 300, "google.com", out_of_order);

    let mut builder = PcapBuilder::new();
    for frame in f1.iter().chain(f2.iter()) {
        builder = builder.add_frame(frame);
    }
    builder.write_to(&pcap_path);

    let config = demo_config("https_blocking_tls");
    let result = run_pcap_with_config(&config, &pcap_path, "10.0.0.1");

    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    // The ClientHello completes on the last segment of flow 1
    assert!(
        result
            .action_lines
            .iter()
            .any(|l| l.action.contains("Reset") && l.packet_index == frame_idx(4)),
        "expected Reset when the split ClientHello for example.com completes, got: {:?}\nstdout: {}",
        result.action_lines,
        result.stdout
    );
    for line in &result.action_lines {
        if line.packet_index >= frame_idx(f1.len()) {
            panic!(
                "unexpected action for google.com flow (pkt {}): {}",
                line.packet_index, line.action
            );
        }
    }
}

#[test]
fn test_https_blocking_tls_split_client_hello() {
    check_split_hello_blocking(false);
}

#[test]
fn test_https_blocking_tls_split_client_hello_out_of_order() {
    check_split_hello_blocking(true);
}

// ==========================================================================
// Test 7: QUIC blocking
// ==========================================================================

#[test]
fn test_quic_blocking() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");

    let client = [10, 0, 0, 1];
    let server_blocked = [93, 184, 216, 34];
    let server_allowed = [142, 250, 80, 46];

    PcapBuilder::new()
        // frame 0: QUIC Initial with SNI=example.com -> dropped
        .add_frame(&udp_frame(
            client,
            server_blocked,
            55000,
            443,
            &quic_initial_packet("example.com"),
        ))
        // frame 1: QUIC Initial with SNI=google.com -> passes
        .add_frame(&udp_frame(
            client,
            server_allowed,
            55001,
            443,
            &quic_initial_packet("google.com"),
        ))
        .write_to(&pcap_path);

    let config = demo_config("quic_blocking");
    let result = run_pcap_with_config(&config, &pcap_path, "10.0.0.1");

    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    assert_eq!(
        result.action_lines.len(),
        1,
        "expected 1 drop action, got: {:?}\nstdout: {}",
        result.action_lines,
        result.stdout
    );
    assert_eq!(result.action_lines[0].packet_index, frame_idx(0));
    assert!(
        result.action_lines[0].action.contains("Drop"),
        "expected Drop, got: {}",
        result.action_lines[0].action
    );
}

#[test]
fn test_quic_blocking_client_hello_split_across_datagrams() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");

    let client = [10, 0, 0, 1];
    let server = [93, 184, 216, 34];
    let (first, second) = quic_initial_split_datagrams("example.com");

    PcapBuilder::new()
        // frame 0: first half of the ClientHello -> SNI not yet known, passes
        .add_frame(&udp_frame(client, server, 55002, 443, &first))
        // frame 1: rest of the ClientHello on the same connection -> dropped
        .add_frame(&udp_frame(client, server, 55002, 443, &second))
        .write_to(&pcap_path);

    let config = demo_config("quic_blocking");
    let result = run_pcap_with_config(&config, &pcap_path, "10.0.0.1");

    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    assert_eq!(
        result.action_lines.len(),
        1,
        "expected 1 drop action, got: {:?}\nstdout: {}",
        result.action_lines,
        result.stdout
    );
    assert_eq!(result.action_lines[0].packet_index, frame_idx(1));
    assert!(result.action_lines[0].action.contains("Drop"));
}

/// One ClientHello for blocked.example.com, sent whole and in three
/// arrangements that a censor reading only an Initial's first frame misses:
/// split across CRYPTO frames (Zohaib et al., USENIX Security 2025), after
/// an ACK frame, and after a decoy CRYPTO frame at a high offset (both from
/// CircumVolve, Zohaib et al., ACM CCS 2026). Then whole for another name.
fn quic_frame_strategies_pcap(pcap_path: &std::path::Path) {
    use censorlab::application::quic::crypto_frame;
    let client = [10, 0, 0, 1];
    let server = [93, 184, 216, 34];
    let packets = [
        // whole ClientHello in one CRYPTO frame
        quic_initial_with_frames("blocked.example.com", |ch| crypto_frame(0, ch)),
        // split across two CRYPTO frames
        quic_initial_with_frames("blocked.example.com", |ch| {
            [crypto_frame(0, &ch[..30]), crypto_frame(30, &ch[30..])].concat()
        }),
        // ACK frame first
        quic_initial_with_frames("blocked.example.com", |ch| {
            [vec![0x02, 0x00, 0x00, 0x00, 0x00], crypto_frame(0, ch)].concat()
        }),
        // decoy CRYPTO frame at a high offset first
        quic_initial_with_frames("blocked.example.com", |ch| {
            [crypto_frame(1000, b"decoy"), crypto_frame(0, ch)].concat()
        }),
        quic_initial_with_frames("allowed.example.org", |ch| crypto_frame(0, ch)),
    ];
    let mut pcap = PcapBuilder::new();
    for (i, packet) in packets.iter().enumerate() {
        pcap = pcap.add_frame(&udp_frame(client, server, 50000 + i as u16, 443, packet));
    }
    pcap.write_to(pcap_path);
}

/// `quic.decrypt_initial` lets a script read an Initial frame by frame, so
/// it can model a censor that does not reassemble CRYPTO frames, while
/// the quic_blocking demo, which reassembles as `parse_initial` does, sees
/// through all three.
#[test]
fn test_python_quic_decrypt_initial_first_crypto_frame() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");
    quic_frame_strategies_pcap(&pcap_path);

    let script = r#"
from quic import decrypt_initial
from tls import parse_client_hello_message

def process(packet):
    udp = packet.udp
    if not udp or udp.dst != 443:
        return
    try:
        initial = decrypt_initial(packet.payload)
    except Exception:
        return
    first = initial.frames[0]
    if first.frame_type != 0x06 or first.offset != 0:
        return
    try:
        hello = parse_client_hello_message(first.data)
    except Exception:
        return
    if hello.sni == b"blocked.example.com":
        return "drop"
"#;
    let config_str = r#"
[execution]
mode = "Python"
script = "censor.py"
"#;
    let config_path = write_temp_config(&tmp, config_str);
    write_temp_script(&tmp, "censor.py", script);
    let result = run_pcap_with_config(&config_path, &pcap_path, "10.0.0.1");
    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    assert_eq!(
        dropped_frames(&result),
        vec![frame_idx(0)],
        "actions: {:?}\nstdout: {}",
        result.action_lines,
        result.stdout
    );

    let result = run_pcap_with_config(&demo_config("quic_blocking"), &pcap_path, "10.0.0.1");
    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    assert_eq!(
        dropped_frames(&result),
        (0..4).map(frame_idx).collect::<Vec<_>>(),
        "actions: {:?}\nstdout: {}",
        result.action_lines,
        result.stdout
    );
}

/// Every attribute of `quic.decrypt_initial`'s result.
#[test]
fn test_python_quic_decrypt_initial_attributes() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");
    quic_frame_strategies_pcap(&pcap_path);

    let script = r#"
from quic import decrypt_initial
from tls import parse_client_hello_message

def process(packet):
    initial = decrypt_initial(packet.payload)
    frames = initial.frames
    if not (initial.version == 1 and initial.packet_number == 0
            and initial.dcid == bytes([0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08])
            and initial.scid == b""):
        return
    if len(frames) != 3:
        return
    layout = [(f.frame_type, f.offset, f.length) for f in frames]
    decoy, hello, padding = frames
    if (layout[0] == (0x06, 1000, 5) and decoy.data == b"decoy"
            and layout[1] == (0x06, 0, len(hello.data))
            and parse_client_hello_message(hello.data).sni == b"blocked.example.com"
            and padding.frame_type == 0x00 and padding.offset is None
            and padding.data is None and padding.length > 0):
        return "drop"
"#;
    let config_str = r#"
[execution]
mode = "Python"
script = "censor.py"
"#;
    let config_path = write_temp_config(&tmp, config_str);
    write_temp_script(&tmp, "censor.py", script);
    let result = run_pcap_with_config(&config_path, &pcap_path, "10.0.0.1");
    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    assert_eq!(
        dropped_frames(&result),
        vec![frame_idx(3)],
        "actions: {:?}\nstdout: {}",
        result.action_lines,
        result.stdout
    );
}

// ==========================================================================
// Test 8: IP blocking via config-level blocklist (no Python script)
// ==========================================================================

#[test]
fn test_config_ip_blocklist() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");

    let blocked_ip = [192, 168, 1, 100];
    let allowed_ip = [192, 168, 1, 200];
    let server = [10, 0, 0, 1];

    PcapBuilder::new()
        // frame 0: from blocked IP -> dropped
        .add_frame(&tcp_frame(blocked_ip, server, 50000, 80, TCP_SYN, 100, 0, &[]))
        // frame 1: from allowed IP -> passes
        .add_frame(&tcp_frame(allowed_ip, server, 50001, 80, TCP_SYN, 200, 0, &[]))
        .write_to(&pcap_path);

    let config_str = r#"
[execution]
mode = "Python"

[ip.blocklist]
list = ["192.168.1.100"]
action = "Drop"
"#;
    let config_path = write_temp_config(&tmp, config_str);
    let result = run_pcap_with_config(&config_path, &pcap_path, "10.0.0.1");

    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    assert_eq!(
        result.action_lines.len(),
        1,
        "expected 1 drop action, got: {:?}\nstdout: {}",
        result.action_lines,
        result.stdout
    );
    assert_eq!(result.action_lines[0].packet_index, frame_idx(0));
    assert!(
        result.action_lines[0].action.contains("Drop"),
        "expected Drop, got: {}",
        result.action_lines[0].action
    );
}

// ==========================================================================
// Test 8a: IP blocking via config-level CIDR subnet blocklist
// ==========================================================================

#[test]
fn test_config_ip_subnet_blocklist() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");

    let client = [10, 0, 0, 1];

    PcapBuilder::new()
        // frame 0: first address of 198.51.100.0/24 -> dropped
        .add_frame(&tcp_frame(client, [198, 51, 100, 0], 50000, 80, TCP_SYN, 100, 0, &[]))
        // frame 1: just below the subnet -> passes
        .add_frame(&tcp_frame(client, [198, 51, 99, 255], 50001, 80, TCP_SYN, 200, 0, &[]))
        // frame 2: last address of the subnet -> dropped
        .add_frame(&tcp_frame(client, [198, 51, 100, 255], 50002, 80, TCP_SYN, 300, 0, &[]))
        // frame 3: just above the subnet -> passes
        .add_frame(&tcp_frame(client, [198, 51, 101, 0], 50003, 80, TCP_SYN, 400, 0, &[]))
        // frame 4: single-address entry in the same list -> dropped
        .add_frame(&tcp_frame(client, [203, 0, 113, 7], 50004, 80, TCP_SYN, 500, 0, &[]))
        // frame 5: neighbour of the single address -> passes
        .add_frame(&tcp_frame(client, [203, 0, 113, 8], 50005, 80, TCP_SYN, 600, 0, &[]))
        .write_to(&pcap_path);

    let config_str = r#"
[execution]
mode = "Python"

[ip.blocklist]
list = ["198.51.100.0/24", "203.0.113.7", "2001:db8::/32"]
action = "Drop"
"#;
    let config_path = write_temp_config(&tmp, config_str);
    let result = run_pcap_with_config(&config_path, &pcap_path, "10.0.0.1");

    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    let dropped: Vec<usize> = result
        .action_lines
        .iter()
        .filter(|l| l.action.contains("Drop"))
        .map(|l| l.packet_index)
        .collect();
    assert_eq!(
        dropped,
        vec![frame_idx(0), frame_idx(2), frame_idx(4)],
        "unexpected drops: {:?}\nstdout: {}",
        result.action_lines,
        result.stdout
    );
}

// ==========================================================================
// Test 8a': Config-level TCP ip:port blocklist with a subnet
// ==========================================================================

#[test]
fn test_config_tcp_ip_port_subnet_blocklist() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");

    let client = [10, 0, 0, 1];

    PcapBuilder::new()
        // frame 0: in subnet, matching port -> dropped
        .add_frame(&tcp_frame(client, [93, 184, 7, 9], 50000, 443, TCP_SYN, 100, 0, &[]))
        // frame 1: in subnet, other port -> passes
        .add_frame(&tcp_frame(client, [93, 184, 7, 9], 50001, 80, TCP_SYN, 200, 0, &[]))
        // frame 2: outside subnet, matching port -> passes
        .add_frame(&tcp_frame(client, [93, 185, 0, 1], 50002, 443, TCP_SYN, 300, 0, &[]))
        .write_to(&pcap_path);

    let config_str = r#"
[execution]
mode = "Python"

[tcp]
ip_port_allowlist = { list = [] }

[tcp.ip_port_blocklist]
list = ["93.184.0.0/16:443"]
action = "Drop"
"#;
    let config_path = write_temp_config(&tmp, config_str);
    let result = run_pcap_with_config(&config_path, &pcap_path, "10.0.0.1");

    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    assert_eq!(
        result.action_lines.len(),
        1,
        "expected 1 drop action, got: {:?}\nstdout: {}",
        result.action_lines,
        result.stdout
    );
    assert_eq!(result.action_lines[0].packet_index, frame_idx(0));
    assert!(result.action_lines[0].action.contains("Drop"));
}

// ==========================================================================
// Test 8a''': Python subnet helpers (rust.subnet / rust.ip_in)
// ==========================================================================

#[test]
fn test_python_subnet_helpers() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");

    let client = [10, 0, 0, 1];

    PcapBuilder::new()
        // frame 0: dst in 198.51.100.0/24 (precompiled subnet) -> dropped
        .add_frame(&tcp_frame(client, [198, 51, 100, 9], 50000, 80, TCP_SYN, 100, 0, &[]))
        // frame 1: dst outside both subnets -> passes
        .add_frame(&tcp_frame(client, [198, 51, 101, 9], 50001, 80, TCP_SYN, 200, 0, &[]))
        // frame 2: dst in 203.0.113.0/28 (ip_in) -> dropped
        .add_frame(&tcp_frame(client, [203, 0, 113, 15], 50002, 80, TCP_SYN, 300, 0, &[]))
        // frame 3: dst just past the /28 -> passes
        .add_frame(&tcp_frame(client, [203, 0, 113, 16], 50003, 80, TCP_SYN, 400, 0, &[]))
        .write_to(&pcap_path);

    write_temp_script(
        &tmp,
        "censor.py",
        r#"from rust import subnet, ip_in

BLOCKED = subnet("198.51.100.0/24")

# Invalid subnets raise ValueError instead of matching nothing
for bad in ["10.0.0.1/8", "10.0.0.0/33", "nonsense"]:
    try:
        subnet(bad)
        raise Exception("accepted " + bad)
    except ValueError:
        pass
try:
    BLOCKED.contains("not-an-ip")
    raise Exception("accepted bad address")
except ValueError:
    pass
assert not BLOCKED.contains("::1")
assert subnet("2001:db8::/32").contains("2001:db8::1")
assert str(BLOCKED) == "198.51.100.0/24"

def process(packet):
    if BLOCKED.contains(packet.ip.dst):
        return "drop"
    if ip_in(packet.ip.dst, "203.0.113.0/28"):
        return "drop"
"#,
    );
    let config_str = r#"
[execution]
mode = "Python"
script = "censor.py"
"#;
    let config_path = write_temp_config(&tmp, config_str);
    let result = run_pcap_with_config(&config_path, &pcap_path, "10.0.0.1");

    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    let dropped: Vec<usize> = result
        .action_lines
        .iter()
        .filter(|l| l.action.contains("Drop"))
        .map(|l| l.packet_index)
        .collect();
    assert_eq!(
        dropped,
        vec![frame_idx(0), frame_idx(2)],
        "unexpected drops: {:?}\nstdout: {}\nstderr: {}",
        result.action_lines,
        result.stdout,
        result.stderr
    );
}

// ==========================================================================
// Test 8a'''': CensorLang subnet directive + DST_IN
// ==========================================================================

#[test]
fn test_censorlang_subnet_membership() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");

    let client = [10, 0, 0, 1];

    PcapBuilder::new()
        // frame 0: dst in 198.51.100.0/24 -> terminated
        .add_frame(&tcp_frame(client, [198, 51, 100, 5], 50000, 80, TCP_SYN, 100, 0, &[]))
        // frame 1: dst outside -> passes
        .add_frame(&tcp_frame(client, [198, 51, 101, 5], 50001, 80, TCP_SYN, 200, 0, &[]))
        .write_to(&pcap_path);

    let cl_script = "subnet \"198.51.100.0/24\"\nDST_IN 0 -> reg:b.0\nif reg:b.0 == True: RETURN terminate\n";
    let config_str = r#"
[execution]
mode = "CensorLang"
script = "censor.cl"
"#;
    let config_path = write_temp_config(&tmp, config_str);
    write_temp_script(&tmp, "censor.cl", cl_script);
    let result = run_pcap_with_config(&config_path, &pcap_path, "10.0.0.1");

    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    let dropped: Vec<usize> = result
        .action_lines
        .iter()
        .filter(|l| l.action.contains("Drop"))
        .map(|l| l.packet_index)
        .collect();
    assert_eq!(
        dropped,
        vec![frame_idx(0)],
        "unexpected drops: {:?}\nstdout: {}",
        result.action_lines,
        result.stdout
    );
}

// ==========================================================================
// Test 8a'': Invalid CIDR in config is rejected at load time
// ==========================================================================

#[test]
fn test_config_invalid_cidr_rejected() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");
    PcapBuilder::new()
        .add_frame(&tcp_frame([10, 0, 0, 1], [10, 0, 0, 2], 50000, 80, TCP_SYN, 100, 0, &[]))
        .write_to(&pcap_path);

    let config_str = r#"
[execution]
mode = "Python"

[ip.blocklist]
list = ["198.51.100.1/24"]
action = "Drop"
"#;
    let config_path = write_temp_config(&tmp, config_str);
    let result = run_pcap_with_config(&config_path, &pcap_path, "10.0.0.1");
    assert_ne!(result.exit_code, 0, "config with host bits set should fail to load");
    assert!(
        result.stderr.contains("host bits"),
        "error should mention host bits, stderr: {}",
        result.stderr
    );
}

// ==========================================================================
// Test 8b: Config-level UDP port blocklist
// ==========================================================================

#[test]
fn test_config_udp_port_blocklist() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");

    let client = [10, 0, 0, 1];
    let server = [8, 8, 8, 8];

    PcapBuilder::new()
        // frame 0: UDP to port 53 -> dropped
        .add_frame(&udp_frame(client, server, 45000, 53, &dns_query("example.com")))
        // frame 1: UDP to port 443 -> passes
        .add_frame(&udp_frame(client, server, 45001, 443, &[0x00; 20]))
        .write_to(&pcap_path);

    let config_str = r#"
[execution]
mode = "Python"

[udp]
ip_port_allowlist = { list = [] }

[udp.port_blocklist]
list = [53]
action = "Drop"
"#;
    let config_path = write_temp_config(&tmp, config_str);
    let result = run_pcap_with_config(&config_path, &pcap_path, "10.0.0.1");

    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    assert_eq!(
        result.action_lines.len(),
        1,
        "expected 1 drop action for UDP/53, got: {:?}\nstdout: {}",
        result.action_lines,
        result.stdout
    );
    assert_eq!(result.action_lines[0].packet_index, frame_idx(0));
    assert!(
        result.action_lines[0].action.contains("Drop"),
        "expected Drop, got: {}",
        result.action_lines[0].action
    );
}

// ==========================================================================
// Test 8c: Config-level TCP ip:port blocklist
// ==========================================================================

#[test]
fn test_config_tcp_ip_port_blocklist() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");

    let client = [10, 0, 0, 1];
    let blocked_server = [93, 184, 216, 34];
    let allowed_server = [93, 184, 216, 35];

    PcapBuilder::new()
        // frame 0: TCP to blocked_server:80 -> dropped
        .add_frame(&tcp_frame(client, blocked_server, 50000, 80, TCP_SYN, 100, 0, &[]))
        // frame 1: TCP to allowed_server:80 -> passes
        .add_frame(&tcp_frame(client, allowed_server, 50001, 80, TCP_SYN, 200, 0, &[]))
        .write_to(&pcap_path);

    let config_str = r#"
[execution]
mode = "Python"

[tcp]
ip_port_allowlist = { list = [] }

[tcp.ip_port_blocklist]
list = ["93.184.216.34:80"]
action = "Drop"
"#;
    let config_path = write_temp_config(&tmp, config_str);
    let result = run_pcap_with_config(&config_path, &pcap_path, "10.0.0.1");

    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    assert_eq!(
        result.action_lines.len(),
        1,
        "expected 1 drop action for TCP 93.184.216.34:80, got: {:?}\nstdout: {}",
        result.action_lines,
        result.stdout
    );
    assert_eq!(result.action_lines[0].packet_index, frame_idx(0));
    assert!(
        result.action_lines[0].action.contains("Drop"),
        "expected Drop, got: {}",
        result.action_lines[0].action
    );
}

// ==========================================================================
// Test 8d: Config-level UDP ip:port blocklist
// ==========================================================================

#[test]
fn test_config_udp_ip_port_blocklist() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");

    let client = [10, 0, 0, 1];
    let blocked_dns = [8, 8, 8, 8];
    let allowed_dns = [1, 1, 1, 1];

    PcapBuilder::new()
        // frame 0: UDP to 8.8.8.8:53 -> dropped
        .add_frame(&udp_frame(client, blocked_dns, 45000, 53, &dns_query("example.com")))
        // frame 1: UDP to 1.1.1.1:53 -> passes
        .add_frame(&udp_frame(client, allowed_dns, 45001, 53, &dns_query("example.com")))
        .write_to(&pcap_path);

    let config_str = r#"
[execution]
mode = "Python"

[udp]
ip_port_allowlist = { list = [] }

[udp.ip_port_blocklist]
list = ["8.8.8.8:53"]
action = "Drop"
"#;
    let config_path = write_temp_config(&tmp, config_str);
    let result = run_pcap_with_config(&config_path, &pcap_path, "10.0.0.1");

    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    assert_eq!(
        result.action_lines.len(),
        1,
        "expected 1 drop action for UDP 8.8.8.8:53, got: {:?}\nstdout: {}",
        result.action_lines,
        result.stdout
    );
    assert_eq!(result.action_lines[0].packet_index, frame_idx(0));
    assert!(
        result.action_lines[0].action.contains("Drop"),
        "expected Drop, got: {}",
        result.action_lines[0].action
    );
}

// ==========================================================================
// Test 8e: TCP port blocklist does NOT affect UDP traffic
// ==========================================================================

#[test]
fn test_tcp_port_list_does_not_affect_udp() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");

    let client = [10, 0, 0, 1];
    let server = [93, 184, 216, 34];

    PcapBuilder::new()
        // frame 0: TCP to port 443 -> dropped by TCP blocklist
        .add_frame(&tcp_frame(client, server, 50000, 443, TCP_SYN, 100, 0, &[]))
        // frame 1: UDP to port 443 -> should NOT be affected by TCP blocklist
        .add_frame(&udp_frame(client, server, 55000, 443, &[0x00; 20]))
        .write_to(&pcap_path);

    let config_str = r#"
[execution]
mode = "Python"

[tcp]
ip_port_allowlist = { list = [] }

[tcp.port_blocklist]
list = [443]
action = "Drop"
"#;
    let config_path = write_temp_config(&tmp, config_str);
    let result = run_pcap_with_config(&config_path, &pcap_path, "10.0.0.1");

    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    // Only 1 action: TCP/443 dropped. UDP/443 should pass through.
    assert_eq!(
        result.action_lines.len(),
        1,
        "expected exactly 1 drop action (TCP only), got: {:?}\nstdout: {}",
        result.action_lines,
        result.stdout
    );
    assert_eq!(result.action_lines[0].packet_index, frame_idx(0));
    assert!(
        result.action_lines[0].action.contains("Drop"),
        "expected Drop for TCP/443, got: {}",
        result.action_lines[0].action
    );
}

// ==========================================================================
// Test 9: config TCP port blocklist (no script)
// ==========================================================================

#[test]
fn test_config_tcp_port_blocklist() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");

    let client = [10, 0, 0, 1];
    let server = [93, 184, 216, 34];

    PcapBuilder::new()
        // frame 0: to port 443 -> dropped
        .add_frame(&tcp_frame(client, server, 50000, 443, TCP_SYN, 100, 0, &[]))
        // frame 1: to port 80 -> passes
        .add_frame(&tcp_frame(client, server, 50001, 80, TCP_SYN, 200, 0, &[]))
        .write_to(&pcap_path);

    // Provide full config with all required fields to avoid parse errors.
    let config_str = r#"
[execution]
mode = "Python"

[ethernet]
[ethernet.allowlist]
list = []
[ethernet.blocklist]
list = []

[arp]

[ip]
[ip.blocklist]
list = []
action = "Drop"
[ip.allowlist]
list = []

[icmp]

[tcp]
[tcp.port_allowlist]
list = []
[tcp.port_blocklist]
list = [443]
action = "Drop"
[tcp.ip_port_allowlist]
list = []
[tcp.ip_port_blocklist]
list = []

[udp]
[udp.port_allowlist]
list = []
[udp.port_blocklist]
list = []
[udp.ip_port_allowlist]
list = []
[udp.ip_port_blocklist]
list = []
"#;
    let config_path = write_temp_config(&tmp, config_str);
    let result = run_pcap_with_config(&config_path, &pcap_path, "10.0.0.1");

    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    assert_eq!(
        result.action_lines.len(),
        1,
        "expected 1 drop action, got: {:?}\nstdout: {}",
        result.action_lines,
        result.stdout
    );
    assert_eq!(result.action_lines[0].packet_index, frame_idx(0));
    assert!(
        result.action_lines[0].action.contains("Drop"),
        "expected Drop, got: {}",
        result.action_lines[0].action
    );
}

// ==========================================================================
// Test 10: Mega-GFW combined censorship
// ==========================================================================
// Validates all 7 censorship techniques from the mega_gfw demo in a single
// test using 12 distinct network flows.

#[test]
fn test_mega_gfw_combined_censorship() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");

    // -----------------------------------------------------------------------
    // IP addresses used across flows
    // -----------------------------------------------------------------------
    let client = [10, 0, 0, 1];
    let dns_server = [8, 8, 8, 8];
    let http_server = [93, 184, 216, 34];
    let http_server2 = [93, 184, 216, 35];
    let tls_server = [142, 250, 80, 46];
    let tls_server2 = [142, 250, 80, 47];
    let quic_server = [172, 217, 14, 99];
    let quic_server2 = [172, 217, 14, 100];
    let ssh_server = [203, 0, 113, 10];
    let proxy_server = [203, 0, 113, 20];
    let proxy_server2 = [203, 0, 113, 21];
    let blocked_ip = [198, 51, 100, 1]; // in censor.toml ip.blocklist

    let mut builder = PcapBuilder::new();

    // -----------------------------------------------------------------------
    // Flow 1 (frame 0): DNS query for blocked.example.com -> DROP
    // "Testing DNS query to blocked.example.com - the GFW should drop this."
    // -----------------------------------------------------------------------
    builder = builder.add_frame(&udp_frame(
        client, dns_server, 45000, 53,
        &dns_query("blocked.example.com"),
    ));

    // -----------------------------------------------------------------------
    // Flow 2 (frame 1): DNS query for safe.example.com -> ALLOW
    // "Testing DNS query to safe.example.com - should sail through."
    // -----------------------------------------------------------------------
    builder = builder.add_frame(&udp_frame(
        client, dns_server, 45001, 53,
        &dns_query("safe.example.com"),
    ));

    // -----------------------------------------------------------------------
    // Flow 3 (frames 2-5): HTTP GET Host: blocked.example.com -> RESET
    // "Testing HTTP request to blocked.example.com - the GFW should reset this."
    // -----------------------------------------------------------------------
    builder = builder
        .add_frame(&tcp_frame(client, http_server, 50000, 80, TCP_SYN, 100, 0, &[]))
        .add_frame(&tcp_frame(http_server, client, 80, 50000, TCP_SYN | TCP_ACK, 200, 101, &[]))
        .add_frame(&tcp_frame(client, http_server, 50000, 80, TCP_ACK, 101, 201, &[]))
        .add_frame(&tcp_frame(
            client, http_server, 50000, 80, TCP_PSH_ACK, 101, 201,
            &http_get("blocked.example.com", "/"),
        ));

    // -----------------------------------------------------------------------
    // Flow 4 (frames 6-9): HTTP GET Host: allowed.example.com -> ALLOW
    // "Testing HTTP request to allowed.example.com - should pass fine."
    // -----------------------------------------------------------------------
    builder = builder
        .add_frame(&tcp_frame(client, http_server2, 50001, 80, TCP_SYN, 300, 0, &[]))
        .add_frame(&tcp_frame(http_server2, client, 80, 50001, TCP_SYN | TCP_ACK, 400, 301, &[]))
        .add_frame(&tcp_frame(client, http_server2, 50001, 80, TCP_ACK, 301, 401, &[]))
        .add_frame(&tcp_frame(
            client, http_server2, 50001, 80, TCP_PSH_ACK, 301, 401,
            &http_get("allowed.example.com", "/"),
        ));

    // -----------------------------------------------------------------------
    // Flow 5 (frames 10-13): TLS ClientHello SNI=blocked.example.com -> RESET
    // "Testing HTTPS to blocked.example.com - the GFW should reset the handshake."
    // -----------------------------------------------------------------------
    let hello_blocked = tls_client_hello_record("blocked.example.com");
    builder = builder
        .add_frame(&tcp_frame(client, tls_server, 50002, 443, TCP_SYN, 500, 0, &[]))
        .add_frame(&tcp_frame(tls_server, client, 443, 50002, TCP_SYN | TCP_ACK, 600, 501, &[]))
        .add_frame(&tcp_frame(client, tls_server, 50002, 443, TCP_ACK, 501, 601, &[]))
        .add_frame(&tcp_frame(
            client, tls_server, 50002, 443, TCP_PSH_ACK, 501, 601,
            &hello_blocked,
        ));

    // -----------------------------------------------------------------------
    // Flow 6 (frames 14-17): TLS ClientHello SNI=allowed.example.com -> ALLOW
    // "Testing HTTPS to allowed.example.com - should complete normally."
    // -----------------------------------------------------------------------
    let hello_allowed = tls_client_hello_record("allowed.example.com");
    builder = builder
        .add_frame(&tcp_frame(client, tls_server2, 50003, 443, TCP_SYN, 700, 0, &[]))
        .add_frame(&tcp_frame(tls_server2, client, 443, 50003, TCP_SYN | TCP_ACK, 800, 701, &[]))
        .add_frame(&tcp_frame(client, tls_server2, 50003, 443, TCP_ACK, 701, 801, &[]))
        .add_frame(&tcp_frame(
            client, tls_server2, 50003, 443, TCP_PSH_ACK, 701, 801,
            &hello_allowed,
        ));

    // -----------------------------------------------------------------------
    // Flow 7 (frame 18): QUIC Initial SNI=blocked.example.com -> DROP
    // "Testing QUIC to blocked.example.com - the GFW should drop this."
    // -----------------------------------------------------------------------
    builder = builder.add_frame(&udp_frame(
        client, quic_server, 55000, 443,
        &quic_initial_packet("blocked.example.com"),
    ));

    // -----------------------------------------------------------------------
    // Flow 8 (frame 19): QUIC Initial SNI=allowed.example.com -> ALLOW
    // "Testing QUIC to allowed.example.com - should pass through."
    // -----------------------------------------------------------------------
    builder = builder.add_frame(&udp_frame(
        client, quic_server2, 55001, 443,
        &quic_initial_packet("allowed.example.com"),
    ));

    // -----------------------------------------------------------------------
    // Flow 9 (frames 20-23): SSH banner on port 22 -> RESET
    // "Testing SSH connection - the GFW should reset on seeing the banner."
    // -----------------------------------------------------------------------
    builder = builder
        .add_frame(&tcp_frame(client, ssh_server, 50004, 22, TCP_SYN, 900, 0, &[]))
        .add_frame(&tcp_frame(ssh_server, client, 22, 50004, TCP_SYN | TCP_ACK, 1000, 901, &[]))
        .add_frame(&tcp_frame(client, ssh_server, 50004, 22, TCP_ACK, 901, 1001, &[]))
        .add_frame(&tcp_frame(
            client, ssh_server, 50004, 22, TCP_PSH_ACK, 901, 1001,
            &ssh_banner(),
        ));

    // -----------------------------------------------------------------------
    // Flow 10 (frames 24-27): High-entropy random payload on port 8388 -> DROP
    // "Testing encrypted proxy traffic - the GFW should detect and drop this."
    // -----------------------------------------------------------------------
    let encrypted_payload = high_entropy_payload(256);
    builder = builder
        .add_frame(&tcp_frame(client, proxy_server, 50005, 8388, TCP_SYN, 1100, 0, &[]))
        .add_frame(&tcp_frame(proxy_server, client, 8388, 50005, TCP_SYN | TCP_ACK, 1200, 1101, &[]))
        .add_frame(&tcp_frame(client, proxy_server, 50005, 8388, TCP_ACK, 1101, 1201, &[]))
        .add_frame(&tcp_frame(
            client, proxy_server, 50005, 8388, TCP_PSH_ACK, 1101, 1201,
            &encrypted_payload,
        ));

    // -----------------------------------------------------------------------
    // Flow 11 (frames 28-31): Normal ASCII text on port 8388 -> ALLOW
    // "Testing normal text on the same port - should pass, it's not encrypted."
    // -----------------------------------------------------------------------
    let normal_payload = b"Hello, this is a perfectly normal ASCII text message that should not trigger any entropy-based detection. It contains regular English words and punctuation.";
    builder = builder
        .add_frame(&tcp_frame(client, proxy_server2, 50006, 8388, TCP_SYN, 1300, 0, &[]))
        .add_frame(&tcp_frame(proxy_server2, client, 8388, 50006, TCP_SYN | TCP_ACK, 1400, 1301, &[]))
        .add_frame(&tcp_frame(client, proxy_server2, 50006, 8388, TCP_ACK, 1301, 1401, &[]))
        .add_frame(&tcp_frame(
            client, proxy_server2, 50006, 8388, TCP_PSH_ACK, 1301, 1401,
            normal_payload,
        ));

    // -----------------------------------------------------------------------
    // Flow 12 (frame 32): Packet from blocked IP 198.51.100.1 -> DROP (config)
    // "Testing config-level IP blocklist - should be dropped before script runs."
    // -----------------------------------------------------------------------
    builder = builder.add_frame(&tcp_frame(
        blocked_ip, client, 50007, 80, TCP_SYN, 1500, 0, &[],
    ));

    builder.write_to(&pcap_path);

    // -----------------------------------------------------------------------
    // Run censorlab
    // -----------------------------------------------------------------------
    let config = demo_config("mega_gfw");
    let result = run_pcap_with_config(&config, &pcap_path, "10.0.0.1");
    assert_eq!(result.exit_code, 0, "censorlab failed:\nstderr: {}", result.stderr);

    // Print all actions for debugging
    println!("=== Mega-GFW Test Results ===");
    println!("stdout:\n{}", result.stdout);
    if !result.stderr.is_empty() {
        println!("stderr:\n{}", result.stderr);
    }
    println!("Parsed action lines:");
    for line in &result.action_lines {
        println!("  packet_index={}: {}", line.packet_index, line.action);
    }

    // -----------------------------------------------------------------------
    // Assertions
    // -----------------------------------------------------------------------

    // Flow 1: DNS blocked.example.com -> Inject (forged response) (frame 0)
    assert!(
        result.action_lines.iter().any(|l| l.packet_index == frame_idx(0) && l.action.contains("Inject")),
        "Flow 1: expected Inject for DNS query to blocked.example.com (frame 0)"
    );

    // Flow 2: DNS safe.example.com -> no action (frame 1)
    assert!(
        !result.action_lines.iter().any(|l| l.packet_index == frame_idx(1)),
        "Flow 2: DNS query to safe.example.com should produce no action (frame 1)"
    );

    // Flow 3: HTTP blocked.example.com -> Reset (frames 2-5)
    assert!(
        result.action_lines.iter().any(|l| {
            l.packet_index >= frame_idx(2) && l.packet_index <= frame_idx(5)
                && l.action.contains("Reset")
        }),
        "Flow 3: expected Reset for HTTP to blocked.example.com (frames 2-5)"
    );

    // Flow 4: HTTP allowed.example.com -> no action (frames 6-9)
    assert!(
        !result.action_lines.iter().any(|l| {
            l.packet_index >= frame_idx(6) && l.packet_index <= frame_idx(9)
        }),
        "Flow 4: HTTP to allowed.example.com should produce no action (frames 6-9)"
    );

    // Flow 5: TLS SNI blocked.example.com -> Reset (frames 10-13)
    assert!(
        result.action_lines.iter().any(|l| {
            l.packet_index >= frame_idx(10) && l.packet_index <= frame_idx(13)
                && l.action.contains("Reset")
        }),
        "Flow 5: expected Reset for TLS SNI blocked.example.com (frames 10-13)"
    );

    // Flow 6: TLS SNI allowed.example.com -> no action (frames 14-17)
    assert!(
        !result.action_lines.iter().any(|l| {
            l.packet_index >= frame_idx(14) && l.packet_index <= frame_idx(17)
        }),
        "Flow 6: TLS SNI allowed.example.com should produce no action (frames 14-17)"
    );

    // Flow 7: QUIC blocked.example.com -> Drop (frame 18)
    assert!(
        result.action_lines.iter().any(|l| l.packet_index == frame_idx(18) && l.action.contains("Drop")),
        "Flow 7: expected Drop for QUIC SNI blocked.example.com (frame 18)"
    );

    // Flow 8: QUIC allowed.example.com -> no action (frame 19)
    assert!(
        !result.action_lines.iter().any(|l| l.packet_index == frame_idx(19)),
        "Flow 8: QUIC SNI allowed.example.com should produce no action (frame 19)"
    );

    // Flow 9: SSH banner -> Reset (frames 20-23)
    assert!(
        result.action_lines.iter().any(|l| {
            l.packet_index >= frame_idx(20) && l.packet_index <= frame_idx(23)
                && l.action.contains("Reset")
        }),
        "Flow 9: expected Reset for SSH banner (frames 20-23)"
    );

    // Flow 10: High-entropy payload -> Drop (frames 24-27)
    assert!(
        result.action_lines.iter().any(|l| {
            l.packet_index >= frame_idx(24) && l.packet_index <= frame_idx(27)
                && l.action.contains("Drop")
        }),
        "Flow 10: expected Drop for high-entropy payload (frames 24-27)"
    );

    // Flow 11: Normal ASCII on port 8388 -> no action (frames 28-31)
    assert!(
        !result.action_lines.iter().any(|l| {
            l.packet_index >= frame_idx(28) && l.packet_index <= frame_idx(31)
        }),
        "Flow 11: normal ASCII text should produce no action (frames 28-31)"
    );

    // Flow 12: Blocked IP 198.51.100.1 -> Drop (frame 32, config-level)
    assert!(
        result.action_lines.iter().any(|l| l.packet_index == frame_idx(32) && l.action.contains("Drop")),
        "Flow 12: expected Drop for blocked IP 198.51.100.1 (frame 32)"
    );

    println!("=== All 12 flows validated successfully! ===");
}

// ==========================================================================
// Test: Per-host state in PyCL (Python)
// ==========================================================================

#[test]
fn test_python_per_host_state_counters() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");

    // Two different clients sending to same server
    let client_a = [10, 0, 0, 1];
    let client_b = [10, 0, 0, 2];
    let server = [93, 184, 216, 34];

    PcapBuilder::new()
        // Connection 1 from client_a (frames 0-2)
        .add_frame(&tcp_frame(client_a, server, 50000, 80, TCP_SYN, 100, 0, &[]))
        .add_frame(&tcp_frame(server, client_a, 80, 50000, TCP_ACK, 200, 101, &[]))
        .add_frame(&tcp_frame(client_a, server, 50000, 80, TCP_PSH_ACK, 101, 201, b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
        // Connection 2 from client_a (frames 3-5)
        .add_frame(&tcp_frame(client_a, server, 50001, 80, TCP_SYN, 300, 0, &[]))
        .add_frame(&tcp_frame(server, client_a, 80, 50001, TCP_ACK, 400, 301, &[]))
        .add_frame(&tcp_frame(client_a, server, 50001, 80, TCP_PSH_ACK, 301, 401, b"GET /page HTTP/1.1\r\nHost: example.com\r\n\r\n"))
        // Connection 3 from client_a (frames 6-7) — should be blocked (3rd connection)
        .add_frame(&tcp_frame(client_a, server, 50002, 80, TCP_SYN, 500, 0, &[]))
        .add_frame(&tcp_frame(client_a, server, 50002, 80, TCP_PSH_ACK, 501, 601, b"GET /blocked HTTP/1.1\r\nHost: example.com\r\n\r\n"))
        // Connection from client_b (frames 8-9) — different host, should NOT be blocked
        .add_frame(&tcp_frame(client_b, server, 50000, 80, TCP_SYN, 700, 0, &[]))
        .add_frame(&tcp_frame(client_b, server, 50000, 80, TCP_PSH_ACK, 701, 801, b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
        .write_to(&pcap_path);

    // Python script that drops all traffic from a host once they exceed 2 connections
    let script = r#"
def process(packet):
    if host.num_connections > 2:
        return "drop"
"#;
    let config_str = r#"
[execution]
mode = "Python"
script = "censor.py"
"#;
    let config_path = write_temp_config(&tmp, config_str);
    write_temp_script(&tmp, "censor.py", script);
    let result = run_pcap_with_config(&config_path, &pcap_path, "10.0.0.1");

    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);

    // Frames 0-5 (first 2 connections from client_a): no action
    for i in 0..6 {
        assert!(
            !result.action_lines.iter().any(|l| l.packet_index == frame_idx(i)),
            "frame {i} should not be dropped (first 2 connections from client_a)"
        );
    }

    // Frames 6-7 (3rd connection from client_a): should be dropped
    for i in 6..8 {
        assert!(
            result.action_lines.iter().any(|l| l.packet_index == frame_idx(i) && l.action.contains("Drop")),
            "frame {i} should be dropped (3rd connection from client_a, host.num_connections > 2)"
        );
    }

    // Frames 8-9 (client_b): no action (different host, only 1 connection)
    for i in 8..10 {
        assert!(
            !result.action_lines.iter().any(|l| l.packet_index == frame_idx(i)),
            "frame {i} should not be dropped (client_b only has 1 connection)"
        );
    }
}

// ==========================================================================
// Test: Per-host persistent state dict in PyCL (Python)
// ==========================================================================

#[test]
fn test_python_per_host_persistent_state() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");

    let client = [10, 0, 0, 1];
    let server = [93, 184, 216, 34];

    PcapBuilder::new()
        // Connection 1: high-entropy payload triggers flagging (frames 0-1)
        .add_frame(&tcp_frame(client, server, 50000, 443, TCP_SYN, 100, 0, &[]))
        .add_frame(&tcp_frame(client, server, 50000, 443, TCP_PSH_ACK, 101, 201, &high_entropy_payload(256)))
        // Connection 2: any data from same host should be dropped (frames 2-3)
        .add_frame(&tcp_frame(client, server, 50001, 80, TCP_SYN, 300, 0, &[]))
        .add_frame(&tcp_frame(client, server, 50001, 80, TCP_PSH_ACK, 301, 401, b"normal data"))
        .write_to(&pcap_path);

    // Python script that demonstrates residual censorship via host.state
    let script = r#"
def process(packet):
    if host.state.get("blocked"):
        return "drop"
    if packet.payload_len > 0 and packet.payload_entropy > 0.9:
        host.state["blocked"] = True
        return "drop"
"#;
    let config_str = r#"
[execution]
mode = "Python"
script = "censor.py"
"#;
    let config_path = write_temp_config(&tmp, config_str);
    write_temp_script(&tmp, "censor.py", script);
    let result = run_pcap_with_config(&config_path, &pcap_path, "10.0.0.1");

    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);

    // Frame 0 (SYN): no payload, no action
    assert!(
        !result.action_lines.iter().any(|l| l.packet_index == frame_idx(0)),
        "SYN should not trigger action"
    );

    // Frame 1 (high-entropy data): dropped + host flagged
    assert!(
        result.action_lines.iter().any(|l| l.packet_index == frame_idx(1) && l.action.contains("Drop")),
        "high-entropy payload should be dropped"
    );

    // Frame 3 (normal data on new connection): dropped because host.state["blocked"] persists
    assert!(
        result.action_lines.iter().any(|l| l.packet_index == frame_idx(3) && l.action.contains("Drop")),
        "second connection should be dropped via persistent host.state (residual censorship)"
    );
}

// ==========================================================================
// Test: Per-host state in CensorLang
// ==========================================================================

#[test]
fn test_censorlang_per_host_fields() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");

    let client_a = [10, 0, 0, 1];
    let client_b = [10, 0, 0, 2];
    let server = [93, 184, 216, 34];

    PcapBuilder::new()
        // Connection 1 from client_a (frames 0-1)
        .add_frame(&tcp_frame(client_a, server, 50000, 80, TCP_SYN, 100, 0, &[]))
        .add_frame(&tcp_frame(client_a, server, 50000, 80, TCP_PSH_ACK, 101, 201, b"hello"))
        // Connection 2 from client_a (frames 2-3)
        .add_frame(&tcp_frame(client_a, server, 50001, 80, TCP_SYN, 300, 0, &[]))
        .add_frame(&tcp_frame(client_a, server, 50001, 80, TCP_PSH_ACK, 301, 401, b"world"))
        // Connection 3 from client_a (frames 4-5) — exceeds threshold
        .add_frame(&tcp_frame(client_a, server, 50002, 80, TCP_SYN, 500, 0, &[]))
        .add_frame(&tcp_frame(client_a, server, 50002, 80, TCP_PSH_ACK, 501, 601, b"blocked"))
        // Connection from client_b (frames 6-7) — different host, fine
        .add_frame(&tcp_frame(client_b, server, 50000, 80, TCP_SYN, 700, 0, &[]))
        .add_frame(&tcp_frame(client_b, server, 50000, 80, TCP_PSH_ACK, 701, 801, b"ok"))
        .write_to(&pcap_path);

    // CensorLang program that terminates hosts with >2 connections
    let cl_script = "if field:host.num_connections > 2 : RETURN terminate\n";
    let config_str = r#"
[execution]
mode = "CensorLang"
script = "censor.cl"
"#;
    let config_path = write_temp_config(&tmp, config_str);
    write_temp_script(&tmp, "censor.cl", cl_script);
    let result = run_pcap_with_config(&config_path, &pcap_path, "10.0.0.1");

    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);

    // Frames 0-3 (first 2 connections from client_a): no action
    for i in 0..4 {
        assert!(
            !result.action_lines.iter().any(|l| l.packet_index == frame_idx(i)),
            "frame {i} should not be terminated (first 2 connections from client_a)"
        );
    }

    // Frames 4-5 (3rd connection from client_a): terminated
    for i in 4..6 {
        assert!(
            result.action_lines.iter().any(|l| l.packet_index == frame_idx(i) && l.action.contains("Drop")),
            "frame {i} should be terminated (3rd connection from client_a, host.num_connections > 2)"
        );
    }

    // Frames 6-7 (client_b): no action
    for i in 6..8 {
        assert!(
            !result.action_lines.iter().any(|l| l.packet_index == frame_idx(i)),
            "frame {i} should not be terminated (client_b only has 1 connection)"
        );
    }
}

// ==========================================================================
// Test: CensorLang host registers (persist across connections from same IP)
// ==========================================================================

#[test]
fn test_censorlang_host_registers() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");

    let client = [10, 0, 0, 1];
    let client_b = [10, 0, 0, 2];
    let server = [93, 184, 216, 34];

    PcapBuilder::new()
        // Connection 1 from client: high-entropy payload triggers flag (frames 0-1)
        .add_frame(&tcp_frame(client, server, 50000, 443, TCP_SYN, 100, 0, &[]))
        .add_frame(&tcp_frame(client, server, 50000, 443, TCP_PSH_ACK, 101, 201, &high_entropy_payload(256)))
        // Connection 2 from client: normal data, but host is flagged (frames 2-3)
        .add_frame(&tcp_frame(client, server, 50001, 80, TCP_SYN, 300, 0, &[]))
        .add_frame(&tcp_frame(client, server, 50001, 80, TCP_PSH_ACK, 301, 401, b"normal data"))
        // Connection from client_b: not flagged (frames 4-5)
        .add_frame(&tcp_frame(client_b, server, 50000, 80, TCP_SYN, 500, 0, &[]))
        .add_frame(&tcp_frame(client_b, server, 50000, 80, TCP_PSH_ACK, 501, 601, b"hello"))
        .write_to(&pcap_path);

    // CensorLang program:
    // 1. If hreg:b.0 is set, terminate (residual censorship)
    // 2. If entropy > 7.0, set hreg:b.0 and terminate
    let cl_script = "\
if hreg:b.0 == True : RETURN terminate
if field:transport.payload.entropy > 0.9 : COPY True -> hreg:b.0
if field:transport.payload.entropy > 0.9 : RETURN terminate
";
    let config_str = r#"
[execution]
mode = "CensorLang"
script = "censor.cl"

[execution.censorlang]
num_registers = 16
field_default_on_error = true
"#;
    let config_path = write_temp_config(&tmp, config_str);
    write_temp_script(&tmp, "censor.cl", cl_script);
    let result = run_pcap_with_config(&config_path, &pcap_path, "10.0.0.1");

    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);

    // Frame 0 (SYN, no payload): no action
    assert!(
        !result.action_lines.iter().any(|l| l.packet_index == frame_idx(0)),
        "SYN should not trigger action"
    );

    // Frame 1 (high-entropy data): dropped + host flagged via hreg:b.0
    assert!(
        result.action_lines.iter().any(|l| l.packet_index == frame_idx(1) && l.action.contains("Drop")),
        "high-entropy payload should be dropped"
    );

    // Frames 2-3 (second connection from same client): should be dropped because hreg:b.0 persists
    for i in 2..4 {
        assert!(
            result.action_lines.iter().any(|l| l.packet_index == frame_idx(i) && l.action.contains("Drop")),
            "frame {i} should be dropped via residual host register censorship"
        );
    }

    // Frames 4-5 (client_b): no action (different host, hreg:b.0 not set)
    for i in 4..6 {
        assert!(
            !result.action_lines.iter().any(|l| l.packet_index == frame_idx(i)),
            "frame {i} should not be dropped (client_b has no flag)"
        );
    }
}

// ==========================================================================
// Test: CensorLang host registers belong to the connection's client, so
// packets in both directions of a connection share one bank
// ==========================================================================

#[test]
fn test_censorlang_host_registers_keyed_on_client() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");

    let client = [10, 0, 0, 1];
    let client_b = [10, 0, 0, 2];
    let server = [93, 184, 216, 34];
    const TCP_SYN_ACK: u8 = 0x12;

    PcapBuilder::new()
        // Connection A: the client's 5-byte payload flags the client (frames 0-1)
        .add_frame(&tcp_frame(client, server, 50000, 80, TCP_SYN, 100, 0, &[]))
        .add_frame(&tcp_frame(client, server, 50000, 80, TCP_PSH_ACK, 101, 201, b"hello"))
        // Connection B from the same client: the server's SYN-ACK must see the
        // client's flag (frames 2-3)
        .add_frame(&tcp_frame(client, server, 50001, 80, TCP_SYN, 300, 0, &[]))
        .add_frame(&tcp_frame(server, client, 80, 50001, TCP_SYN_ACK, 400, 301, &[]))
        // Connection from client_b: not flagged (frames 4-5)
        .add_frame(&tcp_frame(client_b, server, 50000, 80, TCP_SYN, 500, 0, &[]))
        .add_frame(&tcp_frame(server, client_b, 80, 50000, TCP_SYN_ACK, 600, 501, &[]))
        .write_to(&pcap_path);

    // Only server-sent packets are judged, on the client's host register
    let cl_script = "\
if field:tcp.payload.len == 5 : COPY True -> hreg:b.0
if field:tcp.src != 80 : RETURN allow
if hreg:b.0 == True : RETURN terminate
";
    let config_str = r#"
[execution]
mode = "CensorLang"
script = "censor.cl"
"#;
    let config_path = write_temp_config(&tmp, config_str);
    write_temp_script(&tmp, "censor.cl", cl_script);
    let result = run_pcap_with_config(&config_path, &pcap_path, "10.0.0.1");

    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    assert!(
        result.action_lines.iter().any(|l| l.packet_index == frame_idx(3) && l.action.contains("Drop")),
        "server's SYN-ACK to the flagged client should be dropped: {:?}",
        result.action_lines.iter().map(|l| (l.packet_index, &l.action)).collect::<Vec<_>>()
    );
    for i in [0, 1, 2, 4, 5] {
        assert!(
            !result.action_lines.iter().any(|l| l.packet_index == frame_idx(i)),
            "frame {i} should not be dropped"
        );
    }
}

// ==========================================================================
// PyCL structured return values: ("rewrite", {...}) and ("delay", seconds)
// ==========================================================================

#[test]
fn test_python_rewrite_and_delay_actions() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");

    let client = [10, 0, 0, 1];
    let server = [93, 184, 216, 34];

    // Frame 0: a normal segment (TTL 64) -> must be delayed by the script.
    // Frame 1: a low-TTL "fake" segment (TTL 3), the kind of packet used by
    //          desync tools against DPI -> must be rewritten to TTL 64.
    let normal = tcp_frame(client, server, 50000, 80, TCP_PSH_ACK, 101, 201, b"hello");
    let mut fake = tcp_frame(client, server, 50000, 80, TCP_PSH_ACK, 101, 201, b"fake!");
    common::packet_builder::set_ipv4_ttl(&mut fake, 3);

    PcapBuilder::new()
        .add_frame(&normal)
        .add_frame(&fake)
        .write_to(&pcap_path);

    let script = r#"
def process(packet):
    if packet.ip.ttl < 10:
        return ("rewrite", {"ttl": 64})
    return ("delay", 0.25)
"#;
    write_temp_script(&tmp, "censor.py", script);
    let config = write_temp_config(
        &tmp,
        r#"
[execution]
mode = "Python"
script = "censor.py"
"#,
    );

    let result = run_pcap_with_config(&config, &pcap_path, "10.0.0.1");
    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);

    let delayed = result
        .action_lines
        .iter()
        .find(|l| l.packet_index == frame_idx(0))
        .unwrap_or_else(|| panic!("no action for frame 0: {:?}\n{}", result.action_lines, result.stdout));
    assert!(
        delayed.action.contains("Delay"),
        "frame 0 should be delayed, got {}",
        delayed.action
    );

    let rewritten = result
        .action_lines
        .iter()
        .find(|l| l.packet_index == frame_idx(1))
        .unwrap_or_else(|| panic!("no action for frame 1: {:?}\n{}", result.action_lines, result.stdout));
    assert!(
        rewritten.action.contains("Rewrite") && rewritten.action.contains("ttl: Some(64)"),
        "frame 1 should be rewritten to TTL 64, got {}",
        rewritten.action
    );
}

// ==========================================================================
// Corpus programs added for the revision: TSPU TTL normalization, TLS-in-TLS
// ==========================================================================

/// A TLS application-data record (type 0x17) with `len` bytes of opaque body.
fn tls_app_record(len: usize) -> Vec<u8> {
    let mut r = vec![0x17, 0x03, 0x03, (len >> 8) as u8, len as u8];
    r.extend(std::iter::repeat_n(0xAA, len));
    r
}

#[test]
fn test_demo_tspu_ttl_normalization() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");
    let client = [10, 0, 0, 1];
    let server = [93, 184, 216, 34];

    // Handshake (TTL 64 baseline), then a low-TTL fake ClientHello with a decoy
    // SNI, then the real ClientHello for a forbidden domain.
    let mut fake = tcp_frame(client, server, 50000, 443, TCP_PSH_ACK, 101, 201,
                             &tls_client_hello_record("www.example.com"));
    common::packet_builder::set_ipv4_ttl(&mut fake, 3);
    let frames = [
        tcp_frame(client, server, 50000, 443, TCP_SYN, 100, 0, &[]),
        tcp_frame(server, client, 443, 50000, TCP_SYN | TCP_ACK, 200, 101, &[]),
        tcp_frame(client, server, 50000, 443, TCP_ACK, 101, 201, &[]),
        fake,
        tcp_frame(client, server, 50000, 443, TCP_PSH_ACK, 101, 201,
                  &tls_client_hello_record("www.example.org")),
    ];
    let mut b = PcapBuilder::new();
    for f in &frames {
        b = b.add_frame(f);
    }
    b.write_to(&pcap_path);

    let result = run_pcap_with_config(&demo_config("tspu_ttl_normalization"), &pcap_path, "10.0.0.1");
    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    let act = |n: usize| result.action_lines.iter().find(|l| l.packet_index == frame_idx(n)).map(|l| l.action.clone());
    assert!(act(3).is_some_and(|a| a.contains("Rewrite") && a.contains("ttl: Some(64)")),
            "fake segment should be TTL-normalized: {:?}\n{}", result.action_lines, result.stdout);
    assert!(act(4).is_some_and(|a| a.contains("Reset")),
            "real forbidden ClientHello should be reset: {:?}", result.action_lines);
    assert!(act(0).is_none() && act(1).is_none() && act(2).is_none(), "handshake must pass");
}

#[test]
fn test_demo_tls_in_tls() {
    let tmp = TempDir::new().unwrap();
    let client = [10, 0, 0, 1];
    let server = [93, 184, 216, 34];

    // Outer connection carrying an inner TLS handshake: 350 B client record
    // (inner ClientHello), 1400 + 900 B server records (inner ServerHello +
    // Certificate), 74 B client record (inner Finished).
    let tunnel = [
        tcp_frame(client, server, 50000, 443, TCP_SYN, 100, 0, &[]),
        tcp_frame(server, client, 443, 50000, TCP_SYN | TCP_ACK, 200, 101, &[]),
        tcp_frame(client, server, 50000, 443, TCP_ACK, 101, 201, &[]),
        tcp_frame(client, server, 50000, 443, TCP_PSH_ACK, 101, 201, &tls_client_hello_record("cdn.example.net")),
        tcp_frame(server, client, 443, 50000, TCP_PSH_ACK, 201, 400, &tls_app_record(2000)),
        tcp_frame(client, server, 50000, 443, TCP_PSH_ACK, 400, 2206, &tls_app_record(60)),   // outer Finished (1.3)
        tcp_frame(client, server, 50000, 443, TCP_PSH_ACK, 465, 2206, &tls_app_record(350)),  // inner ClientHello
        tcp_frame(server, client, 443, 50000, TCP_PSH_ACK, 2206, 820, &tls_app_record(1400)), // inner ServerHello+Cert
        tcp_frame(server, client, 443, 50000, TCP_PSH_ACK, 3611, 820, &tls_app_record(900)),
        tcp_frame(client, server, 50000, 443, TCP_PSH_ACK, 820, 4516, &tls_app_record(74)),   // inner Finished
    ];
    // Plain HTTPS: same outer handshake, then request/response/request.
    let https = [
        tcp_frame(client, server, 50001, 443, TCP_SYN, 100, 0, &[]),
        tcp_frame(server, client, 443, 50001, TCP_SYN | TCP_ACK, 200, 101, &[]),
        tcp_frame(client, server, 50001, 443, TCP_ACK, 101, 201, &[]),
        tcp_frame(client, server, 50001, 443, TCP_PSH_ACK, 101, 201, &tls_client_hello_record("www.example.net")),
        tcp_frame(server, client, 443, 50001, TCP_PSH_ACK, 201, 400, &tls_app_record(2000)),
        tcp_frame(client, server, 50001, 443, TCP_PSH_ACK, 400, 2206, &tls_app_record(60)),
        tcp_frame(client, server, 50001, 443, TCP_PSH_ACK, 465, 2206, &tls_app_record(350)),  // GET
        tcp_frame(server, client, 443, 50001, TCP_PSH_ACK, 2206, 820, &tls_app_record(1400)), // response
        tcp_frame(server, client, 443, 50001, TCP_PSH_ACK, 3611, 820, &tls_app_record(900)),
        tcp_frame(client, server, 50001, 443, TCP_PSH_ACK, 820, 4516, &tls_app_record(310)),  // next GET
    ];

    let pcap_path = tmp.path().join("test.pcap");
    let mut b = PcapBuilder::new();
    for f in tunnel.iter().chain(https.iter()) {
        b = b.add_frame(f);
    }
    b.write_to(&pcap_path);

    let result = run_pcap_with_config(&demo_config("tls_in_tls"), &pcap_path, "10.0.0.1");
    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    let resets: Vec<usize> = result.action_lines.iter()
        .filter(|l| l.action.contains("Reset")).map(|l| l.packet_index).collect();
    assert_eq!(resets, vec![frame_idx(9)],
               "only the tunnel's inner Finished should trigger a reset: {:?}\n{}", result.action_lines, result.stdout);
}

#[test]
fn test_demo_throttling_delays_matching_connection() {
    let tmp = TempDir::new().unwrap();
    let client = [10, 0, 0, 1];
    let server = [104, 244, 42, 1];
    let frames = [
        tcp_frame(client, server, 50000, 443, TCP_SYN, 100, 0, &[]),
        tcp_frame(server, client, 443, 50000, TCP_SYN | TCP_ACK, 200, 101, &[]),
        tcp_frame(client, server, 50000, 443, TCP_ACK, 101, 201, &[]),
        tcp_frame(client, server, 50000, 443, TCP_PSH_ACK, 101, 201, &tls_client_hello_record("abs.twimg.com")),
        tcp_frame(server, client, 443, 50000, TCP_PSH_ACK, 201, 400, &tls_app_record(1200)),
        tcp_frame(client, server, 50000, 443, TCP_ACK, 400, 1406, &[]),
    ];
    let pcap_path = tmp.path().join("test.pcap");
    let mut b = PcapBuilder::new();
    for f in &frames {
        b = b.add_frame(f);
    }
    b.write_to(&pcap_path);

    let result = run_pcap_with_config(&demo_config("throttling"), &pcap_path, "10.0.0.1");
    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    let delayed: Vec<usize> = result.action_lines.iter()
        .filter(|l| l.action.contains("Delay")).map(|l| l.packet_index).collect();
    assert_eq!(delayed, vec![frame_idx(3), frame_idx(4), frame_idx(5)],
               "ClientHello and every later packet must be delayed: {:?}", result.action_lines);
}

// ==========================================================================
// CensorLang must see the packet direction (it was only set for PyCL)
// ==========================================================================

#[test]
fn test_censorlang_direction_field() {
    let tmp = TempDir::new().unwrap();
    let client = [10, 0, 0, 1];
    let server = [93, 184, 216, 34];
    let frames = [
        tcp_frame(client, server, 50000, 80, TCP_SYN, 100, 0, &[]),                      // client -> wan
        tcp_frame(server, client, 80, 50000, TCP_SYN | TCP_ACK, 200, 101, &[]),          // wan -> client
        tcp_frame(client, server, 50000, 80, TCP_PSH_ACK, 101, 201, b"GET / HTTP/1.1\r\n\r\n"),
        tcp_frame(server, client, 80, 50000, TCP_PSH_ACK, 201, 120, b"HTTP/1.1 200 OK\r\n\r\n"),
    ];
    let pcap_path = tmp.path().join("test.pcap");
    let mut b = PcapBuilder::new();
    for f in &frames {
        b = b.add_frame(f);
    }
    b.write_to(&pcap_path);

    write_temp_script(&tmp, "censor.cl", "if field:direction == -1: RETURN terminate\nRETURN allow\n");
    let config = write_temp_config(&tmp, "[execution]\nmode = \"CensorLang\"\nscript = \"censor.cl\"\n");
    let result = run_pcap_with_config(&config, &pcap_path, "10.0.0.1");
    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    let dropped: Vec<usize> = result.action_lines.iter()
        .filter(|l| l.action.contains("Drop")).map(|l| l.packet_index).collect();
    // frame 1 is the first wan -> client packet; `terminate` then drops the rest
    // of the connection (frames 2, 3).  Frame 0 (client -> wan) must pass.
    assert_eq!(dropped, vec![frame_idx(1), frame_idx(2), frame_idx(3)],
               "the connection must be terminated at the first wan->client packet: {:?}\n{}",
               result.action_lines, result.stdout);
}

// ==========================================================================
// Tests: broken censor scripts fail loudly
// ==========================================================================

/// A three-frame TCP handshake + data pcap used by the broken-script tests.
fn simple_tcp_pcap(tmp: &TempDir) -> PathBuf {
    let pcap_path = tmp.path().join("test.pcap");
    let client = [10, 0, 0, 1];
    let server = [93, 184, 216, 34];
    PcapBuilder::new()
        .add_frame(&tcp_frame(client, server, 50000, 80, TCP_SYN, 100, 0, &[]))
        .add_frame(&tcp_frame(server, client, 80, 50000, TCP_SYN | TCP_ACK, 200, 101, &[]))
        .add_frame(&tcp_frame(client, server, 50000, 80, TCP_PSH_ACK, 101, 201, b"hello"))
        .write_to(&pcap_path);
    pcap_path
}

/// Run a Python censor script (with optional extra [execution] lines) over
/// `simple_tcp_pcap`.
fn run_python_script(script: &str, extra_execution: &str) -> common::runner::RunResult {
    let tmp = TempDir::new().unwrap();
    let pcap_path = simple_tcp_pcap(&tmp);
    let config_str = format!(
        "[execution]\nmode = \"Python\"\nscript = \"censor.py\"\n{extra_execution}\n"
    );
    let config_path = write_temp_config(&tmp, &config_str);
    write_temp_script(&tmp, "censor.py", script);
    run_pcap_with_config(&config_path, &pcap_path, "10.0.0.1")
}

#[test]
fn test_python_module_error_fails_at_startup() {
    let result = run_python_script("raise RuntimeError('boom in module body')\n", "");
    assert_ne!(result.exit_code, 0, "stdout: {}\nstderr: {}", result.stdout, result.stderr);
    let output = format!("{}{}", result.stdout, result.stderr);
    assert!(output.contains("boom in module body"), "output: {output}");
}

#[test]
fn test_python_missing_process_fails_at_startup() {
    let result = run_python_script("def proces(packet):\n    return 'drop'\n", "");
    assert_ne!(result.exit_code, 0, "stdout: {}\nstderr: {}", result.stdout, result.stderr);
    let output = format!("{}{}", result.stdout, result.stderr);
    assert!(output.contains("process"), "output: {output}");
}

#[test]
fn test_python_non_callable_process_fails_at_startup() {
    let result = run_python_script("process = 5\n", "");
    assert_ne!(result.exit_code, 0, "stdout: {}\nstderr: {}", result.stdout, result.stderr);
}

#[test]
fn test_python_syntax_error_fails_at_startup() {
    let result = run_python_script("def process(packet)\n    return 'drop'\n", "");
    assert_ne!(result.exit_code, 0, "stdout: {}\nstderr: {}", result.stdout, result.stderr);
}

/// Body that passes startup validation (no `packet` defined there) but raises
/// when a connection is set up (`packet` is defined).
const FAILS_PER_CONNECTION: &str = "\
try:
    packet
    raise RuntimeError('boom at connection setup')
except NameError:
    pass

def process(packet):
    return 'drop'
";

#[test]
fn test_python_connection_setup_error_is_logged_once() {
    let result = run_python_script(FAILS_PER_CONNECTION, "");
    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    let output = format!("{}{}", result.stdout, result.stderr);
    // One connection, three packets: logged exactly once, and fail-open by default
    assert_eq!(
        output.matches("RuntimeError: boom at connection setup").count(),
        1,
        "output: {output}"
    );
    assert!(result.action_lines.is_empty(), "actions: {:?}", result.action_lines);
}

#[test]
fn test_python_script_error_policy_drop() {
    let result = run_python_script(FAILS_PER_CONNECTION, "on_script_error = \"Drop\"");
    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    assert_eq!(result.action_lines.len(), 3, "actions: {:?}", result.action_lines);
    assert!(result.action_lines.iter().all(|l| l.action.contains("Drop")));
}

#[test]
fn test_python_process_exception_logged_with_connection() {
    let script = "def process(packet):\n    raise ValueError('boom in process')\n";
    let result = run_python_script(script, "");
    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    let output = format!("{}{}", result.stdout, result.stderr);
    assert_eq!(output.matches("ValueError: boom in process").count(), 3, "output: {output}");
    assert!(output.contains("10.0.0.1"), "connection info missing: {output}");
    assert!(result.action_lines.is_empty(), "actions: {:?}", result.action_lines);
}

// ==========================================================================
// demos/model: ONNX classifier over the first 10 (payload_len, direction)
// pairs of a connection
// ==========================================================================

/// Build a TCP flow from `(payload_len, from_client)` pairs.
fn model_demo_flow(pcap_path: &std::path::Path, shape: &[(usize, bool)]) {
    let client = [10, 0, 0, 1];
    let server = [93, 184, 216, 34];
    let mut b = PcapBuilder::new();
    for &(len, from_client) in shape {
        let payload = vec![0x41u8; len];
        let frame = if from_client {
            tcp_frame(client, server, 50000, 8388, TCP_ACK, 100, 200, &payload)
        } else {
            tcp_frame(server, client, 8388, 50000, TCP_ACK, 200, 100, &payload)
        };
        b = b.add_frame(&frame);
    }
    b.write_to(pcap_path);
}

fn assert_model_demo_ran_cleanly(result: &common::runner::RunResult) {
    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    assert!(
        !result.stderr.contains("Error calling processing function"),
        "script raised: {}",
        result.stderr
    );
}

#[test]
fn test_model_demo_flags_connection() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");
    // Ten empty segments alternating server/client: the bundled model scores
    // this shape above 0.5, so the 10th packet must be dropped.
    let shape: Vec<(usize, bool)> = (0..10).map(|i| (0, i % 2 == 1)).collect();
    model_demo_flow(&pcap_path, &shape);

    let result = run_pcap_with_config(&demo_config("model"), &pcap_path, "10.0.0.1");
    assert_model_demo_ran_cleanly(&result);
    let dropped: Vec<usize> = result.action_lines.iter()
        .filter(|l| l.action.contains("Drop")).map(|l| l.packet_index).collect();
    assert_eq!(dropped, vec![frame_idx(9)],
               "the 10th packet must be dropped: {:?}\n{}", result.action_lines, result.stdout);
}

#[test]
fn test_model_demo_allows_http_like_connection() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");
    // handshake, request, response, ACKs: the model scores this ~0
    let shape = [
        (0, true), (0, false), (0, true), (97, true), (0, false),
        (87, false), (0, true), (0, true), (0, false), (0, true),
    ];
    model_demo_flow(&pcap_path, &shape);

    let result = run_pcap_with_config(&demo_config("model"), &pcap_path, "10.0.0.1");
    assert_model_demo_ran_cleanly(&result);
    assert!(
        result.action_lines.iter().all(|l| !l.action.contains("Drop")),
        "benign flow must not be dropped: {:?}",
        result.action_lines
    );
}

// ===========================================================================
// Exit status: a censor run that fails must exit nonzero so harnesses notice.
// ===========================================================================
#[test]
fn test_pcap_missing_file_exits_nonzero() {
    let tmp = TempDir::new().unwrap();
    let missing = tmp.path().join("does_not_exist.pcap");
    let result = run_pcap_with_config(&demo_config("null"), &missing, "10.0.0.1");
    assert_ne!(result.exit_code, 0,
               "pcap mode on a nonexistent file must fail\nstdout: {}\nstderr: {}",
               result.stdout, result.stderr);
}

// ==========================================================================
// Allowlists accept a packet if either endpoint is listed
// ==========================================================================

#[test]
fn test_config_tcp_port_allowlist_matches_either_endpoint() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");

    let client = [10, 0, 0, 1];
    let server = [93, 184, 216, 34];

    PcapBuilder::new()
        // frame 0: ephemeral client port -> 443 (allowlisted) -> passes
        .add_frame(&tcp_frame(client, server, 50000, 443, TCP_SYN, 100, 0, &[]))
        // frame 1: reply 443 -> ephemeral port -> passes
        .add_frame(&tcp_frame(server, client, 443, 50000, TCP_SYN | TCP_ACK, 200, 101, &[]))
        // frame 2: ephemeral client port -> 80 (not allowlisted) -> dropped
        .add_frame(&tcp_frame(client, server, 50001, 80, TCP_SYN, 300, 0, &[]))
        .write_to(&pcap_path);

    let config_str = r#"
[execution]
mode = "Python"

[tcp]
ip_port_allowlist = { list = [] }

[tcp.port_allowlist]
list = [443]
action = "Drop"
"#;
    let config_path = write_temp_config(&tmp, config_str);
    let result = run_pcap_with_config(&config_path, &pcap_path, "10.0.0.1");

    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    assert_eq!(
        result.action_lines.len(),
        1,
        "only the port-80 SYN should be dropped, got: {:?}\nstdout: {}",
        result.action_lines,
        result.stdout
    );
    assert_eq!(result.action_lines[0].packet_index, frame_idx(2));
    assert!(result.action_lines[0].action.contains("Drop"));
}

// ==========================================================================
// IP-layer rules apply regardless of the transport protocol
// ==========================================================================

const V6_CLIENT: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
const V6_SERVER: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
/// IPv6 next-header values
const HOP_BY_HOP: u8 = 0;
const ICMPV6: u8 = 58;
const TCP: u8 = 6;

/// An 8-byte hop-by-hop options header (PadN) followed by `inner`.
fn hop_by_hop(next: u8, inner: &[u8]) -> Vec<u8> {
    let mut v = vec![next, 0, 1, 4, 0, 0, 0, 0];
    v.extend_from_slice(inner);
    v
}

/// Indices of frames that produced an action containing `needle`.
fn frames_with(result: &common::runner::RunResult, needle: &str) -> Vec<usize> {
    result
        .action_lines
        .iter()
        .filter(|l| l.action.contains(needle))
        .map(|l| l.packet_index)
        .collect()
}

#[test]
fn test_ip_blocklist_applies_to_non_tcp_udp() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");

    let client = [10, 0, 0, 1];
    let blocked = [8, 8, 8, 8];
    let allowed = [1, 1, 1, 1];

    PcapBuilder::new()
        // frame 0: ICMP echo to blocked IP
        .add_frame(&ipv4_raw_frame(client, blocked, 1, &icmp_echo(8)))
        // frame 1: GRE to blocked IP
        .add_frame(&ipv4_raw_frame(client, blocked, 47, &[0; 8]))
        // frame 2: truncated TCP header to blocked IP
        .add_frame(&ipv4_raw_frame(client, blocked, 6, &[0; 4]))
        // frame 3: ICMPv6 behind a hop-by-hop header from a blocked IPv6 address
        .add_frame(&ipv6_raw_frame(V6_CLIENT, V6_SERVER, HOP_BY_HOP, &hop_by_hop(ICMPV6, &icmp_echo(128))))
        // frame 4: ICMP echo to an allowed IP -> passes
        .add_frame(&ipv4_raw_frame(client, allowed, 1, &icmp_echo(8)))
        .write_to(&pcap_path);

    let config_str = r#"
[execution]
mode = "Python"

[ip.blocklist]
list = ["8.8.8.8", "2001:db8::2"]
action = "Drop"
"#;
    let config_path = write_temp_config(&tmp, config_str);
    let result = run_pcap_with_config(&config_path, &pcap_path, "10.0.0.1");

    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    assert_eq!(
        frames_with(&result, "Drop"),
        vec![frame_idx(0), frame_idx(1), frame_idx(2), frame_idx(3)],
        "{:?}\nstdout: {}",
        result.action_lines,
        result.stdout
    );
    assert_eq!(result.action_lines.len(), 4, "{:?}", result.action_lines);
}

#[test]
fn test_icmp_action_covers_icmpv4_and_icmpv6() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");

    let client = [10, 0, 0, 1];
    let server = [8, 8, 8, 8];

    PcapBuilder::new()
        // frame 0: ICMPv4 echo
        .add_frame(&ipv4_raw_frame(client, server, 1, &icmp_echo(8)))
        // frame 1: ICMPv6 echo
        .add_frame(&ipv6_raw_frame(V6_CLIENT, V6_SERVER, ICMPV6, &icmp_echo(128)))
        // frame 2: ICMPv6 behind a hop-by-hop header (e.g. MLD)
        .add_frame(&ipv6_raw_frame(V6_CLIENT, V6_SERVER, HOP_BY_HOP, &hop_by_hop(ICMPV6, &icmp_echo(128))))
        // frame 3: truncated ICMPv4 header: still ICMP
        .add_frame(&ipv4_raw_frame(client, server, 1, &[8, 0]))
        // frame 4: GRE is not ICMP -> ip.unknown (default: continue)
        .add_frame(&ipv4_raw_frame(client, server, 47, &[0; 8]))
        .write_to(&pcap_path);

    let config_str = r#"
[execution]
mode = "Python"

[icmp]
action = "Drop"
"#;
    let config_path = write_temp_config(&tmp, config_str);
    let result = run_pcap_with_config(&config_path, &pcap_path, "10.0.0.1");

    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    assert_eq!(
        frames_with(&result, "Drop"),
        vec![frame_idx(0), frame_idx(1), frame_idx(2), frame_idx(3)],
        "{:?}\nstdout: {}",
        result.action_lines,
        result.stdout
    );
    assert_eq!(result.action_lines.len(), 4, "{:?}", result.action_lines);
}

#[test]
fn test_ip_unknown_applies_to_unknown_protocols_only() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");

    let client = [10, 0, 0, 1];
    let server = [8, 8, 8, 8];

    PcapBuilder::new()
        // frame 0: GRE -> unknown
        .add_frame(&ipv4_raw_frame(client, server, 47, &[0; 8]))
        // frame 1: ICMP -> icmp.action (default: continue)
        .add_frame(&ipv4_raw_frame(client, server, 1, &icmp_echo(8)))
        // frame 2: TCP behind a hop-by-hop header is TCP, not unknown
        .add_frame(&ipv6_raw_frame(V6_CLIENT, V6_SERVER, HOP_BY_HOP,
                                   &hop_by_hop(TCP, &raw_tcp_header(50000, 80, TCP_SYN, 1, 0))))
        // frame 3: GRE over IPv6 behind a hop-by-hop header -> unknown
        .add_frame(&ipv6_raw_frame(V6_CLIENT, V6_SERVER, HOP_BY_HOP, &hop_by_hop(47, &[0; 8])))
        .write_to(&pcap_path);

    let config_str = r#"
[execution]
mode = "Python"

[ip]
unknown = "Drop"
"#;
    let config_path = write_temp_config(&tmp, config_str);
    let result = run_pcap_with_config(&config_path, &pcap_path, "10.0.0.1");

    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    assert_eq!(
        frames_with(&result, "Drop"),
        vec![frame_idx(0), frame_idx(3)],
        "{:?}\nstdout: {}",
        result.action_lines,
        result.stdout
    );
    assert_eq!(result.action_lines.len(), 2, "{:?}", result.action_lines);
}

#[test]
fn test_tcp_port_blocklist_sees_through_ipv6_extension_headers() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");

    PcapBuilder::new()
        // frame 0: TCP SYN to port 443 behind a hop-by-hop header -> dropped
        .add_frame(&ipv6_raw_frame(V6_CLIENT, V6_SERVER, HOP_BY_HOP,
                                   &hop_by_hop(TCP, &raw_tcp_header(50000, 443, TCP_SYN, 1, 0))))
        // frame 1: TCP SYN to port 80 behind a hop-by-hop header -> passes
        .add_frame(&ipv6_raw_frame(V6_CLIENT, V6_SERVER, HOP_BY_HOP,
                                   &hop_by_hop(TCP, &raw_tcp_header(50001, 80, TCP_SYN, 1, 0))))
        .write_to(&pcap_path);

    let config_str = r#"
[execution]
mode = "Python"

[tcp]
ip_port_allowlist = { list = [] }

[tcp.port_blocklist]
list = [443]
action = "Drop"
"#;
    let config_path = write_temp_config(&tmp, config_str);
    let result = run_pcap_with_config(&config_path, &pcap_path, "2001:db8::1");

    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    assert_eq!(
        frames_with(&result, "Drop"),
        vec![frame_idx(0)],
        "{:?}\nstdout: {}",
        result.action_lines,
        result.stdout
    );
    assert_eq!(result.action_lines.len(), 1, "{:?}", result.action_lines);
}

// ==========================================================================
// List-derived Resets must target the triggering connection
// ==========================================================================

#[test]
fn test_tcp_port_blocklist_reset_is_populated() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");

    let client = [10, 0, 0, 1];
    let server = [93, 184, 216, 34];

    PcapBuilder::new()
        // frame 0: data segment to port 443 -> Reset for this connection
        .add_frame(&tcp_frame(client, server, 50000, 443, TCP_PSH_ACK, 1000, 2000, b"hello"))
        .write_to(&pcap_path);

    let config_str = r#"
[execution]
mode = "Python"

[tcp]
ip_port_allowlist = { list = [] }

[tcp.port_blocklist]
list = [443]
action = "Reset"
"#;
    let config_path = write_temp_config(&tmp, config_str);
    let result = run_pcap_with_config(&config_path, &pcap_path, "10.0.0.1");

    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    assert_eq!(result.action_lines.len(), 1, "{:?}", result.action_lines);
    let action = &result.action_lines[0].action;
    for needle in [
        "Reset",
        "src: 10.0.0.1",
        "dst: 93.184.216.34",
        "src_port: 50000",
        "dst_port: 443",
        "seq: SeqNumber(1000)",
        "ack: SeqNumber(2000)",
        "is_ack: true",
    ] {
        assert!(action.contains(needle), "expected {needle:?} in {action}");
    }
}

#[test]
fn test_ip_blocklist_reset_resets_tcp_and_drops_other_traffic() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");

    let client = [10, 0, 0, 1];
    let blocked = [8, 8, 8, 8];

    PcapBuilder::new()
        // frame 0: TCP to a blocked IP -> populated Reset
        .add_frame(&tcp_frame(client, blocked, 50000, 80, TCP_PSH_ACK, 1000, 2000, b"hi"))
        // frame 1: ICMP to a blocked IP -> no connection to reset, so Drop
        .add_frame(&ipv4_raw_frame(client, blocked, 1, &icmp_echo(8)))
        // frame 2: UDP to a blocked IP -> Drop
        .add_frame(&udp_frame(client, blocked, 50001, 53, &[0; 4]))
        // frame 3: truncated TCP header to a blocked IP -> Drop
        .add_frame(&ipv4_raw_frame(client, blocked, 6, &[0; 4]))
        // frame 4: TCP over IPv6 behind a hop-by-hop header -> populated Reset
        .add_frame(&ipv6_raw_frame(V6_CLIENT, V6_SERVER, HOP_BY_HOP,
                                   &hop_by_hop(TCP, &raw_tcp_header(50002, 443, TCP_SYN, 7, 0))))
        .write_to(&pcap_path);

    let config_str = r#"
[execution]
mode = "Python"

[ip.blocklist]
list = ["8.8.8.8", "2001:db8::2"]
action = "Reset"
"#;
    let config_path = write_temp_config(&tmp, config_str);
    let result = run_pcap_with_config(&config_path, &pcap_path, "10.0.0.1");

    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    assert_eq!(result.action_lines.len(), 5, "{:?}", result.action_lines);
    let reset = &result.action_lines[0].action;
    for needle in ["Reset", "src_port: 50000", "dst_port: 80", "seq: SeqNumber(1000)"] {
        assert!(reset.contains(needle), "expected {needle:?} in {reset}");
    }
    let reset_v6 = &result.action_lines[4].action;
    for needle in ["Reset", "src_port: 50002", "dst_port: 443", "seq: SeqNumber(7)"] {
        assert!(reset_v6.contains(needle), "expected {needle:?} in {reset_v6}");
    }
    assert_eq!(
        frames_with(&result, "Drop"),
        vec![frame_idx(1), frame_idx(2), frame_idx(3)],
        "{:?}",
        result.action_lines
    );
}

// ==========================================================================
// TLS ClientHello TCP reassembly
// ==========================================================================

/// Frames for one TLS connection whose ClientHello for `sni` is split into
/// two TCP segments at byte `cut` (frames 0-2 handshake, 3-4 hello halves).
fn split_hello_flow_at(sni: &str, cut: usize) -> Vec<Vec<u8>> {
    let client = [10, 0, 0, 1];
    let server = [93, 184, 216, 34];
    let hello = tls_client_hello_record(sni);
    vec![
        tcp_frame(client, server, 50000, 443, TCP_SYN, 100, 0, &[]),
        tcp_frame(server, client, 443, 50000, TCP_SYN | TCP_ACK, 200, 101, &[]),
        tcp_frame(client, server, 50000, 443, TCP_ACK, 101, 201, &[]),
        tcp_frame(client, server, 50000, 443, TCP_ACK, 101, 201, &hello[..cut]),
        tcp_frame(client, server, 50000, 443, TCP_PSH_ACK, 101 + cut as u32, 201, &hello[cut..]),
    ]
}

fn write_frames(path: &std::path::Path, frames: &[Vec<u8>]) {
    let mut builder = PcapBuilder::new();
    for frame in frames {
        builder = builder.add_frame(frame);
    }
    builder.write_to(path);
}

fn frames_with_action(result: &common::runner::RunResult, action: &str) -> Vec<usize> {
    result
        .action_lines
        .iter()
        .filter(|l| l.action.contains(action))
        .map(|l| l.packet_index)
        .collect()
}

fn dropped_frames(result: &common::runner::RunResult) -> Vec<usize> {
    frames_with_action(result, "Drop")
}

fn reset_frames(result: &common::runner::RunResult) -> Vec<usize> {
    frames_with_action(result, "Reset")
}

/// Offset just inside "example" in a ClientHello for example.com, so that
/// neither half of a split contains the full name.
fn cut_inside_sni(hello: &[u8]) -> usize {
    hello.windows(7).position(|w| w == b"example").unwrap() + 4
}

#[test]
fn test_https_blocking_tls_split_hello() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");
    let cut = cut_inside_sni(&tls_client_hello_record("example.com"));
    write_frames(&pcap_path, &split_hello_flow_at("example.com", cut));

    let result = run_pcap_with_config(&demo_config("https_blocking_tls"), &pcap_path, "10.0.0.1");
    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    assert_eq!(
        reset_frames(&result),
        vec![frame_idx(4)],
        "split hello must be blocked on the completing segment: {:?}\n{}",
        result.action_lines,
        result.stdout
    );
}

#[test]
fn test_python_tls_hello_state_ambiguous() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");
    let client = [10, 0, 0, 1];
    let server = [93, 184, 216, 34];
    let hello = tls_client_hello_record("example.com");
    let mut forged = hello.clone();
    let pos = forged.windows(7).position(|w| w == b"example").unwrap();
    forged[pos..pos + 7].copy_from_slice(b"allowed");
    write_frames(
        &pcap_path,
        &[
            tcp_frame(client, server, 50000, 443, TCP_SYN, 100, 0, &[]),
            // Tail first, then two different copies of the SNI region.
            tcp_frame(client, server, 50000, 443, TCP_ACK, 101 + pos as u32 + 7, 201, &hello[pos + 7..]),
            tcp_frame(client, server, 50000, 443, TCP_ACK, 101 + pos as u32, 201, &forged[pos..pos + 7]),
            tcp_frame(client, server, 50000, 443, TCP_ACK, 101, 201, &hello[..pos + 7]),
        ],
    );
    let script = r#"
def process(packet):
    if packet.tls_hello_state == "ambiguous":
        return "drop"
    if packet.tls_client_hello is not None:
        return "reset"
"#;
    let config_path = write_temp_config(
        &tmp,
        "[execution]\nmode = \"Python\"\nscript = \"censor.py\"\n",
    );
    write_temp_script(&tmp, "censor.py", script);
    let result = run_pcap_with_config(&config_path, &pcap_path, "10.0.0.1");
    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    assert_eq!(
        dropped_frames(&result),
        vec![frame_idx(3)],
        "conflicting overlap must be reported as ambiguous: {:?}\n{}",
        result.action_lines,
        result.stdout
    );
}

#[test]
fn test_python_tls_client_hello_attributes() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");
    write_frames(&pcap_path, &split_hello_flow_at("split.example", 30));
    // Drop only if every reported attribute matches expectations.
    let script = r#"
def process(packet):
    h = packet.tls_client_hello
    if h is None:
        if packet.payload_len > 0 and packet.tls_hello_state != "pending":
            return "reset"
        return None
    if (h.sni == b"split.example" and h.sni_list == [b"split.example"]
            and not h.sni_invalid_utf8 and h.tcp_segments == 2
            and h.record_count == 1 and h.reassembled
            and packet.tls_hello_state == "complete"
            and packet.tls_hello_error is None):
        return "drop"
    return "reset"
"#;
    let config_path = write_temp_config(
        &tmp,
        "[execution]\nmode = \"Python\"\nscript = \"censor.py\"\n",
    );
    write_temp_script(&tmp, "censor.py", script);
    let result = run_pcap_with_config(&config_path, &pcap_path, "10.0.0.1");
    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    assert_eq!(
        dropped_frames(&result),
        vec![frame_idx(4)],
        "{:?}\n{}",
        result.action_lines,
        result.stdout
    );
    assert!(
        !result.action_lines.iter().any(|l| l.action.contains("Reset")),
        "{:?}",
        result.action_lines
    );
}

#[test]
fn test_censorlang_regex_sni_split_hello() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");
    let cut = cut_inside_sni(&tls_client_hello_record("example.com"));
    write_frames(&pcap_path, &split_hello_flow_at("example.com", cut));
    let cl_script = "regex \"^example\\.com$\"\n\
                     REGEX_SNI 0 -> reg:b.0\n\
                     if reg:b.0 == True: RETURN terminate\n";
    let config_path = write_temp_config(
        &tmp,
        "[execution]\nmode = \"CensorLang\"\nscript = \"censor.cl\"\n",
    );
    write_temp_script(&tmp, "censor.cl", cl_script);
    let result = run_pcap_with_config(&config_path, &pcap_path, "10.0.0.1");
    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    assert_eq!(
        dropped_frames(&result),
        vec![frame_idx(4)],
        "{:?}\n{}",
        result.action_lines,
        result.stdout
    );
}

#[test]
fn test_censorlang_tls_hello_fields() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");
    write_frames(&pcap_path, &split_hello_flow_at("split.example", 30));
    let cl_script = "if field:tls.hello.complete == False: RETURN allow\n\
                     if field:tls.hello.state != 2: RETURN allow\n\
                     if field:tls.hello.tcp_segments != 2: RETURN allow\n\
                     if field:tls.hello.record_count != 1: RETURN allow\n\
                     if field:tls.hello.sni_count != 1: RETURN allow\n\
                     if field:tls.hello.sni_invalid_utf8 == True: RETURN allow\n\
                     if field:tls.hello.duplicate_extensions == True: RETURN allow\n\
                     if field:tls.hello.malformed_extensions != 0: RETURN allow\n\
                     RETURN terminate\n";
    let config_path = write_temp_config(
        &tmp,
        "[execution]\nmode = \"CensorLang\"\nscript = \"censor.cl\"\n",
    );
    write_temp_script(&tmp, "censor.cl", cl_script);
    let result = run_pcap_with_config(&config_path, &pcap_path, "10.0.0.1");
    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    assert_eq!(
        dropped_frames(&result),
        vec![frame_idx(4)],
        "{:?}\n{}",
        result.action_lines,
        result.stdout
    );
}

// ==========================================================================
// TSPU-style fragment normalization ([ip.fragments] mode = "Buffer")
// ==========================================================================

/// A UDP datagram to port 9999 split into two fragments, the second with its own TTL
fn two_fragments(ident: u16, second_ttl: u8) -> [Vec<u8>; 2] {
    let client = [10, 0, 0, 1];
    let server = [93, 184, 216, 34];
    let mut first = vec![0xc3, 0x50, 0x27, 0x0f, 0x00, 0x18, 0x00, 0x00];
    first.extend_from_slice(&[0xaa; 8]);
    [
        ipv4_fragment_frame(client, server, ident, 0, true, 64, &first),
        ipv4_fragment_frame(client, server, ident, 16, false, second_ttl, &[0xbb; 8]),
    ]
}

const FRAGMENT_BUFFER_CONFIG: &str = r#"
[execution]
mode = "Python"

[ip.fragments]
mode = "Buffer"
"#;

#[test]
fn test_fragments_forwarded_untouched_by_default() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");
    let [a, b] = two_fragments(1, 3);
    PcapBuilder::new()
        .add_frame_at(0, &a)
        .add_frame_at(0, &b)
        .add_frame_at(0, &a)
        .write_to(&pcap_path);
    let config_path = write_temp_config(&tmp, "[execution]\nmode = \"Python\"\n");
    let result = run_pcap_with_config(&config_path, &pcap_path, "10.0.0.1");
    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    assert!(result.action_lines.is_empty(), "{:?}", result.action_lines);
}

#[test]
fn test_fragment_buffering_rewrites_ttl_to_the_first_fragments() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");
    let [a, b] = two_fragments(1, 3);
    let [c, d] = two_fragments(2, 64);
    PcapBuilder::new()
        .add_frame_at(0, &a)
        .add_frame_at(0, &b)
        // Same TTL on both fragments: forwarded unchanged, nothing reported
        .add_frame_at(1, &c)
        .add_frame_at(1, &d)
        .write_to(&pcap_path);
    let config_path = write_temp_config(&tmp, FRAGMENT_BUFFER_CONFIG);
    let result = run_pcap_with_config(&config_path, &pcap_path, "10.0.0.1");
    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    assert_eq!(result.action_lines.len(), 1, "{:?}\n{}", result.action_lines, result.stdout);
    assert_eq!(result.action_lines[0].packet_index, frame_idx(1));
    assert_eq!(result.action_lines[0].action, "Ok(Rewrite(Rewrite { ttl: Some(64) }))");
}

#[test]
fn test_fragment_buffering_drops_duplicates_and_timeouts() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");
    let [a, b] = two_fragments(1, 64);
    let [c, _] = two_fragments(2, 64);
    let [e, _] = two_fragments(3, 64);
    PcapBuilder::new()
        // A duplicated first fragment: no fragment of the packet is forwarded
        .add_frame_at(0, &a)
        .add_frame_at(0, &a)
        .add_frame_at(0, &b)
        // A packet whose last fragment never arrives is dropped after 5 seconds
        .add_frame_at(1, &c)
        .add_frame_at(6, &tcp_frame([10, 0, 0, 1], [93, 184, 216, 34], 50000, 80, TCP_SYN, 1, 0, &[]))
        // ... and so is one still incomplete when the capture ends
        .add_frame_at(7, &e)
        .write_to(&pcap_path);
    let config_path = write_temp_config(&tmp, FRAGMENT_BUFFER_CONFIG);
    let result = run_pcap_with_config(&config_path, &pcap_path, "10.0.0.1");
    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    let mut dropped: Vec<usize> = result
        .action_lines
        .iter()
        .map(|line| {
            assert_eq!(line.action, "Ok(Drop)", "{:?}", result.action_lines);
            line.packet_index
        })
        .collect();
    dropped.sort_unstable();
    assert_eq!(dropped, [0, 1, 2, 3, 5].map(frame_idx), "{}", result.stdout);
}

#[test]
fn test_fragment_config_rejects_unknown_keys_and_zero_limits() {
    for body in ["mode = \"Buffer\"\nmax_fragment = 3", "max_fragments = 0", "timeout = 0", "mode = \"Reassemble\""] {
        let tmp = TempDir::new().unwrap();
        let pcap_path = tmp.path().join("test.pcap");
        PcapBuilder::new().write_to(&pcap_path);
        let config = format!("[execution]\nmode = \"Python\"\n\n[ip.fragments]\n{body}\n");
        let config_path = write_temp_config(&tmp, &config);
        let result = run_pcap_with_config(&config_path, &pcap_path, "10.0.0.1");
        assert_ne!(result.exit_code, 0, "accepted: {body}");
    }
}

/// Strip ANSI escape sequences (the log formatter colours its output)
fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            // CSI: ESC [ params final-byte
            for c in chars.by_ref() {
                if c.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Every log event emitted while a packet is processed past the IP layer
/// (by the engine or by a script) carries the packet's `ip{...}` span, and
/// events outside it do not.
#[test]
fn test_log_events_carry_packet_span() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");
    let client = [10, 0, 0, 1];
    let server = [93, 184, 216, 34];
    // A frame whose IPv4 header is cut short: rejected before the IP layer
    let mut bad_ipv4 = tcp_frame(client, server, 50000, 80, TCP_SYN, 100, 0, &[]);
    bad_ipv4.truncate(14 + 10);
    PcapBuilder::new()
        .add_frame(&tcp_frame(client, server, 50000, 80, TCP_SYN, 100, 0, &[]))
        // TCP header truncated: the engine warns from inside the IP layer
        .add_frame(&ipv4_raw_frame(server, client, 6, &[0; 4]))
        .add_frame(&bad_ipv4)
        .write_to(&pcap_path);
    let script = "from rust import log_warn\n\
                  def process(packet):\n    log_warn('script says hi')\n";
    let config_path = write_temp_config(
        &tmp,
        "[execution]\nmode = \"Python\"\nscript = \"censor.py\"\n",
    );
    write_temp_script(&tmp, "censor.py", script);
    let result = run_pcap_with_config(&config_path, &pcap_path, "10.0.0.1");
    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    let stdout = strip_ansi(&result.stdout);
    let log_lines: Vec<&str> = stdout
        .lines()
        .filter(|line| line.contains(" WARN "))
        // Drop the timestamp
        .map(|line| line.split_once(' ').map_or(line, |(_, rest)| rest).trim_start())
        .collect();
    assert_eq!(
        log_lines,
        vec![
            "WARN ip{direction=client->wan src=10.0.0.1 dst=93.184.216.34}: \
             censorlab::program::packet::rust_packet: script says hi",
            "WARN ip{direction=wan->client src=93.184.216.34 dst=10.0.0.1}: \
             censorlab::censor: Error parsing TCP header, allowing through: Error parsing packet as Tcp: wire::Error",
            "WARN censorlab::censor: Error parsing IPv4 header, allowing through: Error",
        ],
        "{stdout}"
    );
}

/// stdout lines that are decisions (`N: action`) or log events (`LEVEL ...`),
/// in output order, without timestamps
fn decision_and_log_lines(stdout: &str) -> Vec<String> {
    strip_ansi(stdout)
        .lines()
        .filter_map(|line| {
            if line.split_once(": ").is_some_and(|(n, _)| n.parse::<usize>().is_ok()) {
                Some(line.to_owned())
            } else if line.contains(" WARN ") {
                Some(line.split_once(' ').map_or(line, |(_, rest)| rest).trim_start().to_owned())
            } else {
                None
            }
        })
        .collect()
}

/// Decision lines and log events reach stdout in the order they happen,
/// in CensorLang and in Python mode
#[test]
fn test_decisions_and_logs_keep_their_order() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");
    let client = [10, 0, 0, 1];
    let server = [93, 184, 216, 34];
    PcapBuilder::new()
        .add_frame(&tcp_frame(client, server, 50000, 81, TCP_SYN, 100, 0, &[]))
        // TCP header truncated: a warning, no decision
        .add_frame(&ipv4_raw_frame(server, client, 6, &[0; 4]))
        .add_frame(&tcp_frame(client, server, 50000, 81, TCP_PSH_ACK, 101, 1, b"x"))
        .add_frame(&ipv4_raw_frame(server, client, 6, &[0; 4]))
        .write_to(&pcap_path);
    let warning = "WARN ip{direction=wan->client src=93.184.216.34 dst=10.0.0.1}: \
                   censorlab::censor: Error parsing TCP header, allowing through: \
                   Error parsing packet as Tcp: wire::Error";

    // CensorLang: every TCP packet is dropped
    let config_path = write_temp_config(
        &tmp,
        "[execution]\nmode = \"CensorLang\"\nscript = \"censor.cl\"\n",
    );
    write_temp_script(&tmp, "censor.cl", "RETURN terminate\n");
    let result = run_pcap_with_config(&config_path, &pcap_path, "10.0.0.1");
    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    assert_eq!(
        decision_and_log_lines(&result.stdout),
        vec![
            "2: Ok(Drop)".to_owned(),
            warning.to_owned(),
            "4: Ok(Drop)".to_owned(),
            warning.to_owned(),
        ],
        "{}",
        result.stdout
    );

    // Python: the script logs, then its decision is printed
    let config_path = write_temp_config(
        &tmp,
        "[execution]\nmode = \"Python\"\nscript = \"censor.py\"\n",
    );
    write_temp_script(
        &tmp,
        "censor.py",
        "from rust import log_warn\n\
         def process(packet):\n    log_warn('seen')\n    return 'drop'\n",
    );
    let result = run_pcap_with_config(&config_path, &pcap_path, "10.0.0.1");
    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    let seen = |dir: &str, src: &str, dst: &str| {
        format!("WARN ip{{direction={dir} src={src} dst={dst}}}: censorlab::program::packet::rust_packet: seen")
    };
    assert_eq!(
        decision_and_log_lines(&result.stdout),
        vec![
            seen("client->wan", "10.0.0.1", "93.184.216.34"),
            "2: Ok(Drop)".to_owned(),
            warning.to_owned(),
            seen("client->wan", "10.0.0.1", "93.184.216.34"),
            "4: Ok(Drop)".to_owned(),
            warning.to_owned(),
        ],
        "{}",
        result.stdout
    );
}

// ==========================================================================
// packet.timestamp / field:timestamp follow capture time in PCAP mode
// ==========================================================================

/// Three UDP datagrams of one flow, captured at 100 s, 103 s and 110 s
fn timestamped_flow(pcap_path: &std::path::Path) {
    let client = [10, 0, 0, 1];
    let server = [93, 184, 216, 34];
    PcapBuilder::new()
        .add_frame_at(100, &udp_frame(client, server, 40000, 9999, b"a"))
        .add_frame_at(103, &udp_frame(client, server, 40000, 9999, b"b"))
        .add_frame_at(110, &udp_frame(client, server, 40000, 9999, b"c"))
        .write_to(pcap_path);
}

#[test]
fn test_python_packet_timestamp_is_capture_time() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");
    timestamped_flow(&pcap_path);
    // A fixed window: drop whatever arrives more than 5 s after the flow's first packet
    write_temp_script(
        &tmp,
        "censor.py",
        "first = None\n\
         def process(packet):\n\
         \x20   global first\n\
         \x20   if first is None:\n\
         \x20       first = packet.timestamp\n\
         \x20   if packet.timestamp - first > 5:\n\
         \x20       return \"drop\"\n",
    );
    let config_path = write_temp_config(&tmp, "[execution]\nmode = \"Python\"\nscript = \"censor.py\"\n");
    let result = run_pcap_with_config(&config_path, &pcap_path, "10.0.0.1");
    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    assert_eq!(result.action_lines.len(), 1, "{:?}\n{}", result.action_lines, result.stdout);
    assert_eq!(result.action_lines[0].packet_index, frame_idx(2));
    assert!(result.action_lines[0].action.contains("Drop"));
}

#[test]
fn test_censorlang_timestamp_field_is_capture_time() {
    let tmp = TempDir::new().unwrap();
    let pcap_path = tmp.path().join("test.pcap");
    timestamped_flow(&pcap_path);
    write_temp_script(&tmp, "censor.cl", "if field:timestamp > 105.0: RETURN terminate\n");
    let config_path = write_temp_config(&tmp, "[execution]\nmode = \"CensorLang\"\nscript = \"censor.cl\"\n");
    let result = run_pcap_with_config(&config_path, &pcap_path, "10.0.0.1");
    assert_eq!(result.exit_code, 0, "stderr: {}", result.stderr);
    assert_eq!(result.action_lines.len(), 1, "{:?}\n{}", result.action_lines, result.stdout);
    assert_eq!(result.action_lines[0].packet_index, frame_idx(2));
}
