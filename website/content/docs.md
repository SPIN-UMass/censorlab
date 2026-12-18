+++
title = "CensorLab Documentation"
template = "docs.html"
+++

# CensorLab Reference Documentation

This document covers general usage of CensorLab, the configuration file format, the Python censor language (PyCL) API, and the CensorLang DSL.

---

# General Usage

CensorLab is a censorship emulation testbed that intercepts network packets and processes them through configurable layers with optional Python scripts or ML models for custom censorship logic.

## Installation

### Docker (Recommended)

The fastest way to get started. No Rust toolchain or system dependencies required.

```bash
git clone https://github.com/SPIN-UMass/censorlab.git
cd censorlab
git submodule update --init

# Interactive shell
bash docker/censorlab.sh --shell

# Run directly (NFQ mode — intercepts traffic inside the container only)
bash docker/censorlab.sh -c demos/dns_blocking/censor.toml nfq

# Run directly (PCAP mode — no special permissions needed; mount the capture in)
DOCKER_ARGS="-v $PWD/traffic.pcap:/tmp/traffic.pcap:ro" \
  bash docker/censorlab.sh -c demos/dns_blocking/censor.toml pcap /tmp/traffic.pcap 192.168.1.100
```

The Docker wrapper auto-detects NFQ vs PCAP mode and grants the `NET_ADMIN`/`NET_RAW` capabilities NFQ needs. Both modes run in the container's own isolated network namespace (no host networking), so NFQ mode only intercepts traffic originating inside the container — use `--shell` and generate traffic from there. The image is automatically rebuilt when source files change.

The repository's `workspace/` directory is mounted at `/censorlab/workspace` (the container's working directory is `/censorlab`), so your own `censor.toml`/`censor.py` files go there and persist across runs. The image also includes `vim`, `nano`, `tmux`, `dig`, `tcpdump` and Shadowsocks (`sslocal`/`ssserver`). Each `--shell` is a separate container with its own network namespace, so run CensorLab and the traffic you want it to see in the same container: use `tmux` for several terminals, or `docker exec -it <container> bash` into the running one.

### Build from Source

You need a Rust toolchain. Nix users can run `nix develop` for a complete environment.

```bash
git clone https://github.com/SPIN-UMass/censorlab.git
cd censorlab
git submodule update --init

# Build (release mode recommended for performance)
cargo build --release

# Build with wire mode support
cargo build --release --features wire

# Set required network capabilities
sudo ./set_permissions.sh

# Run tests
cargo test --verbose
```

The `set_permissions.sh` script grants `CAP_NET_ADMIN` and `CAP_NET_RAW` capabilities to the binary, which are required for packet interception.

## Environment Setup

For accurate packet data, disable hardware offloading on the network interface CensorLab will use:

```bash
sudo ethtool -K eth0 tso off gro off gso off lro off
```

Replace `eth0` with your actual interface name.

## Running CensorLab

CensorLab has three execution modes: **NFQ** (netfilter queue), **PCAP** (offline analysis), and **Wire** (inline bridge). Each mode is selected as a subcommand.

### Quick Start

```bash
# Run with a Python script in NFQ mode
censorlab -p censor.py nfq

# Run with a full configuration file
censorlab -c censor.toml nfq

# Analyze a saved packet capture
censorlab -c censor.toml pcap capture.pcap 192.168.1.100
```

### Global Options

| Flag | Description |
|------|-------------|
| `-c, --config-path <PATH>` | Path to the TOML configuration file |
| `-p, --program <PATH>` | Path to a censor script (overrides the one in config) |
| `-v, --verbosity <LEVEL>` | Log verbosity: `trace`, `debug`, `info`, `warn`, `error` (default: `info`) |
| `--ipc-port <PORT>` | Port for IPC commands |

### NFQ Mode

The most common mode. CensorLab hooks into the Linux netfilter queue to intercept live traffic. It automatically creates iptables rules on startup and removes them on shutdown.

```bash
censorlab -c censor.toml nfq [OPTIONS] [INTERFACE]
```

| Flag | Default | Description |
|------|---------|-------------|
| `--client-ip <IP>[,<IP>...]` | *(all addresses of the interface)* | Address(es) considered the "client" for direction calculation; repeat or comma-separate to give both an IPv4 and an IPv6 address |
| `--no-dir-action <ACTION>` | `ignore` | Action for traffic without a determinable direction |
| `--iptables-table <TABLE>` | `raw` | iptables table to intercept at |
| `--iptables-chain-in <CHAIN>` | `PREROUTING` | iptables chain for inbound packets |
| `--iptables-chain-out <CHAIN>` | `OUTPUT` | iptables chain for outbound packets |
| `--queue-num-in <NUM>` | `0` | NFQUEUE number for inbound packets |
| `--queue-num-out <NUM>` | `1` | NFQUEUE number for outbound packets |
| `--force-iptables` | | Force rule insertion even if conflicting NFQUEUE rules exist |
| `[INTERFACE]` | *(interface of the default route)* | Interface whose addresses are the default client addresses. Injected RSTs/responses are sent via raw IP sockets and routed by the kernel |

CensorLab determines packet direction by comparing source/destination addresses against the client IP. Traffic from the client IP is considered client-to-WAN; traffic to it is WAN-to-client.

### PCAP Mode

Analyzes a saved packet capture file offline. CensorLab processes each packet through the censor pipeline and logs what actions it *would* have taken.

```bash
censorlab -c censor.toml pcap <PCAP_PATH> <CLIENT_IP>
```

| Argument | Description |
|----------|-------------|
| `<PCAP_PATH>` | Path to the `.pcap` file to analyze |
| `<CLIENT_IP>` | Client IP address(es) for direction calculation (comma-separated, e.g. `10.0.0.1,2001:db8::1`) |

### Wire Mode

In wire mode, CensorLab is a transparent bridge between two network interfaces (WAN and client), which it puts in promiscuous mode. It can drop, reset (RSTs out of both interfaces), inject forged UDP responses, or rewrite packets inline; delay is not supported. This mode requires the `wire` feature flag at build time.

```bash
cargo build --release --features wire
censorlab -c censor.toml wire <WAN_INTERFACE> <CLIENT_INTERFACE> [OPTIONS]
```

| Argument / Flag | Default | Description |
|-----------------|---------|-------------|
| `<WAN_INTERFACE>` | | WAN-side network interface |
| `<CLIENT_INTERFACE>` | | Client-side network interface |
| `--wan-packets <NUM>` | `1` | Max packets from WAN before polling client |
| `--client-packets <NUM>` | `1` | Max packets from client before polling WAN |

### Analyze (static analysis)

Statically analyzes a CensorLang program and reports its per-connection/per-host memory and worst-case per-packet operation counts. No traffic is processed and no config is needed.

```bash
censorlab analyze <PROGRAM.cl> [--json]
```

## Packet Processing Pipeline

Packets flow through a layered processing pipeline. Each layer can allow, drop, reset, or ignore packets before they reach the censor script:

```
Network Input (NFQ / Wire / PCAP)
  → Ethernet layer (MAC allowlist/blocklist)
    → ARP handling
      → IP layer (IP allowlist/blocklist)
        → ICMP handling
          → TCP/UDP layer (port allowlist/blocklist)
            → Censor script (Python or CensorLang)
              → Action (Allow / Drop / Reset / Ignore)
```

If a packet matches a blocklist at any layer, the configured action is taken immediately and the packet does not reach the censor script. Allowlists work inversely — only listed values pass through.

## Demos

The [demos directory](https://github.com/SPIN-UMass/censorlab/tree/main/demos) contains example scenarios, each with a `censor.toml` and associated scripts/models:

| Demo | Description |
|------|-------------|
| `dns_blocking/` | DNS poisoning — inject forged responses for blocked domains |
| `http_blocking/` | Block HTTP requests by keyword in the Host header |
| `https_blocking/` | Block HTTPS connections (simple) |
| `https_blocking_tls/` | Block HTTPS by TLS ClientHello SNI |
| `ip_blocking/` | Block traffic to/from specific IP addresses |
| `quic_blocking/` | Block QUIC connections by SNI |
| `shadowsocks_gfw/` | Detect Shadowsocks-like encrypted proxy traffic via entropy heuristics |
| `mega_gfw/` | Comprehensive GFW emulation combining 7 censorship techniques |
| `model/` | ML model-based traffic classification (ONNX) |
| `null/` | No-op passthrough (baseline) |
| `print/` | Debug logging of all packets |

```bash
# DNS blocking
censorlab -c demos/dns_blocking/censor.toml nfq

# HTTP blocking
censorlab -c demos/http_blocking/censor.toml nfq

# Comprehensive GFW emulation (DNS + HTTP + TLS + QUIC + IP + SSH + entropy)
censorlab -c demos/mega_gfw/censor.toml nfq
```

Paths in `censor.toml` are relative to the TOML file itself, including paths to censor scripts and ML models.

---

# Configuration Reference

CensorLab is configured via TOML files, passed with the `-c` flag. Paths to scripts and models within the config are resolved **relative to the config file location**.

**Configuration file vs. censor script:** The TOML configuration file (`censor.toml`) handles transport- and link-layer filtering — IP addresses, MAC addresses, ports, and IP:port pairs can be allowed or blocked without writing any code. The censor script (`censor.py` or `censor.cl`) handles application-layer logic — parsing DNS queries, inspecting TLS handshakes, running ML models, or implementing any custom packet analysis. The TOML file references the censor script via the `[execution]` section.

## `[execution]`

Controls which scripting engine to use and global execution parameters. The whole section is optional: a config containing only allow/blocklists is valid.

| Key             | Type     | Default    | Description |
|-----------------|----------|------------|-------------|
| `mode`          | string   | `"Python"` | Execution mode: `"Python"` or `"CensorLang"` |
| `script`        | string   | *(none)*   | Path to the censor script (relative to config file) |
| `hash_seed`     | integer  | `1337`     | Hash seed for Python VM reproducibility |
| `reset_repeat`  | integer  | `5`        | Number of times to repeat sending a TCP RST packet |
| `on_script_error` | string | `"Allow"` | Python mode: what to do with a packet when the script raises (`"Allow"` or `"Drop"`). Failures are always logged; a script whose module body raises or that lacks a callable `process` is rejected at startup |
| `python_module_cache` | bool | `true` | Python mode: run the script's module body once at startup and give each connection a copy of the resulting globals, instead of running the body for every connection (see below). `false` always runs the body per connection |

A script's module body (its top-level code) sets up each connection's globals. With `python_module_cache` (the default), CensorLab checks at startup whether the body is *pure*: it only imports CensorLab's modules, defines top-level functions (no decorators, literal defaults), assigns names, and runs `if`/`for` over expressions built from literals, the script's own names, side-effect-free builtins (`len`, `range`, `bytes`, `set`, `sorted`, ...), methods of builtin types (`lower`, `append`, `translate`, ...) and `rust.regex`/`subnet`/`ip_in`. It must not mention `packet`, `host`, `dst_host` or `model`, print, log, or call its own functions. If it is pure and the globals it leaves are plain data (numbers, strings, bytes, tuples, lists, dicts, sets, compiled regexes, its functions, imports), each new connection gets a copy: immutable values are shared, lists/dicts/sets are deep-copied, and the functions are re-created over the connection's own globals, so `global` statements keep working per connection. Otherwise the body runs for every connection as before. Which one a script got (and why not) is logged at startup.

## Layer Filtering

CensorLab processes packets through a layered pipeline. Each layer can have allowlists and blocklists that act before the script is invoked.

### `[ethernet]`

| Key           | Type       | Description |
|---------------|------------|-------------|
| `unknown`     | action     | Action for unknown Ethernet frame types |
| `allowlist`   | list block | MAC address allowlist |
| `blocklist`   | list block | MAC address blocklist |

### `[arp]`

| Key      | Type   | Description |
|----------|--------|-------------|
| `action` | action | Action for all ARP traffic (default: `"None"`) |

### `[ip]`

| Key           | Type       | Description |
|---------------|------------|-------------|
| `unknown`     | action     | Action for unknown IP next-header protocols |
| `allowlist`   | list block | IP address / subnet allowlist |
| `blocklist`   | list block | IP address / subnet blocklist |
| `fragments`   | table      | IPv4 fragment handling, see below |

Entries are single addresses like `"192.168.1.1"` or `"::1"`, or CIDR subnets like `"10.0.0.0/8"` or `"2001:db8::/32"`; the two may be mixed in one list. A bare address is equivalent to a `/32` (IPv4) or `/128` (IPv6). Lookups use a sorted range table, so large subnet lists stay cheap.

Subnets are parsed strictly and a bad entry makes the config fail to load:

- the prefix must be plain decimal with no sign or leading zeros, and at most 32 (IPv4) or 128 (IPv6);
- no bits may be set after the prefix — `"10.0.0.1/8"` is rejected (with a hint to write `"10.0.0.0/8"`) rather than silently widened to the whole `/8`.

### `[ip.fragments]`

| Key             | Type    | Description |
|-----------------|---------|-------------|
| `mode`          | string  | `"Forward"` (default): forward each fragment as it arrives. `"Buffer"`: TSPU-style normalization |
| `max_fragments` | integer | Most fragments accepted for one packet (default: 45) |
| `timeout`       | integer | Seconds an incomplete packet's fragments are held (default: 5) |
| `max_datagrams` | integer | Most packets buffered at once; the oldest is dropped beyond that (default: 4096) |

In `"Buffer"` mode, IPv4 fragments that the other rules let through are handled the way Xue et al. (IMC 2022) measured on Russia's TSPU. A packet's fragments are held until the last one arrives, then forwarded individually (not reassembled), all with the TTL of the first fragment. No fragment is forwarded of a packet that has a duplicated or overlapping fragment, has more than `max_fragments` fragments, or is still incomplete after `timeout` seconds. Packets are identified by source, destination and IP ID.

- PCAP mode reports a `Rewrite` for each fragment whose TTL would change and a `Drop` for each discarded fragment; timeouts follow capture timestamps.
- Wire mode holds and forwards the frames.
- NFQ mode holds the queued packets. It only sees fragments the kernel has not already reassembled: with connection tracking loaded, netfilter defragments before queueing.

Censor programs still do not see reassembled packets, and IPv6 fragments are always forwarded as they arrive. Zero and unknown keys are rejected.

### `[icmp]`

| Key      | Type   | Description |
|----------|--------|-------------|
| `action` | action | Action for all ICMP traffic (default: `"None"`) |

### `[tcp]` / `[udp]`

| Key                  | Type       | Description |
|----------------------|------------|-------------|
| `port_allowlist`     | list block | Port number allowlist |
| `port_blocklist`     | list block | Port number blocklist |
| `ip_port_allowlist`  | list block | IP:port pair allowlist |
| `ip_port_blocklist`  | list block | IP:port pair blocklist |

Port lists contain integers (e.g. `[80, 443]`). IP:port pairs are strings like `"10.0.0.1:80"` or `"[::1]:443"`, and the address part may be a CIDR subnet: `"10.0.0.0/8:80"`, `"[2001:db8::/32]:443"`. IPv6 addresses must be in brackets and IPv4 addresses must not be. Ports must be plain decimal (0–65535).

### List Block Format

Allowlist and blocklist sections share a common format:

```toml
[ip.blocklist]
list = ["192.168.1.1", "10.0.0.0/8", "2001:db8::/32"]
action = "Drop"
```

| Key      | Type          | Default  | Description |
|----------|---------------|----------|-------------|
| `list`   | array         | `[]`     | Values to match against |
| `action` | action string | `"None"` | Action to take on match |

## `[models.<name>]`

Defines ONNX models available to censor scripts.

| Key    | Type   | Description |
|--------|--------|-------------|
| `path` | string | Path to the `.onnx.ml` model file (relative to config file) |

## Actions

Actions control what happens to a packet at a given processing layer.

| Action     | Description |
|------------|-------------|
| `"None"`   | Continue processing through subsequent layers |
| `"Ignore"` | Forward the packet immediately, skip further processing |
| `"Drop"`   | Silently drop the packet |
| `"Reset"`  | Send TCP RST packets in both directions to tear down the matching connection (valid on `[tcp]` and `[ip]` lists) |

`"Reset"` is valid on `[tcp]` lists and on `[ip]` (`allowlist`, `blocklist`, `unknown`). On an `[ip]` rule, a matching TCP packet gets a RST for its connection, while any other traffic it matches (ICMP, UDP, other protocols, fragments, truncated TCP) is dropped. `ip.unknown` never matches TCP, so `"Reset"` there behaves as `"Drop"`. Using `"Reset"` on `[ethernet]`, `[arp]`, `[icmp]`, or any `[udp]` list produces a validation error at startup.

## Example Configuration

```toml
[execution]
mode = "Python"
script = "censor.py"
hash_seed = 1337
reset_repeat = 5

[ip.blocklist]
list = ["198.51.100.1", "203.0.113.0/24"]
action = "Drop"

[tcp.port_blocklist]
list = [80]
action = "Reset"

[tcp]
ip_port_allowlist = { list = ["10.0.0.1:443"] }

[tcp.ip_port_blocklist]
list = ["93.184.216.34:443"]
action = "Reset"

[udp.port_blocklist]
list = [53]
action = "Drop"

[udp]
ip_port_allowlist = { list = [] }

[models.classifier]
path = "models/classifier.onnx.ml"
```

**Note:** `"Reset"` is valid on `[tcp]` and `[ip]` lists; on `[ip]` it resets TCP connections and drops everything else. Using it on `[ethernet]`, `[arp]`, `[udp]`, or `[icmp]` sections will produce a validation error at startup. Use `"Drop"` for those layers.

---

# PyCL (Python Censor Language) Reference

PyCL is CensorLab's Python scripting API, powered by RustPython. Scripts run per-connection inside an embedded Python VM.

## Lifecycle

1. **Connection init**: On the first packet for a new connection, the entire script file is executed. Use this for initialization (global variables, imports, etc.).
2. **Per-packet processing**: For every packet (including the first), the `process(packet)` function is called.
3. **Return value**: The return value of `process()` determines the action for that packet.

## Imports

```python
from rust import Packet, Model, regex, subnet, ip_in
```

This brings all core types into scope. Protocol-specific modules are imported separately:

```python
from dns import parse as parse_dns
from tls import parse_client_hello, parse_client_hello_message
from quic import parse_initial, decrypt_initial
```

## Return Values

The `process()` function should return one of:

| Return value   | Effect |
|----------------|--------|
| `None`         | Allow the packet (continue processing) |
| `"allow"`      | Same as `None` |
| `"drop"`       | Drop the packet silently |
| `"reset"`      | Send TCP RST in both directions (falls back to `"drop"` for non-TCP) |
| `bytes`        | Inject a forged UDP response (e.g., DNS poisoning) while allowing the original packet through |
| `("delay", seconds)` | Hold the packet for `seconds` (non-negative number) before releasing it. NFQ mode only; PCAP mode reports the decision, wire mode forwards the packet unchanged |
| `("rewrite", {"ttl": n})` | Forward a copy of the packet with the IP TTL / hop limit set to `n` (0–255) |

Returning raw `bytes` triggers packet injection — CensorLab constructs a UDP response packet with the returned bytes as payload and sends it back to the client, while the original packet is forwarded normally. This is used for techniques like DNS poisoning where the censor races a forged response against the legitimate one. See `dns.craft_response()` below.

Any unrecognized string is treated as allow with a warning logged.

## `Packet`

The `packet` object is passed to `process()` and provides read-only access to packet metadata and payload.

### Top-level Attributes

| Attribute               | Type            | Description |
|-------------------------|-----------------|-------------|
| `packet.timestamp`      | `float` | Time of the packet in seconds: the capture timestamp in PCAP mode (the latest seen so far, so it never goes backwards; 0.0 if the capture has none), seconds since startup in NFQ and wire modes. Use differences, e.g. for fixed blocking windows |
| `packet.direction`      | `int`           | `1` = client-to-WAN, `0` = unknown, `-1` = WAN-to-client |
| `packet.payload`        | `bytes`         | Transport-layer payload bytes |
| `packet.payload_len`    | `int`           | Length of the payload in bytes |
| `packet.payload_entropy`| `float`         | Shannon entropy of the payload, scaled 0.0–1.0 |
| `packet.payload_avg_popcount` | `float`   | Average number of set bits per byte (0.0–8.0) |
| `packet.tls_client_hello` | `ClientHelloInfo` or `None` | The connection's TLS ClientHello, reassembled across TCP segments and TLS records. `None` until it has fully arrived (see [TLS Module](#tls-module)) |
| `packet.payload_printable_fraction` | `float` | Fraction of payload bytes that are printable ASCII (0x20–0x7e) |
| `packet.ip`             | `IpPacket`      | IP layer metadata |
| `packet.tcp`            | `TcpPacket` or `None` | TCP metadata (None if not TCP) |
| `packet.udp`            | `UdpPacket` or `None` | UDP metadata (None if not UDP) |
| `packet.tls_hello_state` | `str`          | `"idle"`, `"pending"`, `"complete"`, `"failed"` or `"ambiguous"` |
| `packet.tls_hello_error` | `str` or `None` | Why recognition failed, when the state is `"failed"` |

### `IpPacket`

Accessed via `packet.ip`.

| Attribute     | Type            | Description |
|---------------|-----------------|-------------|
| `.src`        | `str`           | Source IP address |
| `.dst`        | `str`           | Destination IP address |
| `.header_len` | `int`           | IP header length in bytes |
| `.total_len`  | `int`           | Total IP packet length |
| `.ttl`        | `int`           | Time-to-live / hop limit |
| `.next_header`| `int`           | IP protocol number (6=TCP, 17=UDP) |
| `.version`    | `int`           | IP version (4 or 6) |

**IPv4-only** (return `None` on IPv6):

| Attribute     | Type            | Description |
|---------------|-----------------|-------------|
| `.dscp`       | `int` or `None` | Differentiated Services Code Point |
| `.ecn`        | `int` or `None` | Explicit Congestion Notification |
| `.ident`      | `int` or `None` | Identification field |
| `.dont_frag`  | `bool` or `None`| Don't Fragment flag |
| `.more_frags` | `bool` or `None`| More Fragments flag |
| `.frag_offset`| `int` or `None` | Fragment offset |
| `.checksum`   | `int` or `None` | Header checksum |

**IPv6-only** (return `None` on IPv4):

| Attribute       | Type            | Description |
|-----------------|-----------------|-------------|
| `.traffic_class`| `int` or `None` | Traffic class |
| `.flow_label`   | `int` or `None` | Flow label |
| `.payload_len`  | `int` or `None` | Payload length |

### `TcpPacket`

Accessed via `packet.tcp`. Returns `None` if the packet is not TCP.

| Attribute     | Type       | Description |
|---------------|------------|-------------|
| `.src`        | `int`      | Source port |
| `.dst`        | `int`      | Destination port |
| `.seq`        | `int`      | Sequence number (unsigned, 0 to 2^32-1) |
| `.ack`        | `int`      | Acknowledgement number (unsigned, 0 to 2^32-1) |
| `.header_len` | `int`      | TCP header length in bytes |
| `.urgent_at`  | `int`      | Urgent pointer |
| `.window_len` | `int`      | Window size |
| `.flags`      | `TcpFlags` | TCP flags object |

**Method:**

| Method               | Returns | Description |
|----------------------|---------|-------------|
| `.uses_port(port)`   | `bool`  | True if either src or dst equals `port` |

### `TcpFlags`

Accessed via `packet.tcp.flags`. All attributes are `bool`.

| Attribute | Description |
|-----------|-------------|
| `.fin`    | FIN flag    |
| `.syn`    | SYN flag    |
| `.rst`    | RST flag    |
| `.psh`    | PSH flag    |
| `.ack`    | ACK flag    |
| `.urg`    | URG flag    |
| `.ece`    | ECE flag    |
| `.cwr`    | CWR flag    |
| `.ns`     | NS flag     |

### `UdpPacket`

Accessed via `packet.udp`. Returns `None` if the packet is not UDP.

| Attribute  | Type  | Description |
|------------|-------|-------------|
| `.src`     | `int` | Source port |
| `.dst`     | `int` | Destination port |
| `.length`  | `int` | Total UDP datagram length (header + payload) |
| `.checksum`| `int` | UDP checksum |

**Method:**

| Method               | Returns | Description |
|----------------------|---------|-------------|
| `.uses_port(port)`   | `bool`  | True if either src or dst equals `port` |

## DNS Module

Parse DNS packets from raw payload bytes, and optionally craft forged DNS responses for injection.

```python
from dns import parse as parse_dns, craft_response

def process(packet):
    udp = packet.udp
    if udp and udp.uses_port(53):
        dns = parse_dns(packet.payload)
        for question in dns.questions:
            # qtype may be anything, including "HTTPS" or "SVCB"
            if b"example.com" in question.qname.lower():
                # Inject a forged DNS response pointing to a decoy IP
                return craft_response(packet.payload, "10.10.10.10")
```

### Functions

| Function | Returns | Description |
|----------|---------|-------------|
| `parse(bytes)` | `DnsPacket` | Parse a DNS message from a UDP payload |
| `parse_tcp(bytes)` | `list[DnsPacket]` | Parse a DNS-over-TCP payload (one or more messages, each with a 2-byte length prefix); raises if a frame is incomplete |
| `craft_response(query_bytes, ip)` | `bytes` | Craft a forged DNS A-record response from a query, with default TTL of 300 |
| `craft_response(query_bytes, ip, ttl)` | `bytes` | Same as above, with a custom TTL value |

Returning the `bytes` from `craft_response()` causes CensorLab to inject the forged response while allowing the original query through — the same technique used by the GFW for DNS poisoning.

The parser recognizes the entire message before returning it and raises on anything malformed: truncated sections, labels over 63 octets, names over 255 octets, compression pointers that are not strictly backward (loops, forward pointers, pointer chains), misplaced or duplicate OPT records, or known record types whose RDATA does not match their format. Record types and classes it does not know (e.g. `HTTPS`, `SVCB`, or unassigned values) are never an error; they appear as `"TYPE<n>"` / `"CLASS<n>"` and opaque RDATA. Bytes after the last section are not interpreted; their count is in `.trailing_len`.

Names are rendered in DNS presentation format without the trailing dot: labels joined by `.`, with `.` and `\` inside a label escaped as `\.` and `\\`, and non-printable octets as `\DDD`. Use `.labels` for the raw label bytes.

### `DnsPacket`

Returned by `parse(bytes)`.

| Attribute       | Type                   | Description |
|-----------------|------------------------|-------------|
| `.id`           | `int`                  | Query ID |
| `.query`        | `bool`                 | True if this is a query (vs response) |
| `.opcode`       | `str`                  | Opcode (e.g. `"StandardQuery"`) |
| `.authoritative`| `bool`                 | Authoritative answer flag |
| `.truncated`    | `bool`                 | Truncation flag |
| `.recursion_desired`   | `bool`          | Recursion desired flag |
| `.recursion_available` | `bool`          | Recursion available flag |
| `.authenticated_data`  | `bool`          | Authenticated data flag |
| `.checking_disabled`   | `bool`          | Checking disabled flag |
| `.response_code`| `str`                 | Response code (e.g. `"NoError"`) |
| `.questions`    | `list[Question]`       | Question records |
| `.answers`      | `list[ResourceRecord]` | Answer records |
| `.nameservers`  | `list[ResourceRecord]` | Authority records |
| `.additional`   | `list[ResourceRecord]` | Additional records |
| `.opt`          | `Record` or `None`     | EDNS(0) OPT pseudo-record (not included in `.additional`) |
| `.trailing_len` | `int`                  | Number of uninterpreted bytes after the last section |

### `Question`

| Attribute        | Type   | Description |
|------------------|--------|-------------|
| `.qname`         | `bytes`| Queried domain name (presentation format) |
| `.labels`        | `list[bytes]` | Raw labels of the name |
| `.prefer_unicast`| `bool` | mDNS unicast-response bit |
| `.qtype`         | `str`  | Query type (e.g. `"A"`, `"AAAA"`, `"HTTPS"`, `"TYPE65280"`) |
| `.qtype_code`    | `int`  | Numeric query type |
| `.qclass`        | `str`  | Query class (e.g. `"IN"`, `"CLASS1234"`) |
| `.qclass_code`   | `int`  | Numeric query class (without the mDNS bit) |

### `ResourceRecord`

| Attribute          | Type   | Description |
|--------------------|--------|-------------|
| `.name`            | `str`  | Record name (presentation format) |
| `.labels`          | `list[bytes]` | Raw labels of the name |
| `.multicast_unique`| `bool` | mDNS cache-flush bit |
| `.rtype`           | `str`  | Record type (e.g. `"A"`, `"HTTPS"`, `"TYPE65280"`) |
| `.rtype_code`      | `int`  | Numeric record type |
| `.cls`             | `str`  | Record class (e.g. `"IN"`) |
| `.cls_code`        | `int`  | Numeric record class (without the mDNS bit) |
| `.ttl`             | `int`  | Time-to-live in seconds (values above 2^31-1 read as 0) |
| `.data`            | `tuple`| Record data as a tagged tuple (see below) |

### `Record` (OPT)

| Attribute   | Type  | Description |
|-------------|-------|-------------|
| `.udp`      | `int` | Requestor's UDP payload size |
| `.extrcode` | `int` | Upper 8 bits of the extended RCODE |
| `.version`  | `int` | EDNS version |
| `.flags`    | `int` | EDNS flags (DO bit is `0x8000`) |
| `.options`  | `list[tuple[int, bytes]]` | `(option_code, option_data)` pairs |

The `.data` attribute returns a tuple whose first element is the record type string:

| Type    | Format |
|---------|--------|
| A       | `("A", "1.2.3.4")` |
| AAAA    | `("AAAA", "::1")` |
| CNAME   | `("CNAME", "alias.example.com")` |
| MX      | `("MX", preference, "mail.example.com")` |
| NS      | `("NS", "ns1.example.com")` |
| PTR     | `("PTR", "host.example.com")` |
| SOA     | `("SOA", primary_ns, mailbox, serial, refresh, retry, expire, minimum_ttl)` |
| SRV     | `("SRV", priority, weight, port, "target.example.com")` |
| TXT     | `("TXT", [b"text data", ...])` |
| Other   | `("UNKNOWN", type_code, b"raw rdata")` |

## TLS Module

The simplest way to get a connection's ClientHello is `packet.tls_client_hello`. CensorLab reassembles the start of the client's TCP stream by sequence number, so this works even when the ClientHello is split across several TCP segments or TLS records. Modern clients split it by default: a post-quantum key share (X25519MLKEM768, default since OpenSSL 3.5) makes the ClientHello ~1.6 KB, and deliberate splitting is a known evasion. It is `None` until the whole ClientHello has arrived, then set on that packet and every later packet of the connection.

```python
def process(packet):
    if packet.tls_hello_state == "ambiguous":
        return "reset"          # conflicting overlapping segments
    hello = packet.tls_client_hello
    if hello is not None:
        for name in hello.sni_list:
            if name.endswith(b"blocked.com"):
                return "reset"
```

Reassembly details: reassembly covers only the client's first flight. The client is the sender of the SYN, and the stream starts after it. If no SYN was seen, the SYN-ACK's acknowledgement number or the first data segment starts it instead. Out-of-order segments are placed by sequence number, identical retransmissions are accepted, and handshake fragments are concatenated across TLS records. At most 16 KiB of stream is buffered per connection, and only until a ClientHello is found or recognition fails; a larger ClientHello fails with a buffer-limit error. If a segment overlaps already-received bytes with *different* data, `tls_hello_state` becomes `"ambiguous"` and no ClientHello is reported, because the server could keep either copy. Overlaps after the ClientHello is complete are not examined.

Recognition is exact: every TLS length field must match. Every record before the ClientHello must be a Handshake record of 1–2^14 bytes. Extra handshake bytes after the ClientHello in the same record are rejected. A malformed SNI/ALPN/supported_versions extension is listed in `malformed_extensions` and does not abort parsing of the others.

The functions below parse a single buffer, such as one packet's payload or a QUIC CRYPTO frame, and only see a ClientHello that fits entirely in it.

### Functions

| Function                         | Description |
|----------------------------------|-------------|
| `parse_client_hello(bytes)`      | Parse from a full TLS record (with record header) |
| `parse_client_hello_message(bytes)` | Parse from the handshake message only (no record header) |

Both return a `ClientHelloInfo`.

### `ClientHelloInfo`

| Attribute            | Type              | Description |
|----------------------|-------------------|-------------|
| `.sni`               | `bytes` or `None` | First SNI `host_name` entry (raw bytes) |
| `.sni_list`          | `list[bytes]`     | Every SNI `host_name` entry, in order (more than one is non-standard; check them all) |
| `.sni_invalid_utf8`  | `bool`            | Some SNI entry is not valid UTF-8 (parsing continues) |
| `.alpn`              | `list[str]`       | ALPN protocol names (e.g. `["h2", "http/1.1"]`) |
| `.duplicate_extensions` | `bool`         | An extension type occurs more than once |
| `.malformed_extensions` | `list[int]`    | Types of SNI/ALPN/supported_versions extensions that were malformed |
| `.record_count`      | `int`             | TLS records the ClientHello spanned (0 for a bare message) |
| `.tcp_segments`      | `int`             | TCP segments that contributed bytes (0 if not reassembled) |
| `.reassembled`       | `bool`            | Spanned more than one record or segment |
| `.client_version`    | `int`             | Legacy TLS version from ClientHello (e.g. `0x0303`) |
| `.supported_versions`| `list[int]`       | Supported TLS versions from extension |
| `.cipher_suites_count` | `int`           | Number of cipher suites offered |
| `.extensions_count`  | `int`             | Number of extensions present |

## QUIC Module

Parse QUIC Initial packets from UDP payload. This decrypts the Initial packet using the QUIC v1 key derivation and extracts the embedded TLS ClientHello.

```python
from quic import parse_initial

def process(packet):
    udp = packet.udp
    if udp and udp.uses_port(443) and packet.payload_len > 0:
        try:
            info = parse_initial(packet.payload)
            if info.sni and "blocked.com" in info.sni:
                return "drop"
        except:
            pass
```

### `QuicInitialInfo`

Returned by `parse_initial(bytes)`.

| Attribute  | Type            | Description |
|------------|-----------------|-------------|
| `.version` | `int`           | QUIC version number |
| `.dcid`    | `bytes`         | Destination Connection ID |
| `.scid`    | `bytes`         | Source Connection ID |
| `.sni`     | `str` or `None` | SNI from embedded TLS ClientHello |
| `.alpn`    | `list[str]`     | ALPN from embedded TLS ClientHello |

### Frame by frame

`parse_initial` reassembles every CRYPTO frame in the datagram before it looks for the ClientHello, so it finds the SNI however the client arranges the frames. Real censors don't always: the GFW does not reassemble a ClientHello split across CRYPTO frames (Zohaib et al., USENIX Security 2025), and CircumVolve (Zohaib et al., ACM CCS 2026) found that an ACK frame placed before the CRYPTO frame, or a decoy CRYPTO frame at a high offset before the real one, evaded the censors of China, Pakistan and Kazakhstan. To model such a censor, `decrypt_initial(bytes)` decrypts the datagram's first Initial packet and returns its frames in order, without reassembling or parsing them. Packets coalesced after the first are not decoded.

```python
from quic import decrypt_initial
from tls import parse_client_hello_message

def process(packet):
    udp = packet.udp
    if udp and udp.dst == 443:
        try:
            first = decrypt_initial(packet.payload).frames[0]
            # Read only a CRYPTO frame that comes first and starts the stream
            if first.frame_type == 0x06 and first.offset == 0:
                hello = parse_client_hello_message(first.data)
                if hello.sni == b"blocked.com":
                    return "drop"
        except:
            pass
```

It raises on anything that is not an authenticated client Initial of QUIC v1 or v2, or whose frames are malformed or not allowed in an Initial packet. CRYPTO frames that `parse_initial` rejects (overlapping with different data, beyond 16 KiB, or not a ClientHello) are returned as they are.

#### `InitialPacket`

| Attribute        | Type                 | Description |
|------------------|----------------------|-------------|
| `.version`       | `int`                | QUIC version number |
| `.dcid`          | `bytes`              | Destination Connection ID |
| `.scid`          | `bytes`              | Source Connection ID |
| `.packet_number` | `int`                | Packet number |
| `.frames`        | `list[InitialFrame]` | Every frame of the packet, in order |

#### `InitialFrame`

| Attribute     | Type              | Description |
|---------------|-------------------|-------------|
| `.frame_type` | `int`             | `0x00` PADDING, `0x01` PING, `0x02` ACK, `0x03` ACK with ECN counts, `0x06` CRYPTO, `0x1c` CONNECTION_CLOSE |
| `.offset`     | `int` or `None`   | CRYPTO stream offset; `None` for other frames |
| `.length`     | `int` or `None`   | CRYPTO data length, or the number of bytes in a run of PADDING (consecutive PADDING bytes are one entry); `None` for other frames |
| `.data`       | `bytes` or `None` | CRYPTO data; `None` for other frames |

## Regex

Byte-level regular expression matching using Rust's regex engine.

```python
from rust import regex

re = regex(r"Host:\s+example\.com")

def process(packet):
    if re.is_match(packet.payload):
        return "reset"
```

### `regex(pattern)` → `Regex`

| Method              | Returns | Description |
|---------------------|---------|-------------|
| `.is_match(bytes)`  | `bool`  | True if the pattern matches anywhere in the byte string |

## Subnets

CIDR subnet membership for address strings such as `packet.ip.src` / `packet.ip.dst`. Subnets use the same strict syntax as the configuration file (see `[ip]` above).

```python
from rust import subnet, ip_in

# Compile once at module level...
blocked = subnet("198.51.100.0/24")

def process(packet):
    if blocked.contains(packet.ip.dst):
        return "drop"
    # ...or test ad hoc (parses the subnet on every call)
    if ip_in(packet.ip.src, "2001:db8::/32"):
        return "drop"
```

### `subnet(cidr)` → `Subnet`

Raises `ValueError` if `cidr` is malformed, has a prefix longer than the address, or has host bits set. A bare address is a `/32` or `/128`.

| Method            | Returns | Description |
|-------------------|---------|-------------|
| `.contains(addr)` | `bool`  | True if the address string lies in the subnet. Addresses of the other IP family never match. Raises `ValueError` on a malformed address |
| `str(s)`          | `str`   | Canonical form, e.g. `"10.0.0.0/8"` |

### `ip_in(addr, cidr)` → `bool`

Same as `subnet(cidr).contains(addr)`.

## Model

Evaluate ONNX models defined in the configuration file.

```python
from rust import Model

def process(packet):
    features = [packet.payload_len, packet.payload_entropy]
    # Pad to expected input size
    features += [0.0] * (90 - len(features))
    result = model.evaluate("classifier", features)
    if result[0] > 0.5:
        return "drop"
```

The `model` variable is automatically available in the `process()` scope after initialization.

### `model.evaluate(name, data)` → `list[float]`

| Parameter | Type          | Description |
|-----------|---------------|-------------|
| `name`    | `str`         | Model name as defined in `[models.<name>]` |
| `data`    | `list[float]` | Input feature vector (must match model's expected input size) |

Returns a list of floats from the model's probability output.

## Complete PyCL Example

```python
from rust import Packet, Model, regex
from dns import parse as parse_dns

blocked_domains = ["example.com", "blocked.org"]
http_re = regex(rb"Host:\s+blocked\.org")

def process(packet):
    # Block DNS queries for blocked domains
    udp = packet.udp
    if udp and udp.uses_port(53):
        try:
            dns = parse_dns(packet.payload)
            for q in dns.questions:
                for domain in blocked_domains:
                    if domain in q.qname:
                        return "drop"
        except:
            pass
        return

    # Block TLS connections to blocked domains
    hello = packet.tls_client_hello
    if hello and hello.sni:
        for domain in blocked_domains:
            if domain.encode() in hello.sni:
                return "reset"

    # Block HTTP by Host header
    tcp = packet.tcp
    if tcp and tcp.uses_port(80):
        if http_re.is_match(packet.payload):
            return "reset"

    # Drop high-entropy traffic (possible encrypted tunnel)
    if packet.payload_entropy > 0.95 and packet.payload_len > 200:
        result = model.evaluate("classifier", [
            float(packet.payload_len),
            packet.payload_entropy,
            packet.payload_avg_popcount,
        ] + [0.0] * 87)
        if result[0] > 0.8:
            return "drop"
```

---

# CensorLang Reference

CensorLang is a linear, register-based DSL for writing censor programs. It is designed for machine-generated censorship strategies (e.g. via genetic programming) but can also be written by hand.

## Overview

- Programs execute **top-to-bottom**, one instruction per line
- The first `RETURN` instruction that executes determines the action for that packet
- If no `RETURN` executes, the packet is allowed
- Each connection gets its own set of registers, preserved across packets

## Configuration

Set `mode = "CensorLang"` in the `[execution]` section:

```toml
[execution]
mode = "CensorLang"
script = "censor.cl"
```

CensorLang settings and limits are set in an optional `[execution.censorlang]` table (unknown keys are rejected):

```toml
[execution.censorlang]
field_default_on_error = true      # default
relax_register_types = false       # default
num_registers = 16                 # default
num_lines = 256                    # default
# operators = ["<", "==", "&&"]    # default: all operators
# actions = ["allow", "terminate"] # default: all actions
```

| Setting                  | Default | Description |
|--------------------------|---------|-------------|
| `field_default_on_error` | `true`  | Return the field type's zero value (`0`, `0.0` or `False`) instead of erroring when a field is absent from the packet (e.g. a TCP field of a UDP packet) |
| `relax_register_types`   | `false` | Allow writing values into register banks of a different type (the value is stored in the bank of its own type) |
| `num_registers`          | `16`    | Registers per bank (`reg:x.0` .. `reg:x.<num_registers - 1>`, same for `hreg`) |
| `num_lines`              | `256`   | Maximum number of program lines (comments, blank lines and `regex` directives do not count) |
| `operators`              | all     | Condition operators the program may use |
| `actions`                | all     | `RETURN` actions the program may use |

### Load-time checking

Programs are checked once, when CensorLab starts, and rejected with a list of every problem (with source line numbers) if any check fails:

- the program has at most `num_lines` lines;
- every register index is below `num_registers`;
- every operation writes a value of its destination register's type (unless `relax_register_types` is set). Result types are static: `COPY` keeps the source's type; `ADD`/`SUB`/`MUL`/`DIV`/`MOD` produce a float if either operand is a float and an int otherwise (so `DIV field:tcp.payload.len, 2 -> reg:f.0` is rejected, while `DIV field:tcp.payload.len, 2.0 -> reg:f.0` is accepted); `AND`/`OR`/`XOR`/`REGEX` produce a bool;
- every `REGEX <n>` refers to a declared `regex` directive;
- only the configured operators and actions are used;
- every model referenced (`MODEL`, `model:<name>:in/out:<n>`) is configured in `[models]`, and model input indices are below 4096.

After checking, the program is optimised (see Compiler Optimizations below); the optimised program is what runs.

## Syntax

Each line has the form:

```
[if CONDITION:] OPERATION
```

A line is either unconditional (`OPERATION`) or conditional (`if CONDITION: OPERATION`).

## Operations

### `RETURN`

Returns an action for the current packet. The first RETURN that executes wins.

```
RETURN allow
RETURN allow_all
RETURN terminate
```

| Action       | Effect |
|--------------|--------|
| `allow`      | Allow this packet, continue evaluating future packets |
| `allow_all`  | Allow this and all future packets for the connection |
| `terminate`  | Drop this and all future packets for the connection |

Actions are case-insensitive (`ALLOW`, `Allow`, `allow` all work).

### `COPY`

Copy a value into a register.

```
COPY <value> -> <register>
```

Example:
```
COPY field:tcp.payload.len -> reg:i.0
COPY 3.14 -> reg:f.0
COPY True -> reg:b.0
```

### Arithmetic: `ADD`, `SUB`, `MUL`, `DIV`, `MOD`

Perform arithmetic on two values and store the result.

```
ADD <value>, <value> -> <register>
SUB <value>, <value> -> <register>
MUL <value>, <value> -> <register>
DIV <value>, <value> -> <register>
MOD <value>, <value> -> <register>
```

Division and modulo by zero return zero (no error). Integer arithmetic wraps on overflow (two's complement: `ADD 9223372036854775807, 1` gives `-9223372036854775808`, and `DIV -9223372036854775808, -1` gives `-9223372036854775808`), so arithmetic never faults. `DIV` of two ints is integer division (truncating toward zero).

Type coercion: when operand types differ, the result is promoted (bool → int → float).

### Bitwise/Logic: `AND`, `OR`, `XOR`

Logical operations on two values, stored as a bool.

```
AND <value>, <value> -> <register>
OR  <value>, <value> -> <register>
XOR <value>, <value> -> <register>
```

Values are converted to bool before the operation (`0` / `0.0` / `false` → false, everything else → true).

### Subnet membership: `SRC_IN`, `DST_IN`

Declare subnets with `subnet "<cidr>"` directives (numbered from 0 in order, same strict syntax as the configuration file), then test whether the packet's source or destination address lies in one. The result is written to a register as a bool.

```
subnet "198.51.100.0/24"
subnet "2001:db8::/32"
DST_IN 0 -> reg:b.0
if reg:b.0 == True: RETURN terminate
SRC_IN 1 -> reg:b.1
if reg:b.1 == True: RETURN terminate
```

Addresses of the other IP family never match. A malformed subnet, or an index that doesn't refer to a declared subnet, is rejected when the program is loaded.

### `NOOP`

No operation. Removed by the optimizer.

```
NOOP
```

### `MODEL`

Placeholder for model evaluation (reserved, not yet fully integrated in CensorLang).

```
MODEL
```

## Values

Values can appear as operation inputs or condition operands.

| Syntax            | Type  | Example |
|-------------------|-------|---------|
| Integer literal   | int   | `42`, `-1`, `0` |
| Float literal     | float | `3.14`, `0.5`, `-1.0` |
| `True` / `False`  | bool  | `True` |
| `field:<path>`    | varies| `field:tcp.payload.len` |
| `reg:<type>.<N>`  | varies| `reg:f.0`, `reg:i.3`, `reg:b.1` |

## Registers

Registers are per-connection persistent storage, organized into three typed banks:

| Prefix   | Type  | Default value |
|----------|-------|---------------|
| `reg:f.N`| float | `0.0`         |
| `reg:i.N`| int   | `0`           |
| `reg:b.N`| bool  | `false`       |

Host registers (`hreg:f.N`, `hreg:i.N`, `hreg:b.N`) have the same three banks but are shared by every connection of a host and persist across connections. They belong to the connection's *client* (the sender of the first packet seen on the connection, i.e. the SYN sender for TCP), so packets in both directions of a connection read and write the client's bank. (The `host.*`/`dst_host.*` counter fields, like PyCL's `host`/`dst_host`, instead refer to the packet's sender and receiver.)

The default bank size is 16 registers per type (`num_registers`). Writing a value to a register of the wrong type, or using an index outside the bank, is rejected when the program is loaded (type mismatches are allowed if `relax_register_types` is enabled).

## Fields

Fields read packet metadata. Accessing a field from the wrong protocol (e.g. `field:tcp.seq` on a UDP packet) produces an error, or returns `0`/`false` if `field_default_on_error` is enabled.

### Environment

| Field                   | Type | Description |
|-------------------------|------|-------------|
| `field:env.num_packets` | int  | Number of packets processed on this connection |

### General

| Field             | Type  | Description |
|-------------------|-------|-------------|
| `field:timestamp` | float | Time of the packet in seconds (capture time in PCAP mode, seconds since startup in live modes) |

### IP (all versions)

| Field               | Type | Description |
|---------------------|------|-------------|
| `field:ip.header_len` | int  | IP header length in bytes |
| `field:ip.total_len`  | int  | Total IP packet length |
| `field:ip.hop_limit`  | int  | TTL / hop limit |

### IPv4-specific

| Field                  | Type | Description |
|------------------------|------|-------------|
| `field:ip4.dscp`       | int  | Differentiated Services Code Point |
| `field:ip4.ecn`        | int  | Explicit Congestion Notification |
| `field:ip4.ident`      | int  | Identification field |
| `field:ip4.dont_frag`  | bool | Don't Fragment flag |
| `field:ip4.more_frags` | bool | More Fragments flag |
| `field:ip4.frag_offset`| int  | Fragment offset |
| `field:ip4.checksum`   | int  | Header checksum |

### IPv6-specific

| Field                    | Type | Description |
|--------------------------|------|-------------|
| `field:ip6.traffic_class`| int  | Traffic class |
| `field:ip6.flow_label`   | int  | Flow label |
| `field:ip6.payload_len`  | int  | Payload length |

### TCP

| Field                  | Type | Description |
|------------------------|------|-------------|
| `field:tcp.seq`        | int  | Sequence number (unsigned, 0 to 2^32-1) |
| `field:tcp.ack`        | int  | Acknowledgement number (unsigned, 0 to 2^32-1) |
| `field:tcp.len`        | int  | Total TCP segment length (header + payload) |
| `field:tcp.header.len` | int  | TCP header length |
| `field:tcp.payload.len`| int  | TCP payload length |
| `field:tcp.urgent_at`  | int  | Urgent pointer |
| `field:tcp.window_len` | int  | Window size |

### TCP Flags

| Field                  | Type | Description |
|------------------------|------|-------------|
| `field:tcp.flag.fin`   | bool | FIN flag |
| `field:tcp.flag.syn`   | bool | SYN flag |
| `field:tcp.flag.rst`   | bool | RST flag |
| `field:tcp.flag.psh`   | bool | PSH flag |
| `field:tcp.flag.ack`   | bool | ACK flag |
| `field:tcp.flag.urg`   | bool | URG flag |
| `field:tcp.flag.ece`   | bool | ECE flag |
| `field:tcp.flag.cwr`   | bool | CWR flag |
| `field:tcp.flag.ns`    | bool | NS flag  |

### UDP

| Field              | Type | Description |
|--------------------|------|-------------|
| `field:udp.length` | int  | Total UDP datagram length |
| `field:udp.checksum` | int | UDP checksum |

### Transport Payload

| Field                            | Type  | Description |
|----------------------------------|-------|-------------|
| `field:transport.payload.len`    | int   | TCP or UDP payload length |
| `field:transport.payload.entropy`| float | Shannon entropy of payload (0.0–1.0) |

### TLS ClientHello (TCP-reassembled)

CensorLab reassembles each TCP connection's ClientHello across segments and
`tls.hello.complete` exist on every packet; the other fields exist once the
ClientHello has been recognised, on the completing packet and every later packet (before that an error, or 0/False with
packet that completed the ClientHello (otherwise an error, or 0/False with
`field_default_on_error`).

| Field                                   | Type | Description |
|-----------------------------------------|------|-------------|
| `field:tls.hello.state`                 | int  | 0 idle, 1 pending, 2 complete, 3 failed, 4 ambiguous |
| `field:tls.hello.complete`              | bool | True once the ClientHello has been recognised |
| `field:tls.hello.sni_count`             | int  | Number of SNI `host_name` entries |
| `field:tls.hello.sni_invalid_utf8`      | bool | Some SNI entry is not valid UTF-8 |
| `field:tls.hello.duplicate_extensions`  | bool | An extension type occurs more than once |
| `field:tls.hello.malformed_extensions`  | int  | Number of malformed SNI/ALPN/supported_versions extensions |
| `field:tls.hello.record_count`          | int  | TLS records the ClientHello spanned |
| `field:tls.hello.tcp_segments`          | int  | TCP segments that contributed bytes |

`REGEX_SNI n -> reg:b.x` stores whether regex `n` matches any SNI `host_name`
of the connection's recognised ClientHello (False until one has been recognised):

```
regex "(^|\.)example\.com$"
REGEX_SNI 0 -> reg:b.0
if reg:b.0 == True: RETURN reset
```

## Conditions

Conditions are comparisons between two values:

```
if <value> <operator> <value>: OPERATION
```

### Comparison Operators

| Operator | Aliases | Description |
|----------|---------|-------------|
| `<`      | `lt`    | Less than |
| `<=`     | `le`    | Less than or equal |
| `>`      | `gt`    | Greater than |
| `>=`     | `ge`    | Greater than or equal |
| `==`     | `eq`    | Equal |
| `!=`     | `ne`    | Not equal |

### Logic Operators

Logic operators treat both operands as booleans.

| Operator | Aliases        | Description |
|----------|----------------|-------------|
| `&&`     | `and`, `op_and`| Logical AND |
| `\|\|`   | `or`, `op_or` | Logical OR |
| `^`      | `xor`, `op_xor`| Logical XOR |
| `nand`   | `op_nand`      | Logical NAND |
| `nor`    | `op_nor`       | Logical NOR |
| `xnor`   | `op_xnor`     | Logical XNOR |

## Compiler Optimizations

CensorLang programs are optimized at load time:

- **Constant folding**: `ADD 2, 3 -> reg:i.0` becomes `COPY 5 -> reg:i.0`
- **Dead code elimination**: Registers that are written but never read are removed
- **NOOP stripping**: All NOOP instructions are removed
- **Always-true condition elimination**: `if 1 == 1: RETURN terminate` becomes `RETURN terminate`
- **Always-false condition elimination**: Lines with always-false conditions are removed entirely
- **Unreachable code removal**: Code after an unconditional `RETURN` is truncated

## Complete CensorLang Example

```
COPY field:tcp.payload.len -> reg:i.0
COPY field:transport.payload.entropy -> reg:f.0
if field:tcp.flag.syn == True: RETURN allow
if reg:i.0 > 200: COPY True -> reg:b.0
if reg:f.0 > 0.95: COPY True -> reg:b.1
if reg:b.0 && reg:b.1: RETURN terminate
```

This program:
1. Copies payload length and entropy into registers
2. Allows SYN packets immediately
3. Flags packets with payload > 200 bytes
4. Flags packets with entropy > 0.95
5. Terminates connections where both flags are set (likely encrypted tunnel traffic)
