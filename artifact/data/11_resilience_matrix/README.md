# Circumvention-tool captures (experiment 11)

The traffic sets of the resilience study, recorded on 2026-08-25 with
`experiments/11_resilience_matrix/scripts/capture.sh` from the real
tools running in two Docker containers (client 172.31.0.10, server
172.31.0.20; `experiments/11_resilience_matrix/docker-compose.yml`,
image `censorlab-circumvention` from `flake.nix`).  Each tool
tunnels HTTP fetches of 1 KB–1 MB objects from an origin server in the server
container; `<tool>.fetches.csv` lists them.

| file | tool | flows | content |
|------|------|-------|---------|
| `shadowsocks.pcap` | shadowsocks-rust 1.23.5, `chacha20-ietf-poly1305`, `sslocal` SOCKS5 ⇄ `ssserver` | 60 | 60 tunnelled fetches |
| `obfs4.pcap` | lyrebird 0.8.1 obfs4 bridge (`iat-mode=0`); certificate in `obfs4_cert.txt` | 60 | 60 tunnelled fetches |
| `snowflake.pcap` | Snowflake 2.11.0 with a local broker, standalone proxy and server | 30 | 10 HTTP broker rendezvous, 10 ICE connectivity checks, 10 WebRTC/DTLS data channels (10 fetches) |

`SHA256SUMS` covers the three captures; `artifact/scripts/reproduce.sh` verifies it and
copies them to `experiments/11_resilience_matrix/pcap/` (where the
capture script would write them and where `traffic.conf` expects them).
`artifact/scripts/reproduce.sh --capture` re-records them instead; detection rates on
re-recorded traffic are expected to match the paper qualitatively, not flow for
flow.

The benign control (`benign*.pcap`) is not here: it is built by
`scripts/matrix.py` from the public background datasets (USTC-TFC2016,
fetched automatically; ISCXVPN2016, manual registration — see the appendix),
which we do not redistribute.

All endpoints of these captures are our own containers (the Snowflake broker,
proxy and server are local); they contain no traffic of third parties.
