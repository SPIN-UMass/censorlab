# Artifact Appendix

Paper title: **CensorLab: A Testbed for Censorship Experimentation**

Requested Badge(s):
  - [x] **Available**
  - [x] **Functional**
  - [x] **Reproduced**

## Description

This artifact accompanies *CensorLab: A Testbed for Censorship
Experimentation* by Jade Sheffey and Amir Houmansadr (University of
Massachusetts Amherst), Proceedings on Privacy Enhancing Technologies (PoPETs)
2027, issue 2.

CensorLab is a censorship emulation testbed.  A packet-processing engine
(Rust) parses traffic layer by layer, tracks connections, and hands each
packet to a *censor program* written either in PyCL, a sandboxed Python
dialect with CensorLab's protocol parsers (TLS, QUIC, DNS) and ONNX model
inference, or in CensorLang, a loop-free domain-specific language whose
per-connection memory and per-packet work are decidable from the program text
(`censorlab analyze`).  The same program runs in PCAP mode (offline), in Tap
mode (netfilter queue, in the path of live traffic) and in Wire mode (between
two interfaces), and can drop, reset, inject, delay or rewrite packets.

The artifact is the complete material behind the paper:

* The repository itself — the CensorLab source, documentation and test
  suite.  Its `experiments/` directory is the measurement pipeline: eleven
  numbered experiments, the synthetic labelled PCAPs and their generators,
  the censor programs of the paper and their Zeek, Scapy, Suricata, Snort and
  OpenGFW counterparts, the corpus of censor programs (`demos/`), the ONNX
  models, and the shared harness that measures every tool identically and
  scores its decisions against ground truth.  Every number in the paper is
  produced by these scripts and enters the paper as a generated LaTeX macro
  (`experiments/results.tex`).  The paper's numbers were produced at commit
  `4279dbf`; the commits after it add only this appendix and `artifact/`
  (`git diff --stat 4279dbf HEAD -- src experiments demos docker flake.nix
  flake.lock` prints nothing).
* `artifact/expected/results.tex` — the macros the paper was typeset from
  (4 182 values), so a regenerated run can be compared number by number.
* `artifact/data/11_resilience_matrix/` — the Shadowsocks, obfs4 and
  Snowflake captures of the resilience study (recorded from the real tools).
* `artifact/scripts/` — `check_env.sh`, `smoke_test.sh`, `build_images.sh`,
  `reproduce.sh` (runs everything) and `compare.py` (compares a regenerated
  `results.tex` with the paper's and checks the paper's qualitative claims).
* `artifact/paper/` — the paper.

The experiments map onto the paper as follows (section and table numbers
refer to the paper):

| experiment (in `experiments/`) | paper |
|---|---|
| 01 HTTP keyword filtering, 02 DNS injection, 03 TLS SNI filtering, 04 fully-encrypted-traffic detection (Wu et al.), 05 ML protocol classification | §5, Table 3 (lines of code, PCAP-mode cost); §6.1 (correctness) |
| 06 model extraction | Appendix, Figure 6 |
| 07 PCAP-mode throughput | Appendix, Table 9 |
| 08 real-traffic workloads | §6.3, Table 5 |
| 09 static cost bounds (`censorlab analyze`) | §5.3 (worked analysis), §7.3, Table 7 |
| 10 live Tap/NFQ end-to-end | §6.2, Table 4 |
| 11 resilience matrix | §7, Table 6 |

### Security/Privacy Issues and Ethical Concerns

* **Capabilities.**  Experiments 06, 10 and 11 run CensorLab in the path of
  live traffic.  They do so between Docker containers on a private bridge
  network created for the experiment; the containers that run CensorLab or
  record traffic get `NET_ADMIN`/`NET_RAW` (CensorLab inserts an `NFQUEUE`
  iptables rule, *inside the container's own network namespace*).  Nothing on
  the host's network configuration or firewall is changed, no host interface
  is put into promiscuous mode, and no traffic leaves the host except the
  downloads listed below.  As with any Docker-based artifact, the user
  running the scripts must be allowed to talk to the Docker daemon, which is
  root-equivalent on the host.
* **Circumvention tools.**  Experiment 11's optional `--capture` step runs
  genuine Shadowsocks, obfs4 (lyrebird) and Snowflake clients and servers.
  All endpoints — including the Snowflake broker and proxy — are local
  containers; the experiment does not contact the Tor network, public bridges
  or any third party.  The shipped captures are our own tunnel traffic
  between our containers and contain no data of third parties.
* **Downloads.**  Building the environment fetches pinned sources and
  binaries from `cache.nixos.org`/GitHub (via Nix) or Docker Hub.
  Experiments 08 and 11 download the benign half of the public USTC-TFC2016
  dataset (~140 MB, SHA-256 verified) from a GitHub mirror.  ISCXVPN2016, the
  second background dataset, sits behind a registration form of its
  publisher (University of New Brunswick) and is **not** redistributed; the
  appendix explains how to obtain it and what can be reproduced without it.
  Both datasets are published by their authors for research use and consist
  of application traffic captured by them, not by us.
* **Censor programs.**  The corpus emulates documented censorship techniques
  (keyword and SNI filtering, DNS injection, encrypted-traffic heuristics,
  protocol fingerprints, TSPU-style manipulation).  They act only on traffic
  inside the experiment topologies.  CensorLab is a research tool; PyCL
  programs are trusted code (the interpreter sandbox is for reproducibility,
  not a security boundary), so do not run censor programs from untrusted
  sources.
* No human subjects, personal data or user-study data are involved.

## Basic Requirements

### Hardware Requirements

Any x86_64 Linux machine with 4 or more cores, 8 GB of RAM and about 20 GB of
free disk (40 GB with ISCXVPN2016) can run the artifact; no special hardware
is required.  Experiments 06, 10 and 11 need Docker with the ability to
create bridge networks.

The paper's numbers were measured on one virtual machine (KVM) with 64 vCPUs
of an Intel Xeon E5-2695 v4 at 2.1 GHz, 125 GB of RAM, Linux 6.18 (NixOS
26.05), Docker 29.9.3; CensorLab processes packets on a single core, so the
core count matters little, but absolute times scale with single-core speed
(Zeek, Suricata and Snort also run single-threaded on a PCAP; OpenGFW uses
several cores; Scapy is single-threaded Python).  Live-mode throughput
(Table 4) depends on the host kernel's veth/bridge forwarding and on the
NFQUEUE round trip.  The qualitative results — correctness, orderings,
"startup dominates", "cost does not grow with background", the detection and
collateral rates, and the static bounds — do not depend on the hardware;
the absolute timings do.

### Software Requirements

* **Operating system.**  Linux, x86_64.  Tested on NixOS 26.05 (kernel 6.18)
  and inside Docker.  PCAP-mode experiments run wherever Nix or Docker runs;
  the live experiments (06, 10, 11 capture) need a Linux Docker host whose
  kernel has `nfnetlink_queue` (every distribution kernel does), so Docker
  Desktop on macOS/Windows is not supported for those.
* **Either Nix or Docker.**
  * Nix ≥ 2.18 with flakes enabled (tested with Lix 2.94.3 and Nix 2.35.6).
    `nix develop .#experiments` provides every tool below at the
    exact version pinned by `flake.lock` (nixpkgs `nixos-25.11`,
    `rust-overlay`, `crane`).  The scripts pass
    `--extra-experimental-features 'nix-command flakes'` themselves.
  * Docker ≥ 24 with the Compose plugin (tested with Docker 29.9.3, Compose
    5.6.1).  `docker/Dockerfile` (base image `nixos/nix`) builds the
    same Nix environment inside a container, `censorlab-experiments`.
    Without Nix on the host, the two live-mode images are built by Nix
    inside a `nixos/nix:2.35.6` container (`artifact/scripts/build_images.sh`).
  * Experiments 06, 10 and 11 (`--capture`) need Docker on the host in both
    cases, because they run client, censor and server as containers.
* **Toolchain and tools** (all pinned by `flake.lock`; nothing has
  to be installed by hand): Rust nightly (rust-overlay) building CensorLab
  0.2.0; Python 3.13.12 with scapy 2.6.1, onnxruntime 1.22.2, onnx,
  skl2onnx 1.19.1, scikit-learn 1.7.1, numpy 2.3.4, pandas, matplotlib;
  Zeek 7.2.2; Suricata 7.0.14; Snort 3.9.7.0 (DAQ 3.0.22); OpenGFW
  0.4.1-unstable-2024-10-27 (the upstream repository was deleted in 2025;
  built from the fork `tanaka0722-dev/OpenGFW` at commit `169a938`,
  `experiments/tools/opengfw/package.nix`); GNU time 1.9;
  Wireshark CLI 4.6.6 (`editcap`, only for ISCXVPN2016); iperf3; iptables.
  The live images contain shadowsocks-rust 1.23.5, lyrebird 0.8.1 and
  Snowflake 2.11.0 from the same nixpkgs pin.
* **Models.**  Two small ONNX models are part of the artifact:
  `experiments/05_ml_classification/model.onnx` (the protocol classifier of
  §5 and §7) and `experiments/06_model_extraction/model.onnx` (the logistic
  regression of the model-extraction appendix).  Both come with the script
  that trained them (`train_model.py`) on the synthetic training PCAP.
* **Datasets.**
  * The labelled scenario PCAPs of experiments 01–05 and 07 are in the
    repository together with their generators (`pcap/generate_pcap.py`) and
    labels (`pcap/labels.csv`).
  * *USTC-TFC2016* (Wang et al., ICOIN 2017), benign half: downloaded
    automatically by `experiments/datasets/fetch_ustc_tfc2016.sh` (~140 MB,
    SHA-256 pinned).  Used by experiments 08 and 11.
  * *ISCXVPN2016* (Draper-Gil et al., ICISSP 2016), non-VPN captures: the
    paper's Table 5 and the control of Table 6 use a background made of half
    USTC-TFC2016 and half ISCXVPN2016.  UNB serves the dataset only after a
    registration form at
    <http://cicresearch.ca/CICDataset/ISCX-VPN-NonVPN-2016/>; download
    `Dataset/PCAPs/NonVPN-PCAPs-01.zip`, `-02.zip` and `-03.zip` (0.8 + 12.7
    + 10.3 GB) into `$ISCXVPN2016_DIR/archives/` and pass `--with-iscx` to
    `reproduce.sh`; `experiments/datasets/fetch_iscxvpn2016.sh` verifies and
    ingests them (22 application captures, ≤ 20 000 frames each, 405 MB).
    Without it, every experiment still runs with USTC-TFC2016 alone; the
    paper's `results.tex` contains these USTC-only numbers as well (macros
    without the `Combined` suffix, and `Benign` instead of `Benigncombined`),
    so they can be compared exactly.
  * The circumvention-tool captures of experiment 11 are in
    `artifact/data/11_resilience_matrix/` (28 MB; see its README) and can be
    re-recorded with `--capture`.

### Estimated Time and Storage Consumption

*Human time:* about 30 minutes — cloning, running `check_env.sh` and
`smoke_test.sh`, starting `reproduce.sh`, reading `compare.txt`.  Obtaining
ISCXVPN2016 adds the registration form and a 24 GB download.

*Compute time* (on the paper's VM; a laptop core is typically faster per
core, the live experiments are bounded by fixed request counts):

| step | full (`reproduce.sh`) | `--quick` |
|------|------|------|
| build: CensorLab + environment (Nix, first time) | 10–20 min | same |
| build: `censorlab-experiments` Docker image (first time) | 20–60 min | same |
| build: live images `censorlab-live`/`censorlab-circumvention` | 2 min (Nix) / 15–30 min (Nix in Docker) | same |
| pcap: experiments 01–05, 07, 09 | 10 min | 4 min |
| 06 model extraction | 5 min | 1 min |
| 11 resilience matrix (shipped captures) | 10 min | 10 min |
| 10 live Tap/NFQ end-to-end | 20 min | 8 min |
| 08 real-traffic workloads (USTC-TFC2016) | 2 h | 15 min |
| 08 + 11 with ISCXVPN2016 (`--with-iscx`) | + 2.5 h | + 20 min |
| compare | < 1 min | < 1 min |
| **total without ISCX, after the build** | **≈ 3 h** | **≈ 40 min** |

*Disk:* Nix store ≈ 10 GB *or* Docker images ≈ 12 GB (`censorlab-experiments`)
+ 2 GB (`censorlab-live`) + 6 GB (the `censorlab-artifact-nix` volume when
building the live images without host Nix); repository with submodules 0.9 GB;
USTC-TFC2016 140 MB; generated background mixes 1.3 GB per background;
results < 0.5 GB.  Budget 20 GB, 45 GB with the ISCXVPN2016 archives.

## Environment

### Accessibility

The artifact is hosted on GitHub:

* <https://github.com/SPIN-UMass/censorlab/tree/main> — the CensorLab
  repository, the single entry point: the source, this appendix
  (`ARTIFACT-APPENDIX.md`) and the artifact material under `artifact/`
  (scripts, expected results, captures, the paper).  The paper's numbers
  were produced at commit `4279dbf`; the commits after it change nothing
  under `src/`, `experiments/`, `demos/`, `docker/`, `flake.nix` or
  `flake.lock`.
* <https://censorlab.cs.umass.edu/> — the documentation site (getting
  started, PyCL/CensorLang/configuration reference), built from `website/`.

The repository is public under the GPL-3.0 license.

### Set Up the Environment

```bash
git clone --recurse-submodules https://github.com/SPIN-UMass/censorlab.git
cd censorlab
artifact/scripts/check_env.sh
```

`check_env.sh` prints the CensorLab commit, CPU, memory, free disk, and which
environment will be used (`nix` if Nix is on the PATH, else `docker`;
override with `ARTIFACT_ENV=nix|docker`).  Then choose one of:

**A. Nix (recommended if you have it).**  Install Nix with flakes enabled
(for example the installer at <https://nixos.org/download>, then
`experimental-features = nix-command flakes` in `~/.config/nix/nix.conf`;
the scripts also pass the flag explicitly).  Nothing else to install: every
script runs its commands through `nix develop .#experiments`, which
on first use builds CensorLab (~5 min) and fetches the pinned Zeek, Suricata,
Snort, OpenGFW and Python packages from the binary cache (~10 min, 10 GB).
Docker is still needed for experiments 06, 10 and 11 `--capture`; make sure
`docker info` works as your user.

**B. Docker only.**  Install Docker with the Compose plugin and make sure
`docker info` works as your user.  The scripts build the
`censorlab-experiments` image from `docker/Dockerfile` on first use
(20–60 min, 12 GB; it runs Nix inside the container, so it also needs network
access to `cache.nixos.org`).  To build it ahead of time:

```bash
docker build -f docker/Dockerfile -t censorlab-experiments .
```

(the scripts label the image with a source hash; when you build it by hand
they will rebuild it once with the label, hitting Docker's layer cache).
The two live-mode images are built by `artifact/scripts/build_images.sh` when needed,
by Nix inside a `nixos/nix:2.35.6` container (first time ~15–30 min; the
Docker volume `censorlab-artifact-nix` caches the Nix store).

Nothing in the setup needs root beyond Docker.  No step runs `sudo`.

### Testing the Environment

```bash
artifact/scripts/smoke_test.sh            # ARTIFACT_ENV=docker artifact/scripts/smoke_test.sh to force Docker
```

This builds the environment if necessary (see above) and then takes about a
minute.  Expected output (times vary; versions and counts do not):

```
environment: nix

==> 1. Tool versions
censorlab 0.2.0
Python 3.13.12
zeek version 7.2.2
This is Suricata version 7.0.14 RELEASE
Version 3.9.7.0
OpenGFW: /nix/store/...-opengfw-0.4.1-unstable-2024-10-27/bin/OpenGFW
python packages: ok

==> 2. PCAP mode: SNI filter on the scenario-03 PCAP (expect 500 resets, 0 errors)
resets: 500
errors: 0
Pcap mode took 107161us to process the file (107310us including I/O)

==> 3. Static analysis of the Wu et al. CensorLang program (expect 528 B allocated, 268 B touched, 80 ops, 3 regex)
lines (source / optimised):      22 / 22
max lines evaluated per packet:  22
regex patterns:                  3
...
per connection:                  528 B allocated (268 B touched), incl. 256 B engine state
...
  constant-time ops  80   regex evaluations  3 (× payload length)   model calls  0

==> 4. One measured run of scenario 03 with every tool, scored against the labels (expect TPR = TNR = 1.0 everywhere)
tool           tpr   tnr   tp   fn   fp   tn
PyCL           1.0   1.0  500    0    0  500
CensorLang     1.0   1.0  500    0    0  500
Zeek           1.0   1.0  500    0    0  500
Scapy          1.0   1.0  500    0    0  500
Suricata       1.0   1.0  500    0    0  500
Snort          1.0   1.0  500    0    0  500
OpenGFW        1.0   1.0  500    0    0  500

smoke test finished
```

Step 3 is exactly the worked static analysis of §5.3 (the program in
`experiments/04_shadowsocks/censor.cl` is the fuller version of the listing
there, with the added length and entropy exemptions).  Step 4 writes
`experiments/03_tls_sni/results/` (one iteration; `reproduce.sh`
overwrites it).

CensorLab's own test suite (unit tests and PCAP integration tests over every
demo) runs with Nix: `nix build -L --no-link censorlab#checks.x86_64-linux.tests`
(and `…tests-wire`, `…clippy`); about 10 minutes.  It is the suite the
repository's CI runs.

## Artifact Evaluation

### Main Results and Claims

#### Main Result 1: Censor programs are correct and concise, and PCAP-mode cost separates into startup and analysis (Table 3, §5, §6.1)

For four strategies (HTTP keyword reset, DNS response injection, TLS SNI
filtering, the GFW's fully-encrypted-traffic detection of Wu et al.) plus an
ML protocol classifier, CensorLab's PyCL and CensorLang programs and the
Zeek, Scapy, Suricata, Snort and OpenGFW implementations (where the tool can
express the strategy) process a synthetic PCAP of 500 forbidden and 500
allowed labelled flows.  Every implementation reaches TPR = TNR = 1.0
(§6.1).  Measured identically as separate processes (wall-clock, startup on
a one-frame PCAP, net = wall − startup, CPU, peak RSS), CensorLang's net time
is below PyCL's, which is far below Scapy's, in every scenario; Zeek's and
OpenGFW's times are dominated by startup (0.55 s of 0.71 s and 1.04 s of
1.16 s for SNI); net of startup Zeek is within about 2× of PyCL but uses ~5×
the memory; PyCL programs are a fraction of the length of the Scapy ones (24
vs. 136 lines for SNI).  Suricata and Snort express SNI and DNS matching in
one rule but cannot express the Wu et al. or ML strategies.  Supported by
[Experiment 1](#experiment-1-pcap-mode-comparison-throughput-and-static-bounds-experiments-0105-07-09).

#### Main Result 2: In the path of live traffic the same programs are correct, leave latency unchanged, and the cost of Tap mode is the NFQUEUE round trip, not the program (Table 4, §6.2)

With client, censor and server containers and every packet forwarded by the
censor, the four scenario programs block all 100 forbidden and none of the
100 allowed live requests; without CensorLab (*None*) and with an empty
program (*Null*) nothing is blocked.  Median request latency is the same
within ~0.1 ms for all configurations.  Bulk throughput falls from ~11 Gbit/s
(*None*) to under 300 Mbit/s as soon as packets are queued to user space
(*Null*), and the censor program changes it only modestly (200–320 Mbit/s;
CensorLang programs even exceed the null PyCL program).  Supported by
[Experiment 4](#experiment-4-live-tapnfq-end-to-end-experiment-10).

#### Main Result 3: On realistic mixes, per-packet cost is flat and the ordering of tools changes once startup is separated (Table 5, §6.3)

Each scenario's labelled flows interleaved with 390k packets of real
background traffic (0, 10k, 90k and 390k mixes): every tool keeps
TPR = TNR = 1.0 on the labelled flows; per packet (SNI) Suricata is fastest
(1.7 µs), CensorLang follows (2.0 µs) ahead of Snort (4.3), PyCL (6.6) is
comparable to OpenGFW (7.3, on several cores), Zeek (21) is the highest apart
from Scapy (450); PyCL's per-packet cost does not grow as background is added
(HTTP: 9.2 µs at 0 vs. 7.1 µs at 390k background packets).  The paper's Table
5 uses the USTC+ISCX background; the USTC-only mixes give the same picture and
are what `reproduce.sh` runs by default.  Supported by
[Experiment 5](#experiment-5-real-traffic-workloads-experiment-08).

#### Main Result 4: Resilience matrix — which documented strategies detect which tools, at what collateral (Table 6, §7.1–7.2)

Running the whole corpus (22 programs) unchanged against genuine Shadowsocks
(60 flows), obfs4 (60) and Snowflake (30) traffic and a 50k-packet benign
control: no identifier-based or TSPU-style program acts on any circumvention
flow; the Wu et al. detector flags 98.3 % of Shadowsocks and 100 % of obfs4
flows, no Snowflake flow, and 2 of 14 025 benign flows (PyCL and CensorLang
versions identical); applying its rules to every segment finds one more
Shadowsocks flow at > 10× the collateral (83); the July 2022 DTLS rule flags
exactly the 10 Snowflake data channels and no benign flow; the ML classifier
flags 70 % of Snowflake flows at the highest collateral of the corpus (370
benign flows, 2.6 %; its CensorLang variant acts on a subset of them).
The USTC-only control (default run) gives 0, 111 and 300 collateral flows of
23 828 for the same three programs.  Supported by
[Experiment 3](#experiment-3-resilience-matrix-experiment-11).

#### Main Result 5: Static cost bounds of every CensorLang program (Table 7, §5.3, §7.3)

From the program text alone, `censorlab analyze` gives per-connection memory
(528 B allocated, of which 256 B engine state; 257–268 B touched for the
rule-based programs, 548 B for the ML classifier), worst-case constant-time
operations per packet (≤ 93), regex evaluations (3 for Wu et al.) and model
calls (1 for the ML programs).  These are exact and machine independent.
Supported by [Experiment 1](#experiment-1-pcap-mode-comparison-throughput-and-static-bounds-experiments-0105-07-09)
(experiment 09).

#### Main Result 6: PCAP-mode cost per packet is constant beyond ~10k packets (Table 9, appendix)

For a null, an SNI-parsing and an entropy-computing PyCL censor on 1k–50k
packet PCAPs, per-packet cost falls from 1k to 10k packets and is nearly flat
after (null: 12.0 → 10.9 µs); at 50k packets it is 10.9–19.8 µs, i.e. the
program adds a factor of 1.4× (SNI) to 1.8× (entropy) over the engine's
baseline.  Supported by [Experiment 1](#experiment-1-pcap-mode-comparison-throughput-and-static-bounds-experiments-0105-07-09)
(experiment 07).

#### Main Result 7: An emulated ML censor exposes exactly its model's decisions (Figure 6, appendix)

10 000 probe connections with random payload lengths through CensorLab in Tap
mode with a logistic-regression ONNX censor: every outcome recorded at the
sink matches the model's prediction (100 % fidelity), 83.2 % are blocked, and
a logistic regression fitted to the outcomes alone recovers the decision
boundary (slope 0.425 vs. 0.425).  Supported by
[Experiment 2](#experiment-2-model-extraction-experiment-06).

### Experiments

All experiments are driven by `artifact/scripts/reproduce.sh`; `--only STEP` runs one
step, `--quick` runs everything at reduced scale (one measured iteration,
1 000 probes, two background mixes), and `--help` lists the options.  Each
run writes `artifact/runs/<timestamp>/reproduce.log`, the regenerated `results.tex`
and `compare.txt`.  The experiments can also be run by hand with the commands
in `experiments/README.md` and each experiment's README; the
commands below are what `reproduce.sh` executes.  Results land in
`experiments/NN_*/results/` and replace the committed results,
which are the paper's (`git -C censorlab status` shows what changed, `git -C
censorlab diff` shows how).

To run everything and compare with the paper in one go:

```bash
artifact/scripts/reproduce.sh                      # ≈ 3 h after the environment build
artifact/scripts/reproduce.sh --quick              # ≈ 40 min
ISCXVPN2016_DIR=/data/iscx artifact/scripts/reproduce.sh --with-iscx   # also the paper's combined background
```

#### Experiment 0: Build the environment and smoke test

- Time: 5 human-minutes + 15–60 compute-minutes (first time only)
- Storage: 10–20 GB

```bash
artifact/scripts/check_env.sh
artifact/scripts/smoke_test.sh
artifact/scripts/build_images.sh          # censorlab-live and censorlab-circumvention; needs Docker
```

Expected: the output of [Testing the Environment](#testing-the-environment)
and, for `build_images.sh`, `docker image ls` showing `censorlab-live:latest`
(~1.9 GB) and `censorlab-circumvention:latest` (~0.4 GB).  `reproduce.sh`'s
`build` step does the same (only the images a run needs).

#### Experiment 1: PCAP-mode comparison, throughput and static bounds (experiments 01–05, 07, 09)

- Time: 2 human-minutes + 10 compute-minutes (5 iterations; 4 minutes with `--quick`)
- Storage: < 100 MB

```bash
artifact/scripts/reproduce.sh --only pcap,compare
# equivalently, inside the environment:  bash experiments/scripts/run_all.sh 5
```

`run_all.sh` regenerates missing PCAPs (all are committed), runs each
scenario's `run_showcase.sh` (one warm-up, then all tools × iterations in one
randomized interleaved order, plus per-tool startup baselines on a one-frame
PCAP), `07_benchmarks/scripts/run_benchmarks.sh`, `09_static_analysis/scripts/run.sh`,
the analysis scripts, and `aggregate_results.py`.  It prints `[OK]` for each
result file it produced in this run and exits nonzero if anything failed.

Expected results and how they support the claims:

* `NN/results/accuracy.json`: TPR = TNR = 1.0 for every tool in every
  scenario (Main Result 1; exact).
* `NN/results/table4.json` / `loc.csv`: lines of code identical to Table 3
  (e.g. SNI: PyCL 24, CensorLang 5, Zeek 56, Scapy 136, Suricata 1, Snort 1,
  OpenGFW 3; exact).  Net times in the order CensorLang < PyCL < Scapy;
  Zeek's and OpenGFW's startup larger than their net time (Main Result 1;
  orderings — absolute times scale with the machine: on the paper's VM SNI
  net times were 0.034 / 0.108 / 3.27 s for CensorLang / PyCL / Scapy).
* `09_static_analysis/results/static_analysis.json`: identical to Table 7
  and to the worked analysis in §5.3 (Main Result 5; exact).
* `07_benchmarks/results/benchmark_summary.json`: per-packet cost decreasing
  from 1k to 10k packets and flat to 50k; null < SNI < entropy at 50k;
  overhead factors of about 1.4× (SNI) and 1.8× (entropy) over the null baseline — ratios of timings, so reported rather than judged (Main Result 6).

`compare.py` (run by the `compare` step) checks all of this automatically;
see [Experiment 6](#experiment-6-comparison-with-the-paper).

#### Experiment 2: Model extraction (experiment 06)

- Time: 1 human-minute + 5 compute-minutes (10 000 probes; 1 minute with `--quick`)
- Storage: < 100 MB

```bash
artifact/scripts/reproduce.sh --only 06,compare
# equivalently:  NUM_PROBES=10000 bash experiments/06_model_extraction/scripts/run_docker.sh
```

Needs Docker and the `censorlab-experiments` image (built by the `build`
step).  A client container runs CensorLab in Tap mode with the ONNX censor
(`06_model_extraction/censor.py`, `model.onnx`) and sends the probes to a
sink container on a private bridge; the sink records what arrives.

Expected (`06_model_extraction/results/extraction_stats.json`,
`model_extraction.pdf` = Figure 6): `fidelity_pct` 100.0 and
`params_vs_onnx_mismatches` 0 (every observed outcome equals the model's
prediction — the central claim, exact); `errors` 0; `blocked_pct` ≈ 83.2
(the probe lengths are drawn with a fixed seed, `SEED=42`, so 8 322 of 10 000
blocked is expected exactly unless a probe times out); `recon_slope` within
5 % of `true_slope` (0.425) and the dashed and solid lines coinciding in the
figure (Main Result 7).

#### Experiment 3: Resilience matrix (experiment 11)

- Time: 2 human-minutes + 10 compute-minutes (plus ~5 minutes and Docker with `--capture`)
- Storage: 0.5 GB (datasets and the benign control)

```bash
artifact/scripts/reproduce.sh --only 11,compare
# equivalently:  cp artifact/data/11_resilience_matrix/*.pcap experiments/11_resilience_matrix/pcap/
#                bash experiments/datasets/fetch_ustc_tfc2016.sh
#                python3 experiments/11_resilience_matrix/scripts/matrix.py --background ustc
```

By default the Shadowsocks, obfs4 and Snowflake captures of the paper
(`artifact/data/11_resilience_matrix/`, SHA-256 verified) are used, so the
circumvention columns reproduce exactly; `--capture` re-records them with
the real tools in Docker (`censorlab-circumvention` image), which reproduces
the rates qualitatively (every Shadowsocks/obfs4 flow is still
fully-encrypted traffic; the Snowflake capture has 10 fetches → 10 data
channels, 10 rendezvous and 10 ICE checks).  The benign control is built
from the first 50 000 packets of the USTC-TFC2016 captures (fetched
automatically); with `--with-iscx` the paper's USTC+ISCX control
(`benign_combined`) is built as well.  `matrix.py` runs all 22 corpus
programs (`corpus.conf`) in PCAP mode against each traffic set and counts
flows acted on, using the same flow table as the accuracy scoring.

Expected (`11_resilience_matrix/results/resilience_matrix.csv`, the
`_combined` file with `--with-iscx`; = Table 6): the twelve identifier-based
and TSPU-style programs flag 0 % of all three tools; `WuFullyEncrypted` and
`WuFullyEncryptedCL` flag 59/60 Shadowsocks, 60/60 obfs4, 0/30 Snowflake
flows; `ShadowsocksGfw` (all segments) 60/60/0; `SnowflakeDtls` 0/0/10;
`OpenvpnFingerprint` flags some Snowflake data channels (false positives of
the first-stage filter); `MlClassifier` and `MlClassifierCL` 60/60/21.
Collateral on the USTC-only control (23 828 flows): Wu et al. 0, all
segments 111, ML 300 (CL ≤ PyCL); on the combined control (14 025 flows): 2,
83, 370 — the three orderings of Main Result 4 (all exact given the shipped
captures; the ISCX-dependent `_combined` values only with `--with-iscx`).

#### Experiment 4: Live Tap/NFQ end-to-end (experiment 10)

- Time: 2 human-minutes + 20 compute-minutes (8 minutes with `--quick`)
- Storage: < 100 MB

```bash
artifact/scripts/reproduce.sh --only build,10,compare
# equivalently:  artifact/scripts/build_images.sh live
#                bash experiments/10_nfq_end_to_end/scripts/run.sh 200 200 5
#                python3 experiments/10_nfq_end_to_end/scripts/analyze.py
```

Needs Docker and the `censorlab-live` image.  For each of the four scenarios
and each variant (*none*, *null*, *pycl*, *censorlang*) a Compose topology
(client 172.30.0.10 → censor 172.30.0.2 → server 172.30.0.20, /32 routes
through the censor, ICMP redirects off) is brought up, CensorLab runs in Tap
mode on the censor, and the client issues the scenario's 100 forbidden and
100 allowed live requests, 200 sequential HTTP latency probes and a 5 s
iperf3 transfer.  (On a host without Nix the image-staleness check of
`run.sh` is skipped, `ALLOW_STALE_IMAGE=1`.)

Expected (`10_nfq_end_to_end/results/nfq_end_to_end.csv` = Table 4): for
every scenario TPR = 0, TNR = 1 for *none* and *null*, TPR = TNR = 1 for
*pycl* and *censorlang* (each cell is 100 live requests over real sockets,
so an occasional timed-out request shows as 0.99; `compare.py` allows one
in 100); median latency of the four variants within
0.5 ms of each other (paper: 1.2–1.4 ms on veth); *null* throughput at least
10× below *none* (paper: 11.3 Gbit/s → 274 Mbit/s), *pycl* and *censorlang*
within 0.5–2× of *null* (paper: 204–322 Mbit/s) — Main Result 2.  Absolute
Mbit/s depend on the host's veth forwarding speed; the ratios are the claim.

#### Experiment 5: Real-traffic workloads (experiment 08)

- Time: 2 human-minutes + 2 compute-hours (USTC-TFC2016; 15 minutes with `--quick`; + 2.5 h with `--with-iscx`)
- Storage: 1.5 GB (3 GB with ISCX; the ISCX archives themselves are 24 GB)

```bash
artifact/scripts/reproduce.sh --only 08,compare
# equivalently, inside the environment:
#   BACKGROUND=ustc bash experiments/08_real_traffic/scripts/prepare.sh
#   BACKGROUND=ustc bash experiments/08_real_traffic/scripts/run.sh 3
#   python3 experiments/08_real_traffic/scripts/analyze.py
```

`prepare.sh` fetches the dataset and interleaves each scenario's labelled
PCAP with 0, 10 000, 90 000 and 390 000 background packets (deterministic:
fixed file order, rescaled onto the scenario's time span; `mixes.conf`);
`run.sh` measures every tool from Table 3 on every mix with the shared
harness (3 iterations, interleaved, with startup baselines), raising
CensorLab's connection limit as described in §6.3; `analyze.py` writes
`08_real_traffic/results/real_traffic.{csv,json}` with one row per
scenario × mix × background × tool.  With `--with-iscx` the USTC-only run
is followed by the `combined` run that the paper's Table 5 shows.

Expected: `tpr` = `tnr` = 1.0 in every row (exact); `background_flagged`
identical to the paper for the same background (exact — these are policy
hits such as SNI matches on `mail.google.com` in the Gmail capture);
`net_per_packet_us` at 390k background in the order
Suricata < CensorLang < Snort < PyCL ≈ OpenGFW < Zeek < Scapy, and PyCL's
HTTP cost at 390k ≤ 1.25× its cost at 0 background (Main Result 3; absolute
values scale with the machine: 1.7 / 2.0 / 4.3 / 6.6 / 7.3 / 21 / 450 µs on
the paper's VM).

#### Experiment 6: Comparison with the paper

- Time: 1 human-minute + < 1 compute-minute

```bash
artifact/scripts/reproduce.sh --only compare      # after any of the steps above
```

Aggregates every experiment's results into `experiments/results.tex`
(the file the paper `\input`s) and runs `artifact/scripts/compare.py` against
`artifact/expected/results.tex`.  The report (`artifact/runs/<timestamp>/compare.txt`) lists
which experiments have been regenerated (result files written since the
first `reproduce.sh` run on this checkout; the result files committed in the
repository are never compared), then per experiment:
*exact* macros (lines of code, TPR/TNR, flow and packet counts, detection
and collateral rates, static bounds — must be identical), *approx* macros
(within 5 %: model-extraction statistics),
*timing* macros (reported as the ratio regenerated/paper, not judged), the
headline timing numbers of each table side by side with the paper's, and
the paper's qualitative claims (the orderings and bounds listed under the
main results) as PASS/FAIL/SKIP.  Expected: 0 exact mismatches, 0 approx
mismatches, 0 failed claims; skipped claims only for experiments not run or
for the ISCX-dependent values when `--with-iscx` was not given.  Exit status
0.  The authors' own run with the default options on the paper's
machine is `artifact/expected/reference-compare.txt` (2 h 9 min after a cached build;
0 mismatches, 341 claims passed, the 239 skipped all ISCX-dependent; headline
timing ratios 0.90–1.15×).

## Limitations

* **Absolute timings are hardware dependent.**  Wall-clock, startup, net,
  CPU and µs/packet figures (Tables 3, 5 and 9), the latency and Mbit/s of
  Table 4, and RSS will differ from the paper on other hardware, Table 4 in
  particular (it measures the host's veth forwarding and NFQUEUE round trip).
  The 5 % criterion can be met only on comparable hardware; what the paper
  claims about these numbers — orderings between tools, startup dominating
  whole-process times on small PCAPs, constant per-packet cost, the 10×
  throughput drop of user-space queueing, unchanged latency — is what
  `compare.py` checks, and the correctness, counts, rates and static bounds
  (the majority of the macros) are exact.
* **ISCXVPN2016 must be obtained by hand.**  Its publisher requires a
  registration form, so we cannot automate the download or redistribute the
  data.  Without it, Table 5's exact rows and Table 6's `benign_combined`
  column cannot be regenerated; `reproduce.sh` regenerates the USTC-only
  variants instead, which are also in `artifact/expected/results.tex` and compared
  exactly, and which show the same effects (the paper's text also quotes
  them).  With `--with-iscx` everything is regenerated.
* **Re-recorded circumvention traffic differs flow by flow.**  The shipped
  captures give Table 6's circumvention columns exactly; `--capture` gives
  the same qualitative picture (rates of 0 %, ~100 % and the 10 Snowflake
  data channels) but a different Shadowsocks miss can occur (the paper's
  59/60).  The paper's remark about a second capture with Snowflake 2.15.3
  is not part of the artifact.
* **Live requests can time out.**  Experiment 10 issues 100 forbidden and
  100 allowed real requests per cell; under load a request can time out (an
  allowed DNS query with no answer, or a random-payload probe that happens to
  satisfy an exemption rule), which shows as 0.99 instead of 1.0.  The paper
  reports a run with none; `compare.py` tolerates one request in 100.
* **Model extraction uses random probes.**  Probe lengths are seeded, so the
  blocked count is normally identical; a probe lost to a timeout would move
  it by one.  Fidelity (100 %) is the claim and does not depend on this.
* **Wire mode** (two physical interfaces) is not exercised by any experiment,
  only by the unit and integration tests (`--features wire`); the paper
  evaluates PCAP and Tap mode.
* **Docker Desktop (macOS/Windows) and rootless/non-Linux hosts** cannot run
  experiments 06, 10 and 11 `--capture` (NFQUEUE, NET_ADMIN on bridge
  networks); the PCAP-mode experiments (01–05, 07, 08, 09, 11 with shipped
  captures) run anywhere Nix or Docker runs.
* **Two cells of Table 3 are not in the paper.**  The Suricata and Snort rules
  for HTTP keyword filtering were written for the real-traffic study (Table 5)
  after Table 3 had been measured, so Table 3 does not list them; the
  artifact measures them (one rule each, TPR = TNR = 1.0, net time between
  CensorLang and PyCL).  `compare.py` reports such cells as "measured here
  but not reported in the paper", not as mismatches.
* The Docker build base image `nixos/nix` is referenced as `latest` in
  `docker/Dockerfile`; everything that matters for the results is
  pinned by `flake.lock` inside it (the image only supplies Nix itself).

## Notes on Reusability

CensorLab is a general testbed, and the artifact is organised so that each
part can be reused on its own:

* **New censorship strategies** are new censor programs: a PyCL script
  (`process(packet)` returning `"drop"`, `"reset"`, bytes to inject,
  `("delay", s)` or `("rewrite", {...})`) or a CensorLang program, plus a
  `censor.toml`.  The 30 programs in `demos/` (GFW, TSPU, Iran,
  Turkmenistan, Snowflake, OpenVPN, QUIC, ESNI/ECH, throttling, fragments,
  TLS-in-TLS, ML) are starting points; `censorlab analyze` gives the cost
  bounds of any CensorLang program.  The documentation site has the full
  PyCL/CensorLang/configuration reference.
* **New circumvention tools or traffic** go through the same pipeline:
  develop against a PCAP (`censorlab -c censor.toml pcap file.pcap CLIENT_IP`),
  then run the tool through the live topology
  (`docker/docker-compose.live.yml`, `DEMO=demos/<name>`), or add
  a capture to `experiments/11_resilience_matrix/traffic.conf` to evaluate
  it against the whole corpus with `matrix.py`.
* **The measurement harness is tool-agnostic.**  A scenario is a directory
  with a declarative `scenario.conf`; adding a comparison tool means adding
  its program under `comparison/` and a line to the config.
  `common/report.py` normalises any tool's native output (CensorLab
  decisions, Scapy CSV, Zeek logs, Suricata EVE JSON, Snort alert CSV,
  OpenGFW JSON) to per-flow decisions and scores them against labels, also
  counting actions on unlabelled background flows; `datasets/interleave.py`
  builds background mixes from any PCAPs; `common/harness.sh` measures any
  process identically.
* **ML censors** are ONNX models named in `censor.toml`; any classifier
  exportable to ONNX (`train_model.py` shows scikit-learn → skl2onnx) can be
  evaluated from PyCL or CensorLang, and the model-extraction setup
  (experiment 06) works against any such model.
* **Comparing future results with the paper**: `compare.py` works on any
  `results.tex` produced by `aggregate_results.py`, so the classification of
  macros and the claim checks can be reused when CensorLab or the tools are
  updated.
