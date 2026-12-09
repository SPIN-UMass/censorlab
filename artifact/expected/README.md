# Expected results

`results.tex` is the file of LaTeX macros from which the paper was typeset
(`experiments/scripts/aggregate_results.py` output; the paper
`\input`s it).  Every number in the paper's tables and text is one of these
4 182 macros, so a regenerated `results.tex` can be compared macro by macro.
`artifact/scripts/compare.py` does this and is run by `artifact/scripts/reproduce.sh`.

Macro families and the experiment that produces them:

| family | meaning | experiment |
|--------|---------|------------|
| `\Result<Scenario><Tool><Metric>` | lines of code and PCAP-mode cost per tool (`Loc`, `WallTime`, `WallStdev`, `StartupTime`, `NetTime`, `Cpu`, `Rss`, `Time`, `Runs`, `Status`) — the "Lines of code and PCAP-mode cost" table | 01–05 |
| `\Acc<Scenario><Tool>{TPR,TNR}` | accuracy of each tool on the labelled flows | 01–05 |
| `\ModelExtraction<Metric>` | model-extraction appendix (probes, blocked %, fidelity, fitted boundary) | 06 |
| `\Bench<Censor><Size><Metric>` | PCAP-mode throughput table (`PerPktUs`, `Pps`, `MedianUs`, `Overhead`) | 07 |
| `\Real<Scenario><Mix>[Combined|Iscx]<Tool><Metric>` | real-traffic table (`UsPerPkt`, `Kpps`, `StartupTime`, `Cpu`, `Rss`, `TPR`, `TNR`, `BgFlagged`, `BgFlows`, …); no suffix = USTC-TFC2016 only, `Combined` = half USTC half ISCXVPN2016 (what the paper's table shows) | 08 |
| `\Static<Program><Metric>` | static cost bounds table and the worked analysis of §5 | 09 |
| `\Nfq<Scenario><Variant><Metric>` | live Tap/NFQ table (`TPR`, `TNR`, `LatencyMs`, `LatencyPNinetyFiveMs`, `Mbps`, `Retransmits`) | 10 |
| `\Res<Program><Traffic>{Rate,Flagged,FlaggedUdp,FlaggedTcp}`, `\Res<Traffic>Flows` | resilience matrix; `Benign` = USTC-only control, `Benigncombined` = the paper's control | 11 |

How `compare.py` judges them:

* **exact** — lines of code, TPR/TNR, flow, packet and detection counts and
  rates, static bounds: identical values expected on any machine.
* **approx (5 %)** — model-extraction percentages and fitted boundary; the
  live TPR/TNR of experiment 10 (100 real requests per cell, so one timed-out
  request is 0.01).  The overhead factors of experiment 07 are ratios of
  timings and are reported as such.
* **timing** — wall-clock, startup, net and CPU time, RSS, µs/packet,
  latency, throughput: reported as the ratio to the paper's value, not
  judged.  The paper's claims about them (orderings, "within a factor of",
  "does not grow") are checked separately as *claims*.

Freshness: with `--started-at`, only results written after that time are
compared.  For experiments 08, 10 and 11, whose aggregated JSON merges the
results of many separate runs (scenario × mix × background, scenario ×
variant, benign background), this is tracked per result cell, so a partial
run (`--quick`, `--only`, a subset of mixes) is compared only on what it
produced.

The paper's numbers were measured on one virtual machine: 64 vCPUs of an
Intel Xeon E5-2695 v4 at 2.1 GHz, 125 GB RAM, Linux 6.18 (NixOS 26.05),
Docker 29.9, with CensorLab processing packets on a single core.

`reference-compare.txt` is the `compare.txt` of the authors' own
`reproduce.sh` run (default options, 2026-12-09) on that machine: what a
reviewer's report should look like, and how much the timings move between two
runs on the same hardware.
