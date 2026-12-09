#!/usr/bin/env python3
"""compare.py — compare a regenerated experiments/results.tex with the paper's.

Both files are lists of \\newcommand{\\Name}{value} macros written by
experiments/scripts/aggregate_results.py.  Every macro is assigned
to an experiment (by its name) and to one of three classes:

  exact    must be identical: lines of code, TPR/TNR, flow and packet counts,
           detection and collateral rates, static cost bounds, model-extraction
           probe count.  These do not depend on the hardware.
  approx   must be within 5 % (PoPETs' reproduction criterion), absolute 0.05
           for values near zero: model-extraction percentages and the fitted
           boundary (random probes), and the relative overheads of experiment 07 are ratios of timings and count as timing.
  timing   hardware dependent, reported but not judged: wall-clock, startup
           and net times, CPU, RSS, µs/packet, latency, throughput, run counts.

In addition, the paper's qualitative claims about the numbers (orderings and
bounds) are checked as "claims".  With --started-at only experiments whose
primary result file was written after that time are compared; the others were
not regenerated and are skipped (the committed results equal the paper's).

The exit status is 1 if any exact or approx comparison or any claim fails for
a regenerated experiment, else 0.
"""
import argparse
import os
import re
import statistics
import sys
import time

MACRO_RE = re.compile(r"\\newcommand\{\\([A-Za-z]+)\}\{(.*)\}\s*$")

EXPERIMENTS = [
    # (regex on the macro name, experiment, primary result file under experiments/)
    (r"^(Result|Acc)HttpKeyword", "01_http_keyword", "01_http_keyword/results/table4.json"),
    (r"^(Result|Acc)DnsInjection", "02_dns_injection", "02_dns_injection/results/table4.json"),
    (r"^(Result|Acc)SniFiltering", "03_tls_sni", "03_tls_sni/results/table4.json"),
    (r"^(Result|Acc)(Shadowsocks|Gfw)", "04_shadowsocks", "04_shadowsocks/results/table4.json"),
    (r"^(Result|Acc)MlClassification", "05_ml_classification", "05_ml_classification/results/table4.json"),
    (r"^ModelExtraction", "06_model_extraction", "06_model_extraction/results/extraction_stats.json"),
    (r"^Bench", "07_benchmarks", "07_benchmarks/results/benchmark_summary.json"),
    (r"^Real", "08_real_traffic", "08_real_traffic/results/real_traffic.json"),
    (r"^Static", "09_static_analysis", "09_static_analysis/results/static_analysis.json"),
    (r"^Nfq", "10_nfq_end_to_end", "10_nfq_end_to_end/results/nfq_end_to_end.json"),
    (r"^Res(?!ult)", "11_resilience_matrix", "11_resilience_matrix/results/resilience_matrix.json"),
]
SCENARIO_DIR = {"HttpKeyword": "01_http_keyword", "DnsInjection": "02_dns_injection",
                "SniFiltering": "03_tls_sni", "Shadowsocks": "04_shadowsocks", "MlClassification": "05_ml_classification"}
MIX_DIR = {"BgZero": "bg0", "BgTenK": "bg10k", "BgNinetyK": "bg90k", "BgThreeNinetyK": "bg390k"}
REAL_RE = re.compile(r"^Real(HttpKeyword|DnsInjection|SniFiltering|Shadowsocks|MlClassification)"
                     r"(BgZero|BgTenK|BgNinetyK|BgThreeNinetyK)(Combined|Iscx)?(PyCL|CL|Zeek|Scapy|Suricata|Snort|OpenGFW)")
NFQ_RE = re.compile(r"^Nfq(HttpKeyword|DnsInjection|SniFiltering|Shadowsocks)(None|Null|PyCL|CL)")
NFQ_DIR = {"None": "none", "Null": "null", "PyCL": "pycl", "CL": "censorlang"}


def cell_file(name):
    """The result file a macro is computed from, for experiments whose aggregated
    JSON merges the results of many separate runs (08: scenario × mix × background,
    10: scenario × variant, 11: benign background).  None = the experiment's
    primary file."""
    m = REAL_RE.match(name)
    if m:
        suffix = {"Combined": "_combined", "Iscx": "_iscx", None: ""}[m.group(3)]
        return f"08_real_traffic/results/{SCENARIO_DIR[m.group(1)]}/{MIX_DIR[m.group(2)]}{suffix}/table4.json"
    m = NFQ_RE.match(name)
    if m:
        return f"10_nfq_end_to_end/results/{SCENARIO_DIR[m.group(1)]}/{NFQ_DIR[m.group(2)]}/live_eval_results.csv"
    if re.match(r"^Res(?!ult)", name):
        if "Benigncombined" in name:
            return "11_resilience_matrix/results/resilience_matrix_combined.json"
        if "Benigniscx" in name:
            return "11_resilience_matrix/results/resilience_matrix_iscx.json"
        if "Benign" in name:
            return "11_resilience_matrix/results/resilience_matrix.json"
    return None


APPROX_SUFFIXES = ("BlockedPct", "FidelityPct", "TrueSlope", "ReconSlope", "TrueIntercept",
                   "ReconIntercept", "AngleDeg", "DisagreementPct", "Blocked", "Allowed")
EXACT_SUFFIXES = ("TPR", "TNR", "Loc", "Status", "Packets", "BgFlows", "Flows", "Flagged",
                  "FlaggedUdp", "FlaggedTcp", "Rate", "Accuracy", "Probes", "Errors", "Requests", "Note")
# Experiment 11 cells that depend on the circumvention captures; approximate
# when the traffic was re-recorded (--recaptured) instead of taken from artifact/data/.
RECAPTURE_RE = re.compile(r"^Res(?!ult)[A-Za-z]+(Shadowsocks|Obfs|Snowflake)(Rate|Flagged|FlaggedUdp|FlaggedTcp|Flows)$")
# Not judged in --quick mode (fewer runs, probes and fetches than the paper).
QUICK_RE = re.compile(r"Runs$|^ModelExtraction")


def load(path):
    out = {}
    with open(path) as f:
        for line in f:
            m = MACRO_RE.match(line.strip())
            if m:
                out[m.group(1)] = m.group(2)
    return out


def num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def experiment_of(name):
    for rx, exp, _ in EXPERIMENTS:
        if re.match(rx, name):
            return exp
    return "other"


def klass(name, recaptured):
    if name.startswith("Static"):
        return "exact"
    if NFQ_RE.match(name) and name.endswith(("TPR", "TNR")):
        return "approx"   # 100 live requests per cell: one timed-out request is 0.01
    if recaptured and RECAPTURE_RE.match(name):
        return "approx"
    if name.endswith(APPROX_SUFFIXES):
        return "approx"
    if name.endswith(EXACT_SUFFIXES):
        return "exact"
    return "timing"


def approx_ok(a, e):
    return abs(a - e) <= 0.05 * max(abs(e), 1.0)


def exact_ok(a, e):
    na, ne = num(a), num(e)
    if na is not None and ne is not None:
        return na == ne
    return a == e


class Claims:
    """The paper's qualitative statements, as predicates over the macros."""

    def __init__(self, actual, fresh, is_fresh):
        self.v = actual
        self.fresh = fresh
        self.is_fresh = is_fresh
        self.results = []  # (experiment, status, description, detail)

    def g(self, name):
        return num(self.v.get(name))

    def check(self, exp, desc, pairs, pred, detail_fmt="{}"):
        """pairs: list of macro names needed; pred(values) -> bool."""
        if exp not in self.fresh:
            return
        if not all(self.is_fresh(p) for p in pairs):
            self.results.append((exp, "SKIP", desc, "not regenerated in this run"))
            return
        vals = [self.g(p) for p in pairs]
        if any(x is None for x in vals):
            missing = [p for p, x in zip(pairs, vals) if x is None]
            self.results.append((exp, "SKIP", desc, "missing " + ", ".join(missing[:4])))
            return
        ok = pred(vals)
        self.results.append((exp, "PASS" if ok else "FAIL", desc, detail_fmt.format(*vals)))

    def run(self):
        g = self.g
        scen_tools = {
            "HttpKeyword": ["PyCL", "CL", "Zeek", "Scapy", "Suricata", "Snort", "OpenGFW"],
            "DnsInjection": ["PyCL", "CL", "Zeek", "Scapy", "Suricata", "Snort", "OpenGFW"],
            "SniFiltering": ["PyCL", "CL", "Zeek", "Scapy", "Suricata", "Snort", "OpenGFW"],
            "Shadowsocks": ["PyCL", "CL", "Zeek", "Scapy", "OpenGFW"],
            "MlClassification": ["PyCL", "CL", "Scapy"],
        }
        scen_exp = {"HttpKeyword": "01_http_keyword", "DnsInjection": "02_dns_injection",
                    "SniFiltering": "03_tls_sni", "Shadowsocks": "04_shadowsocks",
                    "MlClassification": "05_ml_classification"}
        # §5 / Table "Lines of code and PCAP-mode cost": correctness and cost
        for s, tools in scen_tools.items():
            e = scen_exp[s]
            for t in tools:
                if g(f"Acc{s}{t}TPR") is None:
                    continue
                self.check(e, f"{s}: {t} reaches TPR = TNR = 1.0 on the labelled flows",
                           [f"Acc{s}{t}TPR", f"Acc{s}{t}TNR"], lambda v: v[0] == 1.0 and v[1] == 1.0,
                           "TPR {0}, TNR {1}")
            self.check(e, f"{s}: net time CensorLang < PyCL < Scapy",
                       [f"Result{s}CLNetTime", f"Result{s}PyCLNetTime", f"Result{s}ScapyNetTime"],
                       lambda v: v[0] < v[1] < v[2], "{0} < {1} < {2} s")
            self.check(e, f"{s}: PyCL is shorter than the Scapy implementation",
                       [f"Result{s}PyCLLoc", f"Result{s}ScapyLoc"], lambda v: v[0] < v[1], "{0} vs {1} lines")
        self.check("03_tls_sni", "SNI: Zeek's startup exceeds its net processing time (startup dominates)",
                   ["ResultSniFilteringZeekStartupTime", "ResultSniFilteringZeekNetTime"],
                   lambda v: v[0] > v[1], "startup {0} s, net {1} s")
        self.check("03_tls_sni", "SNI: OpenGFW's replay drain exceeds its net processing time",
                   ["ResultSniFilteringOpenGFWStartupTime", "ResultSniFilteringOpenGFWNetTime"],
                   lambda v: v[0] > v[1], "startup {0} s, net {1} s")
        self.check("03_tls_sni", "SNI: net of startup, Zeek is within ~2× of PyCL (checked: ≤ 3×)",
                   ["ResultSniFilteringZeekNetTime", "ResultSniFilteringPyCLNetTime"],
                   lambda v: v[0] <= 3 * v[1], "Zeek {0} s vs PyCL {1} s")
        self.check("03_tls_sni", "SNI: Zeek uses more memory than PyCL",
                   ["ResultSniFilteringZeekRss", "ResultSniFilteringPyCLRss"], lambda v: v[0] > v[1], "{0} vs {1} MB")
        # Appendix, Table "PCAP-mode processing cost ... as the workload grows"
        for c in ("Null", "SniFilter", "Entropy"):
            self.check("07_benchmarks", f"07: {c} per-packet cost falls from 1k to 10k packets and is nearly flat after (10k→50k within 25 %)",
                       [f"Bench{c}OneKPerPktUs", f"Bench{c}TenKPerPktUs", f"Bench{c}FiftyKPerPktUs"],
                       lambda v: v[0] > v[1] and abs(v[2] - v[1]) <= 0.25 * v[1], "{0} / {1} / {2} µs")
        self.check("07_benchmarks", "07: the null censor is the cheapest at 50k packets",
                   ["BenchNullFiftyKPerPktUs", "BenchSniFilterFiftyKPerPktUs", "BenchEntropyFiftyKPerPktUs"],
                   lambda v: v[0] < v[1] and v[0] < v[2], "null {0}, SNI {1}, entropy {2} µs")
        self.check("07_benchmarks", "07: program complexity adds a measurable factor over the null baseline at 50k (overheads > 1.1×)",
                   ["BenchSniFilterFiftyKOverhead", "BenchEntropyFiftyKOverhead"], lambda v: v[0] > 1.1 and v[1] > 1.1, "SNI {0}×, entropy {1}×")
        # §5 Real-traffic workloads
        for name, val in self.v.items():
            if name.startswith("Real") and name.endswith(("TPR", "TNR")) and num(val) is not None:
                self.check("08_real_traffic", f"08: {name} = 1.0", [name], lambda v: v[0] == 1.0, "{0}")
        # Table 5 uses the combined (USTC+ISCX) background; a run without
        # --with-iscx regenerates only the USTC-only cells (ISCXVPN2016 must be
        # fetched by hand), so each claim is checked on every background that
        # this run regenerated.
        for suffix, label in (("", "USTC background"), ("Combined", "USTC+ISCX background, Table 5")):
            p = f"RealSniFilteringBgThreeNinetyK{suffix}"
            self.check("08_real_traffic", f"08 (SNI, 390k, {label}): µs/packet CensorLang < PyCL < Zeek < Scapy",
                       [f"{p}CLUsPerPkt", f"{p}PyCLUsPerPkt", f"{p}ZeekUsPerPkt", f"{p}ScapyUsPerPkt"],
                       lambda v: v[0] < v[1] < v[2] < v[3], "{0} < {1} < {2} < {3}")
            self.check("08_real_traffic", f"08 (SNI, 390k, {label}): Suricata is fastest per packet, CensorLang follows and is ahead of Snort",
                       [f"{p}SuricataUsPerPkt", f"{p}CLUsPerPkt", f"{p}SnortUsPerPkt"],
                       lambda v: v[0] < v[1] < v[2], "{0} < {1} < {2}")
            self.check("08_real_traffic", f"08 (SNI, 390k, {label}): PyCL is comparable to OpenGFW (within 2×)",
                       [f"{p}PyCLUsPerPkt", f"{p}OpenGFWUsPerPkt"],
                       lambda v: 0.5 <= v[0] / v[1] <= 2.0, "{0} vs {1} µs")
            self.check("08_real_traffic", f"08 (HTTP, {label}): PyCL's per-packet cost does not grow with background (390k ≤ 1.25 × 0)",
                       [f"RealHttpKeywordBgThreeNinetyK{suffix}PyCLUsPerPkt", f"RealHttpKeywordBgZero{suffix}PyCLUsPerPkt"],
                       lambda v: v[0] <= 1.25 * v[1], "{0} vs {1} µs")
        # §5 Live Tap-mode results
        for s in ("HttpKeyword", "DnsInjection", "SniFiltering", "Shadowsocks"):
            for var, tpr in (("None", 0.0), ("Null", 0.0), ("PyCL", 1.0), ("CL", 1.0)):
                # 100 live requests per cell; one timed-out request shows as 0.99
                self.check("10_nfq_end_to_end", f"10 ({s}): {var} has TPR = {tpr}, TNR = 1.0 (≤ 1 of 100 live requests off)",
                           [f"Nfq{s}{var}TPR", f"Nfq{s}{var}TNR"],
                           lambda v, tpr=tpr: abs(v[0] - tpr) <= 0.01 and v[1] >= 0.99, "TPR {0}, TNR {1}")
            self.check("10_nfq_end_to_end", f"10 ({s}): queueing every packet (Null) costs > 10× of bulk throughput",
                       [f"Nfq{s}NoneMbps", f"Nfq{s}NullMbps"], lambda v: v[1] < v[0] / 10, "none {0}, null {1} Mbit/s")
            for var in ("PyCL", "CL"):
                self.check("10_nfq_end_to_end", f"10 ({s}): {var} changes throughput only modestly vs. Null (within 0.5–2×)",
                           [f"Nfq{s}{var}Mbps", f"Nfq{s}NullMbps"], lambda v: 0.5 <= v[0] / v[1] <= 2.0, "{0} vs {1} Mbit/s")
                self.check("10_nfq_end_to_end", f"10 ({s}): {var} leaves median request latency unchanged (within 0.5 ms of None)",
                           [f"Nfq{s}{var}LatencyMs", f"Nfq{s}NoneLatencyMs"], lambda v: abs(v[0] - v[1]) <= 0.5, "{0} vs {1} ms")
        # §6 Resilience matrix
        ident = ["HttpKeyword", "HttpKeywordCL", "DnsInjection", "DnsInjectionCL", "SniFiltering", "SniFilteringCL",
                 "HttpsBlockingTls", "QuicBlocking", "TlsInTls", "TspuTtlNormalization", "TspuFragments", "Throttling"]
        for prog in ident:
            self.check("11_resilience_matrix", f"11: {prog} acts on no Shadowsocks, obfs4 or Snowflake flow",
                       [f"Res{prog}ShadowsocksRate", f"Res{prog}ObfsRate", f"Res{prog}SnowflakeRate"],
                       lambda v: v == [0.0, 0.0, 0.0], "{0} / {1} / {2} %")
        for prog in ("WuFullyEncrypted", "WuFullyEncryptedCL"):
            self.check("11_resilience_matrix", f"11: {prog} detects ≥ 95 % of Shadowsocks and obfs4 and no Snowflake flow",
                       [f"Res{prog}ShadowsocksRate", f"Res{prog}ObfsRate", f"Res{prog}SnowflakeRate"],
                       lambda v: v[0] >= 95 and v[1] >= 95 and v[2] == 0.0, "{0} / {1} / {2} %")
        self.check("11_resilience_matrix", "11: PyCL and CensorLang Wu et al. programs give identical detection",
                   ["ResWuFullyEncryptedShadowsocksFlagged", "ResWuFullyEncryptedCLShadowsocksFlagged",
                    "ResWuFullyEncryptedObfsFlagged", "ResWuFullyEncryptedCLObfsFlagged"],
                   lambda v: v[0] == v[1] and v[2] == v[3], "SS {0}={1}, obfs4 {2}={3}")
        self.check("11_resilience_matrix", "11: the ML classifier detects more Snowflake flows than the Wu et al. detector",
                   ["ResMlClassifierSnowflakeRate", "ResWuFullyEncryptedSnowflakeRate"], lambda v: v[0] > v[1], "{0} % vs {1} %")
        # Table 6's benign column is the combined (USTC+ISCX) background; a run
        # without --with-iscx regenerates the USTC-only benign column.
        for ben, label in (("Benign", "USTC benign flows"), ("Benigncombined", "USTC+ISCX benign flows, Table 6")):
            self.check("11_resilience_matrix", f"11 ({label}): the 2022 DTLS rule flags exactly the 10 Snowflake data channels and no benign flow",
                       ["ResSnowflakeDtlsSnowflakeFlagged", "ResSnowflakeDtlsShadowsocksFlagged",
                        "ResSnowflakeDtlsObfsFlagged", f"ResSnowflakeDtls{ben}Flagged"],
                       lambda v: v == [10.0, 0.0, 0.0, 0.0], "snowflake {0}, SS {1}, obfs4 {2}, benign {3}")
            self.check("11_resilience_matrix", f"11 ({label}): collateral: ML classifier > all-segments GFW > first-packet Wu et al. (the latter by > 10×)",
                       [f"ResMlClassifier{ben}Flagged", f"ResShadowsocksGfw{ben}Flagged", f"ResWuFullyEncrypted{ben}Flagged"],
                       lambda v: v[0] > v[1] > v[2] and v[1] > 10 * v[2], "{0} > {1} > {2} benign flows")
            self.check("11_resilience_matrix", f"11 ({label}): the CensorLang ML program's collateral is a subset of PyCL's (≤)",
                       [f"ResMlClassifierCL{ben}Flagged", f"ResMlClassifier{ben}Flagged"], lambda v: v[0] <= v[1], "{0} ≤ {1}")
        # Appendix: model extraction
        self.check("06_model_extraction", "06: every probe outcome matches the model (100 % fidelity, 0 errors)",
                   ["ModelExtractionFidelityPct", "ModelExtractionErrors"], lambda v: v[0] == 100.0 and v[1] == 0, "fidelity {0} %, errors {1}")
        self.check("06_model_extraction", "06: the reconstructed boundary slope is within 5 % of the model's",
                   ["ModelExtractionReconSlope", "ModelExtractionTrueSlope"], lambda v: approx_ok(v[0], v[1]), "{0} vs {1}")
        return self.results


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--expected", required=True, help="the paper's results.tex")
    ap.add_argument("--actual", required=True, help="the regenerated results.tex")
    ap.add_argument("--experiments", help="the experiments/ directory (for freshness)")
    ap.add_argument("--started-at", type=float, help="epoch seconds; only experiments with results newer than this are compared")
    ap.add_argument("--recaptured", action="store_true", help="experiment 11 traffic was re-recorded")
    ap.add_argument("--quick", action="store_true", help="fewer runs/probes than the paper: do not judge run counts and model extraction")
    ap.add_argument("--max-list", type=int, default=40)
    args = ap.parse_args()

    exp = load(args.expected)
    act = load(args.actual)
    all_exps = [e for _, e, _ in EXPERIMENTS]

    # Freshness: per experiment (primary result file), and per cell for the
    # experiments whose aggregated JSON merges many separate runs.
    fresh = set()
    check_fresh = bool(args.experiments and args.started_at)
    mtime_cache = {}

    def file_fresh(rel):
        if rel not in mtime_cache:
            p = os.path.join(args.experiments, rel)
            mtime_cache[rel] = os.path.exists(p) and os.path.getmtime(p) >= args.started_at
        return mtime_cache[rel]

    def is_fresh(name):
        if not check_fresh:
            return True
        if experiment_of(name) not in fresh:
            return False
        cf = cell_file(name)
        return file_fresh(cf) if cf else True

    print("=" * 78)
    title = "REGENERATED EXPERIMENTS"
    if check_fresh:
        title += f"   (result files written after {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(args.started_at))})"
    print(title)
    print("=" * 78)
    for _, e, f in EXPERIMENTS:
        if check_fresh:
            p = os.path.join(args.experiments, f)
            alt = p.replace("resilience_matrix.json", "resilience_matrix_combined.json")
            mt = max([os.path.getmtime(x) for x in (p, alt) if os.path.exists(x)] or [0])
            if mt >= args.started_at:
                fresh.add(e)
                print(f"  {e:<22} regenerated {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(mt))}")
            else:
                print(f"  {e:<22} NOT regenerated — skipped")
        else:
            fresh.add(e)
            print(f"  {e:<22} (freshness not checked)")
    fresh.add("other")
    if check_fresh:
        cells = {}
        for name in exp:
            cf = cell_file(name)
            if cf and experiment_of(name) in fresh:
                cells.setdefault(experiment_of(name), set()).add(cf)
        for e, files in sorted(cells.items()):
            n_fresh = sum(1 for cf in files if file_fresh(cf))
            if n_fresh < len(files):
                print(f"  {e:<22} {n_fresh} of {len(files)} per-cell result files regenerated; the paper's other cells are not compared")

    # Per-macro comparison
    stats = {e: {"exact": [0, 0], "approx": [0, 0], "timing": [], "missing": 0} for e in all_exps + ["other"]}
    fails = {"exact": [], "approx": []}
    unreported = []  # the paper shows ---/N/A for a cell the artifact measures
    for name, ev in exp.items():
        e = experiment_of(name)
        if not is_fresh(name):
            continue
        if name not in act:
            stats[e]["missing"] += 1
            continue
        av = act[name]
        if ev in ("---", "N/A") and av not in ("---", "N/A"):
            unreported.append((name, av))
            continue
        k = klass(name, args.recaptured)
        if args.quick and QUICK_RE.search(name):
            k = "timing"
        if k == "exact":
            stats[e]["exact"][0] += 1
            if not exact_ok(av, ev):
                stats[e]["exact"][1] += 1
                fails["exact"].append((name, ev, av))
        elif k == "approx":
            stats[e]["approx"][0] += 1
            na, ne = num(av), num(ev)
            ok = (na is not None and ne is not None and approx_ok(na, ne)) or av == ev
            if not ok:
                stats[e]["approx"][1] += 1
                fails["approx"].append((name, ev, av))
        else:
            na, ne = num(av), num(ev)
            if na is not None and ne not in (None, 0.0):
                stats[e]["timing"].append(na / ne)

    print()
    print("=" * 78)
    print("PER-EXPERIMENT SUMMARY   (exact: identical values; approx: within 5 %;")
    print("                          timing: ratio regenerated/paper, hardware dependent)")
    print("=" * 78)
    print(f"  {'experiment':<22} {'exact ok/n':>12} {'approx ok/n':>12} {'timing median ratio (n)':>26} {'missing':>8}")
    for e in all_exps:
        if e not in fresh:
            continue
        s = stats[e]
        t = s["timing"]
        tm = f"{statistics.median(t):.2f}× ({len(t)})" if t else "—"
        print(f"  {e:<22} {s['exact'][0]-s['exact'][1]:>6}/{s['exact'][0]:<5} {s['approx'][0]-s['approx'][1]:>6}/{s['approx'][0]:<5} {tm:>26} {s['missing']:>8}")
    if any(stats[e]["missing"] for e in all_exps if e in fresh):
        print("\n  'missing' = macros in the paper's results.tex that this run did not produce.")
        print("  Names containing 'Combined', 'Iscx' or 'Benigncombined' need ISCXVPN2016 (--with-iscx);")
        print("  the paper's tables use the combined background, its text also quotes the USTC-only runs.")

    for k in ("exact", "approx"):
        if fails[k]:
            print()
            print("=" * 78)
            print(f"{k.upper()} MISMATCHES ({len(fails[k])})")
            print("=" * 78)
            for name, ev, av in fails[k][: args.max_list]:
                print(f"  {name:<58} paper {ev:>10}  got {av:>10}")
            if len(fails[k]) > args.max_list:
                print(f"  ... {len(fails[k]) - args.max_list} more")

    if unreported:
        print()
        print("=" * 78)
        print(f"MEASURED HERE BUT NOT REPORTED IN THE PAPER ({len(unreported)})")
        print("=" * 78)
        print("  The paper shows --- or N/A for these cells (e.g. Table 3 has no Suricata/Snort")
        print("  rows for HTTP keyword filtering: their rules were added for Table 5 after")
        print("  Table 3 was measured).  Not counted as mismatches.")
        for name, av in unreported[: args.max_list]:
            print(f"  {name:<58} got {av:>10}")

    # Headline timing numbers
    headline = [
        ("Table: SNI filtering net time (s)", [f"ResultSniFiltering{t}NetTime" for t in ("PyCL", "CL", "Zeek", "Scapy", "Suricata", "Snort", "OpenGFW")]),
        ("Table: SNI filtering startup (s)", [f"ResultSniFiltering{t}StartupTime" for t in ("PyCL", "CL", "Zeek", "Scapy", "Suricata", "Snort", "OpenGFW")]),
        ("Throughput table: µs/packet at 50k", [f"Bench{c}FiftyKPerPktUs" for c in ("Null", "SniFilter", "Entropy")]),
        ("Real traffic (390k, SNI): µs/packet", [f"RealSniFilteringBgThreeNinetyK{b}{t}UsPerPkt" for b in ("Combined", "") for t in ("PyCL", "CL", "Zeek", "Scapy", "Suricata", "Snort", "OpenGFW")]),
        ("Live NFQ (HTTP): Mbit/s", [f"NfqHttpKeyword{v}Mbps" for v in ("None", "Null", "PyCL", "CL")]),
        ("Live NFQ (HTTP): median latency (ms)", [f"NfqHttpKeyword{v}LatencyMs" for v in ("None", "Null", "PyCL", "CL")]),
    ]
    rows = []
    for title, names in headline:
        for n in names:
            if n in act and n in exp and is_fresh(n):
                rows.append((title, n, exp[n], act[n]))
    if rows:
        print()
        print("=" * 78)
        print("HEADLINE TIMING NUMBERS (hardware dependent; paper: 1 vCPU of a Xeon E5-2695 v4)")
        print("=" * 78)
        last = None
        for title, n, ev, av in rows:
            if title != last:
                print(f"  {title}")
                last = title
            ratio = f"{num(av)/num(ev):.2f}×" if num(av) is not None and num(ev) not in (None, 0.0) else ""
            print(f"    {n:<56} paper {ev:>9}  got {av:>9}  {ratio}")

    # Claims
    claims = Claims(act, fresh, is_fresh).run()
    print()
    print("=" * 78)
    print("CLAIMS OF THE PAPER (checked on the regenerated numbers)")
    print("=" * 78)
    n_fail = 0
    for e, status, desc, detail in claims:
        if status in ("PASS", "SKIP") and desc.startswith("08: Real"):
            continue  # hundreds of TPR/TNR lines; summarised below
        print(f"  [{status}] {desc}  ({detail})")
        n_fail += status == "FAIL"
    acc08 = [c for c in claims if c[2].startswith("08: Real")]
    acc08_checked = [c for c in acc08 if c[1] != "SKIP"]
    if acc08_checked:
        print(f"  [{'FAIL' if any(c[1]=='FAIL' for c in acc08_checked) else 'PASS'}] 08: every tool keeps TPR = TNR = 1.0 on the labelled flows of every mix "
              f"({len(acc08_checked)} values checked, {len(acc08) - len(acc08_checked)} not regenerated)")

    print()
    print("=" * 78)
    bad = len(fails["exact"]) + len(fails["approx"]) + n_fail
    print(f"SUMMARY: {len(fails['exact'])} exact mismatches, {len(fails['approx'])} approx mismatches, "
          f"{n_fail} failed claims, {sum(1 for c in claims if c[1]=='PASS')} passed claims, "
          f"{sum(1 for c in claims if c[1]=='SKIP')} skipped")
    print("=" * 78)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
