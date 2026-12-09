#!/usr/bin/env bash
# smoke_test.sh — check that the experiment environment works (≈1 min once the
# environment is built).  Runs censorlab in PCAP mode on the SNI-filtering
# scenario, the static analyser on a CensorLang program, one measured run of
# that scenario with every comparison tool, and prints the tool versions.  See
# "Testing the Environment" in ARTIFACT-APPENDIX.md for the expected output.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/env.sh"
art_check_checkout
art_detect_env
echo "environment: $ARTIFACT_ENV"
[ "$ARTIFACT_ENV" = docker ] && art_build_exp_image

art_say "1. Tool versions"
art_run sh -c 'censorlab --version; python3 --version; zeek --version | head -1; suricata -V | head -1; snort -V 2>&1 | grep -m1 -i version | sed "s/^ *o\"  )~ *//"; command -v OpenGFW >/dev/null && echo "OpenGFW: $(command -v OpenGFW)"; python3 -c "import scapy, onnxruntime, sklearn, pandas, matplotlib; print(\"python packages: ok\")"'

art_say "2. PCAP mode: SNI filter on the scenario-03 PCAP (expect 500 resets, 0 errors)"
art_run sh -c 'censorlab -c experiments/03_tls_sni/censor.toml pcap experiments/03_tls_sni/pcap/test.pcap 10.0.0.1 > /tmp/smoke.out 2>&1; echo "resets: $(grep -c "Ok(Reset" /tmp/smoke.out)"; echo "errors: $(grep -ci "error" /tmp/smoke.out)"; tail -1 /tmp/smoke.out'

art_say "3. Static analysis of the Wu et al. CensorLang program (expect 528 B allocated, 268 B touched, 80 ops, 3 regex)"
art_run censorlab -c experiments/04_shadowsocks/censor_lang.toml analyze experiments/04_shadowsocks/censor.cl

art_say "4. One measured run of scenario 03 with every tool, scored against the labels (expect TPR = TNR = 1.0 everywhere)"
art_run bash experiments/03_tls_sni/scripts/run_showcase.sh 1 > /dev/null
art_run sh -c 'python3 experiments/03_tls_sni/scripts/analyze.py > /dev/null; python3 -c "
import json
a = json.load(open(\"experiments/03_tls_sni/results/accuracy.json\"))
print(f\"{\"tool\":<12}{\"tpr\":>6}{\"tnr\":>6}{\"tp\":>5}{\"fn\":>5}{\"fp\":>5}{\"tn\":>5}\")
for r in a[\"rows\"]:
    print(f\"{r[\"tool\"]:<12}{r[\"tpr\"]:>6}{r[\"tnr\"]:>6}{r[\"tp\"]:>5}{r[\"fn\"]:>5}{r[\"fp\"]:>5}{r[\"tn\"]:>5}\")"'
echo
echo "smoke test finished"
