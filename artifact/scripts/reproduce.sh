#!/usr/bin/env bash
# reproduce.sh — regenerate every number in the paper and compare it with the
# published values (artifact/expected/results.tex).
#
# Usage: artifact/scripts/reproduce.sh [options]
#   --quick            1 iteration, 1 000 probes, two background mixes, 3 s iperf
#   --iterations N     measured runs per tool in 01–05 and 07 (default 5, as in the paper)
#   --only LIST        comma-separated subset of the steps below
#   --skip LIST        steps to leave out
#   --with-iscx        also use ISCXVPN2016 (BACKGROUND=combined, as in the paper);
#                      needs the manual download described in ARTIFACT-APPENDIX.md
#   --capture          re-record the Shadowsocks/obfs4/Snowflake traffic of
#                      experiment 11 instead of using artifact/data/11_resilience_matrix/
#   --env nix|docker   experiment environment (default: nix if present, else docker)
#
# Steps (in this order):                                    approx. time (paper's VM)
#   build    censorlab, the experiments environment, Docker images  10–60 min (first time)
#   pcap     experiments 01–05, 07 and 09 (PCAP mode)                   10 min
#   06       model extraction (live Tap mode in Docker)                   5 min
#   11       resilience matrix (PCAP mode on the captures)               10 min
#   10       live Tap/NFQ end-to-end (Docker Compose)                    20 min
#   08       real-traffic workloads                 2 h (USTC only) / 4 h (with ISCX)
#   compare  aggregate results.tex and compare it with artifact/expected/results.tex
#
# Output: artifact/runs/<timestamp>/ with the log, the regenerated results.tex and the
# comparison report.  The exit status is that of the comparison.
set -uo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/env.sh"

ITER=5 ITER08=3 PROBES=10000 N_FETCHES=60 NREQ=200 PROBE_N=200 IPERF=5 MIXES="" QUICK=0
BGS="ustc" CAPTURE=0 ONLY="" SKIP=""
while [ $# -gt 0 ]; do
    case "$1" in
        --quick) QUICK=1; ITER=1; ITER08=1; PROBES=1000; N_FETCHES=10; NREQ=50; PROBE_N=50; IPERF=3; MIXES="bg0 bg10k" ;;
        --iterations) ITER="$2"; shift ;;
        --only) ONLY="$2"; shift ;;
        --skip) SKIP="$2"; shift ;;
        --with-iscx) BGS="ustc combined" ;;
        --capture) CAPTURE=1 ;;
        --env) ARTIFACT_ENV="$2"; shift ;;
        -h|--help) sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) art_die "unknown option $1 (see --help)" ;;
    esac
    shift
done

art_check_checkout
art_detect_env
STEPS="build pcap 06 11 10 08 compare"
[ -n "$ONLY" ] && STEPS="${ONLY//,/ }"
want() { case " $STEPS " in *" $1 "*) case ",$SKIP," in *",$1,"*) return 1;; esac; return 0;; esac; return 1; }

# ISCXVPN2016 must be downloaded by hand (registration form); ISCXVPN2016_DIR
# holds archives/NonVPN-PCAPs-0{1,2,3}.zip.  Ingests it once (SHA-256 recorded).
iscx_setup() {
    [ -n "${ISCXVPN2016_DIR:-}" ] || { echo "error: --with-iscx needs ISCXVPN2016_DIR (see ARTIFACT-APPENDIX.md)" >&2; return 1; }
    [ "$ARTIFACT_ENV" = docker ] && export DOCKER_RUN_ARGS="${DOCKER_RUN_ARGS:-} -v $ISCXVPN2016_DIR:$ISCXVPN2016_DIR"
    art_run env ISCXVPN2016_DIR="$ISCXVPN2016_DIR" bash experiments/datasets/fetch_iscxvpn2016.sh
}

START=$(date +%s)
# compare judges the results written since the first reproduce.sh run on this
# checkout (the marker), never the result files committed in the repository;
# delete the marker to start over.
MARKER="$BUILD_DIR/run_started"
mkdir -p "$BUILD_DIR"
if [ "$STEPS" != compare ]; then [ -f "$MARKER" ] || echo "$START" > "$MARKER"; fi
SINCE=$(cat "$MARKER" 2>/dev/null || echo "$START")
RUN_DIR="$ART_ROOT/runs/$(date -u +%Y%m%d-%H%M%SZ)"
mkdir -p "$RUN_DIR"
exec > >(tee -a "$RUN_DIR/reproduce.log") 2>&1
echo "censorlab artifact — reproduce.sh"
echo "environment=$ARTIFACT_ENV steps=[$STEPS] skip=[$SKIP] iterations=$ITER backgrounds=[$BGS] quick=$QUICK"
echo "censorlab commit: $(git -C "$CL" rev-parse HEAD)"
echo "log: $RUN_DIR/reproduce.log"
FAILED=()
step_result() { if [ "$2" -eq 0 ]; then echo "[done] $1"; else echo "[FAILED] $1 (exit $2)"; FAILED+=("$1"); fi; }

need_docker_steps=0
for s in 06 10; do want "$s" && need_docker_steps=1; done
want 11 && [ "$CAPTURE" = 1 ] && need_docker_steps=1
if [ "$need_docker_steps" = 1 ] && ! art_have_docker; then
    art_die "steps 06, 10 and 11 --capture need Docker on the host; skip them with --skip 06,10 or install Docker"
fi

# ---------------------------------------------------------------- build
if want build; then
    art_say "build: experiment environment ($ARTIFACT_ENV)"
    rc=0
    if [ "$ARTIFACT_ENV" = nix ]; then
        "${NIX[@]}" build "$CL#censorlab" --no-link || rc=$?
        [ $rc -eq 0 ] && { art_run censorlab --version || rc=$?; }
    fi
    # Experiment 06 runs in the censorlab-experiments image in both environments.
    if [ $rc -eq 0 ] && { [ "$ARTIFACT_ENV" = docker ] || want 06; }; then
        art_build_exp_image || rc=$?
    fi
    imgs=()
    want 10 && imgs+=(live)
    want 11 && [ "$CAPTURE" = 1 ] && imgs+=(circumvention)
    if [ $rc -eq 0 ] && [ ${#imgs[@]} -gt 0 ]; then
        bash "$ART_ROOT/scripts/build_images.sh" "${imgs[@]}" || rc=$?
    fi
    step_result build $rc
    [ $rc -eq 0 ] || { echo "cannot continue without the environment"; exit 1; }
fi

# ---------------------------------------------------------------- pcap: 01–05, 07, 09
if want pcap; then
    art_say "pcap: experiments 01–05, 07, 09 ($ITER iterations)"
    art_run bash experiments/scripts/run_all.sh "$ITER"; rc=$?
    step_result pcap $rc
fi

# ---------------------------------------------------------------- 06: model extraction
if want 06; then
    art_say "06: model extraction ($PROBES probes, Docker)"
    if [ "$ARTIFACT_ENV" = nix ]; then
        art_run env NUM_PROBES="$PROBES" bash experiments/06_model_extraction/scripts/run_docker.sh; rc=$?
    else
        NUM_PROBES="$PROBES" bash "$CL/experiments/06_model_extraction/scripts/run_docker.sh"; rc=$?
    fi
    step_result 06 $rc
fi

# ---------------------------------------------------------------- 11: resilience matrix
if want 11; then
    art_say "11: resilience matrix (benign control from: $BGS)"
    rc=0
    PCAPS="$CL/experiments/11_resilience_matrix/pcap"
    mkdir -p "$PCAPS"
    if [ "$CAPTURE" = 1 ]; then
        echo "re-recording Shadowsocks, obfs4 and Snowflake traffic ($N_FETCHES fetches per tool)"
        if [ "$ARTIFACT_ENV" = nix ]; then
            art_run env N_FETCHES="$N_FETCHES" bash experiments/11_resilience_matrix/scripts/capture.sh || rc=$?
        else
            N_FETCHES="$N_FETCHES" bash "$CL/experiments/11_resilience_matrix/scripts/capture.sh" || rc=$?
        fi
    else
        echo "using the captures recorded for the paper (data/11_resilience_matrix/)"
        (cd "$ART_ROOT/data/11_resilience_matrix" && sha256sum -c --quiet SHA256SUMS) || rc=$?
        cp "$ART_ROOT"/data/11_resilience_matrix/*.pcap "$PCAPS/" || rc=$?
    fi
    # The benign control is built from the background datasets.
    [ $rc -eq 0 ] && { art_run bash experiments/datasets/fetch_ustc_tfc2016.sh || rc=$?; }
    for bg in $BGS; do
        [ $rc -eq 0 ] || break
        if [ "$bg" = combined ]; then
            iscx_setup || { rc=1; break; }
        fi
        art_run python3 experiments/11_resilience_matrix/scripts/matrix.py --background "$bg" || rc=$?
    done
    step_result 11 $rc
fi

# ---------------------------------------------------------------- 10: live NFQ

if want 10; then
    art_say "10: live Tap/NFQ end-to-end ($NREQ requests, $PROBE_N probes, ${IPERF}s iperf3 per cell)"
    rc=0
    if [ "$ARTIFACT_ENV" = nix ]; then
        art_run bash experiments/10_nfq_end_to_end/scripts/run.sh "$NREQ" "$PROBE_N" "$IPERF" || rc=$?
    else
        # The driver orchestrates Docker Compose on the host; its final
        # analysis step needs python3, which we run in the container instead.
        ALLOW_STALE_IMAGE=1 bash "$CL/experiments/10_nfq_end_to_end/scripts/run.sh" "$NREQ" "$PROBE_N" "$IPERF" || rc=$?
        if [ $rc -ne 0 ] && ! command -v python3 >/dev/null 2>&1; then rc=0; fi
        art_run python3 experiments/10_nfq_end_to_end/scripts/analyze.py || rc=$?
    fi
    step_result 10 $rc
fi

# ---------------------------------------------------------------- 08: real traffic
if want 08; then
    art_say "08: real-traffic workloads (backgrounds: $BGS; $ITER08 iterations${MIXES:+; mixes: $MIXES})"
    rc=0
    for bg in $BGS; do
        [ $rc -eq 0 ] || break
        if [ "$bg" = combined ]; then
            iscx_setup || { rc=1; break; }
        fi
        art_run env BACKGROUND="$bg" bash experiments/08_real_traffic/scripts/prepare.sh || rc=$?
        [ $rc -eq 0 ] && { art_run env BACKGROUND="$bg" ${MIXES:+MIXES="$MIXES"} bash experiments/08_real_traffic/scripts/run.sh "$ITER08" || rc=$?; }
    done
    [ $rc -eq 0 ] && { art_run python3 experiments/08_real_traffic/scripts/analyze.py || rc=$?; }
    step_result 08 $rc
fi

# ---------------------------------------------------------------- compare

if want compare; then
    art_say "compare: aggregate results.tex and compare with the paper"
    rc=0
    art_run python3 experiments/scripts/aggregate_results.py --output experiments/results.tex || rc=$?
    cp "$CL/experiments/results.tex" "$RUN_DIR/results.tex" 2>/dev/null || true
    cmp_args=(--expected "$ART_ROOT/expected/results.tex" --actual "$CL/experiments/results.tex"
              --experiments "$CL/experiments" --started-at "$SINCE")
    [ "$CAPTURE" = 1 ] && cmp_args+=(--recaptured)
    [ "$QUICK" = 1 ] && cmp_args+=(--quick)
    art_run_here python3 "$ART_ROOT/scripts/compare.py" "${cmp_args[@]}" | tee "$RUN_DIR/compare.txt"
    rc=${PIPESTATUS[0]}
    step_result compare $rc
fi

echo
echo "run directory: $RUN_DIR"
if [ ${#FAILED[@]} -gt 0 ]; then
    echo "steps with failures: ${FAILED[*]}"
    exit 1
fi
echo "all requested steps completed"
