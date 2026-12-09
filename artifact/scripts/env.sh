# env.sh — shared helpers for the artifact scripts.  Sourced, not executed.
#
# The experiments need censorlab, python3 (scapy, onnxruntime, pandas,
# matplotlib, scikit-learn), Zeek, Suricata, Snort, OpenGFW and GNU time, all
# at the versions pinned by flake.lock.  Two ways to get them:
#
#   ARTIFACT_ENV=nix     `nix develop .#experiments` on the host
#   ARTIFACT_ENV=docker  the censorlab-experiments image, built from
#                        docker/Dockerfile (Nix inside Docker)
#
# Unset, nix is used when the host has it, otherwise docker.  Experiments
# 06, 10 and 11 (capture) additionally need Docker on the host in both cases.

ART_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CL="$(cd "$ART_ROOT/.." && pwd)"   # this repository: the censorlab checkout
BUILD_DIR="$ART_ROOT/.build"
EXP_IMAGE="${EXP_IMAGE:-censorlab-experiments}"
NIX=(nix --extra-experimental-features "nix-command flakes")

art_say() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
art_die() { printf 'error: %s\n' "$*" >&2; exit 1; }

art_check_checkout() {
    [ -f "$CL/flake.nix" ] || art_die "$CL is not a censorlab checkout"
    git -C "$CL" rev-parse HEAD >/dev/null 2>&1 \
        || art_die "$CL is not a git checkout (the Nix flake and the Docker build hash need one: git clone, not a tarball)"
    if [ ! -f "$CL/website/3party/bulma/package.json" ]; then
        echo "note: the website/3party submodules are missing; the Docker image" >&2
        echo "      build needs them: git submodule update --init --recursive" >&2
    fi
}

art_detect_env() {
    if [ -z "${ARTIFACT_ENV:-}" ]; then
        if command -v nix >/dev/null 2>&1; then ARTIFACT_ENV=nix
        elif command -v docker >/dev/null 2>&1; then ARTIFACT_ENV=docker
        else art_die "neither nix nor docker found on PATH"; fi
    fi
    case "$ARTIFACT_ENV" in
        nix|docker) ;;
        *) art_die "ARTIFACT_ENV must be nix or docker (got '$ARTIFACT_ENV')" ;;
    esac
    export ARTIFACT_ENV
}

art_have_docker() { command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; }

# Build the censorlab-experiments image exactly as experiments/scripts/run_all_docker.sh
# does, so that script later sees it as up to date.
art_build_exp_image() {
    art_have_docker || art_die "docker is not usable (is the daemon running? is $USER in the docker group?)"
    # shellcheck source=../../docker/build_hash.sh
    source "$CL/docker/build_hash.sh"
    local hash stored
    hash=$(compute_build_hash "$CL" "${DOCKERFILE_SOURCES_NO_EXPERIMENTS[@]}")
    stored=$(docker inspect --format '{{index .Config.Labels "censorlab.build_hash"}}' "$EXP_IMAGE" 2>/dev/null || echo "")
    if [ "$hash" = unknown ] || [ "$hash" != "$stored" ]; then
        art_say "Building the $EXP_IMAGE Docker image (first build: 20–60 min, ~12 GB)"
        docker build -f "$CL/docker/Dockerfile" --build-arg BUILD_HASH="$hash" -t "$EXP_IMAGE" "$CL"
    else
        echo "$EXP_IMAGE image is up to date"
    fi
}

# Files written by the (root) container back to the invoking user.
art_chown_experiments() {
    [ "$ARTIFACT_ENV" = docker ] || return 0
    docker run --rm -v "$CL/experiments:/x" --entrypoint chown "$EXP_IMAGE" \
        -R "$(id -u):$(id -g)" /x >/dev/null 2>&1 || true
}

# art_run CMD... — run CMD in the experiments environment with the censorlab
# checkout as the working directory (every experiment script expects that).
# In the docker environment the checkout's experiments/ is bind-mounted over
# the image's copy; the image's src/, demos/ and tools are the same commit.
art_run() {
    case "$ARTIFACT_ENV" in
        nix)    (cd "$CL" && "${NIX[@]}" develop "$CL#experiments" -c "$@") ;;
        docker) local rc=0
                # shellcheck disable=SC2086
                docker run --rm ${DOCKER_RUN_ARGS:-} \
                    -v "$CL/experiments:/censorlab/experiments" "$EXP_IMAGE" "$@" || rc=$?
                art_chown_experiments
                return $rc ;;
    esac
}

# art_run_here CMD... — like art_run, but with the whole checkout visible
# read-only at its host path (for artifact/scripts/ and artifact/expected/).
art_run_here() {
    case "$ARTIFACT_ENV" in
        nix)    (cd "$CL" && "${NIX[@]}" develop "$CL#experiments" -c "$@") ;;
        docker) docker run --rm -v "$CL:$CL:ro" -w "$CL" "$EXP_IMAGE" "$@" ;;
    esac
}
