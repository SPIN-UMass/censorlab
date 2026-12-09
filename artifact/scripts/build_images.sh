#!/usr/bin/env bash
# build_images.sh — build and load the Docker images of the live experiments:
#   censorlab-live            experiment 10 (and docker/docker-compose.live.yml)
#   censorlab-circumvention   experiment 11's traffic capture (real Shadowsocks,
#                             obfs4/lyrebird and Snowflake clients and servers)
# Both are defined in flake.nix (packages.docker-live and
# packages.docker-circumvention) with every dependency pinned by flake.lock.
#
# Usage: artifact/scripts/build_images.sh [live|circumvention ...]     (default: both)
#
# With Nix on the host the images are built directly.  Without it, Nix runs
# inside a nixos/nix container; its /nix store persists in the Docker volume
# censorlab-artifact-nix, so later builds are fast.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/env.sh"
art_check_checkout
art_detect_env
art_have_docker || art_die "docker is required to load the images"
NIX_IMAGE="${NIX_IMAGE:-nixos/nix:2.35.6}"
mkdir -p "$BUILD_DIR"

IMAGES=("$@")
[ ${#IMAGES[@]} -eq 0 ] && IMAGES=(live circumvention)

for img in "${IMAGES[@]}"; do
    case "$img" in live|circumvention) ;; *) art_die "unknown image '$img' (live|circumvention)";; esac
    attr="docker-$img"
    tar="$BUILD_DIR/censorlab-$img.tar.gz"
    art_say "Building censorlab-$img ($attr)"
    rm -f "$tar"   # a copy out of the Nix store is read-only; cp cannot overwrite it
    if [ "$ARTIFACT_ENV" = nix ]; then
        "${NIX[@]}" build "$CL#$attr" -o "$BUILD_DIR/result-$attr"
        cp -L "$BUILD_DIR/result-$attr" "$tar" && chmod u+w "$tar"
    else
        # The checkout is mounted at its own host path; the tarball lands in $BUILD_DIR.
        docker run --rm -v censorlab-artifact-nix:/nix -v "$CL:$CL" -w "$CL" "$NIX_IMAGE" \
            sh -c "git config --global --add safe.directory '*' && nix --extra-experimental-features 'nix-command flakes' --option filter-syscalls false \
                       build '.#$attr' -o /tmp/result && cp -L /tmp/result '$tar' && chmod 644 '$tar' && chown $(id -u):$(id -g) '$tar'"
    fi
    art_say "Loading censorlab-$img into Docker"
    docker load < "$tar"
done
docker image ls --format '{{.Repository}}:{{.Tag}}  {{.Size}}' | grep -E '^censorlab-(live|circumvention):' || true
