#!/usr/bin/env bash
# check_env.sh — report what this machine provides and whether the artifact
# can run here.  Exits nonzero when neither Nix nor Docker is available.
set -uo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/env.sh"

echo "checkout:      $CL"
echo "artifact dir:  $ART_ROOT"
if [ -f "$CL/flake.nix" ]; then
    echo "censorlab:     $(git -C "$CL" rev-parse --short HEAD) ($(git -C "$CL" log -1 --format=%cd --date=short))"
else
    echo "censorlab:     MISSING — $CL is not a checkout of the censorlab repository"
fi
[ -f "$CL/website/3party/bulma/package.json" ] && echo "website deps:  present" || echo "website deps:  missing (needed only for the Docker image build: git submodule update --init --recursive)"
echo
echo "cpu:    $(grep -m1 'model name' /proc/cpuinfo 2>/dev/null | cut -d: -f2- | sed 's/^ //') × $(nproc 2>/dev/null || echo '?')"
echo "memory: $(awk '/MemTotal/ {printf "%.0f GB", $2/1024/1024}' /proc/meminfo 2>/dev/null)"
echo "disk:   $(df -h --output=avail "$ART_ROOT" 2>/dev/null | tail -1 | tr -d ' ') free at $ART_ROOT"
echo "kernel: $(uname -sr)"
echo
if command -v nix >/dev/null 2>&1; then
    echo "nix:    $(nix --version 2>&1 | head -1)"
else
    echo "nix:    not found"
fi
if command -v docker >/dev/null 2>&1; then
    if docker info >/dev/null 2>&1; then
        echo "docker: $(docker --version) — usable"
        docker compose version >/dev/null 2>&1 && echo "        $(docker compose version)" \
            || echo "        docker compose plugin MISSING (needed by experiments 10 and 11)"
    else
        echo "docker: installed but not usable by $USER (daemon stopped, or not in the docker group)"
    fi
else
    echo "docker: not found (experiments 06, 10 and 11 need it)"
fi
echo
if art_detect_env 2>/dev/null; then
    echo "experiment environment: $ARTIFACT_ENV  (override with ARTIFACT_ENV=nix|docker)"
else
    echo "no usable environment: install Nix (https://nixos.org/download) or Docker"
    exit 1
fi
