#!/usr/bin/env bash
# Installs the Debian/Ubuntu packages needed to build RustVNC. Run as root.
set -euo pipefail

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends \
  build-essential \
  libclang-dev \
  libdbus-1-dev \
  libpipewire-0.3-dev \
  libwayland-dev \
  libx11-dev \
  libxcb1-dev \
  libxkbcommon-dev \
  pkg-config
