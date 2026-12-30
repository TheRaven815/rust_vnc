#!/usr/bin/env bash
# Downloads the crates from Cargo.lock and builds the Flatpak offline.
# Extra arguments go to flatpak-builder, for example --user --install.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

WORK="dist/flatpak"
mkdir -p "${WORK}"

# Becomes CARGO_HOME/config.toml in the build, next to the crates-io folder.
cargo vendor --locked "${WORK}/crates" >/dev/null
cat > "${WORK}/config.toml" <<'CONFIG'
[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "/run/build/rustvnc/crates-io"
CONFIG

flatpak-builder --force-clean --install-deps-from=flathub \
  --state-dir="${WORK}/state" "$@" \
  "${WORK}/build" packaging/linux/io.github.rustvnc.Viewer.yml
