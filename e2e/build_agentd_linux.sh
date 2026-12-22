#!/usr/bin/env bash
# Reproducible x86_64 Linux build of the horos-agentd daemon.
#
# Usage: e2e/build_agentd_linux.sh <outdir>
#
# Builds agentd in a pinned rust image under Docker on this Apple-silicon
# host. Docker's qemu amd64 emulation segfaults recent rustc, so the build
# runs natively (arm64) and cross-links to x86_64-unknown-linux-musl via
# zig (cargo-zigbuild); if that fails it falls back to
# x86_64-unknown-linux-gnu with a cross gcc and says so. The binary lands
# in <outdir>/horos-agentd with a .sha256 sidecar. The cargo registry,
# target dir and zig live under <outdir>/cargo-cache so rebuilds are fast;
# nothing is written into the repo.
#
# HOROS_AGENTD_BUILD_TAG=<tag> (optional) is passed to the build, so the
# daemon reports version <ver>+<tag>: a distinct binary for the upgrade check.
# Use a separate <outdir> per tag.
set -euo pipefail

IMAGE="rust:1.95-bookworm"
BIN="horos-agentd"
ZIG_URL="https://ziglang.org/download/0.13.0/zig-linux-aarch64-0.13.0.tar.xz"

if [ $# -ne 1 ]; then
    echo "usage: $0 <outdir>" >&2
    exit 2
fi
mkdir -p "$1"
OUTDIR="$(cd "$1" && pwd)"

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="$REPO/agentd"
[ -f "$SRC/Cargo.toml" ] || { echo "no agentd/Cargo.toml next to $REPO" >&2; exit 1; }

CACHE="$OUTDIR/cargo-cache"
mkdir -p "$CACHE/registry" "$CACHE/target" "$CACHE/zig"

BUILD_NAME="horos-agentd-build-$$"   # per-run: cleanup only ever removes the container this script started

run_build() {
    docker rm -f "$BUILD_NAME" >/dev/null 2>&1 || true
    docker run --rm --name "$BUILD_NAME" --cpus 6 --memory 8g --platform linux/arm64 \
        -v "$SRC:/src:ro" \
        -v "$CACHE/registry:/cargo-registry" \
        -v "$CACHE/target:/cargo-target" \
        -v "$CACHE/zig:/zig" \
        -v "$OUTDIR:/out" \
        -e CARGO_HOME=/cargo-registry \
        -e CARGO_TARGET_DIR=/cargo-target \
        -e RUST_MIN_STACK=16777216 \
        -e HOROS_AGENTD_BUILD_TAG="${HOROS_AGENTD_BUILD_TAG:-}" \
        "$IMAGE" \
        bash -euo pipefail -c '
            if [ "$1" = zig ]; then
                [ -x /zig/zig ] || {
                    curl -sL "'"$ZIG_URL"'" | tar -xJ -C /zig --strip-components=1
                }
                export PATH=/zig:$PATH
                rustup target add x86_64-unknown-linux-musl >/dev/null
                command -v cargo-zigbuild >/dev/null 2>&1 || cargo install cargo-zigbuild --locked --root /cargo-registry >/dev/null
                export PATH=/cargo-registry/bin:$PATH
                cargo zigbuild --release --locked --target x86_64-unknown-linux-musl --manifest-path /src/Cargo.toml
                OUT=/cargo-target/x86_64-unknown-linux-musl/release/'"$BIN"'
            else
                apt-get update -qq
                apt-get install -y -qq --no-install-recommends gcc-x86-64-linux-gnu libc6-dev-amd64-cross >/dev/null
                rustup target add x86_64-unknown-linux-gnu >/dev/null
                CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc \
                    cargo build --release --locked --target x86_64-unknown-linux-gnu --manifest-path /src/Cargo.toml
                OUT=/cargo-target/x86_64-unknown-linux-gnu/release/'"$BIN"'
            fi
            cp "$OUT" /out/'"$BIN"'.tmp
        ' _ "$1"
}

if ! run_build zig; then
    echo "NOTE: musl (zig) build failed; falling back to x86_64-unknown-linux-gnu" >&2
    run_build gnu
    TARGET="x86_64-unknown-linux-gnu"
else
    TARGET="x86_64-unknown-linux-musl"
fi

mv "$OUTDIR/$BIN.tmp" "$OUTDIR/$BIN"
chmod +x "$OUTDIR/$BIN"

SHA="$(shasum -a 256 "$OUTDIR/$BIN" | awk '{print $1}')"
printf '%s  %s\n' "$SHA" "$BIN" > "$OUTDIR/$BIN.sha256"

echo "target: $TARGET"
echo "binary: $OUTDIR/$BIN"
echo "sha256: $SHA"