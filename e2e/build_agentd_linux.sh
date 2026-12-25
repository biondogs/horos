#!/usr/bin/env bash
# Local Linux builds of the horos-agentd daemon, x86_64 and aarch64 (static musl), in a pinned rust image under Docker.
#
# Usage: e2e/build_agentd_linux.sh [--test] <outdir>
#
# --test runs clippy and the daemon's test suite on Linux first; a failure stops the build.
# <outdir> gets horos-agentd-<target> for both targets, each after its own self-test, and the PINNED.json the plugin
# reads: copy the three files to <HERMES_HOME>/plugin-data/horos/agentd/. <outdir>/horos-agentd (+ .sha256) is the
# x86_64 build again, under the name the e2e suites take. The cargo registry and target dirs live in the Docker volume
# horos-agentd-cargo so rebuilds are fast (not in a macOS folder: rustc maps files there and dies of SIGBUS); nothing is
# written into the repo.
#
# HOROS_AGENTD_BUILD_TAG=<tag> (optional) is passed to the build, so the daemon reports version <ver>+<tag>: a distinct
# binary for the upgrade check. Use a separate <outdir> per tag.
set -euo pipefail

IMAGE="rust:1.95-bookworm"
BIN="horos-agentd"
TARGETS="x86_64-unknown-linux-musl aarch64-unknown-linux-musl"

RUN_TESTS=
if [ "${1:-}" = --test ]; then RUN_TESTS=1; shift; fi
if [ $# -ne 1 ]; then
    echo "usage: $0 [--test] <outdir>" >&2
    exit 2
fi
mkdir -p "$1"
OUTDIR="$(cd "$1" && pwd)"
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/agentd"
rm -f "$OUTDIR/PINNED.json"

docker run --rm --init --cpus 8 --memory 8g \
    -v "$SRC:/src:ro" -v "$OUTDIR:/out" -v horos-agentd-cargo:/cargo -w /src \
    -e CARGO_HOME=/cargo/registry -e CARGO_TARGET_DIR=/cargo/target \
    -e CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
    -e CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
    -e HOROS_AGENTD_BUILD_TAG="${HOROS_AGENTD_BUILD_TAG:-}" \
    -e BIN="$BIN" -e TARGETS="$TARGETS" -e RUN_TESTS="$RUN_TESTS" \
    "$IMAGE" bash -euo pipefail -c '
        export PATH=/usr/local/cargo/bin:$PATH
        if [ -n "$RUN_TESTS" ]; then
            rustup component add clippy >/dev/null 2>&1
            cargo clippy --locked --all-targets -- -D warnings
            HOROS_AGENTD_BUILD_TAG= cargo test --locked
        fi
        rustup target add $TARGETS >/dev/null 2>&1
        cargo build --release --locked $(printf -- "--target %s " $TARGETS)
        pins=
        for target in $TARGETS; do
            file="$BIN-$target"
            cp "$CARGO_TARGET_DIR/$target/release/$BIN" "/out/$file"
            sha=$(sha256sum "/out/$file" | cut -d" " -f1)
            "/out/$file" self-test --expect-sha256 "$sha" >/dev/null
            pins="$pins${pins:+, }\"$target\": {\"sha256\": \"$sha\", \"file\": \"$file\"}"
        done
        version=$("/out/$file" version | cut -d" " -f2)
        printf "{\"version\": \"%s\", \"targets\": {%s}}\n" "$version" "$pins" > /out/PINNED.json
    '

cp "$OUTDIR/$BIN-x86_64-unknown-linux-musl" "$OUTDIR/$BIN"
(cd "$OUTDIR" && shasum -a 256 "$BIN" > "$BIN.sha256" && shasum -a 256 "$BIN"-*-musl && cat PINNED.json)
