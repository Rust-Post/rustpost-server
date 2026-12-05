#!/bin/sh
# Runs the full Rust test suite on Linux against a real PostgreSQL, using
# only Docker. Build output and the cargo cache live in named volumes, so
# nothing is written into the source tree.
#
# Usage: scripts/docker-test.sh
set -eu

cd "$(dirname "$0")/.."
RUST_IMAGE="rust:$(sed -n 's/^channel = "\(.*\)"/\1/p' rust-toolchain.toml)"
# Named after this run, so two runs, or a database someone else started,
# are never removed by mistake.
NET="rustpost-test-$$"
PG="rustpost-test-pg-$$"
S3="rustpost-test-s3-$$"

cleanup() {
    docker rm -f "$PG" "$S3" >/dev/null 2>&1 || true
    docker network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup

docker network create "$NET" >/dev/null
docker run -d --name "$PG" --network "$NET" \
    -e POSTGRES_PASSWORD=rustpost -e POSTGRES_DB=rustpost_test \
    postgres:17 >/dev/null
until docker exec "$PG" pg_isready -q -h 127.0.0.1 -U postgres -d rustpost_test; do sleep 1; done

# The S3 blob backend's tests run against SeaweedFS on the same network.
S3_LOCAL=$(RUSTPOST_S3_CONTAINER="$S3" RUSTPOST_S3_PORT=0 scripts/s3-test.sh)
docker network connect "$NET" "$S3"
S3_URL=$(echo "$S3_LOCAL" | sed "s|^RUSTPOST_TEST_S3_URL=||; s|@127.0.0.1:[0-9]*/|@$S3:8333/|")

# Tests and the end-to-end run each work in schemas of their own.
PG_URL="postgres://postgres:rustpost@$PG:5432/rustpost_test"
docker run --rm --network "$NET" \
    -v "$PWD":/src:ro -w /src \
    -v rustpost-cargo:/usr/local/cargo/registry \
    -v rustpost-target:/target \
    -e CARGO_TARGET_DIR=/target \
    -e CI=1 \
    -e RUSTPOST_TEST_POSTGRES_URL="$PG_URL" \
    -e RUSTPOST_E2E_POSTGRES_URL="$PG_URL" \
    -e RUSTPOST_TEST_S3_URL="$S3_URL" \
    "$RUST_IMAGE" sh -euc "
        cargo test --workspace --no-fail-fast --locked
        cargo build -p rustpost --locked
        python3 -I interop/e2e.py /target/debug/rustpost
        python3 -I interop/caldav.py /target/debug/rustpost
        python3 -I interop/carddav.py /target/debug/rustpost
        python3 -I interop/autoconfig.py /target/debug/rustpost
        python3 -I interop/dane.py /target/debug/rustpost
        python3 -I interop/mcp.py /target/debug/rustpost
    "
