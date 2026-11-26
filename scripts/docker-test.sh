#!/bin/sh
# Runs the full Rust test suite on Linux against a real PostgreSQL, using
# only Docker. Build output and the cargo cache live in named volumes, so
# nothing is written into the source tree.
#
# Usage: scripts/docker-test.sh
set -eu

cd "$(dirname "$0")/.."
RUST_IMAGE="rust:$(sed -n 's/^channel = "\(.*\)"/\1/p' rust-toolchain.toml)"
NET=rustmail-test
PG=rustmail-test-pg

cleanup() {
    docker rm -f "$PG" >/dev/null 2>&1 || true
    docker network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup

docker network create "$NET" >/dev/null
docker run -d --name "$PG" --network "$NET" \
    -e POSTGRES_PASSWORD=rustmail -e POSTGRES_DB=rustmail_test \
    postgres:17 >/dev/null
until docker exec "$PG" pg_isready -q -U postgres -d rustmail_test; do sleep 1; done
docker exec "$PG" psql -q -U postgres -c 'CREATE DATABASE rustmail_e2e'

PG_URL="postgres://postgres:rustmail@$PG:5432"
docker run --rm --network "$NET" \
    -v "$PWD":/src:ro -w /src \
    -v rustmail-cargo:/usr/local/cargo/registry \
    -v rustmail-target:/target \
    -e CARGO_TARGET_DIR=/target \
    -e CI=1 \
    -e RUSTMAIL_TEST_POSTGRES_URL="$PG_URL/rustmail_test" \
    "$RUST_IMAGE" sh -euc "
        cargo test --workspace --no-fail-fast --locked
        cargo build -p rustmail --locked
        python3 -I interop/e2e.py /target/debug/rustmail
        python3 -I interop/e2e.py /target/debug/rustmail --postgres $PG_URL/rustmail_e2e
    "
