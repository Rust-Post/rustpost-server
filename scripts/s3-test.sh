#!/bin/sh
# Starts an S3-compatible server for the S3 blob backend's tests: SeaweedFS
# (Apache-2.0) in Docker, with one access key and an empty bucket. Prints
# the variable the tests read, so either of these works:
#
#   eval "$(scripts/s3-test.sh)" && cargo test -p rp-blob
#   scripts/s3-test.sh >> "$GITHUB_ENV"          # CI
#
# scripts/s3-test.sh stop removes the container again. The key is fixed and
# the server listens on loopback only: it is for tests, never for mail.
set -eu

NAME="${RUSTPOST_S3_CONTAINER:-rustpost-test-s3}"
PORT="${RUSTPOST_S3_PORT:-58333}"
IMAGE="chrislusf/seaweedfs:4.55"
BUCKET="rustpost-test"
KEY="rustposttest"
SECRET="rustpost-test-secret-key"

if [ "${1:-}" = "stop" ]; then
    docker rm -f "$NAME" >/dev/null 2>&1 || true
    exit 0
fi

docker rm -f "$NAME" >/dev/null 2>&1 || true
CONFIG="{\"identities\":[{\"name\":\"rustpost\",\"credentials\":[{\"accessKey\":\"$KEY\",\"secretKey\":\"$SECRET\"}],\"actions\":[\"Admin\",\"Read\",\"Write\",\"List\",\"Tagging\"]}]}"
# The identity file is written inside the container, so nothing on the
# host needs to be mounted.
docker run -d --name "$NAME" -p "127.0.0.1:$PORT:8333" --entrypoint sh "$IMAGE" -c \
    "printf '%s' '$CONFIG' > /tmp/s3.json && exec weed server -dir=/data -s3 -s3.config=/tmp/s3.json" \
    >/dev/null

# The bucket can be created once the filer answers.
tries=0
until echo "s3.bucket.create -name $BUCKET" | docker exec -i "$NAME" weed shell 2>/dev/null \
    | grep -q "created bucket\|already exists"; do
    tries=$((tries + 1))
    if [ "$tries" -gt 60 ]; then
        echo "SeaweedFS did not come up; docker logs $NAME" >&2
        exit 1
    fi
    sleep 1
done

echo "RUSTPOST_TEST_S3_URL=http://$KEY:$SECRET@127.0.0.1:$PORT/$BUCKET"
