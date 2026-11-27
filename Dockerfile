# syntax=docker/dockerfile:1
# WEB_IMAGE supplies the built webmail and admin console (see the
# rustpost-web repository). The default is an empty placeholder, so a local
# build works without registry access; mount the files instead in that case.
ARG WEB_IMAGE=empty-web

FROM debian:trixie-slim AS empty-web
RUN mkdir -p /webmail /admin

FROM ${WEB_IMAGE} AS web

FROM rust:1.99.1-trixie AS build
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p rustpost \
    && cp target/release/rustpost /rustpost

FROM debian:trixie-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --home /var/lib/rustpost --create-home rustpost
COPY --from=build /rustpost /usr/local/bin/rustpost
COPY --from=web /webmail /srv/webmail
COPY --from=web /admin /srv/admin
USER rustpost
VOLUME /var/lib/rustpost
ENV RUSTPOST_CONFIG=/etc/rustpost/rustpost.toml
ENTRYPOINT ["rustpost"]
CMD ["serve"]
