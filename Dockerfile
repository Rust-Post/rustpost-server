# syntax=docker/dockerfile:1
# WEB_IMAGE supplies the built webmail and admin console (see the
# rustmail-web repository). The default is an empty placeholder, so a local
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
    cargo build --release --locked -p rustmail \
    && cp target/release/rustmail /rustmail

FROM debian:trixie-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --home /var/lib/rustmail --create-home rustmail
COPY --from=build /rustmail /usr/local/bin/rustmail
COPY --from=web /webmail /srv/webmail
COPY --from=web /admin /srv/admin
USER rustmail
VOLUME /var/lib/rustmail
ENV RUSTMAIL_CONFIG=/etc/rustmail/rustmail.toml
ENTRYPOINT ["rustmail"]
CMD ["serve"]
