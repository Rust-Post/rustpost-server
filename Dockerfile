# syntax=docker/dockerfile:1
FROM rust:1.99.1-trixie AS build
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p rustmail \
    && cp target/release/rustmail /rustmail

FROM debian:trixie-slim
RUN useradd --system --home /var/lib/rustmail --create-home rustmail
COPY --from=build /rustmail /usr/local/bin/rustmail
USER rustmail
VOLUME /var/lib/rustmail
ENV RUSTMAIL_CONFIG=/etc/rustmail/rustmail.toml
ENTRYPOINT ["rustmail"]
CMD ["serve"]
