FROM rust:1-trixie AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p obscura-server && mkdir /empty

# No shell or package manager; runs as uid 65532.
FROM gcr.io/distroless/cc-debian13:nonroot
COPY --from=build /src/target/release/obscura-server /usr/local/bin/obscura-server
COPY --from=build --chown=65532:65532 /empty /data
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD ["obscura-server", "healthcheck"]
ENTRYPOINT ["obscura-server"]
