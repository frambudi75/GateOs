FROM golang:1.22-bookworm AS builder
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=linux go build -o /out/gateosd ./cmd/gateosd

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    nftables \
    dnsmasq \
    iproute2 \
    ethtool \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /out/gateosd /usr/local/bin/gateosd
WORKDIR /var/lib/gateos
EXPOSE 8443

ENTRYPOINT ["/usr/local/bin/gateosd", "-config", "/var/lib/gateos/config.json", "-listen", ":8443"]
