FROM golang:1.27.3 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY quic ./quic
COPY hq ./hq
COPY h3 ./h3
COPY udp ./udp
COPY internal/tlsinterop ./internal/tlsinterop
COPY cmd/quicclient ./cmd/quicclient
COPY cmd/quicserver ./cmd/quicserver
RUN CGO_ENABLED=0 go build -trimpath -o /quicclient ./cmd/quicclient && \
    CGO_ENABLED=0 go build -trimpath -o /quicserver ./cmd/quicserver

FROM martenseemann/quic-network-simulator-endpoint:latest
COPY --from=build /quicclient /quicserver /usr/local/bin/
COPY run_endpoint.sh /run_endpoint.sh
ENTRYPOINT ["/run_endpoint.sh"]
