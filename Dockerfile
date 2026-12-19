FROM golang:1.27-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS builder

WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o mcpx ./cmd/mcpx

FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
RUN apk add --no-cache ca-certificates \
 && adduser -D -H -u 65532 mcpx
COPY --from=builder /app/mcpx /usr/local/bin/mcpx
COPY mcpx.yaml /etc/mcpx/mcpx.yaml

USER 65532
EXPOSE 8080
ENTRYPOINT ["mcpx"]
CMD ["-c", "/etc/mcpx/mcpx.yaml"]
