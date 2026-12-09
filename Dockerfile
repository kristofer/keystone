# syntax=docker/dockerfile:1

# Build a static binary. modernc.org/sqlite is pure Go, so CGO is not needed.
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/keystone . \
 && mkdir -p /out/data

# Minimal runtime: no shell, runs as the unprivileged "nonroot" user (65532).
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/keystone /keystone
COPY --from=build --chown=65532:65532 /out/data /data
ENV KEYSTONE_ADDR=:9210 \
    KEYSTONE_DB=/data/keystone.db
VOLUME ["/data"]
EXPOSE 9210
USER nonroot:nonroot
ENTRYPOINT ["/keystone"]
