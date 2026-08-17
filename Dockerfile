# Multi-stage, multi-arch build of the stateward CLI. CGO is disabled, so the
# binary is fully static (goleveldb and the hand-rolled readers are pure Go) and
# cross-compiles cleanly — the build stage runs natively on the builder and just
# retargets GOOS/GOARCH, so no emulation is needed to produce an arm64 image.
#
# GOTAGS selects the backend variant:
#   (empty, default)  goleveldb only — dependency-light, the Cosmos default
#   pebble            goleveldb + pebbledb (adds pebble's heavier deps)
# e.g. `docker build --build-arg GOTAGS=pebble -t stateward:pebble .`

FROM --platform=$BUILDPLATFORM golang:1.25 AS build
WORKDIR /src

# Cache module downloads separately from the source layer.
COPY go.mod go.sum ./
RUN go mod download

COPY . .
# TARGETOS/TARGETARCH are provided by buildx (default to the host under a plain
# `docker build`); GOTAGS defaults to the goleveldb-only build.
ARG TARGETOS TARGETARCH
ARG GOTAGS=""
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -tags "$GOTAGS" -trimpath -ldflags="-s -w" -o /out/stateward ./cmd/stateward

# Distroless static (multi-arch base): no shell, no libc, just the binary and CA certs.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/stateward /usr/local/bin/stateward

# Mount the node home read-only at /data and, for census, a writable output dir
# at /out so results persist beyond the container:
#
#   docker run --rm \
#     -v /path/to/node:/data:ro \
#     -v /path/to/results:/out \
#     stateward census --home /data --cache-dir /out
#
# `verify` needs only the read-only input mount.
VOLUME ["/data", "/out"]
ENTRYPOINT ["stateward"]
CMD ["--help"]