BINARY := stateward
IMAGE  := stateward

# v1.2.3 on a tag, v1.2.3-4-gabcdef between tags, gabcdef with no tags. Tags the
# docker image.
VERSION := $(shell git describe --tags --dirty --always 2>/dev/null || echo "dev")

# Add `-X main.Version=$(VERSION)` to LDFLAGS once cmd/stateward has a Version var.
LDFLAGS     := -s -w
BUILD_FLAGS := -trimpath -ldflags '$(LDFLAGS)'

# Integration test inputs (build-tagged; needs a real on-disk snapshot). The DB
# path MUST be absolute — `go test` runs with CWD set to the package directory.
STATEWARD_TEST_DB      ?=
STATEWARD_TEST_APPHASH ?=
STATEWARD_TEST_STORE   ?=

.PHONY: build
build:
	CGO_ENABLED=0 go build $(BUILD_FLAGS) -o $(BINARY) ./cmd/stateward/

# Same binary, with pebbledb support compiled in (pulls in the heavy pebble deps).
.PHONY: build-pebble
build-pebble:
	CGO_ENABLED=0 go build -tags pebble $(BUILD_FLAGS) -o $(BINARY) ./cmd/stateward/

# Unit tests + fuzz seed corpus + the consensus golden, race-enabled. The
# build-tagged integration test is NOT included here (see `integration`).
.PHONY: test
test:
	go test -count=1 -race ./...

# Short fuzzing smoke over each decoder target (on top of the seed corpus run by
# `make test`). A discovered crasher is written to istore/testdata/fuzz/.
.PHONY: fuzz
fuzz:
	@for t in FuzzDecodeCommitInfo FuzzDecodeInt64Value FuzzDecodeLegacyNode FuzzDecodeV1Node; do \
		echo "== fuzzing $$t =="; \
		go test -run='^$$' -fuzz="^$$t$$" -fuzztime=20s ./istore/ || exit 1; \
	done

# End-to-end verification against a real snapshot. Requires an ABSOLUTE
# STATEWARD_TEST_DB; STATEWARD_TEST_APPHASH (optional) seals against a header.
#   make integration STATEWARD_TEST_DB=$(realpath ~/.gaia/data/application.db) \
#                     STATEWARD_TEST_APPHASH=<hex>
.PHONY: integration
integration:
	@test -n "$(STATEWARD_TEST_DB)" || { echo "set STATEWARD_TEST_DB to an ABSOLUTE application.db path"; exit 2; }
	STATEWARD_TEST_DB=$(STATEWARD_TEST_DB) \
	STATEWARD_TEST_APPHASH=$(STATEWARD_TEST_APPHASH) \
	STATEWARD_TEST_STORE=$(STATEWARD_TEST_STORE) \
	go test -tags integration -run Integration ./verify/

.PHONY: lint
lint:
	golangci-lint run

.PHONY: lint-clean
lint-clean:
	golangci-lint cache clean
	golangci-lint run

# Everything CI runs, locally: compile both variants, vet the build-tagged files,
# race-test, and lint. Run before pushing.
.PHONY: check
check:
	go build ./...
	go build -tags pebble ./...
	go vet -tags pebble,integration ./...
	go test -count=1 -race ./...
	golangci-lint run

# The published image (publish-image.yml) is the "complete" build — both backends
# (goleveldb + pebbledb) in one image, so it reads any snapshot. This matches it.
.PHONY: docker-build
docker-build:
	docker build --build-arg GOTAGS=pebble -t $(IMAGE):$(VERSION) -t $(IMAGE):latest .

# Local dry-run of the release: builds all archives into dist/ (no publish).
# A real release is `git tag vX.Y.Z && git push --tags` → the release workflow.
.PHONY: snapshot
snapshot:
	goreleaser release --snapshot --clean

.PHONY: clean
clean:
	rm -f $(BINARY)
	rm -rf dist/