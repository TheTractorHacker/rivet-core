# RMM endpoint agent build (Windows and Linux). Requires Go (see go.mod), GNU make/tar and, for `make e2e`, bash.
# Reproducible-build notes are in README.md ("Build") and docs/rmm/AGENT_BUILD.md. No Go on the host:
# run everything inside `docker run golang:<go.mod version>` (see AGENT_BUILD.md).
GO        ?= go
# CI passes VERSION (tag agent-vX.Y.Z -> X.Y.Z, otherwise 0.0.0-dev.<sha>). Locally: make dist VERSION=0.1.0
VERSION   ?= 0.0.0-dev.$(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
COMMIT    ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
# RELEASE_KEYS: comma separated base64 ed25519 release PUBLIC keys compiled in as the update trust anchor (CORE-DS-26); empty = enforcement off.
# The private half is generated and kept OFFLINE (docs/rmm/AGENT_BUILD.md "Release signing key"); it never goes to CI or this repository.
RELEASE_KEYS ?=
# TRUST_KEYS: the instance signing public key(s) that stamp installers for this build (CORE-DS-20); empty = trailer protected by its SHA-256 only.
TRUST_KEYS ?=
# RELEASE_BUILD=1 stamps the binary as a release build: with no trust anchor it refuses every self-update (CORE-AGENT-1, Chain C). CI sets it on agent-v*
# tags and release dispatches only, together with RELEASE_KEYS; dev, test and build-host builds leave it empty and behave as before.
RELEASE_BUILD ?=
LDFLAGS   := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X rivetit-agent/internal/update.EmbeddedReleaseKeys=$(RELEASE_KEYS) -X rivetit-agent/internal/embed.EmbeddedTrustKeys=$(TRUST_KEYS) -X rivetit-agent/internal/update.ReleaseBuild=$(RELEASE_BUILD)
BUILDFLAGS:= -trimpath -buildvcs=false
DIST      := dist
export CGO_ENABLED := 0

.PHONY: check-go all build windows linux tarballs packages msi msi-image test vet lint fuzz e2e clean checksums dist clean-dist syso devtools sim check-release-keys vulncheck vulncheck-binaries

# CI-ONLY release gate (never part of all/build/dist, so dev and PR builds keep working without keys): RELEASE_KEYS/TRUST_KEYS must be well-formed public
# keys, a RELEASE_BUILD=1 build must carry at least one release key, and every binary in $(DIST) must embed them. See scripts/check-release-keys.sh.
check-release-keys:
	RELEASE_KEYS='$(RELEASE_KEYS)' TRUST_KEYS='$(TRUST_KEYS)' RELEASE_BUILD='$(RELEASE_BUILD)' ./scripts/check-release-keys.sh artifacts $(DIST)

all: vet test build

build: windows linux

# CORE-25: refuse to build with a Go older than the go.mod `go` line (stdlib security fixes). The golang:* images set GOTOOLCHAIN=local and
# do not switch toolchains, hence this explicit check.
GO_MIN := $(shell awk '/^go [0-9]/{print $$2; exit}' go.mod)
check-go:
	@v=$$($(GO) env GOVERSION | sed 's/^go//'); \
	  [ "$$(printf '%s\n%s\n' "$(GO_MIN)" "$$v" | sort -V | head -1)" = "$(GO_MIN)" ] || { echo "error: Go $$v is older than the go.mod floor go$(GO_MIN); use a newer toolchain (docker pull golang:$(GO_MIN))" >&2; exit 1; }

windows: check-go
	mkdir -p $(DIST)
	GOOS=windows GOARCH=amd64 $(GO) build $(BUILDFLAGS) -ldflags '$(LDFLAGS)' -o $(DIST)/rivetit-agent-windows-amd64.exe .
	GOOS=windows GOARCH=arm64 $(GO) build $(BUILDFLAGS) -ldflags '$(LDFLAGS)' -o $(DIST)/rivetit-agent-windows-arm64.exe .

# Linux (systemd) agent: static binaries, no cgo.
linux: check-go
	mkdir -p $(DIST)
	GOOS=linux GOARCH=amd64 $(GO) build $(BUILDFLAGS) -ldflags '$(LDFLAGS)' -o $(DIST)/rivetit-agent-linux-amd64 .
	GOOS=linux GOARCH=arm64 $(GO) build $(BUILDFLAGS) -ldflags '$(LDFLAGS)' -o $(DIST)/rivetit-agent-linux-arm64 .

# Reproducible tarballs: <binary as rivetit-agent> + install-linux.sh, fixed order/owner/mtime, gzip without a timestamp.
tarballs: linux
	cp scripts/install-linux.sh $(DIST)/install-linux.sh
	@set -e; for a in amd64 arm64; do \
	  s=$(DIST)/stage-$$a; rm -rf $$s; mkdir -p $$s; \
	  cp $(DIST)/rivetit-agent-linux-$$a $$s/rivetit-agent; cp scripts/install-linux.sh $$s/install-linux.sh; \
	  chmod 0755 $$s/rivetit-agent $$s/install-linux.sh; \
	  tar --sort=name --mtime='UTC 2000-01-01' --owner=0 --group=0 --numeric-owner --format=gnu -C $$s -cf - rivetit-agent install-linux.sh \
	    | gzip -n -9 > $(DIST)/rivetit-agent-linux-$$a.tar.gz; \
	  rm -rf $$s; \
	done

# .deb and .rpm for both architectures with nfpm (https://nfpm.goreleaser.com), run in Docker so the host needs no
# tooling. NOT part of `dist` (packaging tools stamp their own metadata, so they are not compared for reproducibility), but listed in SHA256SUMS: run after
# `dist`, this target rewrites it. The image is pinned by digest (the tag is for people); the container has no network and can write only to the output folder.
# Output: $(DIST)/packages/.
NFPM_IMAGE ?= goreleaser/nfpm:v2.41.1@sha256:ae35b40d48105782d4c29fc392ec5bb81439cc13a40bbd4eeea111e4842f3ca9
packages: linux
	mkdir -p $(DIST)/packages
	rm -f $(DIST)/packages/*.deb $(DIST)/packages/*.rpm
	@set -e; for a in amd64 arm64; do for f in deb rpm; do \
	  docker run --rm -u "$$(id -u):$$(id -g)" -e SOURCE_DATE_EPOCH=946684800 -e VERSION='$(VERSION)' -e ARCH=$$a \
	    -e BIN=$(DIST)/rivetit-agent-linux-$$a --network none \
	    -v "$$PWD":/src:ro -v "$$PWD/$(DIST)/packages":/out -w /src $(NFPM_IMAGE) \
	    package --config packaging/nfpm.yaml --packager $$f --target /out/; \
	done; done
	@if [ -f $(DIST)/SHA256SUMS ]; then $(MAKE) --no-print-directory checksums; fi

# The Windows MSI TEMPLATE (windows/amd64 only: wixl cannot build arm64), built on Linux by msitools wixl in a pinned Docker image, built TWICE and compared
# (byte-identical), table-checked by packaging/msi/build.sh and read back by the Go trailer reader. The server appends the per-client payload to a COPY of it.
# Output: $(DIST)/rivetit-agent-windows-amd64.msi, which `make checksums` adds to SHA256SUMS when it exists. PARSE-CHECKED only, never run on Windows:
# docs/rmm/MSI_VERIFY.md. Needs Docker and Go; part of neither `dist` nor `all`.
MSI_IMAGE ?= rivetit-msitools:0.103-2
msi-image:
	@docker image inspect $(MSI_IMAGE) >/dev/null 2>&1 || docker build -t $(MSI_IMAGE) packaging/msi
msi: windows msi-image
	@set -e; for pass in 1 2; do 	  docker run --rm -u "$$(id -u):$$(id -g)" -v "$$PWD":/src -w /src $(MSI_IMAGE) 	    packaging/msi/build.sh build '$(VERSION)' $(DIST)/rivetit-agent-windows-amd64.exe $(DIST)/.msi-pass$$pass.msi | sed "s/^/[pass $$pass] /"; 	done; 	cmp $(DIST)/.msi-pass1.msi $(DIST)/.msi-pass2.msi && echo "reproducible: the two MSI builds are byte-identical"; 	mv $(DIST)/.msi-pass1.msi $(DIST)/rivetit-agent-windows-amd64.msi; rm -f $(DIST)/.msi-pass2.msi
	RIVETIT_TEST_MSI="$$PWD/$(DIST)/rivetit-agent-windows-amd64.msi" $(GO) test -count=1 -run 'TestRealWixlMSIRoundTrip' ./internal/embed

vet:
	$(GO) vet ./...
	GOOS=windows GOARCH=amd64 $(GO) vet ./...
	GOOS=windows GOARCH=arm64 $(GO) vet ./...

# govulncheck: one mechanism, scripts/check-agent-vulns.sh (pinned version lives there; see docs/rmm/AGENT_SECURITY_SCANNING.md).
# `make vulncheck` = source scan for linux+windows; `make vulncheck-binaries` = binary scan of the built binaries in $(DIST).
vulncheck:
	./scripts/check-agent-vulns.sh source

vulncheck-binaries:
	./scripts/check-agent-vulns.sh binary $(DIST)

# staticcheck is optional: go install honnef.co/go/tools/cmd/staticcheck@latest
lint:
	@command -v staticcheck >/dev/null && staticcheck ./... || echo "staticcheck not installed; skipped"

test:
	CGO_ENABLED=1 $(GO) test -race -count=1 ./...

# TEST/DEV-ONLY binary with the `stamp` command (never part of dist/).
devtools:
	mkdir -p $(DIST)
	$(GO) build $(BUILDFLAGS) -tags devtools -o $(DIST)/rivetit-agent-devtools .

# The RMM load simulator (docs/rmm/CAPACITY.md): a Linux test tool, NOT a release artifact (never in dist checksums). Output: $(DIST)/rmm-sim.
sim:
	mkdir -p $(DIST)
	GOOS=linux GOARCH=amd64 $(GO) build $(BUILDFLAGS) -ldflags '-s -w' -o $(DIST)/rmm-sim ./cmd/rmm-sim

# Regenerate the committed Windows resources (manifest + version info); see winres/gen.sh.
syso:
	./winres/gen.sh

fuzz:
	$(GO) test -run xxx -fuzz=FuzzEmbedded -fuzztime=30s ./internal/embed
	$(GO) test -run xxx -fuzz=FuzzCanonical -fuzztime=30s ./internal/jobs
	$(GO) test -run xxx -fuzz=FuzzDecoders -fuzztime=30s ./internal/api

e2e:
	./e2e/run_e2e.sh

# Checksums cover exactly the release artifacts (no dev tools, no stale files). Packages are listed by file name, without packages/: a release serves all
# files side by side, where `sha256sum --ignore-missing -c SHA256SUMS` would silently skip a name with a folder.
checksums:
	cd $(DIST) && sha256sum rivetit-agent-windows-amd64.exe rivetit-agent-windows-arm64.exe \
	  rivetit-agent-linux-amd64 rivetit-agent-linux-arm64 rivetit-agent-linux-amd64.tar.gz rivetit-agent-linux-arm64.tar.gz install-linux.sh \
	  $(notdir $(wildcard $(DIST)/rivetit-agent-windows-amd64.msi)) > SHA256SUMS
	@set -e; if ls $(DIST)/packages/*.deb >/dev/null 2>&1; then (cd $(DIST)/packages && sha256sum *.deb *.rpm) >> $(DIST)/SHA256SUMS; fi

# Clean, reproducible release set: the two Windows exes, the two Linux binaries, their tarballs, install-linux.sh and SHA256SUMS.
dist: clean-dist build tarballs checksums

clean-dist:
	rm -rf $(DIST)

clean:
	rm -rf $(DIST) e2e/work
