# Build, test and install the parental-control stack.
# Go commands must work from Linux (including WSL). The C PAM module needs gcc
# and the PAM development headers.

GO        ?= go
CGO_ENABLED ?= 0
VERSION   ?= dev
ARCH      ?= amd64
BIN_DIR   ?= /usr/local/bin
SYSTEMD_DIR ?= /etc/systemd/system
PAM_MODULE_DIR ?=
RELEASE_DIR ?= dist

RELEASE_STAGE = $(RELEASE_DIR)/parental-control_$(VERSION)_linux_$(ARCH)

.PHONY: all build test vet fmt clean pam install install-bin install-pam install-units install-docs config-examples release

all: build

build: bin/pcd bin/pcweb

bin/pcd: $(shell find cmd internal -name '*.go' 2>/dev/null) go.mod Makefile
	@mkdir -p bin
	CGO_ENABLED=$(CGO_ENABLED) $(GO) build -trimpath -ldflags "-X main.version=$(VERSION)" -o $@ ./cmd/pcd

bin/pcweb: $(shell find cmd internal -name '*.go' 2>/dev/null) go.mod Makefile
	@mkdir -p bin
	CGO_ENABLED=$(CGO_ENABLED) $(GO) build -trimpath -ldflags "-X main.version=$(VERSION)" -o $@ ./cmd/pcweb

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

fmt:
	gofmt -l -w .

clean:
	rm -rf bin
	$(MAKE) -C pam clean

pam:
	$(MAKE) -C pam

install: build pam install-bin install-pam install-units install-docs config-examples
	@echo
	@echo "Installed. Next: edit /etc/parental-control/{config,web}.toml, then add"
	@echo "'@include parental-control' to /etc/pam.d/common-account."
	@echo "See README.md for the recovery procedure before changing PAM."

install-bin:
	install -Dm0755 bin/pcd $(DESTDIR)$(BIN_DIR)/pcd
	install -Dm0755 bin/pcweb $(DESTDIR)$(BIN_DIR)/pcweb

install-pam:
	$(MAKE) -C pam install DESTDIR=$(DESTDIR)
	install -Dm0644 packaging/pam.d/parental-control $(DESTDIR)/etc/pam.d/parental-control

install-units:
	install -Dm0644 packaging/systemd/parental-control.service $(DESTDIR)$(SYSTEMD_DIR)/parental-control.service
	install -Dm0644 packaging/systemd/parental-control-web.service $(DESTDIR)$(SYSTEMD_DIR)/parental-control-web.service

install-docs:
	install -Dm0644 README.md $(DESTDIR)/usr/share/doc/parental-control/README.md
	install -Dm0644 docs/SECURITY.md $(DESTDIR)/usr/share/doc/parental-control/SECURITY.md

config-examples:
	install -d -m0755 $(DESTDIR)/etc/parental-control
	test -e $(DESTDIR)/etc/parental-control/config.toml || install -m0640 config/config.toml.example $(DESTDIR)/etc/parental-control/config.toml
	test -e $(DESTDIR)/etc/parental-control/web.toml || install -m0640 config/web.toml.example $(DESTDIR)/etc/parental-control/web.toml

# Build a self-contained release archive:
#   make release VERSION=0.0.2
# The archive includes install.sh and a small Makefile; it does not need Go or
# gcc on the target machine.
release: test
	@case "$(VERSION)" in \
		dev|"") echo "usage: make release VERSION=x.y.z" >&2; exit 2 ;; \
	esac
	$(MAKE) build VERSION=$(VERSION)
	$(MAKE) pam
	rm -rf "$(RELEASE_STAGE)"
	install -d -m0755 \
		"$(RELEASE_STAGE)/bin" \
		"$(RELEASE_STAGE)/lib/security" \
		"$(RELEASE_STAGE)/etc/pam.d" \
		"$(RELEASE_STAGE)/etc/systemd/system" \
		"$(RELEASE_STAGE)/etc/parental-control" \
		"$(RELEASE_STAGE)/share/doc/parental-control"
	install -m0755 bin/pcd bin/pcweb "$(RELEASE_STAGE)/bin/"
	install -m0644 pam/pam_parentalcontrol.so "$(RELEASE_STAGE)/lib/security/"
	install -m0644 packaging/pam.d/parental-control "$(RELEASE_STAGE)/etc/pam.d/"
	install -m0644 packaging/systemd/parental-control.service packaging/systemd/parental-control-web.service "$(RELEASE_STAGE)/etc/systemd/system/"
	install -m0644 config/config.toml.example config/web.toml.example "$(RELEASE_STAGE)/etc/parental-control/"
	install -m0644 README.md docs/SECURITY.md docs/STATUS.md "$(RELEASE_STAGE)/share/doc/parental-control/"
	install -m0755 scripts/install-release.sh "$(RELEASE_STAGE)/install.sh"
	install -m0644 packaging/release/Makefile "$(RELEASE_STAGE)/Makefile"
	printf '%s\n' "$(VERSION)" > "$(RELEASE_STAGE)/VERSION"
	tar -C "$(RELEASE_DIR)" -czf "$(RELEASE_DIR)/parental-control_$(VERSION)_linux_$(ARCH).tar.gz" "parental-control_$(VERSION)_linux_$(ARCH)"
	cd "$(RELEASE_DIR)" && sha256sum "parental-control_$(VERSION)_linux_$(ARCH).tar.gz" > SHA256SUMS
	@echo "release: $(RELEASE_DIR)/parental-control_$(VERSION)_linux_$(ARCH).tar.gz"
