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

# Rebuild when the version changes. The binary embeds VERSION, so a plain
# `make build` after `make build VERSION=x` would otherwise keep the old one.
# The stamp is rewritten only when its content changes, so the recipe runs
# every time while dependents rebuild only on a real version switch.
VERSION_STAMP = bin/.version

GO_SRCS = $(shell find cmd internal -name '*.go' 2>/dev/null)

.PHONY: all build test vet fmt clean pam install install-bin install-pam install-units install-docs config-examples release FORCE

all: build

build: bin/pcd bin/pcweb

$(VERSION_STAMP): FORCE
	@mkdir -p bin
	@printf '%s\n' "$(VERSION)" | cmp -s - $@ || printf '%s\n' "$(VERSION)" > $@

bin/pcd: $(GO_SRCS) go.mod Makefile $(VERSION_STAMP)
	@mkdir -p bin
	CGO_ENABLED=$(CGO_ENABLED) $(GO) build -trimpath -ldflags "-X main.version=$(VERSION)" -o $@ ./cmd/pcd

bin/pcweb: $(GO_SRCS) go.mod Makefile $(VERSION_STAMP)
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
	install -Dm0644 packaging/systemd/parental-control-pam.socket $(DESTDIR)$(SYSTEMD_DIR)/parental-control-pam.socket
	install -Dm0644 packaging/systemd/parental-control-web.service $(DESTDIR)$(SYSTEMD_DIR)/parental-control-web.service

install-docs:
	install -Dm0644 README.md $(DESTDIR)/usr/share/doc/parental-control/README.md
	install -Dm0644 CHANGELOG.md $(DESTDIR)/usr/share/doc/parental-control/CHANGELOG.md
	install -Dm0644 docs/SECURITY.md $(DESTDIR)/usr/share/doc/parental-control/SECURITY.md
	install -Dm0644 docs/STATUS.md $(DESTDIR)/usr/share/doc/parental-control/STATUS.md

config-examples:
	install -d -m0755 $(DESTDIR)/etc/parental-control
	test -e $(DESTDIR)/etc/parental-control/config.toml || install -m0640 config/config.toml.example $(DESTDIR)/etc/parental-control/config.toml
	test -e $(DESTDIR)/etc/parental-control/web.toml || install -m0640 config/web.toml.example $(DESTDIR)/etc/parental-control/web.toml
	@if getent group parental-control-web >/dev/null 2>&1; then \
		if [ "$$(id -u)" -eq 0 ]; then \
			chgrp parental-control-web $(DESTDIR)/etc/parental-control/web.toml; \
		fi; \
		chmod 0640 $(DESTDIR)/etc/parental-control/web.toml; \
	else \
		echo "warning: group parental-control-web missing; pcweb cannot read web.toml" >&2; \
	fi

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
	@set -e; \
	mkdir -p "$(RELEASE_DIR)"; \
	tmp=$$(mktemp -d); \
	trap 'rm -rf "$$tmp"' EXIT; \
	stage="$$tmp/parental-control_$(VERSION)_linux_$(ARCH)"; \
	install -d -m0755 \
		"$$stage/bin" \
		"$$stage/lib/security" \
		"$$stage/etc/pam.d" \
		"$$stage/etc/systemd/system" \
		"$$stage/etc/parental-control" \
		"$$stage/share/doc/parental-control" \
		"$$stage/share/pam-configs"; \
	install -m0755 bin/pcd bin/pcweb "$$stage/bin/"; \
	install -m0644 pam/pam_parentalcontrol.so "$$stage/lib/security/"; \
	install -m0644 packaging/pam.d/parental-control "$$stage/etc/pam.d/"; \
	install -m0644 packaging/pam-configs/parental-control "$$stage/share/pam-configs/"; \
	install -m0644 packaging/systemd/parental-control.service packaging/systemd/parental-control-pam.socket packaging/systemd/parental-control-web.service "$$stage/etc/systemd/system/"; \
	install -m0644 config/config.toml.example config/web.toml.example "$$stage/etc/parental-control/"; \
	install -m0644 README.md CHANGELOG.md docs/SECURITY.md docs/STATUS.md "$$stage/share/doc/parental-control/"; \
	install -m0755 scripts/install-release.sh "$$stage/install.sh"; \
	install -m0644 packaging/release/Makefile "$$stage/Makefile"; \
	printf '%s\n' "$(VERSION)" > "$$stage/VERSION"; \
	tar -C "$$tmp" -czf "$(RELEASE_DIR)/parental-control_$(VERSION)_linux_$(ARCH).tar.gz" "parental-control_$(VERSION)_linux_$(ARCH)"; \
	rm -rf "$(RELEASE_STAGE)"; \
	tar -C "$(RELEASE_DIR)" -xzf "$(RELEASE_DIR)/parental-control_$(VERSION)_linux_$(ARCH).tar.gz"; \
	( cd "$(RELEASE_DIR)" && sha256sum "parental-control_$(VERSION)_linux_$(ARCH).tar.gz" > SHA256SUMS ); \
	echo "release: $(RELEASE_DIR)/parental-control_$(VERSION)_linux_$(ARCH).tar.gz"
