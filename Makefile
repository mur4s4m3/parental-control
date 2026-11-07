# Build, test and install the parental-control stack.
# Go commands must work from Linux (including WSL). The C PAM module needs gcc
# and the PAM development headers.

GO        ?= go
CGO_ENABLED ?= 0
VERSION   ?= dev
BIN_DIR   ?= /usr/local/bin
SYSTEMD_DIR ?= /etc/systemd/system
PAM_MODULE_DIR ?=

.PHONY: all build test vet fmt clean pam install install-bin install-pam install-units install-docs config-examples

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
