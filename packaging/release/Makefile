# Makefile shipped inside the release archive.
#
# The archive is already built; these targets only install it.
# From the extracted directory:
#
#   sudo make install
#   make install DESTDIR=/tmp/stage      # no root needed
#
# Equivalent to: sudo ./install.sh
PREFIX ?= /usr/local
DESTDIR ?=

.PHONY: install help

help:
	@echo "Parental Control release archive"
	@echo
	@echo "Targets:"
	@echo "  make install                 install to $(PREFIX) (needs root)"
	@echo "  make install DESTDIR=DIR     stage under DIR without root"
	@echo
	@echo "The same installer is available directly:"
	@echo "  sudo ./install.sh [--prefix DIR] [--destdir DIR] [--pam-dir DIR]"

install:
	@if [ -n "$(DESTDIR)" ]; then \
		./install.sh --prefix "$(PREFIX)" --destdir "$(DESTDIR)"; \
	else \
		./install.sh --prefix "$(PREFIX)"; \
	fi
