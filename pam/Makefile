# C PAM module. Requires gcc and the PAM headers:
#   Debian/Ubuntu/Zorin: sudo apt install gcc make libpam0g-dev
#   Fedora:              sudo dnf install gcc make pam-devel

CC ?= cc
CFLAGS ?= -O2 -fPIC -Wall -Wextra -Wformat=2 -Werror=format-security \
          -fstack-protector-strong -D_FORTIFY_SOURCE=2
LDFLAGS ?= -Wl,-z,relro,-z,now

TARGET := pam_parentalcontrol.so

# Ubuntu/Debian use a multiarch directory; Fedora and others use /lib64 or /lib.
PAM_MODULE_DIR ?= $(shell pkg-config --variable=securedir pam 2>/dev/null)
ifeq ($(strip $(PAM_MODULE_DIR)),)
PAM_MODULE_DIR := $(shell \
  if [ -d /usr/lib64/security ]; then echo /usr/lib64/security; \
  elif [ -d /usr/lib/$$(gcc -dumpmachine 2>/dev/null)/security ]; then echo /usr/lib/$$(gcc -dumpmachine)/security; \
  elif [ -d /lib/security ]; then echo /lib/security; \
  else echo /usr/lib/security; fi)
endif

.PHONY: all install clean print-dir

all: $(TARGET)

$(TARGET): pam_parentalcontrol.c
	$(CC) $(CFLAGS) $(LDFLAGS) -shared -o $@ $<

install: $(TARGET)
	install -d $(DESTDIR)$(PAM_MODULE_DIR)
	install -m0644 $(TARGET) $(DESTDIR)$(PAM_MODULE_DIR)/$(TARGET)

clean:
	rm -f $(TARGET)

print-dir:
	@echo $(PAM_MODULE_DIR)
