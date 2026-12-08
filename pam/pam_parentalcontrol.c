/*
 * pam_parentalcontrol.so
 *
 * Account-management PAM module. It asks the local pcd daemon whether the
 * requested login is inside the account's allowed hours and time budget.
 *
 * Protocol (root-only Unix socket):
 *   "CHECK <username>\n" -> "ALLOW <remaining-seconds> <message>\n"
 *                        -> "DENY <message>\n"
 *
 * Build: see Makefile in this directory (needs libpam headers).
 */

#define _GNU_SOURCE

#include <security/pam_appl.h>
#include <security/pam_modules.h>
#include <security/pam_ext.h>

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#define DEFAULT_SOCKET "/run/parental-control/pam.sock"
#define DEFAULT_EXEMPT "cron,crond,atd"
#define MAX_REPLY 1024

struct options {
    const char *socket_path;
    int timeout_ms;
    int fail_open;
    int debug;
    const char *exempt_services;
};

static void parse_options(int argc, const char **argv, struct options *opts)
{
    for (int i = 0; i < argc; i++) {
        const char *arg = argv[i];
        if (strncmp(arg, "socket=", sizeof("socket=") - 1) == 0) {
            opts->socket_path = arg + sizeof("socket=") - 1;
        } else if (strncmp(arg, "timeout_ms=", sizeof("timeout_ms=") - 1) == 0) {
            long value = strtol(arg + sizeof("timeout_ms=") - 1, NULL, 10);
            if (value > 0 && value <= 10000) {
                opts->timeout_ms = (int)value;
            }
        } else if (strcmp(arg, "fail_open=1") == 0) {
            opts->fail_open = 1;
        } else if (strcmp(arg, "fail_open=0") == 0) {
            opts->fail_open = 0;
        } else if (strcmp(arg, "debug") == 0) {
            opts->debug = 1;
        } else if (strncmp(arg, "exempt_services=", sizeof("exempt_services=") - 1) == 0) {
            opts->exempt_services = arg + sizeof("exempt_services=") - 1;
        }
    }
}

static int username_ok(const char *user)
{
    size_t len = strlen(user);
    if (len == 0 || len > 255) {
        return 0;
    }
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)user[i];
        if (!(isalnum(c) || c == '_' || c == '.' || c == '-' || c == '@')) {
            return 0;
        }
    }
    return 1;
}

static int service_exempt(pam_handle_t *pamh, const char *list)
{
    if (list == NULL || *list == '\0') {
        return 0;
    }
    const void *item = NULL;
    if (pam_get_item(pamh, PAM_SERVICE, &item) != PAM_SUCCESS || item == NULL) {
        return 0;
    }
    const char *service = (const char *)item;
    size_t service_len = strlen(service);

    const char *cursor = list;
    while (*cursor != '\0') {
        const char *comma = strchr(cursor, ',');
        size_t len = comma != NULL ? (size_t)(comma - cursor) : strlen(cursor);
        if (len == service_len && strncmp(cursor, service, len) == 0) {
            return 1;
        }
        if (comma == NULL) {
            break;
        }
        cursor = comma + 1;
    }
    return 0;
}

static int write_full(int fd, const char *buf, size_t len)
{
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        sent += (size_t)n;
    }
    return 0;
}

static int connect_once(const char *path, int timeout_ms)
{
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;

    if (strlen(path) >= sizeof(addr.sun_path)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    strncpy(addr.sun_path, path, sizeof(addr.sun_path) - 1);

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    (void)fcntl(fd, F_SETFD, FD_CLOEXEC);

    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    return fd;
}

static long elapsed_ms(const struct timeval *start)
{
    struct timeval now;
    gettimeofday(&now, NULL);
    return (now.tv_sec - start->tv_sec) * 1000L + (now.tv_usec - start->tv_usec) / 1000L;
}

/*
 * Connect to the daemon. While the socket is missing or refused, keep trying
 * until the timeout budget is spent: at boot the daemon may be starting at the
 * same moment as the login service. This does not weaken fail-closed semantics
 * - if the daemon really is down, the check still fails after the budget.
 */
static int connect_backend(const char *path, int timeout_ms)
{
    struct timeval started;
    gettimeofday(&started, NULL);

    for (;;) {
        int fd = connect_once(path, timeout_ms);
        if (fd >= 0) {
            return fd;
        }
        int saved = errno;
        if (saved != ENOENT && saved != ECONNREFUSED) {
            return -1;
        }
        if (elapsed_ms(&started) >= timeout_ms) {
            errno = saved;
            return -1;
        }
        struct timespec pause = {0, 50 * 1000 * 1000}; /* 50 ms */
        while (nanosleep(&pause, &pause) != 0 && errno == EINTR) {
        }
        errno = saved;
    }
}

static int query_backend(int fd, const char *user, char *reply, size_t cap)
{
    char request[300];
    int n = snprintf(request, sizeof(request), "CHECK %s\n", user);
    if (n < 0 || (size_t)n >= sizeof(request)) {
        return -1;
    }
    if (write_full(fd, request, (size_t)n) != 0) {
        return -1;
    }

    size_t used = 0;
    reply[0] = '\0';
    while (used + 1 < cap) {
        ssize_t r = recv(fd, reply + used, cap - 1 - used, 0);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (r == 0) {
            break;
        }
        used += (size_t)r;
        reply[used] = '\0';
        if (memchr(reply, '\n', used) != NULL) {
            break;
        }
    }
    return used > 0 ? 0 : -1;
}

static void trim(char *s)
{
    size_t len = strlen(s);
    while (len > 0) {
        char c = s[len - 1];
        if (c != '\n' && c != '\r' && c != ' ' && c != '\t') {
            break;
        }
        s[--len] = '\0';
    }
}

static int deny(pam_handle_t *pamh, const char *message)
{
    pam_error(pamh, "Parental control: %s", message);
    pam_syslog(pamh, LOG_NOTICE, "parental-control: denied: %s", message);
    return PAM_PERM_DENIED;
}

PAM_EXTERN int pam_sm_acct_mgmt(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    (void)flags;

    struct options opts = {
        .socket_path = DEFAULT_SOCKET,
        .timeout_ms = 1500,
        .fail_open = 0,
        .debug = 0,
        .exempt_services = DEFAULT_EXEMPT,
    };
    parse_options(argc, argv, &opts);

    const char *user = NULL;
    if (pam_get_user(pamh, &user, NULL) != PAM_SUCCESS || user == NULL || !username_ok(user)) {
        pam_syslog(pamh, LOG_ERR, "parental-control: invalid or missing username");
        return opts.fail_open ? PAM_SUCCESS : PAM_SYSTEM_ERR;
    }

    /*
     * Root is never managed and is the recovery path when a fail-closed hook
     * has no healthy backend. This is not a bypass: authenticating as root
     * still requires root credentials.
     */
    if (strcmp(user, "root") == 0) {
        if (opts.debug) {
            pam_syslog(pamh, LOG_INFO, "parental-control: allowing root (recovery bypass)");
        }
        return PAM_SUCCESS;
    }

    if (service_exempt(pamh, opts.exempt_services)) {
        return PAM_SUCCESS;
    }

    int fd = connect_backend(opts.socket_path, opts.timeout_ms);
    if (fd < 0) {
        int saved = errno;
        if (saved == ENOENT) {
            pam_syslog(pamh, LOG_ERR,
                       "parental-control: %s is still missing after %d ms; pcd is not running "
                       "and this account check fails closed. Start it (systemctl start "
                       "parental-control) or disable the hook with "
                       "'pam-auth-update --disable parental-control' - see the README.",
                       opts.socket_path, opts.timeout_ms);
        } else {
            pam_syslog(pamh, LOG_ERR, "parental-control: connect %s: %s",
                       opts.socket_path, strerror(saved));
        }
        if (!opts.fail_open) {
            pam_error(pamh, "Parental control: backend unavailable");
        }
        return opts.fail_open ? PAM_SUCCESS : PAM_SYSTEM_ERR;
    }

    char reply[MAX_REPLY];
    int rc = query_backend(fd, user, reply, sizeof(reply));
    close(fd);
    if (rc != 0) {
        pam_syslog(pamh, LOG_ERR, "parental-control: no response from %s", opts.socket_path);
        if (!opts.fail_open) {
            pam_error(pamh, "Parental control: backend unavailable");
        }
        return opts.fail_open ? PAM_SUCCESS : PAM_SYSTEM_ERR;
    }

    if (strncmp(reply, "ALLOW", 5) == 0) {
        if (opts.debug) {
            pam_syslog(pamh, LOG_INFO, "parental-control: allowed %s", user);
        }
        return PAM_SUCCESS;
    }
    if (strncmp(reply, "DENY", 4) == 0) {
        char *message = reply + 4;
        while (*message == ' ') {
            message++;
        }
        trim(message);
        return deny(pamh, *message != '\0' ? message : "access denied by schedule");
    }

    pam_syslog(pamh, LOG_ERR, "parental-control: unexpected reply from daemon");
    return opts.fail_open ? PAM_SUCCESS : PAM_SYSTEM_ERR;
}

/*
 * Accounting is handled by logind, so session hooks are no-ops. They exist so
 * that adding the module to a session stack does not fail at load time.
 */
PAM_EXTERN int pam_sm_open_session(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    (void)pamh;
    (void)flags;
    (void)argc;
    (void)argv;
    return PAM_SUCCESS;
}

PAM_EXTERN int pam_sm_close_session(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    (void)pamh;
    (void)flags;
    (void)argc;
    (void)argv;
    return PAM_SUCCESS;
}
