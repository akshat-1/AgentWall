/*
 * AgentWall native shell shim (optional fast path; the Python shim is the fallback).
 *
 * Stands in for sh/bash/zsh inside a wrapped session: asks the supervisor over the
 * AF_UNIX control socket whether the shell may run, then runs the real shell as a
 * child, forwards signals, reports the exit code and exits with the child's status.
 *
 * Session config (socket, session id, fail mode, timeout, real-shell map) is appended
 * to this binary as a trailer when AgentWall copies it into the read-only session
 * runtime dir, so environment variables cannot redirect it. Fallback: <exe dir>/shim.conf.
 *
 * Supervisor replies use the compact "kv" format: fields separated by 0x1f:
 *   allow(1|0) US event_id US grant US rule_id US reason US unset_env(comma list) LF
 *
 * Must stay dependency-free C99 + POSIX (Linux, macOS).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif

extern char **environ;

#define MAGIC "AWSHIM01"
#define MAX_REAL 32
#define US '\x1f'

/* ------------------------------------------------------------------ string builder */
typedef struct { char *p; size_t n, cap; } sb;

static void sb_put(sb *b, const char *s, size_t n) {
    if (b->n + n + 1 > b->cap) {
        size_t cap = b->cap ? b->cap : 1024;
        while (cap < b->n + n + 1) cap *= 2;
        char *np = realloc(b->p, cap);
        if (!np) { fputs("agentwall: out of memory\n", stderr); _exit(126); }
        b->p = np; b->cap = cap;
    }
    memcpy(b->p + b->n, s, n);
    b->n += n;
    b->p[b->n] = 0;
}
static void sb_puts(sb *b, const char *s) { sb_put(b, s, strlen(s)); }
static void sb_json(sb *b, const char *s, size_t n) {
    if (!s) { sb_puts(b, "null"); return; }
    sb_put(b, "\"", 1);
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        char esc[8];
        if (c == '"') sb_put(b, "\\\"", 2);
        else if (c == '\\') sb_put(b, "\\\\", 2);
        else if (c == '\n') sb_put(b, "\\n", 2);
        else if (c == '\r') sb_put(b, "\\r", 2);
        else if (c == '\t') sb_put(b, "\\t", 2);
        else if (c < 0x20 || c == 0x7f) { snprintf(esc, sizeof esc, "\\u%04x", c); sb_put(b, esc, 6); }
        else sb_put(b, (const char *)&s[i], 1);
    }
    sb_put(b, "\"", 1);
}
static void sb_jstr(sb *b, const char *s) { sb_json(b, s, s ? strlen(s) : 0); }

/* ------------------------------------------------------------------ config */
static char *cfg_sock, *cfg_session, *cfg_fail = "closed";
static double cfg_timeout = 0;
static char *real_names[MAX_REAL], *real_paths[MAX_REAL];
static int n_real;

static char *read_file_tail_conf(const char *path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return NULL;
    unsigned char tail[12];
    char *out = NULL;
    off_t end = lseek(fd, 0, SEEK_END);
    if (end > 12 && pread(fd, tail, 12, end - 12) == 12 && memcmp(tail + 4, MAGIC, 8) == 0) {
        uint32_t len = (uint32_t)tail[0] | ((uint32_t)tail[1] << 8) | ((uint32_t)tail[2] << 16) | ((uint32_t)tail[3] << 24);
        if (len > 0 && len < (1u << 20) && (off_t)len + 12 <= end) {
            out = malloc(len + 1);
            if (out && pread(fd, out, len, end - 12 - (off_t)len) == (ssize_t)len) out[len] = 0;
            else { free(out); out = NULL; }
        }
    }
    close(fd);
    return out;
}

static char *read_whole(const char *path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return NULL;
    sb b = {0};
    char buf[4096];
    ssize_t r;
    while ((r = read(fd, buf, sizeof buf)) > 0) sb_put(&b, buf, (size_t)r);
    close(fd);
    return b.p;
}

static char *self_path(void) {
    static char path[PATH_MAX];
#ifdef __APPLE__
    uint32_t size = sizeof path;
    if (_NSGetExecutablePath(path, &size) != 0) return NULL;
    return path;
#else
    return strcpy(path, "/proc/self/exe");
#endif
}

static int load_config(void) {
    char *self = self_path();
    char *conf = self ? read_file_tail_conf(self) : NULL;
    if (!conf && self) {
        char dir[PATH_MAX];
        char *real = realpath(self, NULL);
        if (real) {
            snprintf(dir, sizeof dir, "%s", real);
            free(real);
            char *slash = strrchr(dir, '/');
            if (slash) { strcpy(slash, "/shim.conf"); conf = read_whole(dir); }
        }
    }
    if (!conf) return -1;
    for (char *line = strtok(conf, "\n"); line; line = strtok(NULL, "\n")) {
        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq = 0;
        char *k = line, *v = eq + 1;
        if (!strcmp(k, "sock")) cfg_sock = v;
        else if (!strcmp(k, "session")) cfg_session = v;
        else if (!strcmp(k, "fail")) cfg_fail = v;
        else if (!strcmp(k, "timeout")) cfg_timeout = atof(v);
        else if (!strncmp(k, "real.", 5) && n_real < MAX_REAL) { real_names[n_real] = k + 5; real_paths[n_real++] = v; }
    }
    return cfg_sock && cfg_session ? 0 : -1;
}

static const char *real_for(const char *name) {
    for (int i = 0; i < n_real; i++) if (!strcmp(real_names[i], name)) return real_paths[i];
    return NULL;
}

/* ------------------------------------------------------------------ socket client */
static int ctl = -1;
static char rbuf[1 << 16];
static size_t rlen;

static int ctl_connect(void) {
    struct sockaddr_un addr;
    if (strlen(cfg_sock) >= sizeof addr.sun_path) return -1;
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    fcntl(fd, F_SETFD, FD_CLOEXEC);
#ifdef SO_NOSIGPIPE
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
#endif
    memset(&addr, 0, sizeof addr);
    addr.sun_family = AF_UNIX;
    strcpy(addr.sun_path, cfg_sock);
    if (connect(fd, (struct sockaddr *)&addr, sizeof addr) < 0) { close(fd); return -1; }
    if (cfg_timeout > 0) {
        struct timeval tv = { (time_t)cfg_timeout, (suseconds_t)((cfg_timeout - (long)cfg_timeout) * 1e6) };
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    }
    return fd;
}

/* Send one request line; returns pointer to the NUL-terminated reply line or NULL. */
static char *ctl_request(sb *req) {
    if (ctl < 0) return NULL;
    sb_put(req, "\n", 1);
    size_t off = 0;
    while (off < req->n) {
        ssize_t w = send(ctl, req->p + off, req->n - off,
#ifdef MSG_NOSIGNAL
                         MSG_NOSIGNAL
#else
                         0
#endif
        );
        if (w < 0) { if (errno == EINTR) continue; return NULL; }
        off += (size_t)w;
    }
    rlen = 0;
    for (;;) {
        char *nl = memchr(rbuf, '\n', rlen);
        if (nl) { *nl = 0; return rbuf; }
        if (rlen >= sizeof rbuf - 1) return NULL;
        ssize_t r = recv(ctl, rbuf + rlen, sizeof rbuf - 1 - rlen, 0);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return NULL;
        rlen += (size_t)r;
    }
}

static int split_kv(char *line, char **f, int max) {
    int n = 0;
    f[n++] = line;
    for (char *p = line; *p && n < max; p++) if (*p == US) { *p = 0; f[n++] = p + 1; }
    for (int i = n; i < max; i++) f[i] = "";
    return n;
}

static void send_complete(const char *event_id, int code, int blocked) {
    if (ctl < 0 || !event_id || !*event_id) return;
    sb r = {0};
    char num[32];
    sb_puts(&r, "{\"op\":\"complete\",\"reply\":\"kv\",\"event_id\":");
    sb_jstr(&r, event_id);
    snprintf(num, sizeof num, ",\"exit_code\":%d", code);
    sb_puts(&r, num);
    if (blocked) sb_puts(&r, ",\"blocked\":true");
    sb_puts(&r, "}");
    ctl_request(&r);
    free(r.p);
}

/* ------------------------------------------------------------------ main */
static volatile pid_t child = -1;
static void forward(int sig) { if (child > 0) kill(child, sig); }

int main(int argc, char **argv) {
    if (load_config() != 0) {
        fputs("agentwall: shim configuration missing; refusing to run (fail-closed).\n", stderr);
        return 126;
    }
    const char *base = strrchr(argv[0], '/');
    base = base ? base + 1 : argv[0];
    while (*base == '-') base++;
    if (!*base) base = "sh";
    const char *real = real_for(base);
    if (!real) real = real_for("bash");
    if (!real) real = real_for("sh");
    if (!real) { fprintf(stderr, "agentwall: no real shell known for '%s'\n", base); return 127; }

    /* Parse shell argv: mode c | script | stdin (mirrors shim_rt.parse_shell_argv). */
    int i = 1, cflag = 0;
    while (i < argc) {
        const char *a = argv[i];
        if (!strcmp(a, "--")) { i++; break; }
        if (!strcmp(a, "-o") || !strcmp(a, "+o") || !strcmp(a, "-O") || !strcmp(a, "+O") ||
            !strcmp(a, "--rcfile") || !strcmp(a, "--init-file")) { i += 2; continue; }
        if (!strncmp(a, "--", 2)) { i++; continue; }
        if ((a[0] == '-' || a[0] == '+') && a[1]) { if (a[0] == '-' && strchr(a + 1, 'c')) cflag = 1; i++; continue; }
        break;
    }
    if (i > argc) i = argc;
    const char *mode = cflag ? "c" : (i < argc ? "script" : "stdin");
    const char *cmd = i < argc ? argv[i] : NULL;

    sb target = {0};
    char *payload = NULL;
    size_t payload_n = 0;
    if (cflag) sb_puts(&target, cmd ? cmd : "");
    else if (cmd) {
        sb_puts(&target, "<script "); sb_puts(&target, cmd); sb_puts(&target, ">");
        int fd = open(cmd, O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            payload = malloc(4001);
            ssize_t r = payload ? read(fd, payload, 4000) : -1;
            if (r >= 0) payload_n = (size_t)r; else { free(payload); payload = NULL; }
            close(fd);
        }
    } else sb_puts(&target, isatty(0) ? "<interactive shell>" : "<shell reading stdin>");

    const char *depth_s = getenv("AGENTWALL_SHELL_DEPTH");
    int depth = depth_s ? atoi(depth_s) : 0;
    const char *grant = getenv("AGENTWALL_GRANT");
    const char *actor = getenv("AGENTWALL_ACTOR");
    char cwd[PATH_MAX];
    int have_cwd = getcwd(cwd, sizeof cwd) != NULL;

    sb req = {0};
    char num[96];
    sb_puts(&req, "{\"op\":\"evaluate\",\"reply\":\"kv\",\"session\":"); sb_jstr(&req, cfg_session);
    sb_puts(&req, ",\"action\":{\"actor\":"); sb_jstr(&req, actor && *actor ? actor : "agent");
    sb_puts(&req, ",\"action_type\":\"shell\",\"target\":"); sb_json(&req, target.p, target.n);
    sb_puts(&req, ",\"payload\":"); sb_json(&req, payload, payload_n);
    sb_puts(&req, ",\"cwd\":"); sb_jstr(&req, have_cwd ? cwd : NULL);
    sb_puts(&req, ",\"meta\":{\"argv\":[");
    for (int k = 0; k < argc; k++) { if (k) sb_puts(&req, ","); sb_jstr(&req, argv[k]); }
    sb_puts(&req, "],\"shell\":"); sb_jstr(&req, base);
    sb_puts(&req, ",\"mode\":"); sb_jstr(&req, mode);
    snprintf(num, sizeof num, ",\"depth\":%d,\"ppid\":%d,\"pid\":%d,\"native\":true", depth, (int)getppid(), (int)getpid());
    sb_puts(&req, num);
    sb_puts(&req, ",\"grant\":"); sb_jstr(&req, grant && *grant ? grant : NULL);
    sb_puts(&req, "}}}");

    ctl = ctl_connect();
    char *f[6];
    char *reply = ctl_request(&req);
    int allow;
    char *event_id = NULL, *new_grant = NULL, *unset = NULL;
    if (!reply) {
        if (!strcmp(cfg_fail, "open")) allow = 1;
        else {
            fprintf(stderr, "agentwall: cannot reach the AgentWall supervisor (%s); refusing to run (fail-closed).\n",
                    strerror(errno ? errno : ECONNRESET));
            return 126;
        }
    } else {
        split_kv(reply, f, 6);
        allow = f[0][0] == '1';
        event_id = strdup(f[1]);
        new_grant = *f[2] ? strdup(f[2]) : NULL;
        unset = strdup(f[5]);
        if (!allow) {
            fprintf(stderr, "agentwall: blocked: %s [%s]\n", *f[4] ? f[4] : "blocked by policy", *f[3] ? f[3] : "?");
            send_complete(event_id, 126, 1);
            return 126;
        }
    }

    /* Child environment: drop agent-only secrets, bump depth, pass the approval grant. */
    size_t nenv = 0;
    while (environ[nenv]) nenv++;
    char **envp = calloc(nenv + 3, sizeof *envp);
    size_t ne = 0;
    for (size_t k = 0; k < nenv; k++) {
        const char *e = environ[k];
        const char *eq = strchr(e, '=');
        size_t klen = eq ? (size_t)(eq - e) : strlen(e);
        if ((klen == 21 && !strncmp(e, "AGENTWALL_SHELL_DEPTH", 21)) || (klen == 15 && !strncmp(e, "AGENTWALL_GRANT", 15)))
            continue;
        int drop = 0;
        if (unset && *unset) {
            for (const char *p = unset; *p;) {
                const char *c = strchr(p, ',');
                size_t len = c ? (size_t)(c - p) : strlen(p);
                if (len == klen && !strncmp(p, e, len)) { drop = 1; break; }
                if (!c) break;
                p = c + 1;
            }
        }
        if (!drop) envp[ne++] = (char *)e;
    }
    char depth_env[48];
    snprintf(depth_env, sizeof depth_env, "AGENTWALL_SHELL_DEPTH=%d", depth + 1);
    envp[ne++] = depth_env;
    sb grant_env = {0};
    if (new_grant) { sb_puts(&grant_env, "AGENTWALL_GRANT="); sb_puts(&grant_env, new_grant); envp[ne++] = grant_env.p; }
    else if (grant && *grant) { sb_puts(&grant_env, "AGENTWALL_GRANT="); sb_puts(&grant_env, grant); envp[ne++] = grant_env.p; }
    envp[ne] = NULL;

    /* Terminal signals reach the child directly (same process group): ignore them here, but
       make sure the child starts with default dispositions and an empty mask. */
    signal(SIGINT, SIG_IGN);
    signal(SIGQUIT, SIG_IGN);
    signal(SIGPIPE, SIG_IGN);
    posix_spawnattr_t attr;
    posix_spawnattr_init(&attr);
    sigset_t def, empty;
    sigemptyset(&def);
    sigemptyset(&empty);
    int defs[] = {SIGINT, SIGQUIT, SIGPIPE, SIGTERM, SIGHUP, SIGUSR1, SIGUSR2, SIGWINCH};
    for (size_t k = 0; k < sizeof defs / sizeof *defs; k++) sigaddset(&def, defs[k]);
    posix_spawnattr_setsigdefault(&attr, &def);
    posix_spawnattr_setsigmask(&attr, &empty);
    posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK);
    pid_t pid;
    int rc = posix_spawn(&pid, real, NULL, &attr, argv, envp);
    posix_spawnattr_destroy(&attr);
    if (rc != 0) {
        fprintf(stderr, "agentwall: cannot start %s: %s\n", real, strerror(rc));
        send_complete(event_id, 127, 0);
        return 127;
    }
    child = pid;
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = forward;
    sa.sa_flags = SA_RESTART;
    int fwd[] = {SIGTERM, SIGHUP, SIGUSR1, SIGUSR2, SIGWINCH};
    for (size_t k = 0; k < sizeof fwd / sizeof *fwd; k++) sigaction(fwd[k], &sa, NULL);

    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) { status = 127 << 8; break; }
    }
    int code = WIFEXITED(status) ? WEXITSTATUS(status) : (WIFSIGNALED(status) ? -WTERMSIG(status) : 1);
    send_complete(event_id, code, 0);
    if (ctl >= 0) close(ctl);
    if (code < 0) {
        int sig = -code;
        signal(sig, SIG_DFL);
        sigset_t s;
        sigemptyset(&s);
        sigaddset(&s, sig);
        sigprocmask(SIG_UNBLOCK, &s, NULL);
        kill(getpid(), sig);
        return 128 + sig;
    }
    return code;
}
