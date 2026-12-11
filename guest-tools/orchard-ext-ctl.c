/*
 * orchard-ext-ctl: Minimal Darwin arm64 TCP control agent for nix-orchard
 * external-builders warm-snapshot mode.
 *
 * Uses pure libSystem.B.dylib (zero CoreFoundation/IOKit/libobjc dependencies).
 * Listens on TCP 0.0.0.0:<port> (default 7777) and auto-detects framed vs legacy
 * text protocol on every accepted connection:
 *
 * 1) Framed binary protocol (client sends 0x01 + u32_be(len) + UTF-8 command):
 *    Responses are always 1-byte type + u32_be(len) + payload:
 *      0x10 OK    (optional payload)
 *      0x11 STAGE (ASCII stage name, e.g. MOUNTING, STAGING, RUNNING, UNMOUNTING)
 *      0x12 LOG   (raw binary-clean stdout/stderr bytes streamed via pipe(2))
 *      0x13 DONE  (ASCII decimal exit code, e.g. "0")
 *      0x14 ERR   (ASCII error message)
 *      0x15 PONG  ("ready")
 *
 *    Commands:
 *      FPING
 *        -> sync() x2 -> 0x15 PONG "ready"
 *
 *      FWARM <nfs_port> <mount_port> <store_export> <jobs> <prewarm_path|->
 *            [\n<root>\n<root>...]
 *        -> writes the lines after the first one (dyld pre-warm roots) to
 *           <roots_file>, runs "<runner> --warm <nfs_port> <mount_port>
 *           <store_export> <jobs> <prewarm_path|-> <roots_file|->" streaming
 *           output as 0x12 LOG (and any fd 3 stage lines as 0x11 STAGE) ->
 *           0x13 DONE "<rc>", then returns to accept()
 *
 *      FCHECK
 *        -> runs "<runner> --check" like FWARM (dyld closure self-check)
 *
 *      FRUN <epoch> <nfs_port> <mount_port> <store_export> <ctrl_export>
 *        -> settimeofday(epoch) if epoch > 0, sends 0x10 OK "", closes listen
 *           socket, runs "<runner> --run ..." with ORCHARD_STREAM_LOGS=1 and
 *           ORCHARD_STAGE_FD=3, streams fd 1/2 as 0x12 LOG and fd 3 lines as
 *           0x11 STAGE, waits for child, sends 0x13 DONE "<rc>", closes socket,
 *           and exits with <rc>.
 *
 * 2) Legacy ASCII line protocol (first byte != 0x01, backwards-compatible):
 *      PING
 *        -> sync() x2 -> "PONG\n"
 *      WARM <nfs_port> <mount_port> <store_export> [prewarm_path]
 *        -> runs "<runner> --warm ... 1 <prewarm_path|-> -" -> "WARMED <rc>\n",
 *           returns to accept()
 *      RUN <epoch> <nfs_port> <mount_port> <store_export> <ctrl_export>
 *        -> settimeofday(epoch) if epoch > 1000000000, replies "OK\n", closes
 *           listen socket, runs "<runner> --run ...", replies "DONE <rc>\n",
 *           and exits with <rc>.
 *
 * Usage:
 *   orchard-ext-ctl <port> <runner_script> [roots_file]
 *   (without roots_file, an FWARM carrying roots is rejected)
 */
#include <stdint.h>
#include <stddef.h>

#ifdef __linux__
/* Standard POSIX headers when compiling host unit-test binary on Linux */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>

typedef fd_set orchard_fd_set;
static void orchard_fd_zero(orchard_fd_set *s) { FD_ZERO(s); }
static void orchard_fd_set_bit(int fd, orchard_fd_set *s) {
    if (fd >= 0 && fd < FD_SETSIZE) FD_SET(fd, s);
}
static int orchard_fd_isset(int fd, const orchard_fd_set *s) {
    if (fd < 0 || fd >= FD_SETSIZE) return 0;
    return FD_ISSET(fd, s) != 0;
}
#else
/* Freestanding Darwin arm64 libSystem.B.dylib declarations (zero SDK headers) */
extern void *__stdoutp;
extern void *__stderrp;
#define stdout __stdoutp
#define stderr __stderrp
extern int *__error(void);
#define errno (*__error())

int fprintf(void *, const char *, ...);
int printf(const char *, ...);
int snprintf(char *, size_t, const char *, ...);
int fflush(void *);
char *strerror(int);
void *memset(void *, int, size_t);
size_t strlen(const char *);
int strcmp(const char *, const char *);
int strncmp(const char *, const char *, size_t);
unsigned long strtoul(const char *, char **, int);
int socket(int, int, int);
int setsockopt(int, int, int, const void *, uint32_t);
int bind(int, const void *, uint32_t);
int listen(int, int);
int accept(int, void *, uint32_t *);
int connect(int, const void *, uint32_t);
int select(int, void *, void *, void *, void *);
int inet_pton(int, const char *, void *);
long read(int, void *, size_t);
long write(int, const void *, size_t);
int open(const char *, int, ...);
int pipe(int[2]);
int dup(int);
int dup2(int, int);
int close(int);
int fork(void);
int execve(const char *, char *const [], char *const []);
int waitpid(int, int *, int);
void _exit(int);
void sync(void);

struct timeval {
    int64_t tv_sec;
    int32_t tv_usec;
    int32_t _pad;
};
int settimeofday(const struct timeval *, const void *);

typedef struct {
    int32_t fds_bits[32];
} orchard_fd_set;

static void orchard_fd_zero(orchard_fd_set *s) {
    memset(s, 0, sizeof(*s));
}
static void orchard_fd_set_bit(int fd, orchard_fd_set *s) {
    if (fd >= 0 && fd < 1024) {
        s->fds_bits[fd / 32] |= (int32_t)(1U << (unsigned)(fd % 32));
    }
}
static int orchard_fd_isset(int fd, const orchard_fd_set *s) {
    if (fd < 0 || fd >= 1024) return 0;
    return (s->fds_bits[fd / 32] & (int32_t)(1U << (unsigned)(fd % 32))) != 0;
}

#define AF_INET      2
#define SOCK_STREAM  1
#define SOCK_DGRAM   2
#define SOL_SOCKET   0xffff
#define SO_REUSEADDR 0x0004
#define SO_NOSIGPIPE 0x1022
#define IPPROTO_TCP  6
#define TCP_NODELAY  1
#define EINTR        4
#define O_WRONLY     0x0001
#define O_CREAT      0x0200
#define O_TRUNC      0x0400
#define O_NOFOLLOW   0x0100

struct in_addr {
    uint32_t s_addr;
};

struct sockaddr_in {
    uint8_t        sin_len;
    uint8_t        sin_family;
    uint16_t       sin_port;
    struct in_addr sin_addr;
    char           sin_zero[8];
};
#endif

#define FRAME_CMD_MAGIC 0x01U
#define FRAME_OK        0x10U
#define FRAME_STAGE     0x11U
#define FRAME_LOG       0x12U
#define FRAME_DONE      0x13U
#define FRAME_ERR       0x14U
#define FRAME_PONG      0x15U
#define MAX_FRAME_LEN   65536U

static char g_frame_buf[MAX_FRAME_LEN + 1];

static uint16_t to_be16(uint16_t v) {
    return (uint16_t)((v >> 8) | (v << 8));
}

static uint32_t from_be32(const uint8_t b[4]) {
    return ((uint32_t)b[0] << 24) |
           ((uint32_t)b[1] << 16) |
           ((uint32_t)b[2] << 8)  |
           ((uint32_t)b[3]);
}

static void put_be32(uint8_t b[4], uint32_t v) {
    b[0] = (uint8_t)((v >> 24) & 0xffU);
    b[1] = (uint8_t)((v >> 16) & 0xffU);
    b[2] = (uint8_t)((v >> 8)  & 0xffU);
    b[3] = (uint8_t)(v & 0xffU);
}

static int read_exact(int fd, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        long r = read(fd, p + off, len - off);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return -1;
        off += (size_t)r;
    }
    return 0;
}

static int write_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
#ifdef __linux__
        long n = send(fd, p + off, len - off, MSG_NOSIGNAL);
#else
        long n = write(fd, p + off, len - off);
#endif
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

static int write_str(int fd, const char *s) {
    return write_all(fd, s, strlen(s));
}

static int write_frame(int fd, uint8_t type, const void *payload, uint32_t len) {
    uint8_t hdr[5];
    hdr[0] = type;
    put_be32(hdr + 1, len);
    if (write_all(fd, hdr, sizeof(hdr)) < 0) return -1;
    if (len > 0 && payload != NULL) {
        if (write_all(fd, payload, (size_t)len) < 0) return -1;
    }
    return 0;
}

static int write_frame_str(int fd, uint8_t type, const char *s) {
    return write_frame(fd, type, s, (uint32_t)strlen(s));
}

static int read_line_rest(int fd, uint8_t first, char *buf, size_t cap) {
    size_t n = 0;
    if (first == '\n') {
        buf[0] = '\0';
        return 0;
    }
    if (first != '\r' && n + 1 < cap) {
        buf[n++] = (char)first;
    }
    while (n + 1 < cap) {
        char c = 0;
        long r = read(fd, &c, 1);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) break;
        if (c == '\r') continue;
        if (c == '\n') break;
        buf[n++] = c;
    }
    buf[n] = '\0';
    return (int)n;
}

static int split_tokens(char *line, char **out, int max_toks) {
    int count = 0;
    char *p = line;
    while (*p && count < max_toks) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        if (!*p) break;
        out[count++] = p;
        while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') p++;
        if (*p) *p++ = '\0';
    }
    return count;
}

static int wait_child(int pid) {
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno == EINTR) continue;
        return 127;
    }
    if ((status & 0x7f) == 0) {
        return (status >> 8) & 0xff;
    }
    return 128 + (status & 0x7f);
}

static int run_child_legacy(int cfd, int lfd, int ufd, char *const argv[], char *const envp[]) {
    int pid = fork();
    if (pid < 0) {
        fprintf(stderr, "orchard-ext-ctl: fork failed: %s\n", strerror(errno));
        return 127;
    }
    if (pid == 0) {
        if (cfd >= 0) close(cfd);
        if (lfd >= 0) close(lfd);
        if (ufd >= 0) close(ufd);
        execve(argv[0], argv, envp);
        fprintf(stderr, "orchard-ext-ctl: execve(%s) failed: %s\n", argv[0], strerror(errno));
        _exit(127);
    }
    return wait_child(pid);
}

static void build_stream_env(char *const base_envp[], char **out, int max_out) {
    int oi = 0;
    if (base_envp != NULL) {
        for (int i = 0; base_envp[i] != NULL && oi < max_out - 3; i++) {
            if (strncmp(base_envp[i], "ORCHARD_STREAM_LOGS=", 20) == 0) continue;
            if (strncmp(base_envp[i], "ORCHARD_STAGE_FD=", 17) == 0) continue;
            out[oi++] = base_envp[i];
        }
    }
    out[oi++] = "ORCHARD_STREAM_LOGS=1";
    out[oi++] = "ORCHARD_STAGE_FD=3";
    out[oi] = NULL;
}

static int run_child_framed(int cfd, int lfd, int ufd, char *const argv[], char *const envp[]) {
    int log_pfd[2] = { -1, -1 };
    int stage_pfd[2] = { -1, -1 };
    if (pipe(log_pfd) < 0) {
        fprintf(stderr, "orchard-ext-ctl: pipe(log) failed: %s\n", strerror(errno));
        return 127;
    }
    if (pipe(stage_pfd) < 0) {
        fprintf(stderr, "orchard-ext-ctl: pipe(stage) failed: %s\n", strerror(errno));
        close(log_pfd[0]);
        close(log_pfd[1]);
        return 127;
    }

    char *cenv[256];
    build_stream_env(envp, cenv, 256);

    int pid = fork();
    if (pid < 0) {
        fprintf(stderr, "orchard-ext-ctl: fork failed: %s\n", strerror(errno));
        close(log_pfd[0]);
        close(log_pfd[1]);
        close(stage_pfd[0]);
        close(stage_pfd[1]);
        return 127;
    }
    if (pid == 0) {
        int log_w = log_pfd[1];
        int stage_w = stage_pfd[1];

        close(log_pfd[0]);
        close(stage_pfd[0]);
        if (cfd >= 0) close(cfd);
        if (lfd >= 0) close(lfd);
        if (ufd >= 0) close(ufd);

        /* Collision-safe wiring: stdout(1) + stderr(2) -> log_w, fd 3 -> stage_w */
        if (stage_w == 1 || stage_w == 2) {
            int ns = (log_w == 10) ? 11 : 10;
            if (dup2(stage_w, ns) >= 0) {
                close(stage_w);
                stage_w = ns;
            }
        }
        if (log_w != 1) dup2(log_w, 1);
        if (log_w != 2) dup2(log_w, 2);
        if (log_w != 1 && log_w != 2) close(log_w);
        if (stage_w != 3) {
            dup2(stage_w, 3);
            close(stage_w);
        }

        execve(argv[0], argv, cenv);
        fprintf(stderr, "orchard-ext-ctl: execve(%s) failed: %s\n", argv[0], strerror(errno));
        fflush(stderr);
        _exit(127);
    }

    close(log_pfd[1]);
    close(stage_pfd[1]);

    int log_r = log_pfd[0];
    int stage_r = stage_pfd[0];
    int sock_err = 0;

    char stage_line[512];
    size_t stage_len = 0;
    uint8_t log_chunk[4096];
    uint8_t stage_chunk[256];

    while (log_r >= 0 || stage_r >= 0) {
        orchard_fd_set rfds;
        orchard_fd_zero(&rfds);
        int maxfd = -1;
        if (log_r >= 0) {
            orchard_fd_set_bit(log_r, &rfds);
            if (log_r > maxfd) maxfd = log_r;
        }
        if (stage_r >= 0) {
            orchard_fd_set_bit(stage_r, &rfds);
            if (stage_r > maxfd) maxfd = stage_r;
        }

        int sr = select(maxfd + 1, &rfds, NULL, NULL, NULL);
        if (sr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (sr == 0) continue;

        /* Prioritize stage transitions so they arrive ahead of subsequent logs */
        if (stage_r >= 0 && orchard_fd_isset(stage_r, &rfds)) {
            long r = read(stage_r, stage_chunk, sizeof(stage_chunk));
            if (r < 0) {
                if (errno != EINTR) {
                    close(stage_r);
                    stage_r = -1;
                }
            } else if (r == 0) {
                if (stage_len > 0 && !sock_err) {
                    if (write_frame(cfd, FRAME_STAGE, stage_line, (uint32_t)stage_len) < 0) {
                        sock_err = 1;
                    }
                    stage_len = 0;
                }
                close(stage_r);
                stage_r = -1;
            } else {
                for (long i = 0; i < r; i++) {
                    char c = (char)stage_chunk[i];
                    if (c == '\r') continue;
                    if (c == '\n') {
                        if (stage_len > 0 && !sock_err) {
                            if (write_frame(cfd, FRAME_STAGE, stage_line, (uint32_t)stage_len) < 0) {
                                sock_err = 1;
                            }
                        }
                        stage_len = 0;
                    } else if (stage_len < sizeof(stage_line)) {
                        stage_line[stage_len++] = c;
                    }
                }
            }
        }

        if (log_r >= 0 && orchard_fd_isset(log_r, &rfds)) {
            long r = read(log_r, log_chunk, sizeof(log_chunk));
            if (r < 0) {
                if (errno != EINTR) {
                    close(log_r);
                    log_r = -1;
                }
            } else if (r == 0) {
                close(log_r);
                log_r = -1;
            } else if (!sock_err) {
                if (write_frame(cfd, FRAME_LOG, log_chunk, (uint32_t)r) < 0) {
                    sock_err = 1;
                }
            }
        }
    }

    if (log_r >= 0) close(log_r);
    if (stage_r >= 0) close(stage_r);

    return wait_child(pid);
}

/* Write the FWARM roots to `path` (0600, never through a symlink). */
static int write_roots_file(const char *path, const char *body, size_t len) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    if (fd < 0) return -1;
    int rc = 0;
    size_t off = 0;
    while (off < len) {
        long n = write(fd, body + off, len - off);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            rc = -1;
            break;
        }
        off += (size_t)n;
    }
    if (close(fd) < 0) rc = -1;
    return rc;
}

/* FWARM: the first line is the command, the rest are pre-warm roots. */
static void handle_fwarm(int cfd, int lfd, int ufd, char *runner, const char *roots_path,
                         char *frame, char *const envp[]) {
    char *body = frame;
    while (*body && *body != '\n') body++;
    size_t body_len = 0;
    if (*body == '\n') {
        *body++ = '\0';
        body_len = strlen(body);
    }
    char *toks[8];
    int ntoks = split_tokens(frame, toks, 8);
    if (ntoks < 6) {
        write_frame_str(cfd, FRAME_ERR, "invalid FWARM arguments");
        return;
    }
    char *roots_arg = "-";
    if (body_len > 0) {
        if (roots_path == NULL) {
            write_frame_str(cfd, FRAME_ERR, "FWARM roots unsupported: no roots file configured");
            return;
        }
        if (write_roots_file(roots_path, body, body_len) < 0) {
            write_frame_str(cfd, FRAME_ERR, "FWARM roots: cannot write roots file");
            return;
        }
        roots_arg = (char *)roots_path;
    }
    char *cargv[] = {"/bin/sh", runner, "--warm", toks[1], toks[2], toks[3], toks[4], toks[5],
                     roots_arg, NULL};
    int rc = run_child_framed(cfd, lfd, ufd, cargv, envp);
    char rc_buf[32];
    snprintf(rc_buf, sizeof(rc_buf), "%d", rc);
    write_frame_str(cfd, FRAME_DONE, rc_buf);
}

int main(int argc, char **argv, char **envp) {
    if (argc < 3) {
        fprintf(stderr, "Usage: %s <port> <runner_script>\n", argv[0]);
        return 2;
    }

    uint16_t port = (uint16_t)strtoul(argv[1], NULL, 10);
    char *runner = argv[2];
    const char *roots_path = argc >= 4 ? argv[3] : NULL;

    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) {
        fprintf(stderr, "orchard-ext-ctl: socket: %s\n", strerror(errno));
        return 1;
    }

    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
#ifndef __linux__
    addr.sin_len = sizeof(addr);
#endif
    addr.sin_family = AF_INET;
    addr.sin_port = to_be16(port);
    addr.sin_addr.s_addr = 0; /* INADDR_ANY */

    if (bind(lfd, (const struct sockaddr *)&addr, sizeof(addr)) < 0) {
        fprintf(stderr, "orchard-ext-ctl: bind(:%u): %s\n", (unsigned)port, strerror(errno));
        close(lfd);
        return 1;
    }
    if (listen(lfd, 8) < 0) {
        fprintf(stderr, "orchard-ext-ctl: listen: %s\n", strerror(errno));
        close(lfd);
        return 1;
    }

    printf("orchard-ext-ctl: listening on 0.0.0.0:%u\n", (unsigned)port);
    fflush(stdout);

    /* Connected UDP probe socket to passt gateway (10.77.0.1:9) so passt + br0
     * learn XNU en0's exact unicast MAC immediately on boot AND after snapshot restore. */
    int ufd = socket(AF_INET, SOCK_DGRAM, 0);
    if (ufd >= 0) {
        struct sockaddr_in gw;
        memset(&gw, 0, sizeof(gw));
#ifndef __linux__
        gw.sin_len = sizeof(gw);
#endif
        gw.sin_family = AF_INET;
        gw.sin_port = to_be16(9);
        inet_pton(AF_INET, "10.77.0.1", &gw.sin_addr);
        if (connect(ufd, (const struct sockaddr *)&gw, sizeof(gw)) == 0) {
            (void)write(ufd, "!", 1);
        } else {
            close(ufd);
            ufd = -1;
        }
    }

    for (;;) {
        orchard_fd_set rfds;
        orchard_fd_zero(&rfds);
        orchard_fd_set_bit(lfd, &rfds);
        struct timeval tv;
        memset(&tv, 0, sizeof(tv));
        tv.tv_sec = 0;
        tv.tv_usec = 20000; /* 20ms */
        int sr = select(lfd + 1, &rfds, NULL, NULL, &tv);
        if (sr == 0) {
            if (ufd >= 0) {
                (void)write(ufd, "!", 1);
            }
            continue;
        }
        if (sr < 0) {
            if (errno == EINTR) continue;
            continue;
        }

        int cfd = accept(lfd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            fprintf(stderr, "orchard-ext-ctl: accept: %s\n", strerror(errno));
            continue;
        }
        setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
#ifndef __linux__
        setsockopt(cfd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif

        uint8_t b0 = 0;
        if (read_exact(cfd, &b0, 1) < 0) {
            close(cfd);
            continue;
        }

        if (b0 == FRAME_CMD_MAGIC) {
            /* Framed binary protocol */
            uint8_t len_hdr[4];
            if (read_exact(cfd, len_hdr, sizeof(len_hdr)) < 0) {
                close(cfd);
                continue;
            }
            uint32_t flen = from_be32(len_hdr);
            if (flen == 0) {
                write_frame_str(cfd, FRAME_ERR, "empty command");
                close(cfd);
                continue;
            }
            if (flen > MAX_FRAME_LEN) {
                write_frame_str(cfd, FRAME_ERR, "frame too large");
                close(cfd);
                continue;
            }
            if (read_exact(cfd, g_frame_buf, (size_t)flen) < 0) {
                close(cfd);
                continue;
            }
            g_frame_buf[flen] = '\0';

            if (strncmp(g_frame_buf, "FWARM ", 6) == 0) {
                handle_fwarm(cfd, lfd, ufd, runner, roots_path, g_frame_buf, envp);
                close(cfd);
                continue;
            }

            char *toks[8];
            int ntoks = split_tokens(g_frame_buf, toks, 8);
            if (ntoks <= 0) {
                write_frame_str(cfd, FRAME_ERR, "empty command");
                close(cfd);
                continue;
            }

            if (strcmp(toks[0], "FPING") == 0) {
                sync();
                sync();
                write_frame_str(cfd, FRAME_PONG, "ready");
                close(cfd);
                continue;
            }

            if (strcmp(toks[0], "FCHECK") == 0) {
                char *cargv[] = {"/bin/sh", runner, "--check", NULL};
                int rc = run_child_framed(cfd, lfd, ufd, cargv, envp);
                char rc_buf[32];
                snprintf(rc_buf, sizeof(rc_buf), "%d", rc);
                write_frame_str(cfd, FRAME_DONE, rc_buf);
                close(cfd);
                continue;
            }

            if (strcmp(toks[0], "FRUN") == 0) {
                if (ntoks < 6) {
                    write_frame_str(cfd, FRAME_ERR, "invalid FRUN arguments");
                    close(cfd);
                    continue;
                }
                unsigned long epoch = strtoul(toks[1], NULL, 10);
                if (epoch > 0UL) {
                    struct timeval stv;
                    memset(&stv, 0, sizeof(stv));
                    stv.tv_sec = (int64_t)epoch;
                    stv.tv_usec = 0;
                    settimeofday(&stv, NULL);
                }
                write_frame(cfd, FRAME_OK, NULL, 0);
                close(lfd);
                lfd = -1;
                if (ufd >= 0) {
                    close(ufd);
                    ufd = -1;
                }

                char *cargv[8];
                cargv[0] = "/bin/sh";
                cargv[1] = runner;
                cargv[2] = "--run";
                cargv[3] = toks[2]; /* nfs_port */
                cargv[4] = toks[3]; /* mount_port */
                cargv[5] = toks[4]; /* store_export */
                cargv[6] = toks[5]; /* ctrl_export */
                cargv[7] = NULL;

                int rc = run_child_framed(cfd, lfd, ufd, cargv, envp);
                char rc_buf[32];
                snprintf(rc_buf, sizeof(rc_buf), "%d", rc);
                write_frame_str(cfd, FRAME_DONE, rc_buf);
                close(cfd);
                return rc;
            }

            write_frame_str(cfd, FRAME_ERR, "unknown command");
            close(cfd);
            continue;
        }

        /* Legacy ASCII line protocol (100% backwards-compatible) */
        char line[4096];
        int n = read_line_rest(cfd, b0, line, sizeof(line));
        if (n <= 0) {
            close(cfd);
            continue;
        }

        char *toks[8];
        int ntoks = split_tokens(line, toks, 8);
        if (ntoks <= 0) {
            close(cfd);
            continue;
        }

        if (strcmp(toks[0], "PING") == 0) {
            sync();
            sync();
            write_str(cfd, "PONG\n");
            close(cfd);
            continue;
        }

        if (strcmp(toks[0], "WARM") == 0 && ntoks >= 4) {
            char *cargv[12];
            int ci = 0;
            cargv[ci++] = "/bin/sh";
            cargv[ci++] = runner;
            cargv[ci++] = "--warm";
            cargv[ci++] = toks[1]; /* nfs_port */
            cargv[ci++] = toks[2]; /* mount_port */
            cargv[ci++] = toks[3]; /* store_export */
            cargv[ci++] = "1";     /* jobs */
            cargv[ci++] = ntoks >= 5 ? toks[4] : "-"; /* prewarm path */
            cargv[ci++] = "-";     /* no dyld pre-warm roots */
            cargv[ci] = NULL;
            int rc = run_child_legacy(cfd, lfd, ufd, cargv, envp);
            char rep[64];
            snprintf(rep, sizeof(rep), "WARMED %d\n", rc);
            write_str(cfd, rep);
            close(cfd);
            continue;
        }

        if (strcmp(toks[0], "RUN") == 0 && ntoks >= 6) {
            unsigned long epoch = strtoul(toks[1], NULL, 10);
            if (epoch > 1000000000UL) {
                struct timeval stv;
                memset(&stv, 0, sizeof(stv));
                stv.tv_sec = (int64_t)epoch;
                stv.tv_usec = 0;
                settimeofday(&stv, NULL);
            }
            write_str(cfd, "OK\n");
            close(lfd);
            lfd = -1;
            if (ufd >= 0) {
                close(ufd);
                ufd = -1;
            }

            char *cargv[8];
            cargv[0] = "/bin/sh";
            cargv[1] = runner;
            cargv[2] = "--run";
            cargv[3] = toks[2]; /* nfs_port */
            cargv[4] = toks[3]; /* mount_port */
            cargv[5] = toks[4]; /* store_export */
            cargv[6] = toks[5]; /* ctrl_export */
            cargv[7] = NULL;

            int rc = run_child_legacy(cfd, lfd, ufd, cargv, envp);
            char rep[64];
            snprintf(rep, sizeof(rep), "DONE %d\n", rc);
            write_str(cfd, rep);
            close(cfd);
            return rc;
        }

        write_str(cfd, "ERR unknown command\n");
        close(cfd);
    }
}
