/*
 * cloak-bridge: lightweight static aarch64 Linux guest stub for cloaksh.
 *
 * Installed at /usr/lib/cloaksh/cloak-bridge inside the unkernel guest VM.
 * Host commands are exposed as tiny executable shebang files in /usr/bin/<cmd>:
 *
 *     #!/usr/lib/cloaksh/cloak-bridge
 *     cloaksh-program:<cmd>
 *
 * (Symlinks to /usr/lib/cloaksh/cloak-bridge are also supported via argv[0].)
 *
 * The stub connects to the host over AF_VSOCK (CID 2, port 4242), sends the
 * command name, argv, cwd, pid/uid/gid, and guest environ, then full-duplex
 * streams stdin/stdout/stderr until the host returns MSG_EXIT.
 *
 * Zero host secrets ever enter guest memory, env, or /proc.
 */

#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

extern char **environ;

#ifndef AF_VSOCK
#define AF_VSOCK 40
#endif

#ifndef VMADDR_CID_HOST
#define VMADDR_CID_HOST 2
#endif

#define CLOAK_BRIDGE_PORT 4242u
#define CLOAK_PROTO_VERSION 1u
#define CLOAK_EXIT_BRIDGE_ERR 126
#define CLOAK_IO_CHUNK 16384u

/* Frame kinds */
#define MSG_OPEN        0x01
#define MSG_STDIN_DATA  0x02
#define MSG_STDIN_EOF   0x03
#define MSG_PIPE_CLOSED 0x04
#define MSG_SIGNAL      0x05

#define MSG_STDOUT_DATA 0x11
#define MSG_STDERR_DATA 0x12
#define MSG_EXIT        0x13

static int g_sig_pipe[2] = {-1, -1};
static volatile sig_atomic_t g_sig_received = 0;

static void on_guest_signal(int sig) {
    g_sig_received = (sig_atomic_t)sig;
    if (g_sig_pipe[1] >= 0) {
        uint8_t b = (uint8_t)(sig & 0xff);
        ssize_t ignored = write(g_sig_pipe[1], &b, 1);
        (void)ignored;
    }
}

static void setup_signal_pipe(void) {
    if (pipe(g_sig_pipe) != 0) {
        g_sig_pipe[0] = -1;
        g_sig_pipe[1] = -1;
        return;
    }
    for (int i = 0; i < 2; i++) {
        int fl = fcntl(g_sig_pipe[i], F_GETFL, 0);
        if (fl >= 0) (void)fcntl(g_sig_pipe[i], F_SETFL, fl | O_NONBLOCK);
        int fdfl = fcntl(g_sig_pipe[i], F_GETFD, 0);
        if (fdfl >= 0) (void)fcntl(g_sig_pipe[i], F_SETFD, fdfl | FD_CLOEXEC);
    }
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_guest_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    (void)sigaction(SIGINT, &sa, NULL);
    (void)sigaction(SIGTERM, &sa, NULL);
    (void)sigaction(SIGHUP, &sa, NULL);
}

struct cloak_sockaddr_vm {
    uint16_t svm_family;
    uint16_t svm_reserved1;
    uint32_t svm_port;
    uint32_t svm_cid;
    uint8_t  svm_flags;
    uint8_t  svm_zero[3];
};

static void put_u32_le(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)(v & 0xffu);
    dst[1] = (uint8_t)((v >> 8) & 0xffu);
    dst[2] = (uint8_t)((v >> 16) & 0xffu);
    dst[3] = (uint8_t)((v >> 24) & 0xffu);
}

static uint32_t get_u32_le(const uint8_t *src) {
    return ((uint32_t)src[0])
         | ((uint32_t)src[1] << 8)
         | ((uint32_t)src[2] << 16)
         | ((uint32_t)src[3] << 24);
}

static int write_all(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) {
            errno = EIO;
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static int read_exact(int fd, uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = read(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) {
            return 1; /* EOF */
        }
        off += (size_t)n;
    }
    return 0;
}

static int write_all_interruptible(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                if (g_sig_received != 0) {
                    return off == 0 ? -2 : -3;
                }
                continue;
            }
            return -1;
        }
        if (n == 0) {
            errno = EIO;
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static int send_stdin_frame(int sock, const uint8_t *payload, uint32_t len) {
    uint8_t hdr[5];
    hdr[0] = MSG_STDIN_DATA;
    put_u32_le(hdr + 1, len);
    int rc = write_all_interruptible(sock, hdr, sizeof(hdr));
    if (rc < 0) {
        return rc;
    }
    if (len > 0) {
        rc = write_all_interruptible(sock, payload, len);
        if (rc < 0) {
            return rc == -2 ? -3 : rc;
        }
    }
    return 0;
}

static int send_frame(int sock, uint8_t kind, const uint8_t *payload, uint32_t len) {
    uint8_t hdr[5];
    hdr[0] = kind;
    put_u32_le(hdr + 1, len);
    if (write_all(sock, hdr, sizeof(hdr)) < 0) {
        return -1;
    }
    if (len > 0 && write_all(sock, payload, len) < 0) {
        return -1;
    }
    return 0;
}

/* Dynamic byte buffer for building MSG_OPEN */
struct byte_buf {
    uint8_t *data;
    size_t len;
    size_t cap;
};

static int buf_reserve(struct byte_buf *b, size_t extra) {
    if (b->len + extra <= b->cap) return 0;
    size_t ncap = b->cap ? b->cap : 4096;
    while (ncap < b->len + extra) {
        ncap *= 2;
    }
    uint8_t *p = realloc(b->data, ncap);
    if (!p) return -1;
    b->data = p;
    b->cap = ncap;
    return 0;
}

static int buf_push_u32(struct byte_buf *b, uint32_t v) {
    if (buf_reserve(b, 4) < 0) return -1;
    put_u32_le(b->data + b->len, v);
    b->len += 4;
    return 0;
}

static int buf_push_str(struct byte_buf *b, const char *s) {
    size_t slen = strlen(s);
    if (slen > UINT32_MAX) return -1;
    if (buf_reserve(b, 4 + slen) < 0) return -1;
    put_u32_le(b->data + b->len, (uint32_t)slen);
    b->len += 4;
    memcpy(b->data + b->len, s, slen);
    b->len += slen;
    return 0;
}

static const char *base_name(const char *path) {
    const char *slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}

static void extract_program_from_script(const char *script_path, char *out, size_t out_cap) {
    const char *fallback = base_name(script_path);
    snprintf(out, out_cap, "%s", fallback);

    FILE *f = fopen(script_path, "r");
    if (!f) return;

    char line[512];
    const char *prefix = "cloaksh-program:";
    size_t prefix_len = strlen(prefix);

    /* Line 1: shebang; Line 2: optional cloaksh-program:<name> */
    if (fgets(line, sizeof(line), f) && fgets(line, sizeof(line), f)) {
        if (strncmp(line, prefix, prefix_len) == 0) {
            char *val = line + prefix_len;
            size_t len = strlen(val);
            while (len > 0 && (val[len - 1] == '\n' || val[len - 1] == '\r')) {
                val[--len] = '\0';
            }
            if (len > 0) {
                snprintf(out, out_cap, "%s", val);
            }
        }
    }
    fclose(f);
}

static int connect_host_vsock(uint32_t port) {
    int fd = socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }
    struct cloak_sockaddr_vm addr;
    memset(&addr, 0, sizeof(addr));
    addr.svm_family = AF_VSOCK;
    addr.svm_port = port;
    addr.svm_cid = VMADDR_CID_HOST;

    while (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        if (errno == EINTR) continue;
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    return fd;
}

/* After the first failed write, *write_err holds its errno and later output is dropped. */
static int drain_frame_to_fd(int sock, int out_fd, uint32_t len, uint8_t *chunk_buf, int *write_err) {
    uint32_t rem = len;
    while (rem > 0) {
        uint32_t want = rem < CLOAK_IO_CHUNK ? rem : CLOAK_IO_CHUNK;
        int rc = read_exact(sock, chunk_buf, want);
        if (rc != 0) return -1;
        if (!*write_err && write_all(out_fd, chunk_buf, want) < 0) {
            *write_err = errno;
        }
        rem -= want;
    }
    return 0;
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    setup_signal_pipe();

    char prog_buf[512];
    int user_argc = 0;
    char **user_argv = NULL;

    if (argc < 1) {
        fprintf(stderr, "cloak-bridge: missing argv[0]\n");
        return CLOAK_EXIT_BRIDGE_ERR;
    }

    const char *argv0_base = base_name(argv[0]);
    if (strcmp(argv0_base, "cloak-bridge") != 0) {
        /* Invoked via symlink: /usr/bin/<cmd> -> /usr/lib/cloaksh/cloak-bridge */
        snprintf(prog_buf, sizeof(prog_buf), "%s", argv0_base);
        user_argc = argc - 1;
        user_argv = argv + 1;
    } else {
        /* Invoked via shebang: #!/usr/lib/cloaksh/cloak-bridge */
        if (argc < 2) {
            fprintf(stderr, "cloak-bridge: expected target script path\n");
            return CLOAK_EXIT_BRIDGE_ERR;
        }
        extract_program_from_script(argv[1], prog_buf, sizeof(prog_buf));
        user_argc = argc - 2;
        user_argv = argv + 2;
    }

    int sock = connect_host_vsock(CLOAK_BRIDGE_PORT);
    if (sock < 0) {
        fprintf(stderr, "cloak-bridge: connect vsock(cid=%u, port=%u) failed: %s\n",
                VMADDR_CID_HOST, CLOAK_BRIDGE_PORT, strerror(errno));
        return CLOAK_EXIT_BRIDGE_ERR;
    }

    char cwd_buf[PATH_MAX];
    if (!getcwd(cwd_buf, sizeof(cwd_buf))) {
        snprintf(cwd_buf, sizeof(cwd_buf), "/");
    }

    uint32_t envc = 0;
    if (environ) {
        while (environ[envc]) envc++;
    }

    struct byte_buf open_msg = {0};
    int ok = 0;
    ok |= buf_push_u32(&open_msg, CLOAK_PROTO_VERSION);
    ok |= buf_push_u32(&open_msg, (uint32_t)getpid());
    ok |= buf_push_u32(&open_msg, (uint32_t)getppid());
    ok |= buf_push_u32(&open_msg, (uint32_t)geteuid());
    ok |= buf_push_u32(&open_msg, (uint32_t)getegid());
    ok |= buf_push_str(&open_msg, prog_buf);
    ok |= buf_push_str(&open_msg, cwd_buf);
    ok |= buf_push_u32(&open_msg, (uint32_t)user_argc);
    for (int i = 0; i < user_argc; i++) {
        ok |= buf_push_str(&open_msg, user_argv[i]);
    }
    ok |= buf_push_u32(&open_msg, envc);
    for (uint32_t i = 0; i < envc; i++) {
        ok |= buf_push_str(&open_msg, environ[i]);
    }
    if (ok != 0 || open_msg.len > UINT32_MAX) {
        fprintf(stderr, "cloak-bridge: failed to encode open frame\n");
        free(open_msg.data);
        close(sock);
        return CLOAK_EXIT_BRIDGE_ERR;
    }

    if (send_frame(sock, MSG_OPEN, open_msg.data, (uint32_t)open_msg.len) < 0) {
        fprintf(stderr, "cloak-bridge: failed to send open frame: %s\n", strerror(errno));
        free(open_msg.data);
        close(sock);
        return CLOAK_EXIT_BRIDGE_ERR;
    }
    free(open_msg.data);

    uint8_t *io_buf = malloc(CLOAK_IO_CHUNK);
    if (!io_buf) {
        close(sock);
        return CLOAK_EXIT_BRIDGE_ERR;
    }

    int stdin_eof = 0;
    int stdout_err = 0;
    int stderr_err = 0;
    int signals_sent = 0;

    for (;;) {
        struct pollfd pfds[3];
        pfds[0].fd = sock;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        pfds[1].fd = stdin_eof ? -1 : STDIN_FILENO;
        pfds[1].events = POLLIN;
        pfds[1].revents = 0;
        pfds[2].fd = g_sig_pipe[0];
        pfds[2].events = POLLIN;
        pfds[2].revents = 0;

        int pr = poll(pfds, 3, -1);
        if (pr < 0) {
            if (errno == EINTR) continue;
            fprintf(stderr, "cloak-bridge: poll failed: %s\n", strerror(errno));
            free(io_buf);
            close(sock);
            return CLOAK_EXIT_BRIDGE_ERR;
        }

        if (g_sig_pipe[0] >= 0 && (pfds[2].revents & POLLIN)) {
            uint8_t sig_bytes[16];
            ssize_t sn = read(g_sig_pipe[0], sig_bytes, sizeof(sig_bytes));
            for (ssize_t i = 0; i < sn; i++) {
                uint32_t signo = (uint32_t)sig_bytes[i];
                uint8_t payload[4];
                put_u32_le(payload, signo);
                signals_sent++;
                if (send_frame(sock, MSG_SIGNAL, payload, 4) < 0 || signals_sent >= 2) {
                    free(io_buf);
                    close(sock);
                    return (int)((128u + signo) & 0xffu);
                }
            }
        }

        if (!stdin_eof && (pfds[1].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL))) {
            if (pfds[1].revents & POLLNVAL) {
                stdin_eof = 1;
                (void)send_frame(sock, MSG_STDIN_EOF, NULL, 0);
            } else {
                ssize_t n = read(STDIN_FILENO, io_buf, CLOAK_IO_CHUNK);
                if (n > 0) {
                    int sres = send_stdin_frame(sock, io_buf, (uint32_t)n);
                    if (sres == -2) {
                        /* Signal arrived before frame header was written; let poll handle it. */
                        continue;
                    } else if (sres == -3) {
                        /* Signal arrived mid-frame; disconnect so host cancels immediately. */
                        uint32_t signo = g_sig_received > 0 ? (uint32_t)g_sig_received : 15u;
                        free(io_buf);
                        close(sock);
                        return (int)((128u + signo) & 0xffu);
                    } else if (sres < 0) {
                        /* Host may have already exited; let vsock reader pick up MSG_EXIT. */
                        stdin_eof = 1;
                    }
                } else if (n == 0 || (errno != EINTR && errno != EAGAIN)) {
                    stdin_eof = 1;
                    (void)send_frame(sock, MSG_STDIN_EOF, NULL, 0);
                }
            }
        }

        if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
            uint8_t hdr[5];
            int rc = read_exact(sock, hdr, sizeof(hdr));
            if (rc != 0) {
                fprintf(stderr, "cloak-bridge: host connection closed unexpectedly\n");
                free(io_buf);
                close(sock);
                return CLOAK_EXIT_BRIDGE_ERR;
            }
            uint8_t kind = hdr[0];
            uint32_t len = get_u32_le(hdr + 1);

            if (kind == MSG_STDOUT_DATA) {
                int had_err = stdout_err;
                if (drain_frame_to_fd(sock, STDOUT_FILENO, len, io_buf, &stdout_err) < 0) {
                    free(io_buf);
                    close(sock);
                    return CLOAK_EXIT_BRIDGE_ERR;
                }
                if (!had_err && stdout_err) {
                    if (stdout_err != EPIPE) {
                        fprintf(stderr, "%s: write error: %s\n", prog_buf, strerror(stdout_err));
                    }
                    (void)send_frame(sock, MSG_PIPE_CLOSED, NULL, 0);
                }
            } else if (kind == MSG_STDERR_DATA) {
                if (drain_frame_to_fd(sock, STDERR_FILENO, len, io_buf, &stderr_err) < 0) {
                    free(io_buf);
                    close(sock);
                    return CLOAK_EXIT_BRIDGE_ERR;
                }
            } else if (kind == MSG_EXIT) {
                int32_t code = 0;
                if (len == 4) {
                    uint8_t cbuf[4];
                    if (read_exact(sock, cbuf, 4) == 0) {
                        code = (int32_t)get_u32_le(cbuf);
                    }
                } else {
                    uint32_t rem = len;
                    while (rem > 0) {
                        uint32_t want = rem < CLOAK_IO_CHUNK ? rem : CLOAK_IO_CHUNK;
                        if (read_exact(sock, io_buf, want) != 0) break;
                        rem -= want;
                    }
                }
                free(io_buf);
                close(sock);
                int status = (int)((uint32_t)code & 0xffu);
                /* Lost output must not look like success. EPIPE keeps the host exit code. */
                if (status == 0 && ((stdout_err && stdout_err != EPIPE)
                                    || (stderr_err && stderr_err != EPIPE))) {
                    return 1;
                }
                return status;
            } else {
                /* Unknown frame: skip payload safely */
                uint32_t rem = len;
                while (rem > 0) {
                    uint32_t want = rem < CLOAK_IO_CHUNK ? rem : CLOAK_IO_CHUNK;
                    if (read_exact(sock, io_buf, want) != 0) {
                        free(io_buf);
                        close(sock);
                        return CLOAK_EXIT_BRIDGE_ERR;
                    }
                    rem -= want;
                }
            }
        }
    }
}
