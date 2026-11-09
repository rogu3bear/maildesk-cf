/* Darwin compatibility fixture only. Not an active controller or P receipt. */
#include <bsm/libbsm.h>
#include <errno.h>
#include <fcntl.h>
#include <libproc.h>
#include <limits.h>
#include <mach/mach.h>
#include <mach-o/dyld.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define MAX_LEASES 4
#define CHILD_SECONDS 12
#define PARENT_SECONDS 32
#define IO_MILLISECONDS 3000
#define MAGIC UINT32_C(0x41545331)

struct lease { int fd; struct stat identity; };
struct report {
    uint32_t magic, phase;
    audit_token_t token;
    int32_t signals;
    uint32_t lease_count;
    int32_t lease_fds[MAX_LEASES];
    uint64_t lease_devices[MAX_LEASES], lease_inodes[MAX_LEASES];
};
static volatile sig_atomic_t handled;
static int output_failed;
static int child_role;
static struct lease leases[MAX_LEASES];
static size_t lease_count;

/* One bounded write per event. No tokens, PIDs, fd numbers or environment. */
static void event(const char *op, long result, int error) {
    char line[224];
    int n = snprintf(line, sizeof(line),
        "{\"kind\":\"call\",\"actor\":\"%s\",\"op\":\"%s\","
        "\"result\":%ld,\"errno\":%d}\n",
        child_role ? "child" : "parent", op, result, error);
    if (n < 0 || (size_t)n >= sizeof(line)) { output_failed = 1; return; }
    ssize_t written = write(STDOUT_FILENO, line, (size_t)n);
    if (written != n) output_failed = 1;
}
static int checked(const char *op, int rc) {
    int e = errno; event(op, rc, e); return rc == 0;
}
static int close_fd(int *fd, const char *op) {
    if (*fd < 0) return 1;
    int value = *fd; *fd = -1;
    errno = 0;
    /* Never retry close(EINTR) against an uncertain descriptor. */
    return checked(op, close(value));
}
static int64_t now_ms(void) {
    struct timespec t;
    errno = 0; int rc = clock_gettime(CLOCK_MONOTONIC, &t);
    event("clock_gettime", rc, errno);
    if (rc) return -1;
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}
static int pause_ms(long ms) {
    struct timespec t = {ms / 1000, (ms % 1000) * 1000000};
    errno = 0; int rc = nanosleep(&t, NULL); int e = errno;
    event("nanosleep", rc, e); return rc == 0 || e == EINTR;
}
static int transfer(int fd, void *data, size_t size, int sending) {
    int64_t start = now_ms();
    if (start < 0) return 0;
    size_t used = 0;
    while (used < size) {
        int64_t now = now_ms();
        if (now < 0 || now - start >= IO_MILLISECONDS) {
            event("io_deadline", -1, ETIMEDOUT); return 0;
        }
        struct pollfd p = {fd, sending ? POLLOUT : POLLIN, 0};
        errno = 0; int rc = poll(&p, 1, (int)(IO_MILLISECONDS - (now - start)));
        int e = errno; event(sending ? "poll_write" : "poll_read", rc, e);
        event("control_poll_flags", p.revents, 0);
        if (rc < 0 && e == EINTR) continue;
        if (rc <= 0 || (p.revents & (POLLERR | POLLNVAL))) return 0;
        errno = 0;
        ssize_t n = sending ? write(fd, (char *)data + used, size - used) :
                              read(fd, (char *)data + used, size - used);
        e = errno; event(sending ? "control_write" : "control_read", n, e);
        if (n < 0 && e == EINTR) continue;
        if (n <= 0) return 0;
        used += (size_t)n;
    }
    return !output_failed;
}
static int disposition(int sig, void (*handler)(int), const char *op) {
    struct sigaction a;
    memset(&a, 0, sizeof(a)); a.sa_handler = handler;
    errno = 0; if (!checked("sigemptyset", sigemptyset(&a.sa_mask))) return 0;
    errno = 0; return checked(op, sigaction(sig, &a, NULL));
}
static int signals_setup(void) {
    sigset_t set;
    errno = 0; if (!checked("sigemptyset_unblock", sigemptyset(&set))) return 0;
    const int list[] = {SIGCHLD, SIGUSR1, SIGTERM, SIGALRM};
    for (size_t i = 0; i < sizeof(list) / sizeof(list[0]); ++i) {
        errno = 0; if (!checked("sigaddset_unblock", sigaddset(&set, list[i]))) return 0;
    }
    errno = 0;
    if (!checked("sigprocmask_unblock", sigprocmask(SIG_UNBLOCK, &set, NULL))) return 0;
    return disposition(SIGPIPE, SIG_IGN, "sigaction_pipe_ignore");
}
static void user_signal(int sig) { (void)sig; ++handled; }
static void child_alarm(int sig) { (void)sig; _exit(124); }
static int child_timer(void) {
    if (!disposition(SIGALRM, child_alarm, "sigaction_alarm")) return 0;
    struct itimerval value;
    memset(&value, 0, sizeof(value)); value.it_value.tv_sec = CHILD_SECONDS;
    errno = 0; return checked("setitimer", setitimer(ITIMER_REAL, &value, NULL));
}
static int parse_fd(const char *s, int *fd) {
    char *end = NULL; errno = 0; long n = strtol(s, &end, 10);
    if (errno || !end || !*s || *end || n < 3 || n > INT_MAX) return 0;
    *fd = (int)n; return 1;
}
static int add_lease(const char *s) {
    int fd;
    if (lease_count == MAX_LEASES || !parse_fd(s, &fd)) return 0;
    for (size_t i = 0; i < lease_count; ++i) if (leases[i].fd == fd) return 0;
    errno = 0; int flags = fcntl(fd, F_GETFD);
    int e = errno; event("lease_getfd", flags < 0 ? -1 : 0, e);
    if (flags < 0 || (flags & FD_CLOEXEC)) return 0;
    leases[lease_count].fd = fd;
    errno = 0;
    if (!checked("lease_fstat", fstat(fd, &leases[lease_count].identity))) return 0;
    ++lease_count; return 1;
}
static int leases_unchanged(void) {
    for (size_t i = 0; i < lease_count; ++i) {
        struct stat st;
        errno = 0;
        if (!checked("lease_fstat_again", fstat(leases[i].fd, &st))) return 0;
        if (st.st_dev != leases[i].identity.st_dev ||
            st.st_ino != leases[i].identity.st_ino) return 0;
        errno = 0; int f = fcntl(leases[i].fd, F_GETFD);
        int e = errno; event("lease_getfd_again", f < 0 ? -1 : 0, e);
        if (f < 0 || (f & FD_CLOEXEC)) return 0;
    }
    return 1;
}
static int self_token(audit_token_t *token) {
    mach_msg_type_number_t count = TASK_AUDIT_TOKEN_COUNT;
    errno = 0;
    kern_return_t rc = task_info(mach_task_self(), TASK_AUDIT_TOKEN,
                                (task_info_t)token, &count);
    int e = errno; event("task_info_self_audit", rc, e);
    return rc == KERN_SUCCESS && count == TASK_AUDIT_TOKEN_COUNT;
}
static int send_report(int fd, uint32_t phase) {
    struct report r;
    memset(&r, 0, sizeof(r)); r.magic = MAGIC; r.phase = phase;
    if (!self_token(&r.token) || !leases_unchanged()) return 0;
    r.lease_count = (uint32_t)lease_count;
    for (size_t i = 0; i < lease_count; ++i) {
        r.lease_fds[i] = leases[i].fd;
        r.lease_devices[i] = (uint64_t)leases[i].identity.st_dev;
        r.lease_inodes[i] = (uint64_t)leases[i].identity.st_ino;
    }
    r.signals = handled;
    return transfer(fd, &r, sizeof(r), 1);
}
static int take_report(int fd, uint32_t phase, struct report *r) {
    memset(r, 0, sizeof(*r));
    if (!transfer(fd, r, sizeof(*r), 0) || r->magic != MAGIC ||
        r->phase != phase || r->lease_count != lease_count) return 0;
    for (size_t i = 0; i < lease_count; ++i)
        if (r->lease_fds[i] != leases[i].fd ||
            r->lease_devices[i] != (uint64_t)leases[i].identity.st_dev ||
            r->lease_inodes[i] != (uint64_t)leases[i].identity.st_ino) return 0;
    return 1;
}
static int command(int fd, char value) { return transfer(fd, &value, 1, 1); }
static int child_body(int input, int output, int after_exec, char *const argv[],
                      const char *executable) {
    child_role = 1;
    if (!signals_setup() || !child_timer() ||
        !disposition(SIGUSR1, user_signal, "sigaction_usr1") ||
        !disposition(SIGTERM, SIG_DFL, "sigaction_term_default") ||
        !leases_unchanged() || !send_report(output, after_exec ? 2 : 1)) return 125;
    for (;;) {
        char c;
        if (!transfer(input, &c, 1, 0)) return 125;
        if (c == 'Q') return 125;
        if (!after_exec) {
            if (c != 'X') return 125;
            /* Same image, real kernel exec. No synthetic pidversion arithmetic. */
            errno = 0; execv(executable, argv);
            event("execv_failed", -1, errno); return 125;
        }
        if (c == 'P') {
            if (!send_report(output, 3)) return 125;
        } else if (c == 'H') {
            int64_t start = now_ms();
            if (start < 0) return 125;
            while (handled == 0) {
                int64_t now = now_ms();
                if (now < 0 || now - start >= 2000 || !pause_ms(1)) return 125;
            }
            if (!send_report(output, 4)) return 125;
        } else return 125;
    }
}
static int signal_epoch(audit_token_t *token, int sig, const char *op, int preset) {
    event("api_ambient_errno_preset", preset, 0);
    errno = preset; int rc = proc_signal_with_audittoken(token, sig); int e = errno;
    /* The API returns an errno VALUE. Ambient errno is retained separately. */
    event(op, rc, e); return rc;
}
static int wait_own(pid_t child, int64_t deadline, int *status) {
    for (;;) {
        errno = 0; pid_t rc = waitpid(child, status, WNOHANG); int e = errno;
        /* Do not print rc when it is a PID. */
        event("waitpid_own", rc == child ? 1 : rc == 0 ? 0 : -1, e);
        if (rc == child) {
            event("wait_raw_status", *status, 0);
            return WIFEXITED(*status) || WIFSIGNALED(*status);
        }
        if (rc < 0) return 0; /* ECHILD/EINTR/other uncertainty retained; no retry. */
        int64_t now = now_ms();
        if (now < 0 || now >= deadline || !pause_ms(10)) {
            event("wait_deadline", -1, ETIMEDOUT); return 0;
        }
    }
}
static int result_pipe_eof(int fd) {
    int64_t start = now_ms();
    if (start < 0) return 0;
    for (;;) {
        int64_t now = now_ms();
        if (now < 0 || now - start >= IO_MILLISECONDS) return 0;
        struct pollfd p = {fd, POLLIN, 0};
        errno = 0; int rc = poll(&p, 1, (int)(IO_MILLISECONDS - (now - start)));
        int e = errno; event("poll_result_eof", rc, e);
        if (rc < 0 && e == EINTR) continue;
        if (rc <= 0 || (p.revents & (POLLERR | POLLNVAL))) return 0;
        char byte; errno = 0; ssize_t n = read(fd, &byte, 1); e = errno;
        event("read_result_eof", n, e);
        if (n < 0 && e == EINTR) continue;
        return n == 0; /* Unexpected trailing bytes are uncertainty. */
    }
}
static int pipe_pair(int p[2]) {
    errno = 0; if (!checked("pipe", pipe(p))) return 0;
    for (size_t i = 0; i < 2; ++i) {
        errno = 0; if (!checked("pipe_nonblock", fcntl(p[i], F_SETFL, O_NONBLOCK))) return 0;
        errno = 0; if (!checked("pipe_cloexec", fcntl(p[i], F_SETFD, FD_CLOEXEC))) return 0;
    }
    return 1;
}
static int parent_body(const char *executable) {
    int ctl[2] = {-1, -1}, reports[2] = {-1, -1};
    int ok = 0, status = 0, terminal = 0, waited = 0;
    int stale = 0, responsive = 0, current = 0, term_requested = 0;
    int64_t start = now_ms();
    if (start < 0) return 2;
    int64_t deadline = start + PARENT_SECONDS * 1000;
    if (!signals_setup() || !disposition(SIGCHLD, SIG_DFL, "sigaction_child_default") ||
        !pipe_pair(ctl) || !pipe_pair(reports)) goto no_child;
    /* Explicitly no SA_NOCLDWAIT or competing waiters; this program forks once. */
    errno = 0; pid_t child = fork(); int e = errno;
    if (child < 0) { event("fork", -1, e); goto no_child; }
    if (child == 0) {
        child_role = 1;
        if (!close_fd(&ctl[1], "close_child_control_writer") ||
            !close_fd(&reports[0], "close_child_report_reader")) _exit(125);
        errno = 0;
        if (!checked("keep_child_control", fcntl(ctl[0], F_SETFD, 0))) _exit(125);
        errno = 0;
        if (!checked("keep_child_reports", fcntl(reports[1], F_SETFD, 0))) _exit(125);
        char in[24], out[24], fds[MAX_LEASES][24];
        (void)snprintf(in, sizeof(in), "%d", ctl[0]);
        (void)snprintf(out, sizeof(out), "%d", reports[1]);
        char *args[5 + MAX_LEASES + 1] = {
            (char *)executable, "--after-exec", in, out, NULL
        };
        for (size_t i = 0; i < lease_count; ++i) {
            (void)snprintf(fds[i], sizeof(fds[i]), "%d", leases[i].fd);
            args[4 + i] = fds[i];
        }
        args[4 + lease_count] = NULL;
        int code = child_body(ctl[0], reports[1], 0, args, executable);
        _exit(code);
    }
    event("fork_own_child", 0, e);
    if (!close_fd(&ctl[0], "close_parent_control_reader") ||
        !close_fd(&reports[1], "close_parent_report_writer")) goto with_child;
    struct report before, after, ping, health;
    if (!take_report(reports[0], 1, &before) || before.signals != 0 ||
        audit_token_to_pid(before.token) != child || !command(ctl[1], 'X') ||
        !take_report(reports[0], 2, &after) || after.signals != 0 ||
        audit_token_to_pid(after.token) != child ||
        audit_token_to_pidversion(before.token) == audit_token_to_pidversion(after.token))
        goto with_child;
    event("real_exec_epoch_changed", 1, 0);
    stale = signal_epoch(&before.token, SIGUSR1, "signal_stale_epoch", 0) == ESRCH;
    if (!stale || !command(ctl[1], 'P') || !take_report(reports[0], 3, &ping) ||
        memcmp(&ping.token, &after.token, sizeof(after.token)) || ping.signals != 0)
        goto with_child;
    responsive = 1; event("stale_child_responsive_untouched", 1, 0);
    if (signal_epoch(&after.token, SIGUSR1, "signal_current_handled", EDOM) != 0 ||
        !command(ctl[1], 'H') || !take_report(reports[0], 4, &health) ||
        memcmp(&health.token, &after.token, sizeof(after.token)) || health.signals != 1)
        goto with_child;
    current = 1; event("current_signal_handled_once", 1, 0);
    term_requested = signal_epoch(&after.token, SIGKILL, "signal_current_terminal", 0) == 0;
    if (!term_requested) goto with_child;
    waited = 1; terminal = wait_own(child, deadline, &status);
    ok = terminal && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL &&
         result_pipe_eof(reports[0]) && leases_unchanged();
with_child:
    if (!terminal && !waited) {
        /* Only our private userspace channel; never kill(child_pid, ...). */
        if (ctl[1] >= 0) (void)command(ctl[1], 'Q');
        (void)close_fd(&ctl[1], "close_control_for_child_eof");
        waited = 1; terminal = wait_own(child, deadline, &status);
    }
    event("positive_terminal_observed", terminal, 0);
    if (terminal) {
        if (WIFEXITED(status)) event("terminal_exit_status", WEXITSTATUS(status), 0);
        if (WIFSIGNALED(status)) event("terminal_signal", WTERMSIG(status), 0);
    }
no_child:
    if (!close_fd(&ctl[0], "close_control_reader")) ok = 0;
    if (!close_fd(&ctl[1], "close_control_writer")) ok = 0;
    if (!close_fd(&reports[0], "close_report_reader")) ok = 0;
    if (!close_fd(&reports[1], "close_report_writer")) ok = 0;
    if (output_failed) ok = 0;
    event("case_stale_rejected", stale, 0);
    event("case_same_child_responsive", responsive, 0);
    event("case_current_handled", current, 0);
    event("case_terminal_requested", term_requested, 0);
    event("fixture_compatibility_pass", ok, 0);
    return ok && !output_failed ? 0 : 2;
}
int main(int argc, char **argv) {
    int internal = argc >= 4 && !strcmp(argv[1], "--after-exec");
    if (internal) {
        child_role = 1; int input, output;
        if (!parse_fd(argv[2], &input) || !parse_fd(argv[3], &output) || input == output)
            return 2;
        for (int i = 4; i < argc; ++i) if (!add_lease(argv[i])) return 2;
        if (!lease_count) return 2;
        return child_body(input, output, 1, NULL, NULL);
    }
    if (argc < 2 || argc > MAX_LEASES + 1) return 2;
    for (int i = 1; i < argc; ++i) if (!add_lease(argv[i])) return 2;
    char path[PATH_MAX]; uint32_t length = sizeof(path);
    errno = 0; int rc = _NSGetExecutablePath(path, &length); int e = errno;
    event("self_executable_path", rc, e);
    if (rc || path[0] != '/') return 2;
    return parent_body(path);
}
