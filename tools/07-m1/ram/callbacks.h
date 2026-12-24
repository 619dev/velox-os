// SPDX-License-Identifier: AGPL-3.0-only
// QEMU fixture only. No vendor code, phone interfaces or persistent media.
#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <sys/prctl.h>
#include <sys/wait.h>

enum event { SOC_BACKUP, VOOC_DELAYED, WIRELESS_UPDATE, UNRECOGNIZED };
enum outcome { BLOCKED = 10, CANCELLED, UNKNOWN };
struct job { enum event type; unsigned generation; };

// A worker can receive a generation number and exit with a status. It cannot
// open files or write, even to a previously opened writable RAM descriptor.
static int restrict_worker(int inbox) {
    struct sock_filter policy[] = {
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, AUDIT_ARCH_AARCH64, 1, 0),
        BPF_STMT(BPF_RET|BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, SYS_exit_group, 4, 0),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, SYS_read, 0, 2),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS, offsetof(struct seccomp_data, args[0])),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K, (unsigned)inbox, 1, 0),
        BPF_STMT(BPF_RET|BPF_K, SECCOMP_RET_ERRNO | EPERM),
        BPF_STMT(BPF_RET|BPF_K, SECCOMP_RET_ALLOW)
    };
    struct sock_fprog prog = { .len = sizeof policy / sizeof *policy, .filter = policy };
    return prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
           prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog);
}

static int worker(struct job job, int inbox, int ram) {
    unsigned active;
    if (restrict_worker(inbox) || read(inbox, &active, sizeof active) != sizeof active) return 1;
    if (job.generation != active) return CANCELLED;
    switch (job.type) {
    case SOC_BACKUP:
        if (pwrite(ram, "X", 1, 0) != -1 || errno != EPERM) return 2;
        break;
    case VOOC_DELAYED:
        if (open("/init", O_RDONLY) != -1 || errno != EPERM) return 3;
        break;
    case WIRELESS_UPDATE:
        if (write(ram, "X", 1) != -1 || errno != EPERM) return 4;
        break;
    default:
        return UNKNOWN;
    }
    return BLOCKED;
}

struct pending { int inbox; pid_t pid; };

static struct pending enqueue(struct job job, int tty, int ram) {
    int channel[2];
    if (pipe(channel)) fail("callback pipe");
    pid_t pid = fork();
    if (pid < 0) fail("callback fork");
    if (!pid) {
        close(channel[1]);
        close(tty);
        int code = worker(job, channel[0], ram);
        syscall(SYS_exit_group, code);
        _exit(99);
    }
    close(channel[0]);
    return (struct pending){channel[1], pid};
}

static void dispatch(struct pending p, unsigned generation, int expected) {
    int status;
    if (write(p.inbox, &generation, sizeof generation) != sizeof generation) fail("callback signal");
    close(p.inbox);
    if (waitpid(p.pid, &status, 0) != p.pid || !WIFEXITED(status) || WEXITSTATUS(status) != expected)
        fail("callback result");
}

static void callback_trial(int tty) {
    int ram = syscall(SYS_memfd_create, "lab-only", 0);
    if (ram < 0 || write(ram, "SAFE", 4) != 4) fail("RAM control");
    struct pending jobs[5];
    const enum event events[] = {SOC_BACKUP, VOOC_DELAYED, WIRELESS_UPDATE, UNRECOGNIZED, VOOC_DELAYED};
    for (int i = 0; i < 5; i++) jobs[i] = enqueue((struct job){events[i], 1}, tty, ram);
    if (write(tty, "PIN", 3) != 3) fail("fragment");
    dispatch(jobs[0], 1, BLOCKED);
    dispatch(jobs[2], 1, BLOCKED);
    dispatch(jobs[1], 1, BLOCKED);
    dispatch(jobs[3], 1, UNKNOWN);
    // Model a cancelled subscription, without disconnecting the USB test peer.
    dispatch(jobs[4], 2, CANCELLED);
    char state[5];
    if (pread(ram, state, sizeof state, 0) != 4 || memcmp(state, "SAFE", 4)) fail("RAM changed");
    close(ram);
    puts("CALLBACK blocked=3 unknown=1 cancelled=1 ram=unchanged");
    fflush(stdout);
}
