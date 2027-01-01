// SPDX-License-Identifier: AGPL-3.0-only
// A stage exit code cannot transfer the worker's remoteproc directory.
#pragma once
#include <fcntl.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include "driver_guard.h"
#include "remote_session.h"

static bool remote_send(int sock, const struct remote_session *s) {
    if (s->phase != REMOTE_OWNED || s->fd < 0 || !s->matches(s->fd, "running\n")) return false;
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } c = {0};
    char tag = 'R';
    struct iovec v = {&tag, 1};
    struct msghdr m = {.msg_iov=&v, .msg_iovlen=1, .msg_control=c.bytes, .msg_controllen=sizeof c.bytes};
    struct cmsghdr *h = CMSG_FIRSTHDR(&m);
    h->cmsg_level = SOL_SOCKET;
    h->cmsg_type = SCM_RIGHTS;
    h->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(h), &s->fd, sizeof(int));
    return sendmsg(sock, &m, MSG_DONTWAIT) == 1;
}

// The worker is reaped before receive. Only the private peer can send.
static int remote_receive(int sock, bool (*matches)(int, const char *)) {
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } c = {0};
    char tag = 0;
    struct iovec v = {&tag, 1};
    struct msghdr m = {.msg_iov=&v, .msg_iovlen=1, .msg_control=c.bytes, .msg_controllen=sizeof c.bytes};
    if (recvmsg(sock, &m, MSG_DONTWAIT) != 1) return -1;
    struct cmsghdr *h = CMSG_FIRSTHDR(&m);
    if (!h || h->cmsg_level != SOL_SOCKET || h->cmsg_type != SCM_RIGHTS ||
        h->cmsg_len != CMSG_LEN(sizeof(int))) return -1;
    int fd;
    memcpy(&fd, CMSG_DATA(h), sizeof fd);
    struct stat st;
    int flags = fcntl(fd, F_GETFL);
    if (tag != 'R' || (m.msg_flags & (MSG_TRUNC|MSG_CTRUNC)) ||
        flags < 0 || (flags & O_ACCMODE) != O_RDONLY || fcntl(fd, F_SETFD, FD_CLOEXEC) ||
        fstat(fd, &st) || !S_ISDIR(st.st_mode) || !matches(fd, "running\n")) {
        close(fd);
        return -1;
    }
    return fd;
}

static int guarded_remote(struct remote_session *s, int (*load)(struct remote_session *),
                          int ready, int last, unsigned ms) {
    if (!s || s->phase != REMOTE_NEW || s->fd != -1 || !s->request || !s->matches ||
        !load || !ms || ready < 0 || ready > last || last > 191) return DRIVER_FAILED;
    int pair[2];
    struct timespec start;
    if (clock_gettime(CLOCK_MONOTONIC, &start) || socketpair(AF_UNIX, SOCK_DGRAM, 0, pair))
        return DRIVER_FAILED;
    pid_t child = fork();
    if (!child) {
        close(pair[0]);
        int stage = load(s);
        if (stage == ready && !remote_send(pair[1], s)) _exit(1);
        _exit(stage >= 0 && stage <= last ? 64 + stage : 1);
    }
    close(pair[1]);
    s->phase = REMOTE_ATTEMPTED;
    int stage = child < 0 ? DRIVER_FAILED : driver_join(child, start, last, ms, -1);
    if (stage == ready) {
        s->fd = remote_receive(pair[0], s->matches);
        if (s->fd < 0) stage = DRIVER_FAILED;
        else s->phase = REMOTE_OWNED;
    }
    close(pair[0]);
    return stage;
}
