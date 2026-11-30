/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * nvme_cuse.c — CUSE transport for the emulated NVMe controller
 *
 * See nvme_cuse.h.  With CUSE_UNRESTRICTED_IOCTL the kernel does not copy
 * arbitrary ioctl payloads; we fetch the nvme_admin_cmd argument via
 * fuse_reply_ioctl_retry and then transfer the command's data buffer using
 * process_vm_readv/writev (falling back to /proc/<pid>/mem).
 */

#define _GNU_SOURCE
#define FUSE_USE_VERSION 31

#include "nvme_cuse.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/uio.h>
#include <unistd.h>

#include <linux/nvme_ioctl.h>

#include "nvme_emul.h"

#ifdef HAVE_CUSE

#include <fuse3/cuse_lowlevel.h>
#include <fuse3/fuse_lowlevel.h>

static struct fuse_session *g_session;
static pthread_t             g_thread;
static bool                  g_started;
static bool                  g_verbose;

/* ------------------------------------------------------------------ */
/* Host memory transfer (ioctl buffers live in the caller's address space) */
/* ------------------------------------------------------------------ */

static int host_read(pid_t pid, uint64_t addr, void *buf, size_t len)
{
    struct iovec local  = { .iov_base = buf, .iov_len = len };
    struct iovec remote = { .iov_base = (void *)(uintptr_t)addr, .iov_len = len };

    if (process_vm_readv(pid, &local, 1, &remote, 1, 0) == (ssize_t)len)
        return 0;

    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/mem", (int)pid);
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return -errno;
    ssize_t n = pread(fd, buf, len, (off_t)addr);
    close(fd);
    return n == (ssize_t)len ? 0 : -EIO;
}

static int host_write(pid_t pid, uint64_t addr, const void *buf, size_t len)
{
    struct iovec local  = { .iov_base = (void *)buf, .iov_len = len };
    struct iovec remote = { .iov_base = (void *)(uintptr_t)addr, .iov_len = len };

    if (process_vm_writev(pid, &local, 1, &remote, 1, 0) == (ssize_t)len)
        return 0;

    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/mem", (int)pid);
    int fd = open(path, O_WRONLY);
    if (fd < 0)
        return -errno;
    ssize_t n = pwrite(fd, buf, len, (off_t)addr);
    close(fd);
    return n == (ssize_t)len ? 0 : -EIO;
}

/* ------------------------------------------------------------------ */
/* CUSE callbacks                                                       */
/* ------------------------------------------------------------------ */

static void cuse_init(void *userdata, struct fuse_conn_info *conn)
{
    (void)userdata;
    (void)conn;
}

static void cuse_open(fuse_req_t req, struct fuse_file_info *fi)
{
    (void)fi;
    fuse_reply_open(req, fi);
}

static void cuse_release(fuse_req_t req, struct fuse_file_info *fi)
{
    (void)fi;
    fuse_reply_err(req, 0);
}

static void cuse_read(fuse_req_t req, size_t size, off_t off,
                      struct fuse_file_info *fi)
{
    (void)size;
    (void)off;
    (void)fi;
    fuse_reply_err(req, EIO);
}

static void cuse_write(fuse_req_t req, const char *buf, size_t size,
                       off_t off, struct fuse_file_info *fi)
{
    (void)buf;
    (void)size;
    (void)off;
    (void)fi;
    fuse_reply_err(req, EIO);
}

static void cuse_ioctl(fuse_req_t req, int cmd, void *arg,
                       struct fuse_file_info *fi, unsigned flags,
                       const void *in_buf, size_t in_bufsz, size_t out_bufsz)
{
    (void)fi;
    (void)flags;
    (void)out_bufsz;

    if ((unsigned int)cmd == (unsigned int)NVME_IOCTL_ID) {
        fuse_reply_ioctl(req, 0, NULL, 0);
        return;
    }

    if ((unsigned int)cmd != (unsigned int)NVME_IOCTL_ADMIN_CMD) {
        fuse_reply_err(req, ENOTTY);
        return;
    }

    /* Unrestricted ioctl: ask the kernel to fetch the argument structure. */
    if (in_buf == NULL || in_bufsz < sizeof(struct nvme_admin_cmd)) {
        struct iovec in_iov = {
            .iov_base = arg,
            .iov_len  = sizeof(struct nvme_admin_cmd),
        };
        struct iovec out_iov = {
            .iov_base = arg,
            .iov_len  = sizeof(struct nvme_admin_cmd),
        };
        if (fuse_reply_ioctl_retry(req, &in_iov, 1, &out_iov, 1) != 0)
            fuse_reply_err(req, EIO);
        return;
    }

    struct nvme_admin_cmd c;
    memcpy(&c, in_buf, sizeof(c));

    pid_t pid = fuse_req_ctx(req)->pid;
    size_t want = c.data_len ? c.data_len : c.cdw11;
    uint8_t *buf = NULL;
    int rc = 0;

    if (want > 0) {
        if (want > 1024 * 1024) { /* sanity bound */
            fuse_reply_err(req, EINVAL);
            return;
        }
        buf = calloc(1, want);
        if (!buf) {
            fuse_reply_err(req, ENOMEM);
            return;
        }
    }

    bool to_host = (c.opcode == NVME_EMUL_ADMIN_IDENTIFY ||
                    c.opcode == NVME_EMUL_SECURITY_RECV);

    if (!to_host && want > 0)
        rc = host_read(pid, c.addr, buf, want);

    size_t used = 0;
    if (rc == 0)
        rc = nvme_emul_admin(&c, buf, want, &used);

    if (rc == 0 && to_host && used > 0)
        rc = host_write(pid, c.addr, buf, used);

    if (g_verbose)
        fprintf(stderr, "[cuse] admin op=0x%02x nsid=%u len=%zu -> %d\n",
                c.opcode, c.nsid, want, rc);

    if (rc < 0) {
        free(buf);
        fuse_reply_err(req, -rc);
        return;
    }

    /* Return the (unchanged) command structure for _IOWR semantics. */
    fuse_reply_ioctl(req, 0, in_buf, sizeof(c));
    free(buf);
}

static const struct cuse_lowlevel_ops cuse_ops = {
    .init    = cuse_init,
    .open    = cuse_open,
    .release = cuse_release,
    .read    = cuse_read,
    .write   = cuse_write,
    .ioctl   = cuse_ioctl,
};

/* ------------------------------------------------------------------ */
/* Lifecycle                                                            */
/* ------------------------------------------------------------------ */

static void *cuse_loop(void *arg)
{
    struct fuse_session *se = arg;
    fuse_session_loop(se);
    return NULL;
}

int nvme_cuse_start(const char *devname, bool verbose)
{
    if (g_started || !devname || !devname[0])
        return -1;

    char devarg[128];
    snprintf(devarg, sizeof(devarg), "DEVNAME=%s", devname);
    const char *dev_info_argv[] = { devarg };

    struct cuse_info ci = {
        .dev_info_argc = 1,
        .dev_info_argv = dev_info_argv,
        .flags         = CUSE_UNRESTRICTED_IOCTL,
    };

    char *argv[] = { (char *)"ublk-opal2", (char *)"-f", NULL };
    int mt = 0;

    g_verbose = verbose;
    g_session = cuse_lowlevel_setup(2, argv, &ci, &cuse_ops, &mt, NULL);
    if (!g_session) {
        fprintf(stderr, "[cuse] cannot create /dev/%s (is /dev/cuse "
                "available and are you root?)\n", devname);
        return -1;
    }

    if (pthread_create(&g_thread, NULL, cuse_loop, g_session) != 0) {
        cuse_lowlevel_teardown(g_session);
        g_session = NULL;
        return -1;
    }

    g_started = true;
    fprintf(stderr, "[cuse] NVMe controller emulated at /dev/%s\n", devname);
    return 0;
}

void nvme_cuse_stop(void)
{
    if (!g_started)
        return;

    fuse_session_exit(g_session);
    /* Wake the loop out of poll(2): the session-exit flag is only observed
     * after the receive syscall returns. */
    (void)pthread_kill(g_thread, SIGTERM);
    pthread_join(g_thread, NULL);
    cuse_lowlevel_teardown(g_session);
    g_session = NULL;
    g_started = false;
}

#else /* !HAVE_CUSE */

int nvme_cuse_start(const char *devname, bool verbose)
{
    (void)devname;
    (void)verbose;
    return -1;
}

void nvme_cuse_stop(void)
{
}

#endif /* HAVE_CUSE */
