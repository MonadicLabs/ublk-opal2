/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * ublk_json_stubs.c — minimal stand-ins for libublksrv's JSON helpers.
 *
 * The vendored libublksrv is built from its C sources only; the C++ JSON
 * implementation (ublksrv_json.cpp, which needs nlohmann/json) is not part
 * of our build.  The control-device objects still reference a handful of
 * JSON entry points, so we provide non-persistent stubs.  None of these is
 * used on the normal create/start/I/O path; they only matter for the
 * `ublk` recovery/dump tooling.
 */

#include <errno.h>
#include <stddef.h>

const char *ublksrv_get_pid_dir(void);

const char *ublksrv_get_pid_dir(void)
{
    return "/run/ublksrvd";
}

int ublksrv_json_get_length(const char *jbuf);
int ublksrv_json_get_length(const char *jbuf)
{
    (void)jbuf;
    return 0;
}

int ublksrv_json_read_queue_info(const char *jbuf, int qid,
                                 unsigned *tid, char *affinity_buf, int len);
int ublksrv_json_read_queue_info(const char *jbuf, int qid,
                                 unsigned *tid, char *affinity_buf, int len)
{
    (void)jbuf;
    (void)qid;
    if (tid)
        *tid = 0;
    if (affinity_buf && len > 0)
        affinity_buf[0] = '\0';
    return -EINVAL;
}

int ublksrv_json_read_target_info(const char *jbuf, char *tgt_buf, int len);
int ublksrv_json_read_target_info(const char *jbuf, char *tgt_buf, int len)
{
    (void)jbuf;
    if (tgt_buf && len > 0)
        tgt_buf[0] = '\0';
    return -EINVAL;
}

struct ublksrv_ctrl_dev;
char *ublksrv_tgt_get_dev_data(struct ublksrv_ctrl_dev *cdev);
char *ublksrv_tgt_get_dev_data(struct ublksrv_ctrl_dev *cdev)
{
    (void)cdev;
    return NULL; /* no recovery data is persisted by this target */
}
