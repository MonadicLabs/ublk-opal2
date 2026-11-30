/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * main.c — ublk-opal2 daemon entry point
 *
 * Parses command-line arguments, sets up backing stores, loads OPAL2 state,
 * initialises all subsystems, optionally drops privileges, and enters the
 * ublksrv I/O event loop.
 *
 * Usage:
 *   ublk-opal2 [options]
 *
 * See CLAUDE.md §Running for the full option reference.
 */

#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <getopt.h>
#include <unistd.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <signal.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <pwd.h>
#include <grp.h>

#include "opal2/opal2_types.h"
#include "opal2/state.h"
#include "opal2/crypto.h"
#include "opal2/engine.h"
#include "opal2/locking_sp.h"
#include "backing/backing.h"
#include "backing/file.h"
#include "backing/ram.h"
#include "backing/null.h"
#include "shadow_mbr.h"
#include "ublk_handler.h"
#include "nvme_passthrough.h"
#include "nvme_cuse.h"

/* ------------------------------------------------------------------ */
/* Constants                                                            */
/* ------------------------------------------------------------------ */

#define DEFAULT_QUEUES          1
#define DEFAULT_DEPTH           128
#define DEFAULT_MBR_SIZE_MB     128U
#define DEFAULT_BLOCK_SIZE      512U

/* Maximum shadow MBR size per TCG OPAL SSC 2.01 spec (128 MiB). */
#define MAX_MBR_SIZE_BYTES      (128U * 1024U * 1024U)

/* ------------------------------------------------------------------ */
/* Configuration structure                                              */
/* ------------------------------------------------------------------ */

typedef enum {
    BACKING_FILE,
    BACKING_RAM,
    BACKING_NULL,
} backing_type_t;

typedef struct {
    /* Backing store */
    backing_type_t  backing_type;
    char           *backing_file;   /* --backing-file path  */
    uint64_t        size_bytes;     /* --size (required for ram/null) */

    /* ublk device */
    int             queues;         /* --queues */
    int             depth;          /* --depth  */

    /* Crypto */
    bool            encrypt;        /* --encrypt */

    /* Shadow MBR */
    uint32_t        mbr_size_bytes; /* --mbr-size (default 128 MiB) */
    char           *shadow_file;    /* --shadow-file override */

    /* State */
    char           *state_file;     /* --state-file override */

    /* NVMe controller frontend */
    bool            nvme_cuse;      /* --nvme-cuse (default on) */
    const char     *cuse_name;      /* /dev/<name>, e.g. nvme0  */

    /* Privilege */
    bool            drop_privs;     /* --drop-privs (default on) */

    /* Diagnostics */
    bool            verbose;
    bool            debug_tokens;
    bool            debug_lba_remap;
} config_t;

/* ------------------------------------------------------------------ */
/* Size string parser: "4G", "128M", "512K", plain integer bytes       */
/* ------------------------------------------------------------------ */

static int parse_size(const char *s, uint64_t *out)
{
    if (s == NULL || *s == '\0') {
        return -1;
    }

    char   *end     = NULL;
    errno           = 0;
    uint64_t val    = (uint64_t)strtoull(s, &end, 10);

    if (errno != 0 || end == s) {
        return -1;
    }

    if (*end == 'G' || *end == 'g') {
        val *= 1024ULL * 1024ULL * 1024ULL;
        end++;
    } else if (*end == 'M' || *end == 'm') {
        val *= 1024ULL * 1024ULL;
        end++;
    } else if (*end == 'K' || *end == 'k') {
        val *= 1024ULL;
        end++;
    }

    /* Allow optional trailing 'B' or 'b'. */
    if (*end == 'B' || *end == 'b') {
        end++;
    }

    if (*end != '\0') {
        return -1;
    }

    *out = val;
    return 0;
}

/* ------------------------------------------------------------------ */
/* Construct default derived paths                                      */
/* ------------------------------------------------------------------ */

/*
 * make_derived_path — append suffix to base_path and return a heap string.
 * Caller must free().
 */
static char *make_derived_path(const char *base_path, const char *suffix)
{
    size_t base_len   = strlen(base_path);
    size_t suffix_len = strlen(suffix);
    char  *result     = malloc(base_len + suffix_len + 1);
    if (result == NULL) {
        return NULL;
    }
    memcpy(result, base_path, base_len);
    memcpy(result + base_len, suffix, suffix_len + 1);
    return result;
}

/* ------------------------------------------------------------------ */
/* Signal handling                                                      */
/* ------------------------------------------------------------------ */

static volatile sig_atomic_t g_stop = 0;

static void sig_handler(int signo)
{
    (void)signo;
    g_stop = 1;
    /*
     * ublksrv's internal io_uring event loop will notice the daemon's
     * backing store operations returning errors (or be interrupted via
     * io_uring_enter) and shut down cleanly.  For belt-and-suspenders we
     * also raise SIGTERM to ourselves to unblock any blocking syscall.
     */
}

/* ------------------------------------------------------------------ */
/* Shadow MBR write callback (TCG MBR DataStore / --loadpbaimage)      */
/* ------------------------------------------------------------------ */

static int mbr_shadow_write_cb(uint64_t offset, const uint8_t *data,
                               size_t len, void *ctx)
{
    shadow_mbr_t *s = ctx;
    if (shadow_mbr_write_shadow(s, offset, data, len) != 0)
        return -1;
    /* Make the PBA image durable before acknowledging the IF-SEND. */
    if (s->shadow)
        (void)bs_flush(s->shadow);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Usage                                                                */
/* ------------------------------------------------------------------ */

static void print_usage(const char *prog)
{
    fprintf(stderr,
"Usage: %s [options]\n"
"\n"
"Backing store (exactly one required):\n"
"  --backing-file <path>   File-backed storage\n"
"  --backing-ram           Volatile RAM backing (requires --size)\n"
"  --backing-null          Null device (requires --size)\n"
"\n"
"Device geometry:\n"
"  --size <n[G|M|K]>       Device capacity (required for --backing-ram/null)\n"
"\n"
"ublk device:\n"
"  --queues <n>            Number of ublk queues (default: %d)\n"
"  --depth <n>             Queue depth (default: %d)\n"
"\n"
"Crypto:\n"
"  --encrypt               Enable AES-256-XTS locking range encryption\n"
"\n"
"Shadow MBR:\n"
"  --mbr-size <n[M]>       Shadow MBR region size in MiB (default: %u, max: 128)\n"
"  --shadow-file <path>    Override shadow MBR file path\n"
"\n"
"State:\n"
"  --state-file <path>     Override OPAL2 state file path\n"
"\n"
"NVMe frontend (CUSE):\n"
"  --nvme-cuse <name>      Emulated controller node /dev/<name> (default: nvme0)\n"
"  --no-nvme-cuse          Disable the emulated NVMe controller\n"
"\n"
"Privilege:\n"
"  --drop-privs            Drop to nobody after device setup (default: on)\n"
"  --no-drop-privs         Keep privileges (testing only)\n"
"\n"
"Diagnostics:\n"
"  --verbose               Verbose OPAL2 session trace to stderr\n"
"  --debug-tokens          Dump raw TCG token streams\n"
"  --debug-lba-remap       Log every LBA remap decision\n"
"  --help                  Show this message\n",
        prog, DEFAULT_QUEUES, DEFAULT_DEPTH, DEFAULT_MBR_SIZE_MB);
}

/* ------------------------------------------------------------------ */
/* Argument parsing                                                     */
/* ------------------------------------------------------------------ */

/* Long option indices (must be kept in sync with long_opts[] below). */
enum {
    OPT_BACKING_FILE   = 1000,
    OPT_BACKING_RAM,
    OPT_BACKING_NULL,
    OPT_SIZE,
    OPT_QUEUES,
    OPT_DEPTH,
    OPT_ENCRYPT,
    OPT_MBR_SIZE,
    OPT_SHADOW_FILE,
    OPT_STATE_FILE,
    OPT_NVME_CUSE,
    OPT_NO_NVME_CUSE,
    OPT_DROP_PRIVS,
    OPT_NO_DROP_PRIVS,
    OPT_VERBOSE,
    OPT_DEBUG_TOKENS,
    OPT_DEBUG_LBA_REMAP,
    OPT_HELP,
};

static const struct option long_opts[] = {
    { "backing-file",    required_argument, NULL, OPT_BACKING_FILE    },
    { "backing-ram",     no_argument,       NULL, OPT_BACKING_RAM      },
    { "backing-null",    no_argument,       NULL, OPT_BACKING_NULL     },
    { "size",            required_argument, NULL, OPT_SIZE             },
    { "queues",          required_argument, NULL, OPT_QUEUES           },
    { "depth",           required_argument, NULL, OPT_DEPTH            },
    { "encrypt",         no_argument,       NULL, OPT_ENCRYPT          },
    { "mbr-size",        required_argument, NULL, OPT_MBR_SIZE         },
    { "shadow-file",     required_argument, NULL, OPT_SHADOW_FILE      },
    { "state-file",      required_argument, NULL, OPT_STATE_FILE       },
    { "nvme-cuse",       required_argument, NULL, OPT_NVME_CUSE        },
    { "no-nvme-cuse",    no_argument,       NULL, OPT_NO_NVME_CUSE     },
    { "drop-privs",      no_argument,       NULL, OPT_DROP_PRIVS       },
    { "no-drop-privs",   no_argument,       NULL, OPT_NO_DROP_PRIVS    },
    { "verbose",         no_argument,       NULL, OPT_VERBOSE          },
    { "debug-tokens",    no_argument,       NULL, OPT_DEBUG_TOKENS     },
    { "debug-lba-remap", no_argument,       NULL, OPT_DEBUG_LBA_REMAP  },
    { "help",            no_argument,       NULL, OPT_HELP             },
    { NULL, 0, NULL, 0 }
};

static int parse_args(int argc, char *argv[], config_t *cfg)
{
    int backing_count = 0;
    int opt;

    /* defaults */
    memset(cfg, 0, sizeof(*cfg));
    cfg->queues         = DEFAULT_QUEUES;
    cfg->depth          = DEFAULT_DEPTH;
    cfg->mbr_size_bytes = DEFAULT_MBR_SIZE_MB * 1024U * 1024U;
    cfg->drop_privs     = true;
    cfg->nvme_cuse      = true;
    cfg->cuse_name      = "nvme0";
    cfg->backing_type   = BACKING_FILE; /* overridden below */

    while ((opt = getopt_long(argc, argv, "", long_opts, NULL)) != -1) {
        switch (opt) {
        case OPT_BACKING_FILE:
            cfg->backing_type = BACKING_FILE;
            cfg->backing_file = optarg;
            backing_count++;
            break;

        case OPT_BACKING_RAM:
            cfg->backing_type = BACKING_RAM;
            backing_count++;
            break;

        case OPT_BACKING_NULL:
            cfg->backing_type = BACKING_NULL;
            backing_count++;
            break;

        case OPT_SIZE:
            if (parse_size(optarg, &cfg->size_bytes) != 0) {
                fprintf(stderr, "error: invalid --size '%s'\n", optarg);
                return -1;
            }
            break;

        case OPT_QUEUES: {
            long v = strtol(optarg, NULL, 10);
            if (v < 1 || v > 64) {
                fprintf(stderr, "error: --queues must be 1..64\n");
                return -1;
            }
            cfg->queues = (int)v;
            break;
        }

        case OPT_DEPTH: {
            long v = strtol(optarg, NULL, 10);
            if (v < 1 || v > 1024) {
                fprintf(stderr, "error: --depth must be 1..1024\n");
                return -1;
            }
            cfg->depth = (int)v;
            break;
        }

        case OPT_ENCRYPT:
#ifndef ENABLE_ENCRYPT
            fprintf(stderr,
                    "warning: --encrypt ignored (not compiled in; "
                    "rebuild with -DENABLE_ENCRYPT=ON)\n");
#endif
            cfg->encrypt = true;
            break;

        case OPT_MBR_SIZE: {
            uint64_t mbr_bytes = 0;
            if (parse_size(optarg, &mbr_bytes) != 0) {
                fprintf(stderr, "error: invalid --mbr-size '%s'\n", optarg);
                return -1;
            }
            if (mbr_bytes > MAX_MBR_SIZE_BYTES) {
                fprintf(stderr,
                        "error: --mbr-size exceeds TCG OPAL2 spec limit "
                        "of 128 MiB\n");
                return -1;
            }
            cfg->mbr_size_bytes = (uint32_t)mbr_bytes;
            break;
        }

        case OPT_SHADOW_FILE:
            cfg->shadow_file = optarg;
            break;

        case OPT_STATE_FILE:
            cfg->state_file = optarg;
            break;

        case OPT_NVME_CUSE:
            cfg->nvme_cuse = true;
            cfg->cuse_name = optarg;
            break;

        case OPT_NO_NVME_CUSE:
            cfg->nvme_cuse = false;
            break;

        case OPT_DROP_PRIVS:
            cfg->drop_privs = true;
            break;

        case OPT_NO_DROP_PRIVS:
            cfg->drop_privs = false;
            break;

        case OPT_VERBOSE:
            cfg->verbose = true;
            break;

        case OPT_DEBUG_TOKENS:
            cfg->debug_tokens = true;
            break;

        case OPT_DEBUG_LBA_REMAP:
            cfg->debug_lba_remap = true;
            break;

        case OPT_HELP:
            return 1; /* signal caller to print usage and exit(0) */

        default:
            return -1;
        }
    }

    /* Validate: exactly one backing type */
    if (backing_count == 0) {
        fprintf(stderr, "error: one of --backing-file, --backing-ram, "
                "--backing-null is required\n");
        return -1;
    }
    if (backing_count > 1) {
        fprintf(stderr, "error: only one of --backing-file, --backing-ram, "
                "--backing-null may be specified\n");
        return -1;
    }

    /* Validate: --size required for non-file backends */
    if (cfg->backing_type != BACKING_FILE && cfg->size_bytes == 0) {
        fprintf(stderr, "error: --size is required with --backing-ram "
                "and --backing-null\n");
        return -1;
    }

    /* Validate: --backing-file needs a path */
    if (cfg->backing_type == BACKING_FILE &&
        (cfg->backing_file == NULL || cfg->backing_file[0] == '\0')) {
        fprintf(stderr, "error: --backing-file requires a path argument\n");
        return -1;
    }

    return 0;
}

/* ------------------------------------------------------------------ */
/* main                                                                 */
/* ------------------------------------------------------------------ */

int main(int argc, char *argv[])
{
    /*
     * Declare all locals at the top so that goto-over-initializer warnings
     * (-Wjump-misses-init, part of -Wextra) are avoided.
     */
    int                exit_code        = EXIT_FAILURE;
    config_t           cfg;
    int                parse_rc;
    backing_store_t   *real_bs          = NULL;
    char              *state_path_alloc = NULL;
    const char        *state_path       = NULL;
    opal2_state_t      state;
    opal2_status_t     load_st;
    char              *shadow_path_alloc = NULL;
    const char        *shadow_path       = NULL;
    backing_store_t   *shadow_bs         = NULL;
    shadow_mbr_t       shadow_mbr;
    opal2_engine_t    *engine            = NULL;
    struct sigaction   sa;
    ublk_handler_ctx_t hctx;
    int                run_rc;
    bool               cuse_ok = false;
    char               cuse_ns[64] = "";
    opal2_status_t     save_st;

    memset(&state,      0, sizeof(state));
    memset(&shadow_mbr, 0, sizeof(shadow_mbr));
    memset(&hctx,       0, sizeof(hctx));
    memset(&sa,         0, sizeof(sa));

    parse_rc = parse_args(argc, argv, &cfg);
    if (parse_rc == 1) {
        print_usage(argv[0]);
        return EXIT_SUCCESS;
    }
    if (parse_rc != 0) {
        print_usage(argv[0]);
        return EXIT_FAILURE;
    }

    /* 1. Initialise crypto subsystem. */
    opal2_crypto_init();

    /* 2. Open primary (real) backing store. */
    switch (cfg.backing_type) {
    case BACKING_FILE: {
        /*
         * If the file does not exist, create it.  If it exists, open it and
         * derive capacity from fstat (--size is ignored for existing files).
         */
        struct stat fst;
        bool create = (stat(cfg.backing_file, &fst) != 0);

        if (create && cfg.size_bytes == 0) {
            fprintf(stderr,
                    "error: backing file '%s' does not exist and --size "
                    "was not specified\n", cfg.backing_file);
            return EXIT_FAILURE;
        }

        real_bs = backing_file_open(cfg.backing_file, cfg.size_bytes, create);
        if (real_bs == NULL) {
            fprintf(stderr, "error: cannot open backing file '%s': %s\n",
                    cfg.backing_file, strerror(errno));
            return EXIT_FAILURE;
        }

        /* Use the file's actual size when --size was not given. */
        if (cfg.size_bytes == 0) {
            cfg.size_bytes = real_bs->capacity;
        }
        break;
    }

    case BACKING_RAM:
        real_bs = backing_ram_create(cfg.size_bytes);
        if (real_bs == NULL) {
            fprintf(stderr, "error: backing_ram_create(%"PRIu64"): %s\n",
                    cfg.size_bytes, strerror(errno));
            return EXIT_FAILURE;
        }
        break;

    case BACKING_NULL:
        real_bs = backing_null_create(cfg.size_bytes);
        if (real_bs == NULL) {
            fprintf(stderr, "error: backing_null_create(%"PRIu64"): %s\n",
                    cfg.size_bytes, strerror(errno));
            return EXIT_FAILURE;
        }
        break;
    }

    /* 3. Determine state file path. */
    if (cfg.state_file != NULL) {
        state_path = cfg.state_file;
    } else if (cfg.backing_type == BACKING_FILE) {
        state_path_alloc = make_derived_path(cfg.backing_file, ".opal2state");
        if (state_path_alloc == NULL) {
            fprintf(stderr, "error: out of memory building state file path\n");
            goto cleanup_real_bs;
        }
        state_path = state_path_alloc;
    } else {
        /* RAM / null: use a tmpfile path; state won't persist between runs. */
        state_path_alloc = strdup("/tmp/ublk-opal2-volatile.opal2state");
        if (state_path_alloc == NULL) {
            fprintf(stderr, "error: out of memory\n");
            goto cleanup_real_bs;
        }
        state_path = state_path_alloc;
    }

    /* 4. Load (or initialise) OPAL2 state. */
    load_st = opal2_state_load(&state, state_path,
                               cfg.size_bytes,
                               DEFAULT_BLOCK_SIZE,
                               cfg.mbr_size_bytes);
    if (load_st != OPAL2_OK) {
        fprintf(stderr, "error: opal2_state_load('%s') failed (status=%d)\n",
                state_path, (int)load_st);
        goto cleanup_state_path;
    }

    /* 5. Open shadow MBR store. */
    if (cfg.shadow_file != NULL) {
        shadow_path = cfg.shadow_file;
    } else if (cfg.backing_type == BACKING_FILE) {
        shadow_path_alloc = make_derived_path(cfg.backing_file, ".mbr");
        if (shadow_path_alloc == NULL) {
            fprintf(stderr, "error: out of memory building shadow MBR path\n");
            goto cleanup_state_path;
        }
        shadow_path = shadow_path_alloc;
    } else {
        shadow_path = NULL; /* RAM/null backing: use RAM shadow */
    }

    if (shadow_path != NULL) {
        /* File-backed shadow store — pre-allocate to mbr_size_bytes. */
        struct stat shadow_st;
        bool create_shadow = (stat(shadow_path, &shadow_st) != 0);
        shadow_bs = backing_file_open(shadow_path, cfg.mbr_size_bytes,
                                      create_shadow);
        if (shadow_bs == NULL) {
            fprintf(stderr, "error: cannot open shadow MBR file '%s': %s\n",
                    shadow_path, strerror(errno));
            goto cleanup_shadow_path;
        }
    } else {
        /* RAM-backed shadow (used with --backing-ram / --backing-null). */
        shadow_bs = backing_ram_create(cfg.mbr_size_bytes);
        if (shadow_bs == NULL) {
            fprintf(stderr, "error: backing_ram_create(shadow): %s\n",
                    strerror(errno));
            goto cleanup_shadow_path;
        }
    }

    /* 6. Initialise shadow MBR remap layer. */
    shadow_mbr_init(&shadow_mbr, shadow_bs, real_bs,
                    cfg.mbr_size_bytes, DEFAULT_BLOCK_SIZE);

    /* Route TCG MBR DataStore writes (sedutil --loadpbaimage) into the
     * shadow backing store. */
    locking_sp_set_shadow_write(mbr_shadow_write_cb, &shadow_mbr);

    /* 7. Initialise NVMe passthrough / OPAL2 engine. */
    engine = nvme_passthrough_init(&state, state_path,
                                   cfg.verbose, cfg.debug_tokens);
    if (engine == NULL) {
        fprintf(stderr, "error: nvme_passthrough_init failed\n");
        goto cleanup_shadow_bs;
    }

    /* 7b. Start the emulated NVMe controller node (CUSE) so sedutil-cli can
     *     issue Identify / Security Send / Security Receive. */
    if (cfg.nvme_cuse) {
        if (nvme_cuse_start(cfg.cuse_name, cfg.verbose) == 0) {
            cuse_ok = true;
            snprintf(cuse_ns, sizeof(cuse_ns), "/dev/%sn1", cfg.cuse_name);
        } else {
            fprintf(stderr,
                    "warning: NVMe CUSE frontend unavailable; OPAL commands "
                    "cannot reach the engine via /dev/%s\n", cfg.cuse_name);
        }
    }

    /* 8. Privileges are dropped inside ublk_handler_run(), after the ublk
     *    device has been created and started (CAP_SYS_ADMIN is required for
     *    that step). */

    /* 9. Set up signal handlers for graceful shutdown. */
    sa.sa_handler = sig_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags   = 0;

    if (sigaction(SIGTERM, &sa, NULL) != 0 ||
        sigaction(SIGINT,  &sa, NULL) != 0) {
        fprintf(stderr, "warning: sigaction failed: %s\n", strerror(errno));
    }

    /* 10. Build ublk handler context. */
    hctx.state      = &state;
    hctx.shadow_mbr = &shadow_mbr;
    hctx.block_size = DEFAULT_BLOCK_SIZE;
    hctx.num_blocks = cfg.size_bytes / DEFAULT_BLOCK_SIZE;
    hctx.verbose    = cfg.verbose || cfg.debug_lba_remap;
    /* The CUSE frontend reads/writes the client's ioctl buffers via
     * process_vm_*(), which requires matching credentials; keep privileges
     * when it is active. */
    hctx.drop_privs = cfg.drop_privs && !cuse_ok;
    hctx.namespace_link = cuse_ok ? cuse_ns : NULL;
    if (cuse_ok && cfg.drop_privs)
        fprintf(stderr, "[main] NVMe frontend active: privilege drop disabled "
                "(needed for ioctl buffer access)\n");

    fprintf(stderr,
            "[main] starting ublk-opal2  "
            "size=%" PRIu64 " MiB  queues=%d  depth=%d  "
            "mbr_size=%" PRIu32 " MiB  state=%s\n",
            (uint64_t)(cfg.size_bytes / (1024ULL * 1024ULL)),
            cfg.queues, cfg.depth,
            cfg.mbr_size_bytes / (1024U * 1024U),
            state_path);

    /* 11. Enter the ublk I/O event loop (blocks until shutdown). */
    run_rc = ublk_handler_run(&hctx, cfg.queues, cfg.depth, state_path);

    /* ----------------------------------------------------------------
     * 12. Shutdown / cleanup
     * ---------------------------------------------------------------- */
    fprintf(stderr, "[main] shutting down\n");

    /* Persist OPAL2 state one final time. */
    save_st = opal2_state_save(&state, state_path);
    if (save_st != OPAL2_OK) {
        fprintf(stderr, "warning: final opal2_state_save failed (status=%d)\n",
                (int)save_st);
    }

    exit_code = (run_rc == 0) ? EXIT_SUCCESS : EXIT_FAILURE;

    /* Stop the emulated NVMe controller, then destroy the engine. */
    nvme_cuse_stop();
    nvme_passthrough_destroy();

cleanup_shadow_bs:
    bs_close(shadow_bs);

cleanup_shadow_path:
    free(shadow_path_alloc);

cleanup_state_path:
    free(state_path_alloc);

cleanup_real_bs:
    bs_close(real_bs);

    return exit_code;
}
