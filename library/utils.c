// Copyright (c) 2022-2026.  NetFoundry Inc
//
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#include <uv.h>
#include <tlsuv/tlsuv.h>
#include <ziti/ziti_model.h>
#include <ziti/ziti_log.h>
#include <stdarg.h>

#include "utils.h"
#include "tlsuv/http.h"
#include "ziti/errors.h"
#include "stickiness.h"

#include <sodium/utils.h>

#if _WIN32
#include <time.h>
#else
#include <sys/uio.h>
#include <unistd.h>
#endif


#if !defined(ZITI_VERSION)
#define ZITI_VERSION unknown
#endif

#if !defined(ZITI_BRANCH)
#define ZITI_BRANCH "<no-branch>"
#define ZITI_COMMIT "<sha>"
#endif

/*
 * https://sourceforge.net/p/predef/wiki/OperatingSystems/
 */
#if defined(WIN32)
#define ZITI_OS Windows
#elif defined(__ANDROID__)
#define ZITI_OS Android
#elif defined(__linux__)
#define ZITI_OS Linux
#elif defined(__FreeBSD__)
#define ZITI_OS FreeBSD
#elif defined(__APPLE__)
#define ZITI_OS MacOS
#else
#define ZITI_OS UNKNOWN
#endif

#ifndef MAXPATHLEN
#ifdef _MAX_PATH
#define MAXPATHLEN _MAX_PATH
#elif _WIN32
#define MAXPATHLEN 260
#else
#define MAXPATHLEN 4096
#endif
#endif

/*
 * from https://sourceforge.net/p/predef/wiki/Architectures/
 */
#if defined(__aarch64__)
#define ZITI_ARCH arm64
#elif defined(__arm__)
#define ZITI_ARCH arm
#elif defined(__amd64__)
#define ZITI_ARCH amd64
#elif defined(__i386__)
#define ZITI_ARCH x86
#else
#define ZITI_ARCH UNKNOWN
#endif

#define LEVEL_LBL(lvl) #lvl,
static const char *const level_labels[] = {
        DEBUG_LEVELS(LEVEL_LBL)
};

static const char *basename(const char *path);

const char *ziti_get_build_version(int verbose) {
    if (verbose) {
        return "\n\tVersion:\t" to_str(ZITI_VERSION)
               "\n\tBuild Date:\t" __DATE__ " " __TIME__
               "\n\tGit Branch:\t" to_str(ZITI_BRANCH)
               "\n\tGit SHA:\t" to_str(ZITI_COMMIT)
               "\n\tOS:\t" to_str(ZITI_OS)
               "\n\tArch:\t" to_str(ZITI_ARCH)
               "\n";

    }
#ifdef ZITI_BUILDNUM
    return to_str(ZITI_VERSION) "-" to_str(ZITI_BUILDNUM);
#else
    return to_str(ZITI_VERSION);
#endif
}

const char* ziti_git_branch() {
    return to_str(ZITI_BRANCH);
}

const char* ziti_git_commit() {
    return to_str(ZITI_COMMIT);
}

static const char *TLSUV_MODULE = "tlsuv";

static model_map log_levels;
static int ziti_log_lvl = ZITI_LOG_DEFAULT_LEVEL;
static FILE *ziti_debug_out;
#if !defined(_WIN32)
static int ziti_debug_fd = -1;
#endif
static bool log_initialized = false;
static uv_pid_t log_pid = 0;

static const char *(*get_elapsed)();

static const char *get_elapsed_time();

static void default_log_writer(int level, const char *loc, const char *msg, size_t msglen);

static uint64_t starttime;
static uint64_t last_update;
static char log_timestamp[64];

static log_writer logger = NULL;

static void init_debug();

static void init_uv_mbed_log();

void ziti_log_init(uv_loop_t *loop, int level, log_writer log_func) {
    (void)loop;

    init_uv_mbed_log();

    init_debug();

    if (level == ZITI_LOG_DEFAULT_LEVEL) {
        level = ziti_log_lvl;
    }

    if (log_func == NULL) {
        // keep the logger if it was already set
        ziti_log_set_logger(logger ? logger : default_log_writer);
    } else {
        ziti_log_set_logger(log_func);
    }

    ziti_log_set_level(level, NULL);

    uv_timeval64_t start_time;
    uv_gettimeofday(&start_time);

    char time_str[32];
    ziti_fmt_time(time_str, sizeof(time_str), &start_time);

    ZITI_LOG(INFO, "Ziti C SDK version %s @%s(%s) starting at (%s.%03d)",
            ziti_get_build_version(false), ziti_git_commit(), ziti_git_branch(),
            time_str, start_time.tv_usec / 1000);

}

void ziti_log_set_level(int level, const char *marker) {
    if (level > TRACE) {
        level = TRACE;
    } else if (level < 0) {
        level = ZITI_LOG_DEFAULT_LEVEL;
    }

    if (level == ZITI_LOG_DEFAULT_LEVEL) {
        if (marker) {
            model_map_remove(&log_levels, marker);
        }
    } else {
        if (marker) {
            model_map_set(&log_levels, marker, (void *) (uintptr_t) level);
            if (strcmp(marker, TLSUV_MODULE) == 0) {
                tlsuv_set_debug(level, tlsuv_logger);
            }
        } else {
            ziti_log_lvl = level;
        }
    }

    if (logger) {
        int l = level == ZITI_LOG_DEFAULT_LEVEL ? ziti_log_lvl : level;
        const char *lbl = level_labels[l];
        ZITI_LOG(INFO, "set log level: %s=%d/%s", marker ? marker : "root", l, lbl);
    }
}

int ziti_log_level(const char *module, const char *file) {
    int level;

    file = basename(file);
    if (file) {
        level = (int) (uintptr_t) model_map_get(&log_levels, file);
        if (level) { return level; }
    }

    if (module) {
        level = (int) (uintptr_t) model_map_get(&log_levels, module);
        if (level) { return level; }
    }

    return ziti_log_lvl;
}

const char* ziti_log_level_label() {
    int num_levels = sizeof(level_labels) / sizeof(const char *);
    if (ziti_log_lvl >= 0 && ziti_log_lvl < num_levels) {
        return level_labels[ziti_log_lvl];
    } else {
        return NULL;
    }
}

void ziti_log_set_level_by_label(const char* log_level) {
    int lvl = ZITI_LOG_DEFAULT_LEVEL;
    int num_levels = sizeof(level_labels) / sizeof(const char *);
    for (int i = 0;i < num_levels; i++) {
        if (strcasecmp(log_level, level_labels[i]) == 0) {
            lvl = i;
        }
    }
    if (lvl != ZITI_LOG_DEFAULT_LEVEL) {
        ziti_log_set_level(lvl, NULL);
    }
}

void ziti_log_set_logger(log_writer log) {
    logger = log;
}

static void init_uv_mbed_log() {
    char *lvl;
    if ((lvl = getenv("TLSUV_DEBUG")) != NULL) {
        int l = (int) strtol(lvl, NULL, 10);
        tlsuv_set_debug(l, tlsuv_logger);
    }
}

static void child_init() {
    log_initialized = false;
    log_pid = uv_os_getpid();
}

static void init_debug() {
    if (log_initialized) {
        return;
    }
#if defined(PTHREAD_ONCE_INIT)
    pthread_atfork(NULL, NULL, child_init);
#endif
    log_pid = uv_os_getpid();
    get_elapsed = get_elapsed_time;
    char *ts_format = getenv("ZITI_TIME_FORMAT");
    if (ts_format && strcasecmp("utc", ts_format) == 0) {
        get_elapsed = get_utc_time;
    }
    log_initialized = true;

    if (ziti_log_lvl == ZITI_LOG_DEFAULT_LEVEL) {
        ziti_log_lvl = ERROR;
    }

    // always log TLSUV errors, but preserve existing level if it has already been set
    if (ziti_log_level(TLSUV_MODULE, NULL) == 0) {
        ziti_log_set_level(ERROR, TLSUV_MODULE);
    }
    model_list levels = {0};
    str_split(getenv("ZITI_LOG"), ";:", &levels);

    const char *lvl;
    int l;
    MODEL_LIST_FOREACH(lvl, levels) {
        char *eq = strchr(lvl, '=');
        if (eq) {
            l = (int) strtol(eq + 1, NULL, 10);
            model_map_set_key(&log_levels, lvl, eq - lvl, (void *) (intptr_t) l);
        }
        else {
            l = (int) strtol(lvl, NULL, 10);
            ziti_log_lvl = l;
        }
    }
    model_list_clear(&levels, free);

    int tlsuv_level = (int) (intptr_t) model_map_get(&log_levels, TLSUV_MODULE);
    if (tlsuv_level > 0) {
        tlsuv_set_debug(tlsuv_level, tlsuv_logger);
    }

    ziti_debug_out = stderr;
#if !defined(_WIN32)
    if (ziti_debug_fd == -1) {
        ziti_debug_fd = fileno(ziti_debug_out);
    }
#endif

    starttime = uv_hrtime() / 1000000;
}

#if _WIN32 && defined(_MSC_VER)
static const char DIR_SEP = '\\';
#else
static const char DIR_SEP = '/';
#endif

static const char *basename(const char *path) {
    if (path == NULL) { return NULL; }

    char *last_slash = strrchr(path, DIR_SEP);
    if (last_slash) { return last_slash + 1; }
    return path;
}

#ifdef ZITI_DEBUG
#define LOG_LINE_LENGTH 32768
#else
#define LOG_LINE_LENGTH 2048
#endif

static THREAD_LOCAL char log_buf[LOG_LINE_LENGTH];

void ziti_logger(int level, const char *module, const char *file, unsigned int line, const char *func, FORMAT_STRING(const char *fmt), ...) {
    log_writer logfunc = logger;
    if (logfunc == NULL) { return; }

    char location[128];
    char *last_slash = strrchr(file, DIR_SEP);

    int modlen = 16;
    if (module == NULL) {
        if (last_slash == NULL) {
            modlen = 0;
        }
        else {
            char *p = last_slash;
            while (p > file) {
                p--;
                if (*p == DIR_SEP) {
                    p++;
                    break;
                }
            }
            module = p;
            modlen = (int) (last_slash - p);
        }
    }

    if (last_slash) {
        file = last_slash + 1;
    }
    if (func && func[0]) {
        snprintf(location, sizeof(location), "%.*s:%s:%u %s()", modlen, module, file, line, func);
    }
    else {
        snprintf(location, sizeof(location), "%.*s:%s:%u", modlen, module, file, line);
    }

    va_list argp;
    va_start(argp, fmt);
    int len = vsnprintf(log_buf, sizeof(log_buf), fmt, argp);
    va_end(argp);

    if (len > sizeof(log_buf)) {
        len = (int) sizeof(log_buf);
    }

    logfunc(level, location, log_buf, len);
}

static void default_log_writer(int level, const char *loc, const char *msg, size_t msglen) {
    const char *elapsed = get_elapsed();
#if !defined(_WIN32)
    // write the line around the stream: a thread that fork() does not copy, such as the loop thread, must not hold the
    // stream's lock then, or it stays held in the child (macOS does not reset it), which then hangs on stderr for good.
    char head[256];
    int headlen = snprintf(head, sizeof(head), "(%u)[%s] %7s %s ", log_pid, elapsed, level_labels[level], loc);
    if (headlen < 0) {
        return;
    }
    struct iovec line[] = {
        {.iov_base = head, .iov_len = headlen < (int) sizeof(head) ? (size_t) headlen : sizeof(head) - 1},
        {.iov_base = (void *) msg, .iov_len = msglen},
        {.iov_base = "\n", .iov_len = 1},
    };
    struct iovec *iov = line;
    int count = sizeof(line) / sizeof(line[0]);
    while (count > 0) {
        ssize_t n = writev(ziti_debug_fd, iov, count);
        if (n < 0) {
            if (errno == EINTR) continue;
            return;
        }
        while (count > 0 && (size_t) n >= iov->iov_len) {
            n -= (ssize_t) iov->iov_len;
            iov++;
            count--;
        }
        if (count > 0) {
            iov->iov_base = (char *) iov->iov_base + n;
            iov->iov_len -= (size_t) n;
        }
    }
#else
    // clear the stream's sticky error flag (which may have been set by any earlier failed write to the stream).
    clearerr(ziti_debug_out);
    fprintf(ziti_debug_out, "(%u)[%s] %7s %s %.*s\n", log_pid, elapsed, level_labels[level], loc, (unsigned int) msglen, msg);
#endif
}

void tlsuv_logger(int level, const char *file, unsigned int line, const char *msg) {
    ziti_logger(level, TLSUV_MODULE, file, line, NULL, "%s", msg);
}

static const char *get_elapsed_time() {
    uint64_t now = uv_hrtime() / 1000000;
    if (now > last_update) {
        last_update = now;
        unsigned long long elapsed = now - starttime;
        snprintf(log_timestamp, sizeof(log_timestamp), "%9llu.%03llu", (elapsed / 1000), (elapsed % 1000));
    }
    return log_timestamp;
}

const char *get_utc_time() {
    uint64_t now = uv_hrtime() / 1000000;
    static uint64_t utc_last_update = 0;
    static char utc_timestamp[64];
    if (now > utc_last_update) {
        utc_last_update = now;

        uv_timeval64_t ts;
        uv_gettimeofday(&ts);
        time_t t = ts.tv_sec;
        struct tm *tm = gmtime(&t);

        snprintf(utc_timestamp, sizeof(utc_timestamp), "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ",
                 1900 + tm->tm_year, tm->tm_mon + 1, tm->tm_mday,
                 tm->tm_hour, tm->tm_min, tm->tm_sec, ts.tv_usec / 1000
        );
    }
    return utc_timestamp;
}

int lt_zero(int v) { return v < 0; }

void hexDump (char *desc, void *addr, int len) {
    ZITI_LOG(DEBUG, " ");
    int i;
    unsigned char buffLine[17];
    unsigned char *pc = (unsigned char*)addr;
    if (desc != NULL){
       printf ("%s:\n", desc);
    }
    for (i = 0; i < len; i++) {
        if ((i % 16) == 0) {
            if (i != 0) {
                printf ("  %s\n", buffLine);
            }
            printf ("  %07x ", i);
        }
        printf ("%02x", pc[i]);
        if ((i % 2) == 1) {
            printf (" "); 
        }
        if ((pc[i] < 0x20) || (pc[i] > 0x7e)) {
            buffLine[i % 16] = '.';
        }
        else{
           buffLine[i % 16] = pc[i];
        }    

        buffLine[(i % 16) + 1] = '\0'; //Clears the next array buffLine
    }
    while ((i % 16) != 0) {
        printf ("   ");
        i++;
    }
    printf ("  %s\n", buffLine);
    fflush(stdout); 
    ZITI_LOG(DEBUG, " ");
}

void ziti_fmt_time(char* time_str, size_t time_str_sz, uv_timeval64_t* tv) {
    if (tv == NULL) {
        strncpy(time_str, "null tv", time_str_sz);
    } else {
        time_t t = tv->tv_sec;
        struct tm* start_tm = gmtime(&t);
        strftime(time_str, time_str_sz, "%Y-%m-%dT%H:%M:%S", start_tm);
    }
}

void hexify(const uint8_t *bin, size_t bin_len, char sep, char **buf) {
    static char hex[] = "0123456789abcdef";
    size_t out_size = sep ? bin_len * 3 : bin_len * 2 + 1;
    char *out = malloc(out_size);
    char *p = out;
    for (int i = 0; i < bin_len; i++) {
        unsigned char b = bin[i];
        if (sep && i > 0) { *p++ = sep; }
        *p++ = hex[b >> 4];
        *p++ = hex[b & 0xf];
    }
    *p = 0;
    *buf = out;
}


size_t str_split(const char *str, const char *delim, model_list *result) {
    size_t count = 0;
    if (str) {
        const char *sep = str;
        do {
            const char *s = sep;
            char *val;
            if ((sep = strpbrk(s, delim)) != NULL) {
                size_t tok_len = sep++ - s;
                val = calloc(1, tok_len + 1);
                strncpy(val, s, tok_len);
            }
            else {
                val = strdup(s);
            }
            model_list_append(result, val);
            count++;
        } while (sep);
    }

    return count;
}

#define CHECK_OPT(v, o) if (strncmp(v, #o "=", strlen(#o "=")) == 0) { \
                    (o) = (v) + strlen(#o "="); \
                    continue; \
                }

typedef int (*parse_cb)(tls_context *tls, void *ctx, const char *lib, const char *slot, const char *pin, const char *id,
                        const char *label);

static int parse_pkcs11_uri(const char *keyuri, tls_context *tls, void *ctx, parse_cb cb) {
    struct tlsuv_url_s uri;
    int rc;
    if (tlsuv_parse_url(&uri, keyuri) == 0) {
        if (uri.scheme_len == strlen("pkcs11") && strncmp(uri.scheme, "pkcs11", uri.scheme_len) == 0) {
            char lib[MAXPATHLEN] = "";
#ifdef _WIN32
            if (uri.path[0] == '/' && uri.path[2] == ':') {
                strncpy_s(lib, sizeof(lib), uri.path + 1, uri.path_len - 1);
            } else {
                ZITI_LOG(ERROR, "invalid pkcs11 key URI, `pkcs11:///C:/...` format expected");
                return -1;
            }
#else
            strncpy(lib, uri.path, uri.path_len);
#endif

            const char *slot = NULL, *pin = NULL, *id = NULL, *label = NULL;

            model_list opts = {0};
            str_split(uri.query, "&", &opts);
            char *opt;
            MODEL_LIST_FOREACH(opt, opts) {
                CHECK_OPT(opt, slot);
                CHECK_OPT(opt, pin);
                CHECK_OPT(opt, id);
                CHECK_OPT(opt, label);
            }

            rc = cb(tls, ctx, lib, slot, pin, id, label);
            model_list_clear(&opts, free);
            return rc;
        }
    }

    return ZITI_INVALID_CONFIG;
}

static int pkcs11_load(tls_context *tls, tlsuv_private_key_t *key, const char *lib, const char *slot, const char *pin,
                       const char *id, const char *label) {
    if (tls->load_pkcs11_key(key, lib, slot, pin, id, label)) {
        return ZITI_INVALID_CONFIG;
    }
    return ZITI_OK;
}

int load_key_internal(tls_context *tls, tlsuv_private_key_t *key, const char *keystr) {
    struct tlsuv_url_s uri;
    int rc;

    if (parse_pkcs11_uri(keystr, tls, key, (parse_cb) pkcs11_load) == 0) {
        return 0;
    }

    if (strncmp(keystr, "keychain:", strlen("keychain:")) == 0) {
        if (tls->load_keychain_key == NULL) {
            ZITI_LOG(ERROR, "keychain is not supported and config appears to be copied from a system that supports it");
            return ZITI_INVALID_CONFIG;
        }
        const char *keyname = strchr(keystr, ':') + 1;
        rc = tls->load_keychain_key(key, keyname);
        if (rc != 0) {
            ZITI_LOG(WARN, "failed to load keychain key[%s]", keyname);
            return ZITI_INVALID_CONFIG;
        }
        return 0;
    }

    if (tlsuv_parse_url(&uri, keystr) == 0) {
        if (uri.scheme_len == strlen("file") && strncmp(uri.scheme, "file", uri.scheme_len) == 0) {
            rc = tls->load_key(key, uri.path, uri.path_len);
            return rc != 0 ? ZITI_INVALID_CONFIG : 0;
        }
    }

    if (strncmp("pem:", keystr, strlen("pem:")) == 0) {
        keystr += strlen("pem:");
    }
    rc = tls->load_key(key, keystr, strlen(keystr));
    return rc != 0 ? ZITI_INVALID_CONFIG : 0;
}

static int pkcs11_gen(tls_context *tls, tlsuv_private_key_t *key, const char *lib, const char *slot, const char *pin,
                      const char *id, const char *label) {

    if (tls->generate_pkcs11_key == NULL) {
        ZITI_LOG(WARN, "pkcs11 key generation is not supported by TLS driver[%s]", tls->version());
        return ZITI_KEY_GENERATION_FAILED;
    }

    if (tls->generate_pkcs11_key(key, lib, slot, pin, label)) {
        return ZITI_KEY_GENERATION_FAILED;
    }
    return ZITI_OK;
}

int gen_p11_key_internal(tls_context *tls, tlsuv_private_key_t *key, const char *keyuri) {
    return parse_pkcs11_uri(keyuri, tls, key, (parse_cb) pkcs11_gen);
}

int load_file(const char *path, size_t pathlen, char **content, size_t *size) {
    char filename[MAXPATHLEN];
    if (pathlen >= MAXPATHLEN) return UV_ENOMEM;
    uv_file f = -1;
    bool from_stdin = false; // stdin is the caller's: it stays open
    uv_fs_t fs_req = {0};

    if (pathlen > 0) {
        strncpy(filename, path, pathlen);
        filename[pathlen] = 0;
        path = filename;
    }

    size_t content_len = 0;
    char *content_buf = NULL;
    int rc = 0;

    if (strcmp(path, "-") == 0) {
        if (*content == NULL) {
            ZITI_LOG(VERBOSE, "buffer is required when reading stdin");
            return UV_EINVAL;
        }
        content_buf = *content;
        content_len = *size;
        f = fileno(stdin);
        from_stdin = true;
    } else {
        rc = uv_fs_stat(NULL, &fs_req, path, NULL);
        if (rc) {
            ZITI_LOG(VERBOSE, "path[%.*s..] - %d/%s", 16, path, rc, uv_strerror(rc));
            return rc;
        }
        content_len = fs_req.statbuf.st_size;
        if (*content != NULL) {
            if (*size > 0 && *size < content_len) {
                ZITI_LOG(VERBOSE, "%s - not enough space to read", path);
                return UV_ENOMEM;
            }
            content_buf = *content;
        }

        uv_fs_req_cleanup(&fs_req);
        f = uv_fs_open(NULL, &fs_req, path, 0, O_RDONLY, NULL);
    }

    if (f < 0) {
        ZITI_LOG(VERBOSE, "%s - %s", path, strerror(errno));
        return rc;
    }

    if (content_buf == NULL) {
        content_buf = malloc(content_len + 1);
    }

    size_t read = 0;
    while (read < content_len) {
        uv_fs_req_cleanup(&fs_req);

        uv_buf_t buf = uv_buf_init(content_buf + read, content_len - read);
        rc = uv_fs_read(NULL, &fs_req, f, &buf, 1, -1, NULL);
        if (rc == 0) {
            break;
        }
        read += rc;
    }

    uv_fs_req_cleanup(&fs_req);
    if (!from_stdin) {
        uv_fs_close(NULL, &fs_req, f, NULL);
    }
    content_buf[read] = 0;
    *content = content_buf;
    if (size) *size = read;

    return ZITI_OK;
}

uint64_t next_backoff(int *count, int max, uint64_t base) {
    int c = *count + 1;
    int backoff = MIN(c, max);

    uint32_t random;
    uv_random(NULL, NULL, &random, sizeof(random), 0, NULL);

    *count = c;
    return random % ((1U << backoff) * base);
}

typedef void (*json_req_cb_t)(struct tlsuv_http_resp_s *, const char *, struct json_object *, void *);
struct json_req_ctx {
    json_req_cb_t cb;
    void *ctx;
    json_tokener *json_parser;
    json_object *resp;
    cstr error;
};

static void json_req_free(struct json_req_ctx *jctx) {
    if (jctx == NULL) return;

    if (jctx->json_parser) {
        json_tokener_free(jctx->json_parser);
        jctx->json_parser = NULL;
    }
    cstr_drop(&jctx->error);
    free(jctx);
}

static void json_body_cb(tlsuv_http_req_t *r, char *body, ssize_t len) {
    struct json_req_ctx *jctx = r->data;
    if (jctx == NULL) return;

    json_req_cb_t cb = jctx->cb;
    void *cb_ctx = jctx->ctx;

    if (len == UV_EOF) {
        r->data = NULL;
        r->resp.body_cb = NULL;
        if (jctx->resp != NULL) {
            json_object *j = jctx->resp;
            if (cb) cb(&r->resp, NULL,  jctx->resp, cb_ctx);
            json_object_put(j);
        } else {
            if (cb) cb(&r->resp, json_tokener_error_desc(json_tokener_get_error(jctx->json_parser)), NULL, cb_ctx);
        }
        json_req_free(jctx);
        return;
    }

    if (len > 0) {
        // the object is whole at its closing brace: what comes after it in the body (the newline of Go's json.Encoder,
        // in a piece of its own) is not another document, and must not replace it
        if (jctx->resp != NULL) return;

        jctx->resp = json_tokener_parse_ex(jctx->json_parser, body, (int) len);
        int err = json_tokener_get_error(jctx->json_parser);
        if (jctx->resp != NULL || err == json_tokener_continue) return;

        r->data = NULL;
        r->resp.body_cb = NULL;
        if (cb) cb(&r->resp, json_tokener_error_desc(err), NULL, cb_ctx);
        json_req_free(jctx);
    } else {
        // error before req is complete
        r->data = NULL;
        r->resp.body_cb = NULL;
        const char *err = (len == 0) ? NULL : uv_strerror((int)len);
        // The response keeps the status of its headers, and the error is `len`. A body that fails is a failure of the
        // transport as a request that fails before the headers is, which has its code < 0: so does this, for the
        // callback not to take a status of 200 for a response that did not come.
        if (len < 0) {
            r->resp.code = (int) len;
        }
        jctx->cb(&r->resp, err, NULL, jctx->ctx);
        json_req_free(jctx);
    }
}

static void json_req_cb(tlsuv_http_resp_t *resp, void *ctx) {
    struct json_req_ctx *jctx = ctx;
    if (jctx == NULL) return;

    if (resp->code < 0) {
        json_req_cb_t cb = jctx->cb;
        void *cb_ctx = jctx->ctx;
        json_req_free(jctx);
        resp->req->data = NULL;

        if (cb) cb(resp, resp->status, NULL, cb_ctx);
        return;
    }

    const char *ct = tlsuv_http_resp_header(resp, HTTP_CONTENT_TYPE);
    if (ct == NULL) {
        const char *err = "missing content-type";
        if (resp->code < 0) {
            err = uv_strerror((int) resp->code);
        }
        jctx->cb(resp, err, NULL, jctx->ctx);
        json_req_free(jctx);
        return;
    }
    if (strncmp(ct, APPLICATION_JSON, sizeof(APPLICATION_JSON) - 1) != 0) {
        jctx->cb(resp, "unexpected content", NULL, jctx->ctx);
        json_req_free(jctx);
        return;
    }

    if (resp->code / 100  != 2) {
        cstr_assign(&jctx->error, resp->status ? resp->status : "unexpected response");
    }

    jctx->json_parser = json_tokener_new();
    resp->body_cb = json_body_cb;
}

tlsuv_http_req_t* ziti_json_request(
    tlsuv_http_t *clt, const char *method, const char *path,
    void (*cb)(tlsuv_http_resp_t *resp, const char *err, json_object *content, void *ctx),
    void *ctx) {

    struct json_req_ctx *jctx = calloc(1, sizeof(*jctx));
    jctx->cb = cb;
    jctx->ctx = ctx;

    tlsuv_http_req_t *req = tlsuv_http_req(clt, method, path, json_req_cb, jctx);
    // a closed client starts no request: the callback is never called
    if (req == NULL) {
        free(jctx);
        return NULL;
    }
    tlsuv_http_req_header(req, HTTP_ACCEPT, APPLICATION_JSON);
    return req;
}

static void free_json_body(tlsuv_http_req_t *UNUSED(req), char *body, ssize_t UNUSED(len)) {
    free(body);
}

tlsuv_http_req_t* ziti_json_post(
    tlsuv_http_t *clt, const char *path, const void *obj, const type_meta *meta,
    void (*cb)(tlsuv_http_resp_t *resp, const char *err, json_object *content, void *ctx),
    void *ctx) {

    // the body first: without one there is no request to start, and nothing to take back
    size_t len = 0;
    char *body = model_to_json(obj, meta, 0, &len);
    if (body == NULL) {
        ZITI_LOG(ERROR, "failed to write the body of POST[%s]", path);
        return NULL;
    }

    tlsuv_http_req_t *req = ziti_json_request(clt, "POST", path, cb, ctx);
    if (req == NULL) {
        free(body);
        return NULL;
    }
    tlsuv_http_req_header(req, HTTP_CONTENT_TYPE, APPLICATION_JSON);
    tlsuv_http_req_data(req, body, len, free_json_body);
    return req;
}

bool ziti_http_error_is_temporary(tlsuv_http_resp_t *resp, json_object *body) {
    // transport errors are temporary
    if (resp->code < 0) {
        return true;
    }

    // 5xx errors are temporary, may succeed on retry
    if (resp->code / 100 == 5) {
        return true;
    }

    // rate limiting says "not now", not "never" - the server is pacing us
    // rather than rejecting the request. see HTTP_RETRY_AFTER handling in
    // callers that want to honour the server's own timing.
    if (resp->code == HTTP_STATUS_TOO_MANY_REQUESTS) {
        return true;
    }

    // zitadel returns generic(400) error check error body for transient conditions
    if (resp->code == 400) {
        json_object *err = json_object_object_get(body, "error");
        const char *err_str = err ? json_object_get_string(err) : "";
        return strcmp(err_str, "server_error") == 0;
    }

    return false;
}

// The payload (claims) of a JWT as a string, for log lines only.
// It lives in a static buffer that the next call overwrites and that all threads share, so do not keep the pointer.
// A payload of 4095 bytes or more gives "<JWT too long?>".
const char *jwt_payload(const char *jwt) {
    if (jwt == NULL) {
        return "null";
    }

    static uint8_t payload[4096];
    size_t payload_len;

    jwt = strchr(jwt, '.');
    if (jwt == NULL) {
        return "<legacy token>";
    }

    jwt++;
    const char *end;
    // one byte of the buffer is kept for the terminator
    if (sodium_base642bin(payload, sizeof(payload) - 1, jwt, strlen(jwt), NULL,
                          &payload_len, &end, sodium_base64_VARIANT_URLSAFE_NO_PADDING) == 0) {
        payload[payload_len] = '\0';
        return (const char *)payload;
    }
    return "<JWT too long?>";
}

size_t sticky_key_raw_hash(const sticky_key_raw *r) {
    return c_hash_mix(
        c_hash_str(nsafe(r->service)),
        c_hash_str(nsafe(r->id)),
        c_hash_str(nsafe(r->group)));
}

bool version_at_least(const char *ver, int major, int minor, int patch) {
    if (ver == NULL) return false;
    if (*ver == 'v') ver++;

    int have[3] = {0, 0, 0};
    const char *p = ver;
    for (int i = 0; i < 3; i++) {
        if (*p < '0' || *p > '9') return false;
        int n = 0;
        for (; *p >= '0' && *p <= '9'; p++) {
            if (n < 100000000) n = n * 10 + (*p - '0');
        }
        have[i] = n;
        if (*p != '.') break;
        p++;
    }

    if (have[0] == 0 && have[1] == 0 && have[2] == 0) return true; // dev build

    const int want[3] = {major, minor, patch};
    for (int i = 0; i < 3; i++) {
        if (have[i] != want[i]) return have[i] > want[i];
    }
    if (*p != '-') return true;

    // same version with a suffix: "-<commits>-g<hex>[-dirty]" is git describe output, a build made after the tag.
    // anything else ("-pre1", "-rc2") is a pre-release, older than the version itself.
    p++;
    if (*p < '0' || *p > '9') return false;
    while (*p >= '0' && *p <= '9') p++;
    if (p[0] != '-' || p[1] != 'g') return false;
    p += 2;
    const char *hex = p;
    while ((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f')) p++;
    return p > hex && (*p == '\0' || *p == '-' || *p == '|');
}

cstr ziti_api_url(const char *base, const char *path) {
    struct tlsuv_url_s base_url = {};
    tlsuv_parse_url(&base_url, base);

    cstr result = cstr_from_fmt("%.*s://%.*s",
        (int)base_url.scheme_len, base_url.scheme,
        (int)base_url.hostname_len, base_url.hostname);
    if (base_url.port) {
        cstr_append_fmt(&result, ":%d", base_url.port);
    }

    // older controllers did not have path in the base URL
    if (base_url.path) {
        cstr_append_n(&result, base_url.path, (isize)base_url.path_len);
    } else if (path) {
        cstr_append(&result, path);
    }

    return result;
}
