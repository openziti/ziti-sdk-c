// Copyright (c) 2026.  NetFoundry Inc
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

//
//
#include <ziti/zitilib.h>
#include <ziti/ziti_log.h>

#include "zl.h"

#include <tlsuv/queue.h>
#include <uv.h>

#define INVALID_THREAD ((uv_thread_t) -1)

uv_key_t err_key;

static uv_once_t init;
static uv_mutex_t q_mut;
static uv_async_t q_async;
static LIST_HEAD(loop_queue, queue_elem_s) loop_q;


// invocation state
static uv_mutex_t loop_lock;
static uv_cond_t loop_cond;
static uv_thread_t daemon_thread = INVALID_THREAD;

typedef struct queue_elem_s {
    loop_work_cb cb;
    void *arg;
    future_t *f;
    LIST_ENTRY(queue_elem_s) _next;
} queue_elem_t;

static void process_on_loop(uv_async_t *async);
static void looper(void *arg);

#if !defined(_WIN32)
static bool forked;     // the parent's loop thread did not come along
static bool in_child;   // a child of the process that initialized the library

static void no_work(uv_work_t *req) {
    (void) req;
}

// libuv up to 1.53 keeps the parent's threadpool threads in a forked child, and its exit handler
// (uv_library_shutdown) joins them: that aborts (macOS) or never returns (Linux). Start a threadpool of the child's own
// before that handler runs, so it joins threads that exist. Fixed in libuv after 1.53.0 (libuv#5438), where this only
// starts a threadpool that is not needed.
static void child_threadpool(void) {
    if (!in_child) {
        return;
    }
    uv_loop_t l;
    uv_work_t req;
    if (uv_loop_init(&l) != 0) {
        return;
    }
    if (uv_queue_work(&l, &req, no_work, NULL) == 0) {
        uv_run(&l, UV_RUN_DEFAULT);
    }
    uv_loop_close(&l);
}

// only plain stores here: until exec, a forked child may call only async-signal-safe functions (atexit() is not)
static void child_init(void) {
    in_child = true;
    // after Ziti_lib_shutdown() there is no loop to miss: the child can start the library of its own
    forked = daemon_thread != INVALID_THREAD;
}
#endif

bool zl_forked(void) {
#if defined(_WIN32)
    return false;
#else
    return forked;
#endif
}

static void internal_init() {
#if !defined(_WIN32)
    pthread_atfork(NULL, NULL, child_init);
    atexit(child_threadpool);
#endif
    uv_key_create(&err_key);
    uv_mutex_init(&q_mut);
    uv_mutex_init(&loop_lock);
    uv_cond_init(&loop_cond);
}

void Ziti_lib_init(void) {
    uv_once(&init, internal_init);
    if (zl_forked()) {
        // the parent's loop thread did not come along, and the parent's library state is not this process's to run
        zl_set_error(ZITI_INVALID_STATE);
        return;
    }

    c_with(uv_mutex_lock(&loop_lock), uv_mutex_unlock(&loop_lock)) {
        if (daemon_thread == INVALID_THREAD) {
            uv_thread_create(&daemon_thread, looper, NULL);
            uv_cond_wait(&loop_cond, &loop_lock);
        }
    }
    zl_set_error(ZITI_OK);
}

future_t *schedule_on_loop(loop_work_cb cb, void *arg, bool wait) {
    future_t *f = NULL;
    if (wait) {
        f = new_future();
    }

    if (zl_forked()) {
        // no loop thread to run the work: it is dropped, and a caller that waits gets ENOTSUP
        ZITI_LOG(DEBUG, "no loop in a forked child");
        complete_future(f, NULL, ENOTSUP);
        return f;
    }

    queue_elem_t *el = calloc(1, sizeof(queue_elem_t));
    el->cb = cb;
    el->arg = arg;
    el->f = f;

    uv_mutex_lock(&q_mut);
    LIST_INSERT_HEAD(&loop_q, el, _next);
    uv_mutex_unlock(&q_mut);
    uv_async_send(&q_async);

    return f;
}

void process_on_loop(uv_async_t *async) {
    LIST_HEAD(loop_queue, queue_elem_s) q = {0};

    // drain q
    uv_mutex_lock(&q_mut);
    while (!LIST_EMPTY(&loop_q)) {
        queue_elem_t *el = LIST_FIRST(&loop_q);
        LIST_REMOVE(el, _next);
        LIST_INSERT_HEAD(&q, el, _next);
    }
    uv_mutex_unlock(&q_mut);

    while (!LIST_EMPTY(&q)) {
        queue_elem_t *el = LIST_FIRST(&q);
        LIST_REMOVE(el, _next);
        el->cb(el->arg, el->f, async->loop);
        free(el);
    }
}

static void looper(void *arg) {
    (void)arg;
    uv_thread_setname("zitilib-daemon");
    uv_loop_t *loop = uv_loop_new();
    c_with(uv_mutex_lock(&loop_lock), uv_mutex_unlock(&loop_lock)) {
        ziti_log_init(loop, -1, NULL);
        uv_async_init(loop, &q_async, process_on_loop);
        uv_cond_broadcast(&loop_cond);
    }

    ZITI_LOG(DEBUG, "loop is starting");
    uv_run(loop, UV_RUN_DEFAULT);
    if (!LIST_EMPTY(&loop_q)) {
        ZITI_LOG(WARN, "queue is not empty at shutdown");
    }
    ZITI_LOG(DEBUG, "loop is done");

    // there should not be any active loop handles at this point,
    // but run the loop a few times to allow any pending close callbacks to run and free their handles
    for (int i = 0; i < 10; i++) {
        int n = uv_run(loop, UV_RUN_ONCE);
        if (n == 0) {
            break;
        }
    }

    if (uv_loop_close(loop) == UV_EBUSY) {
        ZITI_LOG(WARN, "some handles still active at shutdown");
        uv_print_all_handles(loop, stderr);
    }
    free(loop);

    c_with(uv_mutex_lock(&loop_lock), uv_mutex_unlock(&loop_lock)) {
        daemon_thread = INVALID_THREAD;
        memset(&q_async, 0, sizeof(q_async));
        uv_cond_broadcast(&loop_cond);
    }
}

void do_shutdown(void *args, future_t *f, uv_loop_t *l) {
    (void)args;
    zl_enroll_shutdown();
    zl_bind_shutdown();
    model_map_iter *it = model_map_iterator(&ziti_contexts);
    while (it) {
        ztx_wrap_t *w = model_map_it_value(it);
        it = model_map_it_remove(it);
        if (w->ztx) {
            ziti_shutdown(w->ztx);
        }
        model_map_clear(&w->intercepts, (void (*)(void *)) free_ziti_intercept_cfg_v1_ptr);
    }
    complete_future(f, NULL, 0);
    uv_close((uv_handle_t *) &q_async, NULL);

    uv_stop(l);
}

void Ziti_lib_shutdown(void) {
    if (zl_forked()) {
        // the library state is the parent's: nothing of it runs in this process
        return;
    }

    uv_thread_t t;
    c_with(uv_mutex_lock(&loop_lock), uv_mutex_unlock(&loop_lock)) {
        t = daemon_thread;
        if (t != INVALID_THREAD) {
            schedule_on_loop(do_shutdown, NULL, false);
            uv_cond_wait(&loop_cond, &loop_lock);
        }
    }

    if (t != INVALID_THREAD) {
        uv_thread_join(&t);
    }
}

int Ziti_last_error() {
    intptr_t p = (intptr_t) uv_key_get(&err_key);
    return (int)p;
}

void zl_set_error(int err) {
    uv_key_set(&err_key, (void *) (intptr_t) err);
}

bool zl_check_daemon() {
    if (zl_forked()) {
        return false;
    }

    uv_thread_t t;
    c_with(uv_mutex_lock(&loop_lock), uv_mutex_unlock(&loop_lock)) {
            t = daemon_thread;
    }
    return t != INVALID_THREAD;
}

