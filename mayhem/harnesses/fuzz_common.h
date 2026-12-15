/* Shared setup for the UCX harnesses, software transports only (tcp over loopback, self, shared
 * memory). The UCP context is created once in LLVMFuzzerInitialize (it probes every component and
 * is not changed by the fuzzed calls). The worker holds per-input state that never shrinks
 * (worker->ep_config, capped at 255 lane layouts; worker->rkey_config; listeners, pending
 * connection requests, sockets), so the harnesses that create endpoints, rkeys or connections from
 * the input (address, rkey, listener, tcp_peer) create a fresh worker for every input with
 * fuzz_worker_create() and destroy it with fuzz_worker_destroy(): each input then starts from the
 * same state (a worker costs ~1-4 ms). fuzz_ops keeps one worker and one loopback endpoint, whose
 * lane layout is fixed, so its ep_config never grows. */
#ifndef MAYHEM_FUZZ_COMMON_H
#define MAYHEM_FUZZ_COMMON_H
#include <ucp/api/ucp.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static ucp_context_h g_ctx;
static ucp_worker_h  g_worker;

/* libucs reads its global options (logging, error handling, signal handlers) in its own
 * constructor, before LLVMFuzzerInitialize; set them from an earlier-priority constructor. */
static void fuzz_global_env(void)
{
    setenv("UCX_WARN_UNUSED_ENV_VARS", "n", 1);
    setenv("UCX_LOG_LEVEL", "fatal", 1);
    /* UCX's own SIGSEGV/SIGBUS handlers would hide the sanitizer reports. */
    setenv("UCX_HANDLE_ERRORS", "none", 1);
    setenv("UCX_ERROR_SIGNALS", "", 1);
    setenv("UCX_MEM_EVENTS", "n", 1);
}

__attribute__((constructor(101))) static void fuzz_early_env(void)
{
    fuzz_global_env();
}

static void fuzz_env(const char *tls)
{
    setenv("UCX_TLS", tls, 1);
    setenv("UCX_NET_DEVICES", "lo", 1);
}

static void fuzz_ctx_init(const char *tls, uint64_t features)
{
    ucp_params_t p = {0};

    fuzz_env(tls);
    p.field_mask = UCP_PARAM_FIELD_FEATURES;
    p.features   = features;
    if (ucp_init(&p, NULL, &g_ctx) != UCS_OK) {
        abort();
    }
}

static void fuzz_worker_create(void)
{
    ucp_worker_params_t wp = {0};

    wp.field_mask  = UCP_WORKER_PARAM_FIELD_THREAD_MODE;
    wp.thread_mode = UCS_THREAD_MODE_SINGLE;
    if (ucp_worker_create(g_ctx, &wp, &g_worker) != UCS_OK) {
        abort();
    }
}

static void fuzz_worker_destroy(void)
{
    ucp_worker_destroy(g_worker);
    g_worker = NULL;
}

/* Context + one long-lived worker (fuzz_ops, fuzz_config). */
static void fuzz_init(const char *tls, uint64_t features)
{
    fuzz_ctx_init(tls, features);
    fuzz_worker_create();
}

static void fuzz_progress(int n)
{
    for (int i = 0; i < n; ++i) {
        ucp_worker_progress(g_worker);
    }
}

static void fuzz_ep_close(ucp_ep_h ep)
{
    ucp_request_param_t rp = {0};
    void *req;

    rp.op_attr_mask = UCP_OP_ATTR_FIELD_FLAGS;
    rp.flags        = UCP_EP_CLOSE_FLAG_FORCE;
    req             = ucp_ep_close_nbx(ep, &rp);
    if (UCS_PTR_IS_PTR(req)) {
        while (ucp_request_check_status(req) == UCS_INPROGRESS) {
            ucp_worker_progress(g_worker);
        }
        ucp_request_free(req);
    }
}

/* The packed-blob APIs (worker address, rkey, exported memh) take no length: a caller always
 * hands them a buffer at least as large as the packed object. Copy the input to the heap followed
 * by FUZZ_BLOB_PAD zero bytes, so a short input is read as a zero-tailed object rather than
 * tripping ASan on every input; reads past the padding (e.g. from a fuzzed length field) are
 * still caught. */
#define FUZZ_BLOB_PAD 256
static void *fuzz_dup(const uint8_t *data, size_t size)
{
    uint8_t *p = calloc(1, size + FUZZ_BLOB_PAD);
    memcpy(p, data, size);
    return p;
}
#endif
