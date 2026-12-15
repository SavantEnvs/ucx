/* ucp_ep_rkey_unpack(): unpacks a remote memory key received from a peer
 * (src/ucp/core/ucp_rkey.c: md map, per-MD packed keys, sys-dev distances, then the
 * transports' uct_rkey_unpack), then ucp_rkey_ptr() and ucp_rkey_destroy().
 * Kept across inputs: the context only; each input gets a fresh worker and loopback endpoint,
 * so worker->rkey_config (one entry per distinct unpacked layout) starts empty every time. */
#include "fuzz_common.h"

static ucp_ep_h g_ep;

/* ucp_ep_rkey_unpack() takes no length: the caller always hands it a complete packed rkey.
 * Present the input the same way, as a zero-tailed blob that a parse driven only by the input's
 * own fields can never run off:
 *  - FUZZ_RKEY_PAD zero bytes: room for the largest layout the header can declare, one
 *    1-byte size + up to 255 key bytes for each of the 64 md_map bits (ucp_rkey.c:1007);
 *  - then FUZZ_RKEY_CANARY bytes of UCS_SYS_DEVICE_ID_UNKNOWN (0xff), the end-of-list canary
 *    ucp_rkey_pack() always writes, which ends the lane-distance loop of
 *    ucp_rkey_proto_resolve() (with no length it sets buffer_end = UINTPTR_MAX).
 * Without this nearly every input reads off the end of the heap copy within a few execs, which
 * only restates the API contract and starves the fuzzer. Reads beyond the tail are still caught. */
#define FUZZ_RKEY_PAD    (64 * 256)
#define FUZZ_RKEY_CANARY 64
static void *fuzz_rkey_dup(const uint8_t *data, size_t size)
{
    uint8_t *p = malloc(size + FUZZ_RKEY_PAD + FUZZ_RKEY_CANARY);
    memcpy(p, data, size);
    memset(p + size, 0, FUZZ_RKEY_PAD);
    memset(p + size + FUZZ_RKEY_PAD, 0xff, FUZZ_RKEY_CANARY);
    return p;
}

static void loopback_ep_create(void)
{
    ucp_ep_params_t ep_params = {0};
    ucp_address_t  *addr;
    size_t          addr_len;

    fuzz_worker_create();
    if (ucp_worker_get_address(g_worker, &addr, &addr_len) != UCS_OK) {
        abort();
    }
    ep_params.field_mask = UCP_EP_PARAM_FIELD_REMOTE_ADDRESS;
    ep_params.address    = addr;
    if (ucp_ep_create(g_worker, &ep_params, &g_ep) != UCS_OK) {
        abort();
    }
    ucp_worker_release_address(g_worker, addr);
    fuzz_progress(16);
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    fuzz_ctx_init("tcp,self,sm", UCP_FEATURE_RMA | UCP_FEATURE_AMO32 | UCP_FEATURE_AMO64);
    return 0;
}

/* The precondition from the same contract: the input must itself hold the md map and every
 * per-MD [1-byte size][size key bytes] record that map declares (ucp_rkey_unpack_internal,
 * ucp_rkey.c:968 and :1007). Otherwise those bytes would come from the zero tail above, i.e. the
 * harness, not the input, would be writing the transports' keys (a 1-byte input "\n" became a
 * posix key of length 0). Fields after the per-MD keys may still come from the tail. */
static int fuzz_rkey_complete(const uint8_t *data, size_t size)
{
    uint64_t md_map;
    size_t   off = sizeof(md_map);
    unsigned i;

    if (size < sizeof(md_map)) {
        return 0;
    }
    memcpy(&md_map, data, sizeof(md_map));
    for (i = 0; i < 64; i++) {
        if (!(md_map & (1ull << i))) {
            continue;
        }
        if (off >= size) {
            return 0;
        }
        off += 1 + data[off];
        if (off > size) {
            return 0;
        }
    }
    return 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ucp_rkey_h rkey;
    void      *buf;

    if (!fuzz_rkey_complete(data, size)) {
        return -1;
    }
    buf = fuzz_rkey_dup(data, size);
    void      *ptr;

    loopback_ep_create();
    if (ucp_ep_rkey_unpack(g_ep, buf, &rkey) == UCS_OK) {
        (void)ucp_rkey_ptr(rkey, 0x1000, &ptr);
        ucp_rkey_destroy(rkey);
    }
    fuzz_ep_close(g_ep);
    fuzz_worker_destroy();
    free(buf);
    return 0;
}
