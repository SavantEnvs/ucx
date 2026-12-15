/* Seed generator for fuzz_tcp_peer (not a fuzz target): two UCP workers on UCT/TCP over lo in one
 * process; worker B connects to worker A and sends real traffic. Every byte B's sockets send to A's
 * TCP interface port is captured (linked with -Wl,--wrap=send,--wrap=sendmsg) and written, minus the
 * 8-byte UCT_TCP_MAGIC_NUMBER preamble that the harness itself sends, to argv[2].
 * Usage: gen_tcp_peer <tag|am|all|big|stream|rma> <out-file>   ("all" = tag + am)
 * mayhem/fuzz_tcp_peer/testsuite ships tag, am, all and big. stream and rma are not shipped: the
 * captured stream frames carry the original receiver's ep_id and crash a fresh worker at
 * ucp/stream/stream_recv.c:597, and the put frames carry a PUT_REQ to an address in the generator
 * process, which uct_tcp_ep_handle_put_req (uct/tcp/tcp_ep.c:1426) writes to unchecked; a seed
 * that crashes on its own is not a seed. The fuzzer can still reach both paths by mutation.
 * Build: see mayhem/build.sh (built with the fuzzers, not run). */
#include "fuzz_common.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <sys/socket.h>
#include <sys/uio.h>

static uint16_t a_port;
static uint8_t  cap[1 << 22];
static size_t   cap_len;

static int to_a(int fd)
{
    struct sockaddr_in sa;
    socklen_t          l = sizeof(sa);
    return getpeername(fd, (struct sockaddr*)&sa, &l) == 0 && sa.sin_family == AF_INET &&
           ntohs(sa.sin_port) == a_port;
}

ssize_t __real_send(int, const void*, size_t, int);
ssize_t __real_sendmsg(int, const struct msghdr*, int);
ssize_t __wrap_send(int fd, const void *buf, size_t len, int flags)
{
    ssize_t n = __real_send(fd, buf, len, flags);
    if (n > 0 && to_a(fd) && cap_len + n <= sizeof(cap)) {
        memcpy(cap + cap_len, buf, n);
        cap_len += n;
    }
    return n;
}
ssize_t __wrap_sendmsg(int fd, const struct msghdr *m, int flags)
{
    ssize_t n = __real_sendmsg(fd, m, flags);
    if (n > 0 && to_a(fd)) {
        size_t left = n;
        for (size_t i = 0; i < m->msg_iovlen && left; ++i) {
            size_t c = m->msg_iov[i].iov_len < left ? m->msg_iov[i].iov_len : left;
            if (cap_len + c <= sizeof(cap)) {
                memcpy(cap + cap_len, m->msg_iov[i].iov_base, c);
                cap_len += c;
            }
            left -= c;
        }
    }
    return n;
}

static uint16_t listen_port(void)
{
    for (int fd = 3; fd < 4096; ++fd) {
        int l = 0; socklen_t len = sizeof(l); struct sockaddr_in sa; socklen_t sl = sizeof(sa);
        if (getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &l, &len) == 0 && l &&
            getsockname(fd, (struct sockaddr*)&sa, &sl) == 0 && sa.sin_family == AF_INET)
            return ntohs(sa.sin_port);
    }
    return 0;
}

static ucs_status_t am_cb(void *arg, const void *h, size_t hl, void *d, size_t l,
                          const ucp_am_recv_param_t *p) { return UCS_OK; }

static ucp_worker_h wa, wb;
static void prog(int n) { for (int i = 0; i < n; ++i) { ucp_worker_progress(wa); ucp_worker_progress(wb); } }
static void wait_req(void *r)
{
    if (UCS_PTR_IS_PTR(r)) {
        while (ucp_request_check_status(r) == UCS_INPROGRESS) prog(1);
        ucp_request_free(r);
    }
}

int main(int argc, char **argv)
{
    ucp_params_t p = {0}; ucp_worker_params_t wp = {0}; ucp_ep_params_t ep = {0};
    ucp_am_handler_param_t am = {0}; ucp_request_param_t rp = {0};
    ucp_address_t *addr; size_t alen; ucp_ep_h e; const char *mode = argv[1];
    static char buf[1 << 16], rbuf[1 << 16]; ucp_mem_h memh; ucp_mem_map_params_t mp = {0};
    void *rkb; size_t rkl; ucp_rkey_h rkey;

    memset(buf, 'x', sizeof(buf));
    fuzz_env("tcp");
    p.field_mask = UCP_PARAM_FIELD_FEATURES;
    p.features   = UCP_FEATURE_TAG | UCP_FEATURE_AM | UCP_FEATURE_STREAM | UCP_FEATURE_RMA |
                   UCP_FEATURE_AMO32 | UCP_FEATURE_AMO64;
    if (ucp_init(&p, NULL, &g_ctx)) return 1;
    wp.field_mask = UCP_WORKER_PARAM_FIELD_THREAD_MODE; wp.thread_mode = UCS_THREAD_MODE_SINGLE;
    if (ucp_worker_create(g_ctx, &wp, &wa)) return 1;
    a_port = listen_port();
    if (ucp_worker_create(g_ctx, &wp, &wb)) return 1;
    am.field_mask = UCP_AM_HANDLER_PARAM_FIELD_ID | UCP_AM_HANDLER_PARAM_FIELD_CB;
    am.cb = am_cb; ucp_worker_set_am_recv_handler(wa, &am);
    ucp_worker_get_address(wa, &addr, &alen);
    ep.field_mask = UCP_EP_PARAM_FIELD_REMOTE_ADDRESS; ep.address = addr;
    if (ucp_ep_create(wb, &ep, &e)) return 1;
    prog(2000);
    if (!strcmp(mode, "tag") || !strcmp(mode, "all"))
        wait_req(ucp_tag_send_nbx(e, buf, 32, 0x1234, &rp));
    if (!strcmp(mode, "big")) {
        void *rr = ucp_tag_recv_nbx(wa, rbuf, sizeof(rbuf), 0, 0, &rp);
        wait_req(ucp_tag_send_nbx(e, buf, sizeof(buf), 0x1234, &rp));
        wait_req(rr);
    }
    if (!strcmp(mode, "am") || !strcmp(mode, "all"))
        wait_req(ucp_am_send_nbx(e, 0, "hdr", 3, buf, 40, &rp));
    if (!strcmp(mode, "stream")) {
        rp.op_attr_mask = 0; wait_req(ucp_stream_send_nbx(e, buf, 24, &rp));
    }
    if (!strcmp(mode, "rma")) {
        mp.field_mask = UCP_MEM_MAP_PARAM_FIELD_ADDRESS | UCP_MEM_MAP_PARAM_FIELD_LENGTH;
        mp.address = rbuf; mp.length = 4096;
        ucp_mem_map(g_ctx, &mp, &memh); ucp_rkey_pack(g_ctx, memh, &rkb, &rkl);
        ucp_ep_rkey_unpack(e, rkb, &rkey);
        wait_req(ucp_put_nbx(e, buf, 64, (uint64_t)(uintptr_t)rbuf, rkey, &rp));
        wait_req(ucp_get_nbx(e, buf, 64, (uint64_t)(uintptr_t)rbuf, rkey, &rp));
    }
    prog(2000);
    if (cap_len < 8) { fprintf(stderr, "nothing captured\n"); return 1; }
    FILE *f = fopen(argv[2], "wb");
    fwrite(cap + 8, 1, cap_len - 8, f); fclose(f);
    fprintf(stderr, "%s: %zu bytes, magic %016llx\n", mode, cap_len - 8, *(unsigned long long*)cap);
    return 0;
}
