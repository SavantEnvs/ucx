/* A raw TCP client talking to a ucp_listener (the sockaddr connection-manager path used by
 * client/server UCX applications). Each input is the byte stream a remote client sends after
 * connecting to the listener on 127.0.0.1: it reaches the TCP sockcm private-data handshake
 * (src/uct/tcp/tcp_sockcm_ep.c, tcp_listener.c), the UCP connection-request handling and the
 * client's packed worker address it carries (src/ucp/wireup/wireup_cm.c, ucp_listener.c,
 * wireup/address.c). Connection requests are accepted with ucp_ep_create(CONN_REQUEST).
 * Kept across inputs: the context only. Each input gets a fresh worker and listener (on a new
 * ephemeral port); every endpoint it creates is force-closed and the listener and worker are
 * destroyed before the next input, so no connection request or endpoint config outlives it. */
#include "fuzz_common.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>

#define MAX_EPS 64

static ucp_listener_h g_listener;
static uint16_t       g_port;
static ucp_ep_h       g_eps[MAX_EPS];
static int            g_num_eps;

static void ep_err_cb(void *arg, ucp_ep_h ep, ucs_status_t status)
{
}

static void conn_cb(ucp_conn_request_h conn_request, void *arg)
{
    ucp_ep_params_t ep_params = {0};
    ucp_ep_h        ep;

    if (g_num_eps == MAX_EPS) {
        ucp_listener_reject(g_listener, conn_request);
        return;
    }
    ep_params.field_mask      = UCP_EP_PARAM_FIELD_CONN_REQUEST |
                                UCP_EP_PARAM_FIELD_ERR_HANDLER |
                                UCP_EP_PARAM_FIELD_ERR_HANDLING_MODE;
    ep_params.conn_request    = conn_request;
    ep_params.err_mode        = UCP_ERR_HANDLING_MODE_PEER;
    ep_params.err_handler.cb  = ep_err_cb;
    if (ucp_ep_create(g_worker, &ep_params, &ep) == UCS_OK) {
        g_eps[g_num_eps++] = ep;
    }
}

static void listener_create(void)
{
    ucp_listener_params_t lp   = {0};
    ucp_listener_attr_t   attr = {0};
    struct sockaddr_in    sa   = {0};

    fuzz_worker_create();
    sa.sin_family          = AF_INET;
    sa.sin_addr.s_addr     = htonl(INADDR_LOOPBACK);
    sa.sin_port            = 0;
    lp.field_mask          = UCP_LISTENER_PARAM_FIELD_SOCK_ADDR |
                             UCP_LISTENER_PARAM_FIELD_CONN_HANDLER;
    lp.sockaddr.addr       = (const struct sockaddr*)&sa;
    lp.sockaddr.addrlen    = sizeof(sa);
    lp.conn_handler.cb     = conn_cb;
    if (ucp_listener_create(g_worker, &lp, &g_listener) != UCS_OK) {
        abort();
    }
    attr.field_mask = UCP_LISTENER_ATTR_FIELD_SOCKADDR;
    if (ucp_listener_query(g_listener, &attr) != UCS_OK) {
        abort();
    }
    g_port = ntohs(((struct sockaddr_in*)&attr.sockaddr)->sin_port);
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    fuzz_ctx_init("tcp", UCP_FEATURE_TAG | UCP_FEATURE_AM | UCP_FEATURE_STREAM |
                         UCP_FEATURE_RMA);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    struct sockaddr_in sa  = {0};
    int                one = 1;
    size_t             off = 0;
    int                fd;

    listener_create();
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        abort();
    }
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    sa.sin_family      = AF_INET;
    sa.sin_port        = htons(g_port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr*)&sa, sizeof(sa)) != 0) {
        abort();
    }
    while (off < size) {
        ssize_t n = write(fd, data + off, size - off);
        if (n <= 0) {
            break;
        }
        off += n;
        fuzz_progress(8);
    }
    fuzz_progress(64);
    close(fd);
    fuzz_progress(64);
    while (g_num_eps > 0) {
        fuzz_ep_close(g_eps[--g_num_eps]);
    }
    fuzz_progress(16);
    ucp_listener_destroy(g_listener);
    g_listener = NULL;
    fuzz_worker_destroy();
    return 0;
}
