/* A raw TCP peer talking to a UCT/TCP interface (src/uct/tcp), with no UCP layer above it.
 * Each input is the byte stream a remote peer sends after connecting to the interface's
 * listening port on 127.0.0.1: the harness connects a real socket, writes the 8-byte
 * UCT_TCP_MAGIC_NUMBER (the connection preamble every UCT/TCP peer sends, src/uct/tcp/tcp.h)
 * followed by the input, closes, and progresses the interface. This drives the UCT/TCP code
 * that reads from the wire: the accept path and preamble check (tcp_iface.c, tcp_cm.c
 * uct_tcp_cm_handle_conn_pkt: conn_req / conn_ack / connection-sequence lookup of eps by the
 * peer's iface address), the AM receive framing (tcp_ep.c uct_tcp_ep_progress_am_rx, including
 * the PUT_REQ / PUT_ACK / keepalive service messages and the zcopy PUT receive path) and the
 * delivery of each AM to the handler registered for its id.
 *
 * Scope: the UCP active-message handlers are deliberately not behind this interface. UCP's
 * wire protocol carries endpoint and request IDs that the receiver turns back into pointers
 * (ucs_ptr_map_get(), src/ucs/datastruct/ptr_map.inl, returns any key with the low bit clear
 * as the pointer itself), i.e. UCP trusts its peers; with UCP on top, almost every mutated
 * frame dereferenced a peer-chosen address. Here every AM id 0..UCT_AM_ID_MAX-1 gets a handler
 * that reads the whole payload UCT hands it (so a wrong length from the framing is caught) and
 * returns UCS_OK.
 *
 * The fuzz input is the payload; the preamble is part of the harness's transport role, not of
 * the input. The seeds (mayhem/fuzz_tcp_peer/testsuite) are real traffic a UCP worker sent to a
 * UCT/TCP interface, captured by mayhem/seedgen/gen_tcp_peer.c: the CM conn_req (with the
 * peer's iface address) followed by AM frames; their UCT framing is the same with or without
 * UCP above the receiving interface.
 * The interface answers on the same socket (conn_ack); the harness reads and discards what it
 * sends, so the interface never blocks on a full socket buffer, and progresses it for a fixed
 * number of rounds after the last byte.
 * Kept across inputs: the TCP memory domain only (opened once, holds no per-connection state).
 * Each input gets a fresh async context, UCT worker and interface (new listening port),
 * destroyed after the connection is closed, so no endpoint or socket outlives it. */
#include "fuzz_common.h"
#include <uct/api/uct.h>
#include <ucs/async/async_fwd.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>

/* Progress rounds after the last byte: enough for accept, conn_req/conn_ack and the AM
 * handlers on the seeds (measured locally); fixed so a run does not depend on timing. */
#define FUZZ_ROUNDS 256

static uct_component_h      g_comp;
static uct_md_h             g_md;
static ucs_async_context_t *g_async;
static uct_worker_h         g_uworker;
static uct_iface_h          g_iface;
static uint16_t             g_port;
static volatile uint8_t     g_am_sink;

static ucs_status_t am_cb(void *arg, void *data, size_t length, unsigned flags)
{
    const uint8_t *p   = data;
    uint8_t        acc = 0;

    for (size_t i = 0; i < length; ++i) {
        acc ^= p[i];
    }
    g_am_sink = acc;
    return UCS_OK;
}

static void md_open(void)
{
    uct_component_h *comps;
    unsigned         ncomps;
    uct_md_config_t *md_cfg;

    if (uct_query_components(&comps, &ncomps) != UCS_OK) {
        abort();
    }
    for (unsigned i = 0; (i < ncomps) && (g_comp == NULL); ++i) {
        uct_component_attr_t attr = {0};

        attr.field_mask = UCT_COMPONENT_ATTR_FIELD_NAME;
        if ((uct_component_query(comps[i], &attr) == UCS_OK) &&
            (strcmp(attr.name, "tcp") == 0)) {
            g_comp = comps[i];
        }
    }
    if ((g_comp == NULL) ||
        (uct_md_config_read(g_comp, NULL, NULL, &md_cfg) != UCS_OK)) {
        abort();
    }
    if (uct_md_open(g_comp, "tcp", md_cfg, &g_md) != UCS_OK) {
        abort();
    }
    uct_config_release(md_cfg);
    uct_release_component_list(comps);
}

/* The interface is the process's only listening AF_INET socket (the previous input's
 * interface, and its socket, is destroyed). */
static uint16_t find_listen_port(void)
{
    for (int fd = 3; fd < 4096; ++fd) {
        int                listening = 0;
        socklen_t          len       = sizeof(listening);
        struct sockaddr_in sa;
        socklen_t          salen     = sizeof(sa);

        if (getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &listening, &len) != 0 ||
            !listening) {
            continue;
        }
        if (getsockname(fd, (struct sockaddr*)&sa, &salen) == 0 &&
            sa.sin_family == AF_INET) {
            return ntohs(sa.sin_port);
        }
    }
    return 0;
}

static void iface_create(void)
{
    uct_iface_params_t  params = {0};
    uct_iface_config_t *cfg;

    if ((ucs_async_context_create(UCS_ASYNC_MODE_POLL, &g_async) != UCS_OK) ||
        (uct_worker_create(g_async, UCS_THREAD_MODE_SINGLE, &g_uworker) != UCS_OK) ||
        (uct_md_iface_config_read(g_md, "tcp", NULL, NULL, &cfg) != UCS_OK)) {
        abort();
    }
    params.field_mask           = UCT_IFACE_PARAM_FIELD_OPEN_MODE |
                                  UCT_IFACE_PARAM_FIELD_DEVICE |
                                  UCT_IFACE_PARAM_FIELD_STATS_ROOT |
                                  UCT_IFACE_PARAM_FIELD_RX_HEADROOM |
                                  UCT_IFACE_PARAM_FIELD_CPU_MASK;
    params.open_mode            = UCT_IFACE_OPEN_MODE_DEVICE;
    params.mode.device.tl_name  = "tcp";
    params.mode.device.dev_name = "lo";
    params.stats_root           = NULL;
    params.rx_headroom          = 0;
    UCS_CPU_ZERO(&params.cpu_mask);
    if (uct_iface_open(g_md, g_uworker, &params, cfg, &g_iface) != UCS_OK) {
        abort();
    }
    uct_config_release(cfg);
    for (unsigned id = 0; id < UCT_AM_ID_MAX; ++id) {
        if (uct_iface_set_am_handler(g_iface, id, am_cb, NULL, 0) != UCS_OK) {
            abort();
        }
    }
    uct_iface_progress_enable(g_iface, UCT_PROGRESS_SEND | UCT_PROGRESS_RECV);
    g_port = find_listen_port();
    if (g_port == 0) {
        abort();
    }
}

static void iface_destroy(void)
{
    uct_iface_close(g_iface);
    uct_worker_destroy(g_uworker);
    ucs_async_context_destroy(g_async);
    g_iface   = NULL;
    g_uworker = NULL;
    g_async   = NULL;
}

static void progress(int rounds)
{
    for (int i = 0; i < rounds; ++i) {
        ucs_async_poll(g_async); /* accept on the listening socket */
        uct_worker_progress(g_uworker);
    }
}

/* Progress the interface and discard whatever it sends back on the connection. */
static void progress_drain(int fd, int rounds)
{
    static uint8_t sink[65536];

    for (int i = 0; i < rounds; ++i) {
        progress(1);
        while (read(fd, sink, sizeof(sink)) > 0) {
        }
    }
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    fuzz_env("tcp");
    md_open();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const uint64_t magic   = 0xCAFEBABE12345678ul;
    struct sockaddr_in    sa      = {0};
    int                   one     = 1;
    size_t                off     = 0;
    int                   stalled = 0;
    int                   fd;

    iface_create();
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
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK);
    /* Loopback connect completes in the kernel backlog; the interface accepts on progress. */
    (void)!write(fd, &magic, sizeof(magic));
    while (off < size) {
        ssize_t n = write(fd, data + off, size - off);
        if (n > 0) {
            off     += n;
            stalled  = 0;
        } else if ((n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) ||
                   ++stalled > FUZZ_ROUNDS) {
            break; /* the interface closed the connection, or stopped reading from it */
        }
        progress_drain(fd, 4);
    }
    progress_drain(fd, FUZZ_ROUNDS);
    close(fd);
    progress(16);
    iface_destroy();
    return 0;
}
