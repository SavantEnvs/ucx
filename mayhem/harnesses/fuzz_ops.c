/* UCP communication API over a loopback endpoint, driven by an op script: each 6-byte record
 * picks an operation (tag, stream, am send/recv, put, get), a datatype (contiguous or an IOV
 * whose entries may be zero-length), a length (including 0), an IOV count and whether the
 * buffers are passed with their pre-registered memory handles. This drives the datatype
 * iterator and registration code (src/ucp/dt/datatype_iter.c, dt_iov.c), protocol selection
 * (src/ucp/proto) and the eager / rendezvous paths of tag, stream, am and rma.
 * Kept across inputs: context, worker, the loopback endpoint and two registered 64 KiB
 * buffers with an rkey; every request an input starts is completed (or cancelled) before
 * the next record. */
#include "fuzz_common.h"

#define BUF_SIZE  65536
#define MAX_IOV   8
#define MAX_OPS   32

static ucp_ep_h   g_ep;
static ucp_mem_h  g_send_memh, g_recv_memh;
static ucp_rkey_h g_rkey;
static uint8_t   *g_send, *g_recv;
static void      *g_rndv_desc;
static size_t     g_rndv_len;

static ucs_status_t am_cb(void *arg, const void *header, size_t header_length,
                          void *data, size_t length,
                          const ucp_am_recv_param_t *param)
{
    /* Eager payloads are consumed in place; a rendezvous descriptor is kept and its data
     * fetched with ucp_am_recv_data_nbx() once the send side has been started. */
    if ((param->recv_attr & UCP_AM_RECV_ATTR_FLAG_RNDV) && (g_rndv_desc == NULL) &&
        (length <= BUF_SIZE)) {
        g_rndv_desc = data;
        g_rndv_len  = length;
        return UCS_INPROGRESS;
    }
    return UCS_OK;
}

static uint8_t *map(ucp_mem_h *memh)
{
    ucp_mem_map_params_t mp = {0};
    ucp_mem_attr_t       attr;

    mp.field_mask = UCP_MEM_MAP_PARAM_FIELD_LENGTH | UCP_MEM_MAP_PARAM_FIELD_FLAGS;
    mp.length     = BUF_SIZE;
    mp.flags      = UCP_MEM_MAP_ALLOCATE;
    if (ucp_mem_map(g_ctx, &mp, memh) != UCS_OK) {
        abort();
    }
    attr.field_mask = UCP_MEM_ATTR_FIELD_ADDRESS;
    if (ucp_mem_query(*memh, &attr) != UCS_OK) {
        abort();
    }
    return attr.address;
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    ucp_ep_params_t        ep_params = {0};
    ucp_am_handler_param_t am        = {0};
    ucp_address_t         *addr;
    size_t                 addr_len, rkey_len;
    void                  *rkey_buf;

    /* Low thresholds so short records already exercise zero-copy and rendezvous. */
    setenv("UCX_RNDV_THRESH", "1024", 1);
    setenv("UCX_ZCOPY_THRESH", "256", 1);
    fuzz_init("tcp,self,sm", UCP_FEATURE_TAG | UCP_FEATURE_STREAM | UCP_FEATURE_AM |
                             UCP_FEATURE_RMA);
    if (ucp_worker_get_address(g_worker, &addr, &addr_len) != UCS_OK) {
        abort();
    }
    ep_params.field_mask = UCP_EP_PARAM_FIELD_REMOTE_ADDRESS;
    ep_params.address    = addr;
    if (ucp_ep_create(g_worker, &ep_params, &g_ep) != UCS_OK) {
        abort();
    }
    ucp_worker_release_address(g_worker, addr);
    g_send = map(&g_send_memh);
    g_recv = map(&g_recv_memh);
    if (ucp_rkey_pack(g_ctx, g_recv_memh, &rkey_buf, &rkey_len) != UCS_OK ||
        ucp_ep_rkey_unpack(g_ep, rkey_buf, &g_rkey) != UCS_OK) {
        abort();
    }
    ucp_rkey_buffer_release(rkey_buf);
    am.field_mask = UCP_AM_HANDLER_PARAM_FIELD_ID | UCP_AM_HANDLER_PARAM_FIELD_CB;
    am.id         = 0;
    am.cb         = am_cb;
    if (ucp_worker_set_am_recv_handler(g_worker, &am) != UCS_OK) {
        abort();
    }
    fuzz_progress(16);
    return 0;
}

static ucs_status_t wait_req(void *req)
{
    ucs_status_t status;

    if (!UCS_PTR_IS_PTR(req)) {
        return UCS_PTR_STATUS(req);
    }
    while ((status = ucp_request_check_status(req)) == UCS_INPROGRESS) {
        ucp_worker_progress(g_worker);
    }
    ucp_request_free(req);
    return status;
}

static void cancel_req(void *req)
{
    if (UCS_PTR_IS_PTR(req)) {
        ucp_request_cancel(g_worker, req);
        wait_req(req);
    }
}

typedef struct {
    void           *buffer;
    size_t          count;
    ucp_datatype_t  dt;
    ucp_dt_iov_t    iov[MAX_IOV];
} fuzz_buf_t;

static void make_buf(fuzz_buf_t *b, uint8_t *base, int is_iov, size_t len, int iovcnt)
{
    if (!is_iov) {
        b->buffer = base;
        b->count  = len;
        b->dt     = ucp_dt_make_contig(1);
        return;
    }
    size_t off = 0, chunk = len / iovcnt;
    for (int i = 0; i < iovcnt; ++i) {
        size_t l = (i == iovcnt - 1) ? len - off : chunk;
        b->iov[i].buffer = base + off;
        b->iov[i].length = l;
        off += l;
    }
    b->buffer = b->iov;
    b->count  = iovcnt;
    b->dt     = ucp_dt_make_iov();
}

static void run_op(const uint8_t *r)
{
    int                 kind   = r[0] % 6;
    int                 is_iov = r[1] & 1;
    size_t              len    = (size_t)(r[2] | (r[3] << 8));
    int                 iovcnt = r[4] % MAX_IOV + 1;
    int                 memh   = r[5] & 1;
    ucp_request_param_t sp     = {0}, rp = {0};
    fuzz_buf_t          sb, rb;
    void               *sreq, *rreq;
    size_t              rlen;

    make_buf(&sb, g_send, is_iov, len, iovcnt);
    make_buf(&rb, g_recv, is_iov, len, iovcnt);
    sp.op_attr_mask = UCP_OP_ATTR_FIELD_DATATYPE;
    rp.op_attr_mask = UCP_OP_ATTR_FIELD_DATATYPE;
    sp.datatype     = sb.dt;
    rp.datatype     = rb.dt;
    if (memh) {
        sp.op_attr_mask |= UCP_OP_ATTR_FIELD_MEMH;
        rp.op_attr_mask |= UCP_OP_ATTR_FIELD_MEMH;
        sp.memh          = g_send_memh;
        rp.memh          = g_recv_memh;
    }
    switch (kind) {
    case 0: /* tag eager/rndv */
        rreq = ucp_tag_recv_nbx(g_worker, rb.buffer, rb.count, r[1], 0, &rp);
        sreq = ucp_tag_send_nbx(g_ep, sb.buffer, sb.count, r[1], &sp);
        if (UCS_PTR_IS_ERR(sreq)) {
            cancel_req(rreq);
        } else {
            wait_req(sreq);
            wait_req(rreq);
        }
        break;
    case 1: /* tag sync send */
        rreq = ucp_tag_recv_nbx(g_worker, rb.buffer, rb.count, r[1], 0, &rp);
        sreq = ucp_tag_send_sync_nbx(g_ep, sb.buffer, sb.count, r[1], &sp);
        if (UCS_PTR_IS_ERR(sreq)) {
            cancel_req(rreq);
        } else {
            wait_req(sreq);
            wait_req(rreq);
        }
        break;
    case 2: /* stream */
        /* A zero total length (contig len 0, or an IOV whose entries sum to 0) is sent as is:
         * ucp_stream_send_nbx() documents no count > 0 precondition and params-check accepts it,
         * yet the receiver asserts on the empty fragment (stream_recv.c:501), a finding. */
        sreq = ucp_stream_send_nbx(g_ep, sb.buffer, sb.count, &sp);
        wait_req(sreq);
        if (!UCS_PTR_IS_ERR(sreq) && len > 0) {
            rp.op_attr_mask |= UCP_OP_ATTR_FIELD_FLAGS;
            rp.flags         = UCP_STREAM_RECV_FLAG_WAITALL;
            rreq = ucp_stream_recv_nbx(g_ep, rb.buffer, rb.count, &rlen, &rp);
            wait_req(rreq);
        }
        break;
    case 3: /* active message */
        sp.op_attr_mask |= UCP_OP_ATTR_FIELD_FLAGS;
        sp.flags         = (r[1] & 2) ? UCP_AM_SEND_FLAG_RNDV :
                           (r[1] & 4) ? UCP_AM_SEND_FLAG_EAGER : 0;
        sreq = ucp_am_send_nbx(g_ep, 0, g_send, r[1] >> 3, sb.buffer, sb.count, &sp);
        for (int i = 0; (i < 64) && (g_rndv_desc == NULL) && UCS_PTR_IS_PTR(sreq) &&
                        (ucp_request_check_status(sreq) == UCS_INPROGRESS); ++i) {
            ucp_worker_progress(g_worker);
        }
        if (g_rndv_desc != NULL) {
            ucp_request_param_t ap = {0};
            void *desc  = g_rndv_desc;
            g_rndv_desc = NULL;
            wait_req(ucp_am_recv_data_nbx(g_worker, desc, g_recv, g_rndv_len, &ap));
        }
        wait_req(sreq);
        break;
    case 4: /* put */
        sreq = ucp_put_nbx(g_ep, sb.buffer, sb.count, (uint64_t)(uintptr_t)g_recv,
                           g_rkey, &sp);
        wait_req(sreq);
        break;
    default: /* get */
        sreq = ucp_get_nbx(g_ep, sb.buffer, sb.count, (uint64_t)(uintptr_t)g_recv,
                           g_rkey, &sp);
        wait_req(sreq);
        break;
    }
    fuzz_progress(4);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size / 6 > MAX_OPS) {
        return -1;
    }
    for (size_t off = 0; off + 6 <= size; off += 6) {
        run_op(data + off);
    }
    wait_req(ucp_worker_flush_nbx(g_worker, &(ucp_request_param_t){0}));
    return 0;
}
