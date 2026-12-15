/* ucp_mem_map(UCP_MEM_MAP_PARAM_FIELD_EXPORTED_MEMH_BUFFER): the exported memory handle buffer
 * another process sends (ucp_memh_exported_unpack in src/ucp/core/ucp_rkey.c).
 * Scope: in this build only the exported-memh parser is reachable. ucp_memh_import (ucp_mm.c)
 * runs only after the buffer names a local MD with UCT_MD_FLAG_EXPORTED_MKEY, and only the
 * IB mlx5 MDs (uct/ib/mlx5) set it; they need rdma-core/verbs, which the image does not have.
 * For the same reason no seed can be produced with ucp_memh_pack(UCP_MEMH_PACK_FLAG_EXPORT): it
 * returns UCS_ERR_UNSUPPORTED when the context's export_md_map is empty (ucp_rkey.c:740). The
 * seeds in mayhem/fuzz_memh_import/testsuite are hand-built to that documented layout by
 * mayhem/seedgen/gen_memh_import.py.
 * Kept across inputs: the context only (ucp_mem_map with an exported buffer touches no worker). */
#include "fuzz_common.h"

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    fuzz_init("tcp,self,sm", UCP_FEATURE_RMA | UCP_FEATURE_EXPORTED_MEMH);
    return 0;
}

/* Reads a packed info size the way ucp_memh_info_size_unpack() does (ucp_rkey.c:330): one byte
 * holding size-1, or 0 followed by a 16-bit size-3. Returns 0 if the field is not in the input. */
static size_t fuzz_info_size(const uint8_t *data, size_t size, size_t *off)
{
    uint16_t v16;
    size_t   info;

    if (*off + 1 > size) {
        return 0;
    }
    info = data[(*off)++];
    if (info == 0) {
        if (*off + sizeof(v16) > size) {
            return 0;
        }
        memcpy(&v16, data + *off, sizeof(v16));
        *off += sizeof(v16);
        info  = (size_t)v16 + sizeof(uint16_t);
    }
    return info + 1;
}

/* Skips a [1-byte length][length bytes] field; returns 0 if it is not all in the input. */
static int fuzz_skip_lv(const uint8_t *data, size_t size, size_t *off)
{
    if (*off + 1 > size) {
        return 0;
    }
    *off += 1 + data[*off];
    return *off <= size;
}

/* ucp_mem_map(EXPORTED_MEMH_BUFFER) takes no length: its contract is a whole buffer produced by
 * ucp_memh_pack(UCP_MEMH_PACK_FLAG_EXPORT) (layout in the comment above ucp_memh_exported_pack,
 * ucp_rkey.c:416). The precondition from that contract: every byte ucp_memh_exported_unpack()
 * (ucp_rkey.c:584) reads must be in the input itself, i.e. the common header (info size, flags,
 * md_map, mem_type, address, length, uuid, reg id), the memh_info_size the header declares, and
 * for every md_map bit the TL-mkey record [data size][mkey size][mkey][gid size][gid] up to the
 * data size it declares. Otherwise the zero tail of fuzz_dup(), not the input, would supply
 * those fields (a short input read `length` from the padding and hit ucp_rkey.c:615). Values the
 * input itself declares (a 0 length, an info size smaller than the header) still reach UCX. */
static int fuzz_memh_complete(const uint8_t *data, size_t size)
{
    size_t   off = 0, info, rec, start;
    uint64_t md_map;
    unsigned i;

    info = fuzz_info_size(data, size, &off);
    /* flags:16 md_map:64 mem_type:8 address:64 length:64 uuid:64 reg_id:64 */
    if ((info == 0) || (off + 2 + 8 + 1 + 4 * 8 > size) || (info > size)) {
        return 0;
    }
    memcpy(&md_map, data + off + 2, sizeof(md_map));
    off = info;
    for (i = 0; i < 64; i++) {
        if (!(md_map & (1ull << i))) {
            continue;
        }
        start = off;
        rec   = fuzz_info_size(data, size, &off);
        if ((rec == 0) || !fuzz_skip_lv(data, size, &off) || /* tl mkey */
            !fuzz_skip_lv(data, size, &off) ||                 /* global md id */
            (start + rec > size)) {
            return 0;
        }
        off = start + rec;
    }
    return 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ucp_mem_map_params_t params = {0};
    ucp_mem_h            memh;
    void                *buf;

    if (!fuzz_memh_complete(data, size)) {
        return -1;
    }
    buf = fuzz_dup(data, size);

    params.field_mask           = UCP_MEM_MAP_PARAM_FIELD_EXPORTED_MEMH_BUFFER;
    params.exported_memh_buffer = buf;
    if (ucp_mem_map(g_ctx, &params, &memh) == UCS_OK) {
        ucp_mem_unmap(g_ctx, memh);
    }
    free(buf);
    return 0;
}
