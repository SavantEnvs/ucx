/* ucp_ep_create(UCP_EP_PARAM_FIELD_REMOTE_ADDRESS): unpacks a peer worker address
 * (ucp_address_unpack in src/ucp/wireup/address.c, the same parser that handles addresses
 * carried in wireup messages from the network) and selects lanes for the new endpoint.
 * Kept across inputs: the context only; each input gets a fresh worker (fuzz_common.h). */
#include "fuzz_common.h"

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    fuzz_ctx_init("tcp,self,sm", UCP_FEATURE_TAG | UCP_FEATURE_RMA | UCP_FEATURE_AM);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ucp_ep_params_t ep_params = {0};
    ucp_ep_h        ep;
    void           *addr;

    /* Precondition from the API contract: a ucp_address_t is only ever produced by
     * ucp_worker_get_address()/ucp_worker_query(), whose first byte carries a
     * ucp_object_version_t (V1 or V2) in its low nibble (ucp_address_unpack_header). */
    if (size < 2 || (data[0] & 0xf) > 1) {
        return -1;
    }
    fuzz_worker_create();
    addr                 = fuzz_dup(data, size);
    ep_params.field_mask = UCP_EP_PARAM_FIELD_REMOTE_ADDRESS;
    ep_params.address    = addr;
    if (ucp_ep_create(g_worker, &ep_params, &ep) == UCS_OK) {
        fuzz_progress(4);
        fuzz_ep_close(ep);
    }
    fuzz_progress(4);
    fuzz_worker_destroy();
    free(addr);
    return 0;
}
