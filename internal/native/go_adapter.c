#include "_cgo_export.h"

int wb_freeze(wb_registry *registry)
{
    return wbGoFreeze(registry);
}

int wb_dispatch(uint32_t protocol, int32_t heuristic, wb_packet *packet, wb_result *result)
{
    return wbGoDispatch(protocol, heuristic, packet, result);
}

int wb_reset(void)
{
    return wbGoReset();
}
