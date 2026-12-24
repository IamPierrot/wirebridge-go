#include "_cgo_export.h"

int wb_freeze(wb_registry *registry)
{
    return wbGoFreeze(registry);
}

int wb_dispatch(uint32_t protocol, int32_t heuristic, wb_packet *packet, wb_result *result)
{
    return wbGoDispatch(protocol, heuristic, packet, result);
}

int wb_preferences(uint32_t protocol, uint32_t count, wb_preference *preferences)
{
    return wbGoPreferences(protocol, count, preferences);
}

int wb_reset(void)
{
    return wbGoReset();
}
