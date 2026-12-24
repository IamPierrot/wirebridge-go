#define WS_BUILD_DLL
#include "native.h"
#include <wsutil/plugins.h>
#include <wsutil/plugin_exports.h>

WS_DLL_PUBLIC_DEF const char plugin_version[] = "0.1.0";
WS_DLL_PUBLIC_DEF const int plugin_want_major = WIRESHARK_VERSION_MAJOR;
WS_DLL_PUBLIC_DEF const int plugin_want_minor = WIRESHARK_VERSION_MINOR;

uint32_t plugin_describe(void)
{
    return WS_PLUGIN_DESC_DISSECTOR;
}

void plugin_register(void)
{
    static const proto_plugin plugin = {
        .register_protoinfo = wb_register,
        .register_handoff = wb_handoff,
    };
    proto_register_plugin(&plugin);
}
