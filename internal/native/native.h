#ifndef WB_NATIVE_H
#define WB_NATIVE_H

#include <wireshark.h>
#include <epan/packet.h>
#include <epan/proto.h>
#include "bridge.h"

typedef struct {
    int hf, ett;
    unsigned encoding;
} wb_handle;

typedef struct {
    const wb_protocol *spec;
    uint32_t id;
    int proto, ett;
    wb_handle *fields;
    hf_register_info *registration;
    dissector_handle_t handle;
} wb_context;

void wb_register(void);
void wb_handoff(void);
int wb_dissect(tvbuff_t *, packet_info *, proto_tree *, void *, void *);
int wb_run(wb_context *, int32_t, tvbuff_t *, packet_info *, proto_tree *);
void wb_apply(const wb_context *, const wb_result *, tvbuff_t *, packet_info *, proto_tree *);
void wb_diagnostic(const char *context, const char *message);

#endif
