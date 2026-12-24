#ifndef WB_NATIVE_H
#define WB_NATIVE_H

#include <wireshark.h>
#include <epan/packet.h>
#include <epan/proto.h>
#include <epan/expert.h>
#include "bridge.h"

typedef struct {
    int hf, ett;
    unsigned encoding;
    expert_field expert;
} wb_handle;

typedef struct {
    const wb_protocol *spec;
    uint32_t id;
    int proto, ett;
    wb_handle *fields;
    hf_register_info *registration;
    dissector_handle_t handle;
} wb_context;

bool wb_register_fields(wb_context *, const wb_protocol *);
proto_item *wb_add_value(proto_tree *, packet_info *, tvbuff_t *, wb_handle *,
                         const wb_field *, const wb_item *, const wb_value *);
void wb_register(void);
void wb_handoff(void);
int wb_dissect(tvbuff_t *, packet_info *, proto_tree *, void *, void *);
int wb_run(wb_context *, int32_t, tvbuff_t *, packet_info *, proto_tree *);
void wb_apply(const wb_context *, const wb_result *, tvbuff_t *, packet_info *, proto_tree *);
void wb_diagnostic(const char *context, const char *message);

#endif
