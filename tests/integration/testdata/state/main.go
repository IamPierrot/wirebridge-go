package main

import (
	"fmt"
	"strconv"

	wb "github.com/IamPierrot/wirebridge-go"
)

func init() {
	if err := wb.Register(wb.ProtocolSpec{
		Name: "WireBridge State", ShortName: "WBSTATE", Filter: "wbstate",
		Bindings: []wb.Binding{{Table: "udp.port", Uint: 49064}},
		Stateful: true, Dissect: dissect,
	}); err != nil {
		panic(err)
	}
}

func dissect(p wb.Packet) (wb.Result, error) {
	for _, scope := range []wb.StateScope{wb.CaptureScope, wb.ConversationScope, wb.FrameScope} {
		value, _ := p.State.Get(scope, "count")
		n, _ := strconv.Atoi(value)
		if err := p.State.Set(scope, "count", strconv.Itoa(n+1)); err != nil {
			return wb.Result{}, err
		}
	}
	if len(p.Data) != 1 || p.Data[0] == 0 {
		return wb.Result{}, nil
	}
	capture, _ := p.State.Get(wb.CaptureScope, "count")
	conversation, _ := p.State.Get(wb.ConversationScope, "count")
	frame, _ := p.State.Get(wb.FrameScope, "count")
	saved, ok := p.State.SavedFrame("count")
	if ok && saved != frame {
		return wb.Result{}, fmt.Errorf("saved frame count %q, now %q", saved, frame)
	}
	return wb.Result{Accepted: true, Consumed: 1,
		Info: fmt.Sprintf("%s/%s/%s visited=%t replay=%t saved=%t", capture, conversation, frame, p.Visited, p.State.Replay(), ok)}, nil
}

func main() {}
