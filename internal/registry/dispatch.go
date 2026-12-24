package registry

import (
	"fmt"

	"github.com/IamPierrot/wirebridge-go/internal/model"
)

func Dispatch(id int, p model.Packet) (model.Result, error) {
	return plugins.dispatch(id, p, true)
}

// DispatchUncached is used after a heuristic match, even on mixed bindings.
func DispatchUncached(id int, p model.Packet) (model.Result, error) {
	return plugins.dispatch(id, p, false)
}

func Match(id, index int, p model.Packet) (bool, error) {
	return plugins.match(id, index, p)
}

func (r *registry) lookup(id int, p model.Packet) (*protocol, error) {
	b := r.active.Load()
	if b == nil || id < 0 || id >= len(*b) {
		return nil, fmt.Errorf("%w: unknown protocol slot %d", ErrRegistry, id)
	}
	if err := model.ValidatePacket(p); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrPacket, err)
	}
	return &(*b)[id], nil
}

func (r *registry) dispatch(id int, p model.Packet, cached bool) (model.Result, error) {
	proto, err := r.lookup(id, p)
	if err != nil {
		return model.Result{}, err
	}
	if proto.state != nil {
		if p.Number == 0 {
			return model.Result{}, fmt.Errorf("%w: state requires a frame number", ErrPacket)
		}
		return proto.state.Dissect(p, proto.dissect)
	}
	if cached && proto.cache != nil {
		return proto.cache.Dissect(p, proto.dissect)
	}
	return proto.dissect(p)
}

func (proto *protocol) dissect(p model.Packet) (result model.Result, err error) {
	defer recoverCallback(&err)
	p.Preferences = proto.prefs
	result, err = proto.spec.Dissect(p)
	if err != nil {
		return model.Result{}, fmt.Errorf("%w: %w", ErrCallback, err)
	}
	if !result.Accepted {
		return model.Result{}, nil
	}
	if result.DesegmentLength != 0 && !p.CanDesegment {
		return model.Result{}, fmt.Errorf("%w: TCP desegmentation unavailable", ErrResult)
	}
	if err := proto.fields.Validate(result, p.Data); err != nil {
		return model.Result{}, fmt.Errorf("%w: %w", ErrResult, err)
	}
	if result.Protocol == "" {
		result.Protocol = proto.spec.ShortName
	}
	return result, nil
}

func (r *registry) match(id, index int, p model.Packet) (matched bool, err error) {
	proto, err := r.lookup(id, p)
	if err != nil {
		return false, err
	}
	if index < 0 || index >= len(proto.spec.Heuristics) {
		return false, fmt.Errorf("%w: unknown heuristic slot %d", ErrRegistry, index)
	}
	defer recoverCallback(&err)
	p.Preferences = proto.prefs
	matched, err = proto.spec.Heuristics[index].Match(p)
	if err != nil {
		return false, fmt.Errorf("%w: %w", ErrCallback, err)
	}
	return matched, nil
}

func recoverCallback(err *error) {
	if recover() != nil {
		// A panic value can contain payloads or implement a user-supplied String.
		*err = fmt.Errorf("%w: panic", ErrCallback)
	}
}
