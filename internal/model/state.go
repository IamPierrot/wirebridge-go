package model

import (
	"crypto/sha256"
	"errors"
	"sort"
	"strings"
	"sync"
)

// StateScope selects a namespace within one protocol and capture generation.
type StateScope uint8

const (
	CaptureScope StateScope = iota
	ConversationScope
	FrameScope
)

// State is local to one Dissect call. Get sees the original pre-dissection
// snapshot plus this call's writes. Only the first validated acceptance commits.
// Keys and values are immutable strings, including binary data.
type State interface {
	Get(scope StateScope, key string) (string, bool)
	Set(scope StateScope, key, value string) error
	Delete(scope StateScope, key string) error
	// Replay reports an earlier commit for this input, independently of Visited.
	Replay() bool
	// SavedFrame reads a frame annotation as of this input's original commit.
	// It returns false on the first dissection.
	SavedFrame(key string) (string, bool)
}

// Include the bytes for synthetic/reassembled buffers with identical ranges.
// Neither a tvb nor a copy of its payload survives the callback.
type invocation struct {
	frame, conversation, selector uint32
	layer                         uint8
	offset, reported              int
	stringSelector                string
	payload                       [sha256.Size]byte
}

type stateKey struct {
	scope StateScope
	id    uint32
	name  string
}

type version struct {
	seq     int
	value   string
	present bool
}

// CaptureState belongs to a single protocol generation. Keep one version per
// write, not a copy of every conversation at every frame. Never evict a commit:
// doing so could count a redissection twice.
type CaptureState struct {
	mu      sync.RWMutex
	commits map[invocation]int
	history map[stateKey][]version
	bytes   int
}

const maxStateBytes = 64 << 20

type transaction struct {
	capture     *CaptureState
	frame, conv uint32
	before      int
	replay      bool
	writes      map[stateKey]version
}

func (t *transaction) Replay() bool { return t.replay }

func (t *transaction) key(scope StateScope, name string) stateKey {
	k := stateKey{scope: scope, name: name}
	switch scope {
	case ConversationScope:
		k.id = t.conv
	case FrameScope:
		k.id = t.frame
	}
	return k
}

func (t *transaction) Get(scope StateScope, name string) (string, bool) {
	k := t.key(scope, name)
	if v, ok := t.writes[k]; ok {
		return v.value, v.present
	}
	return t.read(k, t.before)
}

func (t *transaction) SavedFrame(name string) (string, bool) {
	if !t.replay {
		return "", false
	}
	return t.read(t.key(FrameScope, name), t.before+1)
}

func (t *transaction) read(k stateKey, seq int) (string, bool) {
	c := t.capture
	if c == nil || len(k.name) > MaxString {
		return "", false
	}
	c.mu.RLock()
	// Published versions are immutable, even if another packet appends.
	h := c.history[k]
	c.mu.RUnlock()
	i := len(h)
	if i > 0 && h[i-1].seq > seq {
		i = sort.Search(i, func(j int) bool { return h[j].seq > seq })
	}
	if i == 0 {
		return "", false
	}
	return h[i-1].value, h[i-1].present
}

func (t *transaction) Set(scope StateScope, name, value string) error {
	return t.stage(t.key(scope, name), version{value: value, present: true})
}

func (t *transaction) Delete(scope StateScope, name string) error {
	return t.stage(t.key(scope, name), version{})
}

func (t *transaction) stage(k stateKey, v version) error {
	if t.capture == nil || k.scope > FrameScope || k.name == "" || len(k.name) > MaxString || len(v.value) > MaxString {
		return errors.New("invalid state write")
	}
	if t.writes == nil {
		t.writes = make(map[stateKey]version)
	}
	if _, exists := t.writes[k]; !exists && len(t.writes) == MaxFields {
		return errors.New("too many state writes")
	}
	t.writes[k] = v
	return nil
}

// Dissect runs the validating callback outside the lock. A concurrent commit
// can invalidate the snapshot; only then rerun against the new generation of
// values. Bound contention, including a callback re-entering the same protocol.
func (c *CaptureState) Dissect(p Packet, decode func(Packet) (Result, error)) (Result, error) {
	id := invocation{frame: p.Number, conversation: p.ConversationID, layer: p.ProtocolLayer,
		offset: p.BufferOffset, reported: p.ReportedLength, selector: p.Selector,
		stringSelector: p.StringSelector, payload: sha256.Sum256(p.Data)}
	for range 64 {
		c.mu.RLock()
		seq, seen := c.commits[id]
		before := len(c.commits)
		c.mu.RUnlock()
		if seen {
			before = seq - 1
		}
		t := &transaction{capture: c, frame: id.frame, conv: id.conversation, before: before, replay: seen}
		p.State = t
		result, err := decode(p)
		writes := t.writes
		t.capture, t.writes = nil, nil
		if err != nil || !result.Accepted || seen || (result.DesegmentLength != 0 && result.DesegmentOffset == 0) {
			return result, err
		}
		if ok, err := c.commit(id, before, writes); err != nil {
			return Result{}, err
		} else if ok {
			return result, nil
		}
	}
	return Result{}, errors.New("state commit contention limit exceeded")
}

func (c *CaptureState) commit(id invocation, before int, writes map[stateKey]version) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.commits) != before {
		return false, nil
	}
	// Charge metadata as well as string bytes, including deletes and read-only calls.
	size := 128 + len(id.stringSelector)
	for k, v := range writes {
		size += 128 + len(k.name) + len(v.value)
	}
	if size > maxStateBytes-c.bytes {
		return false, errors.New("capture state budget exhausted")
	}
	if c.commits == nil {
		c.commits = make(map[invocation]int)
		c.history = make(map[stateKey][]version)
	}
	id.stringSelector = strings.Clone(id.stringSelector)
	c.commits[id] = before + 1
	c.bytes += size
	for k, v := range writes {
		k.name = strings.Clone(k.name)
		v.seq = before + 1
		v.value = strings.Clone(v.value)
		c.history[k] = append(c.history[k], v)
	}
	return true, nil
}
