// Package cache memoizes validated results for one protocol and generation.
package cache

import (
	"container/list"
	"hash/maphash"
	"slices"
	"strings"
	"sync"
	"unsafe"

	"github.com/IamPierrot/wirebridge-go/internal/model"
)

// identity contains the comparable packet inputs. CapturedLength equals len(data).
type identity struct {
	number, srcPort, dstPort, selector uint32
	src, dst, stringSelector           string
	reported, offset                   int
	hasPorts, visited, canDesegment    bool
}

type entry struct {
	key    uint64
	id     identity
	data   []byte
	layers []string
	result model.Result
	size   int
}

// Cache uses an LRU list and a fingerprint index. A hash is never sufficient
// for a hit: compare all inputs, including the entire source buffer.
type Cache struct {
	policy model.CachePolicy
	seed   maphash.Seed
	mu     sync.Mutex
	index  map[uint64]*list.Element
	lru    list.List
	bytes  int
}

func New(policy model.CachePolicy) *Cache {
	if !policy.Enabled {
		return nil
	}
	return &Cache{policy: policy, seed: maphash.MakeSeed(), index: make(map[uint64]*list.Element)}
}

// Dissect runs decode outside the cache lock. Only validated, successful
// responses are memoized. The caller has already checked packet bounds.
func (c *Cache) Dissect(p model.Packet, decode func(model.Packet) (model.Result, error)) (model.Result, error) {
	if c == nil || p.Number == 0 || p.BufferOffset < 0 || len(p.Data) == 0 || len(p.Data) > c.policy.MaxBytes {
		return decode(p)
	}
	id := identity{
		number: p.Number, srcPort: p.SrcPort, dstPort: p.DstPort, selector: p.Selector,
		src: p.Src, dst: p.Dst, stringSelector: p.StringSelector, reported: p.ReportedLength,
		offset: p.BufferOffset, hasPorts: p.HasPorts, visited: p.Visited, canDesegment: p.CanDesegment,
	}
	var h maphash.Hash
	h.SetSeed(c.seed)
	maphash.WriteComparable(&h, id)
	for _, layer := range p.Layers {
		h.WriteString(layer)
		h.WriteByte(0)
	}
	h.Write(p.Data)
	key := h.Sum64()
	if hit := c.lookup(key, id, p); hit != nil {
		result := hit.result
		result.Fields = cloneFields(result.Fields, false)
		result.Calls = slices.Clone(result.Calls)
		return result, nil
	}
	r, err := decode(p)
	if err != nil {
		return model.Result{}, err
	}
	// Count owned values, slice elements and string contents, excluding Go
	// allocator and map bookkeeping. Inputs and validated trees are bounded.
	size := int(unsafe.Sizeof(entry{})+unsafe.Sizeof(list.Element{})) + len(p.Data) +
		len(id.src) + len(id.dst) + len(id.stringSelector) + len(p.Layers)*int(unsafe.Sizeof("")) +
		len(r.Protocol) + len(r.Info) + fieldBytes(r.Fields)
	size += len(r.Calls) * int(unsafe.Sizeof(model.ChildCall{}))
	for _, call := range r.Calls {
		size += len(call.Handle) + len(call.Binding.Table) + len(call.Binding.String)
	}
	for _, layer := range p.Layers {
		size += len(layer)
	}
	if size <= c.policy.MaxBytes {
		id.src = strings.Clone(id.src)
		id.dst = strings.Clone(id.dst)
		id.stringSelector = strings.Clone(id.stringSelector)
		layers := make([]string, len(p.Layers))
		for i, layer := range p.Layers {
			layers[i] = strings.Clone(layer)
		}
		// Detach substrings on insertion only. On hits strings are immutable.
		stored := r
		stored.Protocol = strings.Clone(r.Protocol)
		stored.Info = strings.Clone(r.Info)
		stored.Fields = cloneFields(r.Fields, true)
		stored.Calls = slices.Clone(r.Calls)
		for i := range stored.Calls {
			call := &stored.Calls[i]
			call.Handle = strings.Clone(call.Handle)
			call.Binding.Table = strings.Clone(call.Binding.Table)
			call.Binding.String = strings.Clone(call.Binding.String)
		}
		c.insert(&entry{key, id, slices.Clone(p.Data), layers, stored, size})
	}
	return r, nil
}

func (c *Cache) lookup(key uint64, id identity, p model.Packet) *entry {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el := c.index[key]; el != nil {
		e := el.Value.(*entry)
		if e.id == id && slices.Equal(e.layers, p.Layers) && slices.Equal(e.data, p.Data) {
			c.lru.MoveToFront(el)
			return e
		}
	}
	return nil
}

func (c *Cache) insert(e *entry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if old := c.index[e.key]; old != nil {
		c.remove(old)
	}
	for c.lru.Len() >= c.policy.MaxEntries || e.size > c.policy.MaxBytes-c.bytes {
		c.remove(c.lru.Back())
	}
	c.index[e.key] = c.lru.PushFront(e)
	c.bytes += e.size
}

func (c *Cache) remove(el *list.Element) {
	e := c.lru.Remove(el).(*entry)
	delete(c.index, e.key)
	c.bytes -= e.size
}

func fieldBytes(fields []model.ResultField) int {
	n := len(fields) * int(unsafe.Sizeof(model.ResultField{}))
	for _, f := range fields {
		n += len(model.ValueData(f.Value))
		if len(f.Children) > 0 {
			n += fieldBytes(f.Children)
		}
	}
	return n
}

func cloneFields(fields []model.ResultField, detach bool) []model.ResultField {
	out := slices.Clone(fields)
	for i := range out {
		if detach {
			out[i].Value = model.CloneValue(out[i].Value)
		}
		out[i].Children = cloneFields(out[i].Children, detach)
	}
	return out
}
