package model

import (
	"strings"
	"testing"
)

func TestStateWrites(t *testing.T) {
	var c CaptureState
	long := strings.Repeat("x", MaxString+1)
	var expired State
	decode := func(p Packet) (Result, error) {
		s := p.State
		switch p.Number {
		case 1:
			expired = s
			if s.Set(CaptureScope, "", "v") == nil || s.Set(CaptureScope, long, "v") == nil ||
				s.Set(CaptureScope, "k", long) == nil || s.Delete(FrameScope+1, "k") == nil {
				t.Fatal("invalid state write accepted")
			}
			if err := s.Set(CaptureScope, "k", ""); err != nil {
				t.Fatal(err)
			}
		case 2:
			if v, ok := s.Get(CaptureScope, "k"); !ok || v != "" {
				t.Fatalf("empty value lost: %q, %v", v, ok)
			}
			if err := s.Delete(CaptureScope, "k"); err != nil {
				t.Fatal(err)
			}
			fallthrough
		case 3:
			if _, ok := s.Get(CaptureScope, "k"); ok {
				t.Fatal("deleted key present")
			}
		}
		return Result{Accepted: true, Consumed: 1}, nil
	}
	for _, n := range []uint32{1, 2, 3, 2} {
		if _, err := c.Dissect(Packet{Number: n}, decode); err != nil {
			t.Fatal(err)
		}
		if expired.Set(CaptureScope, "k", "stale") == nil {
			t.Fatal("write through expired transaction")
		}
	}
}

func TestStateBudget(t *testing.T) {
	var c CaptureState
	set := func(p Packet) (Result, error) {
		return Result{Accepted: true, Consumed: 1}, p.State.Set(CaptureScope, "k", "original")
	}
	p := Packet{Number: 1}
	if _, err := c.Dissect(p, set); err != nil {
		t.Fatal(err)
	}
	c.bytes = maxStateBytes - 1
	if out, err := c.Dissect(Packet{Number: 2}, set); err == nil || out.Accepted {
		t.Fatal("over-budget packet accepted")
	}
	if _, err := c.Dissect(p, func(p Packet) (Result, error) {
		if _, ok := p.State.Get(CaptureScope, "k"); ok || !p.State.Replay() {
			t.Fatal("budget pressure evicted original snapshot")
		}
		return set(p)
	}); err != nil {
		t.Fatal(err)
	}
}
