//go:build integration

package integration

import (
	"strings"
	"testing"
)

func TestExtendedFields(t *testing.T) {
	h := isolate(t)
	h.install("testdata/fields")
	t.Run("addresses", func(t *testing.T) {
		equal(t, h.fields("wbf", "wbf.ipv4", "wbf.ipv6", "wbf.mac"),
			"7.9.52.18,192.0.2.1\t709:3412:7856:3412:1032:5476:98ba:dcfe,2001:db8::1\t07:09:34:12:78:56,02:01:02:03:04:05")
	})
	t.Run("floating point and time", func(t *testing.T) {
		equal(t, h.fields("wbf", "wbf.single", "wbf.double", "wbf.time"),
			"1.99739844e-07,1.25\t1.1201781361794272e-221,-2.5\t1973-09-28T05:54:26.000000000Z,2000-01-01T00:00:00.123456789Z")
	})
	t.Run("masks and explicit values", func(t *testing.T) {
		equal(t, h.fields("wbf.bits == 225 && wbf.mode == 9 && wbf.wide == 1125899906842624", "wbf.mode", "wbf.flag", "wbf.count", "wbf.delta", "wbf.label", "wbf.cstring", "wbf.bytes"),
			"9,0,7\tTrue,False,True\t-42\t-281474976710656\tderived π\twithout NUL\t0001ff")
		equal(t, h.fields("wbf", "wbf.u8", "wbf.u32", "wbf.i8", "wbf.i16"), "255\t4294967295\t-128\t-32768")
	})
	t.Run("expert info", func(t *testing.T) {
		equal(t, h.fields("wbf.warning && wbf.gap", "_ws.expert.message", "_ws.expert.group", "_ws.expert.severity"),
			"Bad mode: 100% %s,Sequence gap\t150994944,33554432\t6291456,4194304")
	})
	t.Run("two pass labels and generated flag", func(t *testing.T) {
		tree := h.read("-2", "-Y", "wbf", "-V")
		for _, text := range []string{"Mode: Busy (9)", "Mode: Idle (0)", "Crossing: Handoff (225)", "Wide: Large (1125899906842624)", "[Count: -42]", "[Generated]", "Expert Info (Warning/Protocol)"} {
			if !strings.Contains(tree, text) {
				t.Errorf("missing %q in tree:\n%s", text, tree)
				break
			}
		}
	})
}
