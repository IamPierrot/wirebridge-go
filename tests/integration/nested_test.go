//go:build integration

package integration

import (
	"encoding/xml"
	"strings"
	"testing"
)

func TestNested(t *testing.T) {
	h := isolate(t)
	h.install("../../examples/nested")
	equal(t, h.fields("wbnest", "frame.number", "_ws.col.protocol", "_ws.col.info", "wbnest.tag",
		"wbnest.u16", "wbnest.u32", "wbnest.u64", "wbnest.i8", "wbnest.i16", "wbnest.i32", "wbnest.i64",
		"wbnest.flag", "wbnest.status", "wbnest.label", "wbnest.name", "wbnest.blob"),
		"6\tRECORD\tNested record\t7,9\t4660\t305419896\t18364758544493064720\t-2\t-300\t-123456\t-4294967297\tTrue,False\tOK\tπ!\tgo!\tdeadbeef")
	equal(t, h.fields(`wbnest.record && wbnest.numbers && wbnest.name == "go!" && wbnest.blob == de:ad:be:ef`, "frame.number"), "6")

	type node struct {
		Name     string `xml:"name,attr"`
		Value    string `xml:"value,attr"`
		Children []node `xml:"field"`
	}
	var doc struct {
		Protocols []node `xml:"packet>proto"`
	}
	if err := xml.Unmarshal([]byte(h.read("-Y", "wbnest", "-T", "pdml")), &doc); err != nil {
		t.Fatal(err)
	}
	check := func(parent node, want string) {
		t.Helper()
		var names []string
		for _, field := range parent.Children {
			names = append(names, strings.TrimPrefix(field.Name, "wbnest."))
		}
		equal(t, strings.Join(names, " "), want)
	}
	for _, proto := range doc.Protocols {
		if proto.Name == "wbnest" {
			check(proto, "record")
			record := proto.Children[0]
			check(record, "tag tag numbers status label name blob")
			check(record.Children[2], "u16 u32 u64 i8 i16 i32 i64 flag flag")
			equal(t, record.Children[2].Children[0].Value, "3412")
			return
		}
	}
	t.Fatal("no wbnest protocol root in PDML")
}
