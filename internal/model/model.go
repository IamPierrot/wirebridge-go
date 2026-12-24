// Package model defines the Go-facing data exchanged with the plugin runtime.
package model

// Limits shared with the native bridge. Depth counts the first field as one.
const (
	MaxPayload    = 16 << 20
	MaxFields     = 4096
	MaxDepth      = 32
	MaxString     = 4096
	MaxProtocols  = 64
	MaxHeuristics = 16
	MaxLayers     = 256
	MaxTables     = 32
	MaxCalls      = 32
)

// FieldID is unique within a protocol, not across the plugin.
type FieldID uint32

// FieldType describes how to decode a range of the supplied buffer.
type FieldType uint16

const (
	FieldNone FieldType = iota
	FieldBool
	FieldUint8
	FieldUint16
	FieldUint32
	FieldUint64
	FieldInt8
	FieldInt16
	FieldInt32
	FieldInt64
	FieldString
	FieldCString
	FieldBytes
	FieldIPv4
	FieldIPv6
	FieldMAC
	FieldFloat
	FieldDouble
	FieldTime
	FieldBits
	FieldExpert
)

type Display uint8

const (
	DisplayNone Display = iota
	DisplayDecimal
	DisplayHex
)

type Encoding uint8

const (
	EncodingDefault Encoding = iota
	EncodingBigEndian
	EncodingLittleEndian
	EncodingUTF8
	EncodingASCII
)

type BindingKind uint8

const (
	BindingUint BindingKind = iota
	BindingString
	BindingDecodeAs
)

// CachePolicy opts deterministic callbacks into per-protocol memoization.
// Both limits must be positive when enabled. Hits skip the callback entirely.
type CachePolicy struct {
	Enabled    bool
	MaxEntries int
	MaxBytes   int
}

// FieldSpec registers one filterable field. Filter includes the protocol prefix.
type FieldSpec struct {
	ID       FieldID
	Name     string
	Filter   string
	Type     FieldType
	Display  Display
	Encoding Encoding
	Blurb    string
	Bitmask  uint64
	Values   map[uint64]string
	Group    ExpertGroup
	Severity ExpertSeverity
}

// Binding selects a dissector table entry, not a display filter expression.
type Binding struct {
	Table  string
	Kind   BindingKind
	Uint   uint32
	String string
}

// TableSpec registers a named uint32 or case-sensitive string dissector table.
// Name is the display label; Table is the identifier used by Binding.
type TableSpec struct {
	Table string
	Name  string
	Kind  BindingKind
}

// ChildCall queues one subdissection of a nonempty range of Packet.Data.
// Set either Handle (a registered dissector name) or Binding, never both.
type ChildCall struct {
	Handle  string
	Binding Binding
	Offset  int
	Length  int
}

// HeuristicBinding names a predicate on a parent protocol. A match triggers Dissect.
type HeuristicBinding struct {
	Parent  string
	Name    string
	Enabled bool
	Match   func(Packet) (bool, error)
}

// ProtocolSpec describes a dissector. Setup runs once before native registration.
// Callbacks must not call EPAN or depend on packet order or a single pass.
type ProtocolSpec struct {
	Name       string
	ShortName  string
	Filter     string
	Fields     []FieldSpec
	Bindings   []Binding
	Heuristics []HeuristicBinding
	Setup      func() error
	Dissect    func(Packet) (Result, error)
	Cache      CachePolicy
	Tables     []TableSpec
	Stateful   bool // Supply Packet.State during Dissect and bypass the result cache.

	Preferences []PreferenceSpec
}

// Packet is a Go-owned snapshot. Treat Data and Layers as read-only. Only Data,
// never ReportedLength, determines which bytes are available for parsing.
type Packet struct {
	Number         uint32
	Src            string
	Dst            string
	SrcPort        uint32
	DstPort        uint32
	HasPorts       bool
	Layers         []string
	CapturedLength int
	ReportedLength int
	Visited        bool
	Data           []byte
	BufferOffset   int // Negative when the source range is unknown (cache bypass).
	Selector       uint32
	StringSelector string
	CanDesegment   bool   // TCP can reassemble this buffer; false for truncated captures.
	ConversationID uint32 // EPAN conversation index for stateful protocols; zero is valid.
	ProtocolLayer  uint8  // Occurrence of a stateful protocol within the frame.
	State          State  // Only during a stateful Dissect; never retain or share it.
	Preferences    Preferences
}

// ResultField describes a range relative to Packet.Data, even for children.
// Wire FieldCString lengths include the terminating NUL. With an explicit
// Value, Offset and Length describe only the bytes to highlight.
type ResultField struct {
	ID        FieldID
	Offset    int
	Length    int
	Children  []ResultField
	Value     Value
	Generated bool
	BitOffset uint8 // FieldBits only: MSB-first offset in the first byte.
	BitLength uint8 // FieldBits only: 1..64, spanning exactly Length bytes.
}

// DesegmentOneMoreSegment asks TCP for another segment when the PDU length is unknown.
const DesegmentOneMoreSegment = -1

// Result rejects the packet by default. Acceptance consumes at least one byte.
// Empty Protocol uses ShortName; empty Info leaves the existing column alone.
type Result struct {
	Accepted bool
	Consumed int
	Protocol string
	Info     string
	Fields   []ResultField

	// To request TCP reassembly, consume the entire buffer and give the start
	// of the incomplete PDU and the number of additional bytes needed.
	DesegmentOffset int
	DesegmentLength int // Zero for no request; positive or DesegmentOneMoreSegment otherwise.
	Calls           []ChildCall
}
