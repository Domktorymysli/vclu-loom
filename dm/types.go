package dm

// Base and derived data types of spec 7.19.1 and 7.19.2. Derived types are
// encoded as their base type (spec 10.3.9).
type (
	Int24  int32
	Int40  int64
	Int48  int64
	Int56  int64
	Uint24 uint32
	Uint40 uint64
	Uint48 uint64
	Uint56 uint64

	Map8   uint8
	Map16  uint16
	Map32  uint32
	Map64  uint64
	Enum8  uint8
	Enum16 uint16

	Percent       uint8  // 7.19.2.1, 0 to 100
	Percent100ths uint16 // 7.19.2.2, 0 to 10000
	EpochUs       uint64
	EpochS        uint32
	PosixMs       uint64
	SystimeUs     uint64
	SystimeMs     uint64
	ElapsedS      uint32
	Temperature   int16 // 7.19.2.9, 0.01 °C, -27315 to 32767

	PowerMW             int64
	AmperageMA          int64
	VoltageMV           int64
	EnergyMWh           int64
	ApparentPowerMVA    int64
	ApparentEnergyMVAh  int64
	ReactivePowerMVAR   int64
	ReactiveEnergyMVARh int64
	Money               int64

	Priority    uint8
	Status      uint8
	GroupID     uint16
	EndpointNo  uint16
	VendorID    uint16
	DevtypeID   uint32
	FabricID    uint64
	FabricIndex uint8
	ClusterID   uint32
	AttributeID uint32
	FieldID     uint32
	EventID     uint32
	CommandID   uint32
	ActionID    uint8
	TransID     uint32
	NodeID      uint64
	SubjectID   uint64
	EntryIdx    uint16
	DataVer     uint32
	EventNo     uint64
	Namespace   uint8 // 7.19.2.47
	TagID       uint8 // 7.19.2.48 "tag"
)

// Valid reports whether p is within 0 to 100 (spec 7.19.2.1).
func (p Percent) Valid() bool { return p <= 100 }

// Valid reports whether p is within 0 to 10000 (spec 7.19.2.2).
func (p Percent100ths) Valid() bool { return p <= 10000 }

// Valid reports whether t is at or above absolute zero, -273.15 °C (spec 7.19.2.9).
func (t Temperature) Valid() bool { return t >= -27315 }

// Kind is how a data type is encoded in TLV (spec 10.3).
type Kind uint8

const (
	KindUint Kind = iota + 1
	KindInt
	KindBool
	KindFloat32
	KindFloat64
	KindString
	KindBytes
	KindStruct
)

// SpecType describes a data type by its spec short name.
type SpecType struct {
	Go   string // Go type: a builtin, or a type in this package
	Kind Kind
	Bits int // integer width in bits (7.19.1.3, 7.19.1.4)
}

// SpecTypes maps the short names of spec 7.19.1 and 7.19.2 (as spelled in the
// connectedhomeip data model XML) to Go types. The generator reads it.
var SpecTypes = map[string]SpecType{
	"bool": {"bool", KindBool, 0},

	"map8":  {"Map8", KindUint, 8},
	"map16": {"Map16", KindUint, 16},
	"map32": {"Map32", KindUint, 32},
	"map64": {"Map64", KindUint, 64},

	"uint8":  {"uint8", KindUint, 8},
	"uint16": {"uint16", KindUint, 16},
	"uint24": {"Uint24", KindUint, 24},
	"uint32": {"uint32", KindUint, 32},
	"uint40": {"Uint40", KindUint, 40},
	"uint48": {"Uint48", KindUint, 48},
	"uint56": {"Uint56", KindUint, 56},
	"uint64": {"uint64", KindUint, 64},

	"int8":  {"int8", KindInt, 8},
	"int16": {"int16", KindInt, 16},
	"int24": {"Int24", KindInt, 24},
	"int32": {"int32", KindInt, 32},
	"int40": {"Int40", KindInt, 40},
	"int48": {"Int48", KindInt, 48},
	"int56": {"Int56", KindInt, 56},
	"int64": {"int64", KindInt, 64},

	"single": {"float32", KindFloat32, 0},
	"double": {"float64", KindFloat64, 0},
	"octstr": {"[]byte", KindBytes, 0},
	"string": {"string", KindString, 0},

	"percent":       {"Percent", KindUint, 8},
	"percent100ths": {"Percent100ths", KindUint, 16},
	"epoch-us":      {"EpochUs", KindUint, 64},
	"epoch-s":       {"EpochS", KindUint, 32},
	"utc":           {"EpochS", KindUint, 32}, // deprecated alias of epoch-s
	"posix-ms":      {"PosixMs", KindUint, 64},
	"systime-us":    {"SystimeUs", KindUint, 64},
	"systime-ms":    {"SystimeMs", KindUint, 64},
	"elapsed-s":     {"ElapsedS", KindUint, 32},
	"temperature":   {"Temperature", KindInt, 16},
	"power-mW":      {"PowerMW", KindInt, 64},
	"amperage-mA":   {"AmperageMA", KindInt, 64},
	"voltage-mV":    {"VoltageMV", KindInt, 64},
	"energy-mWh":    {"EnergyMWh", KindInt, 64},
	"power-mVA":     {"ApparentPowerMVA", KindInt, 64},
	"energy-mVAh":   {"ApparentEnergyMVAh", KindInt, 64},
	"power-mVAR":    {"ReactivePowerMVAR", KindInt, 64},
	"energy-mVARh":  {"ReactiveEnergyMVARh", KindInt, 64},
	"money":         {"Money", KindInt, 64},

	"enum8":        {"Enum8", KindUint, 8},
	"enum16":       {"Enum16", KindUint, 16},
	"priority":     {"Priority", KindUint, 8},
	"status":       {"Status", KindUint, 8},
	"group-id":     {"GroupID", KindUint, 16},
	"endpoint-no":  {"EndpointNo", KindUint, 16},
	"vendor-id":    {"VendorID", KindUint, 16},
	"devtype-id":   {"DevtypeID", KindUint, 32},
	"fabric-id":    {"FabricID", KindUint, 64},
	"fabric-idx":   {"FabricIndex", KindUint, 8},
	"cluster-id":   {"ClusterID", KindUint, 32},
	"attrib-id":    {"AttributeID", KindUint, 32},
	"attribute-id": {"AttributeID", KindUint, 32},
	"field-id":     {"FieldID", KindUint, 32},
	"event-id":     {"EventID", KindUint, 32},
	"command-id":   {"CommandID", KindUint, 32},
	"action-id":    {"ActionID", KindUint, 8},
	"trans-id":     {"TransID", KindUint, 32},
	"node-id":      {"NodeID", KindUint, 64},
	"subject-id":   {"SubjectID", KindUint, 64},
	"entry-idx":    {"EntryIdx", KindUint, 16},
	"data-ver":     {"DataVer", KindUint, 32},
	"event-no":     {"EventNo", KindUint, 64},
	"namespace":    {"Namespace", KindUint, 8},
	"tag":          {"TagID", KindUint, 8},

	// Octet string based; the length rules (4 or 16, 1 to 17, 6 or 8) are constraints, not encoding.
	"ipadr":   {"[]byte", KindBytes, 0},
	"ipv4adr": {"[]byte", KindBytes, 0},
	"ipv6adr": {"[]byte", KindBytes, 0},
	"ipv6pre": {"[]byte", KindBytes, 0},
	"hwadr":   {"[]byte", KindBytes, 0},

	"SemanticTagStruct": {"SemanticTag", KindStruct, 0},
}
