package endpoint

import (
	sm "github.com/Domktorymysli/vclu-loom/clusters/scenesmanagement"
	"github.com/Domktorymysli/vclu-loom/im"
)

// SceneU8 returns the value of a scene pair that must carry only ValueUnsigned8, at
// most max (Scenes Management AttributeValuePairStruct: one value field of the
// attribute's type). Another field is INVALID_COMMAND, a value over max CONSTRAINT_ERROR.
func SceneU8(p sm.AttributeValuePairStruct, max uint8) (uint8, error) {
	v, ok := p.ValueUnsigned8.Get()
	if !ok || p.ValueSigned8.Present() || p.ValueUnsigned16.Present() || p.ValueSigned16.Present() ||
		p.ValueUnsigned32.Present() || p.ValueSigned32.Present() || p.ValueUnsigned64.Present() || p.ValueSigned64.Present() {
		return 0, im.InvalidCommand
	}
	if v > max {
		return 0, im.ConstraintError
	}
	return v, nil
}
