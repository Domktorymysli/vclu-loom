package thermostat

import tc "github.com/Domktorymysli/vclu-loom/clusters/thermostat"

// limits is a pair of setpoint limits in 0.01 °C.
type limits struct{ min, max int16 }

func (l limits) ok(v int16) bool      { return l.min <= v && v <= l.max }
func (l limits) ok16(v int32) bool    { return int32(l.min) <= v && v <= int32(l.max) }
func (l limits) clamp(v int16) int16  { return min(max(v, l.min), l.max) }
func (l limits) ordered() bool        { return l.min <= l.max }
func (l limits) within(o limits) bool { return o.ok(l.min) && o.ok(l.max) }

func gap(lo, hi int16) int32          { return int32(hi) - int32(lo) }
func clamp32(v int32, l limits) int16 { return int16(min(max(v, int32(l.min)), int32(l.max))) }

// attrSet is a set of setpoint attributes (IDs below 32), CHIP's SetpointAttributes.
type attrSet uint32

func (a *attrSet) add(ids ...tc.AttributeID) {
	for _, id := range ids {
		*a |= 1 << id
	}
}

func (a attrSet) has(ids ...tc.AttributeID) bool {
	for _, id := range ids {
		if a&(1<<id) != 0 {
			return true
		}
	}
	return false
}

// setpoints is the occupied setpoints and the user limits, changed as a whole: a write
// changes a copy, fix repairs it and the result is kept only when valid (connectedhomeip
// Setpoints.cpp at 3e201930: Valid, Fix, FixUserLimits, FixUserLimitDeadband, FixRange).
type setpoints struct {
	heat, cool, auto bool
	db               int16 // MinSetpointDeadBand in 0.01 °C
	absHeat, absCool limits
	heatL, coolL     limits // user limits
	heatSP, coolSP   int16
}

// valid: user limits ordered and within the absolute ones, setpoints within the user
// limits; with AUTO the deadband between the limits and between the setpoints.
func (p *setpoints) valid() bool {
	if p.heat && (!p.heatL.ordered() || !p.heatL.within(p.absHeat) || !p.heatL.ok(p.heatSP)) {
		return false
	}
	if p.cool && (!p.coolL.ordered() || !p.coolL.within(p.absCool) || !p.coolL.ok(p.coolSP)) {
		return false
	}
	db := int32(p.db)
	return !p.auto || gap(p.heatL.max, p.coolL.max) >= db && gap(p.heatL.min, p.coolL.min) >= db && gap(p.heatSP, p.coolSP) >= db
}

var (
	heatLimitIDs = []tc.AttributeID{tc.AttributeMinHeatSetpointLimit, tc.AttributeMaxHeatSetpointLimit}
	coolLimitIDs = []tc.AttributeID{tc.AttributeMinCoolSetpointLimit, tc.AttributeMaxCoolSetpointLimit}
)

// fix repairs p after the attributes in changed were set, adds what it moved to changed and
// reports whether p is valid now (Setpoints::Fix).
func (p *setpoints) fix(changed *attrSet) bool {
	if p.valid() {
		return true
	}
	var fixed attrSet
	if p.heat {
		fixUserLimits(&p.heatL, p.absHeat, *changed, tc.AttributeMinHeatSetpointLimit, tc.AttributeMaxHeatSetpointLimit, &fixed)
	}
	if p.cool {
		fixUserLimits(&p.coolL, p.absCool, *changed, tc.AttributeMinCoolSetpointLimit, tc.AttributeMaxCoolSetpointLimit, &fixed)
	}
	if p.auto {
		p.fixLimitDeadband(&p.heatL.max, &p.coolL.max, p.absHeat.max, p.absCool.max, *changed, &fixed,
			tc.AttributeMaxHeatSetpointLimit, tc.AttributeMaxCoolSetpointLimit)
		p.fixLimitDeadband(&p.heatL.min, &p.coolL.min, p.absHeat.min, p.absCool.min, *changed, &fixed,
			tc.AttributeMinHeatSetpointLimit, tc.AttributeMinCoolSetpointLimit)
	}
	p.fixRange(*changed, &fixed)
	*changed |= fixed
	return p.valid()
}

// fixUserLimits pulls the user limits inside the absolute ones; a minimum written above the
// maximum drags the maximum along, and the other way round (Setpoints::FixUserLimits).
func fixUserLimits(l *limits, abs limits, changed attrSet, minID, maxID tc.AttributeID, fixed *attrSet) {
	if !abs.ok(l.min) {
		l.min = abs.min
		fixed.add(minID)
	}
	if !abs.ok(l.max) {
		l.max = abs.max
		fixed.add(maxID)
	}
	if !l.ordered() {
		switch {
		case changed.has(minID):
			l.max = l.min
			fixed.add(maxID)
		case changed.has(maxID):
			l.min = l.max
			fixed.add(minID)
		}
	}
}

// fixLimitDeadband keeps a heat limit and the cool limit of the same end apart by the
// deadband: the side not written moves; when it cannot, it goes to its absolute limit and
// the written one gives way (Setpoints::FixUserLimitDeadband).
func (p *setpoints) fixLimitDeadband(heat, cool *int16, absHeat, absCool int16, changed attrSet, fixed *attrSet, heatID, coolID tc.AttributeID) {
	if gap(*heat, *cool) >= int32(p.db) {
		return
	}
	switch {
	case changed.has(heatLimitIDs...):
		if c := int32(*heat) + int32(p.db); p.absCool.ok16(c) {
			*cool = int16(c)
			fixed.add(coolID)
		} else {
			*cool, *heat = absCool, absCool-p.db
			fixed.add(coolID, heatID)
		}
	case changed.has(coolLimitIDs...):
		if h := int32(*cool) - int32(p.db); p.absHeat.ok16(h) {
			*heat = int16(h)
			fixed.add(heatID)
		} else {
			*heat, *cool = absHeat, absHeat+p.db
			fixed.add(heatID, coolID)
		}
	}
}

// fixRange clamps the setpoints into the user limits and, with AUTO, keeps them apart by
// the deadband: the setpoint not written moves, within its limits (Setpoints::FixRange).
func (p *setpoints) fixRange(changed attrSet, fixed *attrSet) {
	if p.heat && !p.heatL.ok(p.heatSP) {
		p.heatSP = p.heatL.clamp(p.heatSP)
		fixed.add(tc.AttributeOccupiedHeatingSetpoint)
	}
	if p.cool && !p.coolL.ok(p.coolSP) {
		p.coolSP = p.coolL.clamp(p.coolSP)
		fixed.add(tc.AttributeOccupiedCoolingSetpoint)
	}
	if !p.auto || gap(p.heatSP, p.coolSP) >= int32(p.db) {
		return
	}
	switch {
	case changed.has(tc.AttributeOccupiedHeatingSetpoint, tc.AttributeMinHeatSetpointLimit, tc.AttributeMaxHeatSetpointLimit):
		if c := int32(p.heatSP) + int32(p.db); p.coolL.ok16(c) {
			p.coolSP = int16(c)
			fixed.add(tc.AttributeOccupiedCoolingSetpoint)
		} else {
			p.coolSP, p.heatSP = p.coolL.max, p.coolL.max-p.db
			fixed.add(tc.AttributeOccupiedCoolingSetpoint, tc.AttributeOccupiedHeatingSetpoint)
		}
	case changed.has(tc.AttributeOccupiedCoolingSetpoint, tc.AttributeMinCoolSetpointLimit, tc.AttributeMaxCoolSetpointLimit):
		if h := int32(p.coolSP) - int32(p.db); p.heatL.ok16(h) {
			p.heatSP = int16(h)
			fixed.add(tc.AttributeOccupiedHeatingSetpoint)
		} else {
			p.heatSP, p.coolSP = p.heatL.min, p.heatL.min+p.db
			fixed.add(tc.AttributeOccupiedHeatingSetpoint, tc.AttributeOccupiedCoolingSetpoint)
		}
	}
}
