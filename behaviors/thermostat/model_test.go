package thermostat

// A port of the model the certification tests check a thermostat against:
// connectedhomeip src/python_testing/support_modules/tstat_utils.py (commit 3e201930, vendored
// in third_party/connectedhomeip/cert-python), ThermostatState.valid (:270) and
// ThermostatSimulator.fix (:344), fix_user_limit_deadband (:379), fix_range (:446), write
// (:519) and raise_lower (:572), occupied setpoints only (no OCC). TC_TSTAT_2_2.py and
// TC_TSTAT_2_3.py write to the device and expect every setpoint and limit to equal the model's;
// the tests here do the same against the server.

import (
	tc "github.com/Domktorymysli/vclu-loom/clusters/thermostat"
	"github.com/Domktorymysli/vclu-loom/im"
)

type tstatState struct {
	heatSP, coolSP                                 int32
	minHeat, maxHeat, minCool, maxCool             int32
	absMinHeat, absMaxHeat, absMinCool, absMaxCool int32
	deadBand                                       int32 // 0.01 °C
	hasHeat, hasCool, hasAuto                      bool
}

type idSet map[tc.AttributeID]bool

func (s idSet) any(ids ...tc.AttributeID) bool {
	for _, id := range ids {
		if s[id] {
			return true
		}
	}
	return false
}

func (st *tstatState) attr(a tc.AttributeID) *int32 {
	switch a {
	case tc.AttributeOccupiedHeatingSetpoint:
		return &st.heatSP
	case tc.AttributeOccupiedCoolingSetpoint:
		return &st.coolSP
	case tc.AttributeMinHeatSetpointLimit:
		return &st.minHeat
	case tc.AttributeMaxHeatSetpointLimit:
		return &st.maxHeat
	case tc.AttributeMinCoolSetpointLimit:
		return &st.minCool
	case tc.AttributeMaxCoolSetpointLimit:
		return &st.maxCool
	}
	return nil
}

// tstat_utils.py:270 valid.
func (st *tstatState) valid() bool {
	if st.hasHeat && (st.minHeat > st.maxHeat || st.heatSP < st.minHeat || st.heatSP > st.maxHeat) {
		return false
	}
	if st.hasCool && (st.minCool > st.maxCool || st.coolSP < st.minCool || st.coolSP > st.maxCool) {
		return false
	}
	if st.hasAuto {
		if st.maxCool-st.maxHeat < st.deadBand || st.minCool-st.minHeat < st.deadBand || st.coolSP-st.heatSP < st.deadBand {
			return false
		}
	}
	return true
}

// tstat_utils.py:344 fix.
func (st *tstatState) fix(changed idSet) bool {
	fixed := idSet{}
	if st.hasHeat && st.maxHeat < st.minHeat {
		if changed[tc.AttributeMinHeatSetpointLimit] {
			st.maxHeat = st.minHeat
			fixed[tc.AttributeMaxHeatSetpointLimit] = true
		} else if changed[tc.AttributeMaxHeatSetpointLimit] {
			st.minHeat = st.maxHeat
			fixed[tc.AttributeMinHeatSetpointLimit] = true
		}
	}
	if st.hasCool && st.maxCool < st.minCool {
		if changed[tc.AttributeMinCoolSetpointLimit] {
			st.maxCool = st.minCool
			fixed[tc.AttributeMaxCoolSetpointLimit] = true
		} else if changed[tc.AttributeMaxCoolSetpointLimit] {
			st.minCool = st.maxCool
			fixed[tc.AttributeMinCoolSetpointLimit] = true
		}
	}
	if st.hasAuto {
		st.fixUserLimitDeadband(changed, fixed, false)
		st.fixUserLimitDeadband(changed, fixed, true)
	}
	st.fixRange(changed, fixed)
	for id := range fixed {
		changed[id] = true
	}
	return st.valid()
}

// tstat_utils.py:379 fix_user_limit_deadband.
func (st *tstatState) fixUserLimitDeadband(changed, fixed idSet, isMin bool) {
	heat, cool, absHeat, absCool := &st.maxHeat, &st.maxCool, st.absMaxHeat, st.absMaxCool
	heatID, coolID := tc.AttributeMaxHeatSetpointLimit, tc.AttributeMaxCoolSetpointLimit
	if isMin {
		heat, cool, absHeat, absCool = &st.minHeat, &st.minCool, st.absMinHeat, st.absMinCool
		heatID, coolID = tc.AttributeMinHeatSetpointLimit, tc.AttributeMinCoolSetpointLimit
	}
	if *cool-*heat >= st.deadBand {
		return
	}
	switch {
	case changed.any(tc.AttributeMinHeatSetpointLimit, tc.AttributeMaxHeatSetpointLimit):
		if c := *heat + st.deadBand; st.absMinCool <= c && c <= st.absMaxCool {
			*cool = c
			fixed[coolID] = true
		} else {
			*cool, *heat = absCool, absCool-st.deadBand
			fixed[coolID], fixed[heatID] = true, true
		}
	case changed.any(tc.AttributeMinCoolSetpointLimit, tc.AttributeMaxCoolSetpointLimit):
		if h := *cool - st.deadBand; st.absMinHeat <= h && h <= st.absMaxHeat {
			*heat = h
			fixed[heatID] = true
		} else {
			*heat, *cool = absHeat, absHeat+st.deadBand
			fixed[heatID], fixed[coolID] = true, true
		}
	}
}

// tstat_utils.py:446 fix_range (occupied).
func (st *tstatState) fixRange(changed, fixed idSet) {
	heat, cool := st.heatSP, st.coolSP
	if st.hasHeat && (heat < st.minHeat || heat > st.maxHeat) {
		heat = min(max(heat, st.minHeat), st.maxHeat)
		fixed[tc.AttributeOccupiedHeatingSetpoint] = true
	}
	if st.hasCool && (cool < st.minCool || cool > st.maxCool) {
		cool = min(max(cool, st.minCool), st.maxCool)
		fixed[tc.AttributeOccupiedCoolingSetpoint] = true
	}
	st.heatSP, st.coolSP = heat, cool
	if !st.hasAuto || cool-heat >= st.deadBand {
		return
	}
	switch {
	case changed.any(tc.AttributeOccupiedHeatingSetpoint, tc.AttributeMinHeatSetpointLimit, tc.AttributeMaxHeatSetpointLimit):
		if c := heat + st.deadBand; st.minCool <= c && c <= st.maxCool {
			cool = c
			fixed[tc.AttributeOccupiedCoolingSetpoint] = true
		} else {
			cool, heat = st.maxCool, st.maxCool-st.deadBand
			fixed[tc.AttributeOccupiedCoolingSetpoint], fixed[tc.AttributeOccupiedHeatingSetpoint] = true, true
		}
	case changed.any(tc.AttributeOccupiedCoolingSetpoint, tc.AttributeMinCoolSetpointLimit, tc.AttributeMaxCoolSetpointLimit):
		if h := cool - st.deadBand; st.minHeat <= h && h <= st.maxHeat {
			heat = h
			fixed[tc.AttributeOccupiedHeatingSetpoint] = true
		} else {
			heat, cool = st.minHeat, st.minHeat+st.deadBand
			fixed[tc.AttributeOccupiedCoolingSetpoint], fixed[tc.AttributeOccupiedHeatingSetpoint] = true, true
		}
	}
	st.heatSP, st.coolSP = heat, cool
}

// tstat_utils.py:519 write: the status and the state after the write.
func (st tstatState) write(a tc.AttributeID, v int32) (im.Status, tstatState) {
	if *st.attr(a) == v {
		return im.Success, st
	}
	switch a {
	case tc.AttributeOccupiedHeatingSetpoint:
		if v < st.minHeat || v > st.maxHeat {
			return im.ConstraintError, st
		}
	case tc.AttributeMinHeatSetpointLimit, tc.AttributeMaxHeatSetpointLimit:
		if v < st.absMinHeat || v > st.absMaxHeat {
			return im.ConstraintError, st
		}
	case tc.AttributeOccupiedCoolingSetpoint:
		if v < st.minCool || v > st.maxCool {
			return im.ConstraintError, st
		}
	case tc.AttributeMinCoolSetpointLimit, tc.AttributeMaxCoolSetpointLimit:
		if v < st.absMinCool || v > st.absMaxCool {
			return im.ConstraintError, st
		}
	}
	next := st
	*next.attr(a) = v
	if !next.fix(idSet{a: true}) {
		return im.ConstraintError, st
	}
	return im.Success, next
}

// tstat_utils.py:572 raise_lower: a result the fix cannot make valid leaves the state as it was.
func (st tstatState) raiseLower(mode tc.SetpointRaiseLowerModeEnum, amount int8) tstatState {
	changed := idSet{}
	heat, cool := st.heatSP, st.coolSP
	adjust := func(v, lo, hi int32) int32 { return min(max(v+int32(amount)*10, lo), hi) }
	if (mode == tc.SetpointRaiseLowerModeHeat || mode == tc.SetpointRaiseLowerModeBoth) && st.hasHeat {
		heat = adjust(heat, st.minHeat, st.maxHeat)
		changed[tc.AttributeOccupiedHeatingSetpoint] = true
	}
	if (mode == tc.SetpointRaiseLowerModeCool || mode == tc.SetpointRaiseLowerModeBoth) && st.hasCool {
		cool = adjust(cool, st.minCool, st.maxCool)
		changed[tc.AttributeOccupiedCoolingSetpoint] = true
	}
	next := st
	next.heatSP, next.coolSP = heat, cool
	if !next.fix(changed) {
		return st
	}
	return next
}

// modelOf reads the server into the model's state (TC_TSTAT_2_2.py step 1b, :199).
func modelOf(s *Server) tstatState {
	p := s.sp
	return tstatState{heatSP: int32(p.heatSP), coolSP: int32(p.coolSP),
		minHeat: int32(p.heatL.min), maxHeat: int32(p.heatL.max), minCool: int32(p.coolL.min), maxCool: int32(p.coolL.max),
		absMinHeat: int32(p.absHeat.min), absMaxHeat: int32(p.absHeat.max), absMinCool: int32(p.absCool.min), absMaxCool: int32(p.absCool.max),
		deadBand: int32(s.MinSetpointDeadBand()) * 10, hasHeat: p.heat, hasCool: p.cool, hasAuto: p.auto}
}

// modelAttrs are the attributes read_and_verify_all_attributes (:70) compares, per feature.
func (st tstatState) modelAttrs() []tc.AttributeID {
	var out []tc.AttributeID
	if st.hasHeat {
		out = append(out, tc.AttributeOccupiedHeatingSetpoint, tc.AttributeMinHeatSetpointLimit, tc.AttributeMaxHeatSetpointLimit)
	}
	if st.hasCool {
		out = append(out, tc.AttributeOccupiedCoolingSetpoint, tc.AttributeMinCoolSetpointLimit, tc.AttributeMaxCoolSetpointLimit)
	}
	return out
}
