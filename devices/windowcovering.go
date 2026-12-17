package devices

import (
	"errors"

	"github.com/Domktorymysli/vclu-loom/behaviors/groups"
	"github.com/Domktorymysli/vclu-loom/behaviors/identify"
	"github.com/Domktorymysli/vclu-loom/behaviors/windowcovering"
	idc "github.com/Domktorymysli/vclu-loom/clusters/identify"
	wc "github.com/Domktorymysli/vclu-loom/clusters/windowcovering"
	"github.com/Domktorymysli/vclu-loom/dm"
	"github.com/Domktorymysli/vclu-loom/endpoint"
)

// TypeWindowCovering is the Window Covering device type (WindowCovering.xml).
var TypeWindowCovering = endpoint.DeviceType{ID: 0x0202, Revision: 4}

// WindowCoveringConfig is the application side of a window covering (a roller shutter,
// a blind). Positions are in 1/100 %: 0 is fully open, 10000 fully closed. The callbacks
// run outside the node loop, one call at a time, with the latest value; a command is
// answered when they returned (an error answers FAILURE and reverts the target).
type WindowCoveringConfig struct {
	GoToLift func(pos uint16) error // move the lift to pos
	GoToTilt func(pos uint16) error // move the slats to pos (with Tilt)
	Stop     func() error           // stop every motor
	Identify func(active bool) error
	// Tilt adds Tilt and PositionAwareTilt (a venetian blind); the lift is always position aware.
	Tilt bool
	// Type and EndProductType; absent: Rollershade and RollerShade, or TiltBlindLiftAndTilt
	// and ExteriorVenetianBlind with Tilt.
	Type           dm.Optional[wc.TypeEnum]
	EndProductType dm.Optional[wc.EndProductTypeEnum]
}

// WindowCovering is a Window Covering (0x0202, WindowCovering.xml): Identify, Groups and
// Window Covering with Lift and PositionAwareLift (and Tilt). Report what the motor does
// with Covering.ReportLift, ReportTilt, ReportLiftMotion and ReportTiltMotion.
type WindowCovering struct {
	*endpoint.Endpoint
	Identify *identify.Server
	Groups   *groups.Server
	Covering *windowcovering.Server
}

// NewWindowCovering builds a Window Covering; an invalid Type or a missing GoToLift,
// Stop or (with Tilt) GoToTilt is an error.
func NewWindowCovering(env *endpoint.Env, cfg WindowCoveringConfig) (*WindowCovering, error) {
	f := wc.FeatureLift | wc.FeaturePositionAwareLift
	typ, product := wc.TypeRollerShade, wc.EndProductTypeRollerShade
	if cfg.Tilt {
		f |= wc.FeatureTilt | wc.FeaturePositionAwareTilt
		typ, product = wc.TypeTiltBlindLiftAndTilt, wc.EndProductTypeExteriorVenetianBlind
	}
	if v, ok := cfg.Type.Get(); ok {
		typ = v
	}
	if v, ok := cfg.EndProductType.Get(); ok {
		product = v
	}
	// Without a callback a command's target would show the covering moving forever.
	if cfg.GoToLift == nil || cfg.Stop == nil || cfg.Tilt && cfg.GoToTilt == nil {
		return nil, errors.New("devices: a window covering needs GoToLift, Stop and, with Tilt, GoToTilt")
	}
	d := &WindowCovering{}
	d.Identify = identify.New(env, identify.Config{Type: idc.IdentifyTypeActuator, Output: cfg.Identify})
	d.Groups = groups.New(env, groups.Config{Identifying: d.Identify.Identifying})
	var err error
	d.Covering, err = windowcovering.New(env, windowcovering.Config{Features: f, Type: dm.Some(typ), EndProductType: dm.Some(product),
		Percentage: true, GoToLift: cfg.GoToLift, GoToTilt: cfg.GoToTilt, Stop: cfg.Stop})
	if err != nil {
		return nil, err
	}
	d.Endpoint = endpoint.New(env, []endpoint.DeviceType{TypeWindowCovering}, d.Identify, d.Groups, d.Covering)
	return d, nil
}
