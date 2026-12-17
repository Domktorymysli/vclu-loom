package measurement

import (
	"errors"
	"fmt"
	"math"

	il "github.com/Domktorymysli/vclu-loom/clusters/illuminancemeasurement"
	"github.com/Domktorymysli/vclu-loom/dm"
)

// MaxLux is the top of the measurable range in 2.2.5.1 (3.576 Mlx). The formula gives
// 0xFFFE at about 3.5752 Mlx, a little below it; rounded, LuxValue reaches it from about
// 3.5748 Mlx and clamps above.
const MaxLux = 3.576e6

// ErrLux is returned for a lux value that is not a number, infinite or negative.
var ErrLux = errors.New("measurement: lux must be a finite number >= 0")

// LuxValue converts an illuminance in lux to a MeasuredValue (2.2.5.1):
// 10000*log10(lux)+1 rounded to the nearest integer, MaxIlluminance from about
// 3.5748 Mlx up. Below 1 lx it is 0 (too low to measure), also for 0.99988..1 lx that
// would round to 1: the formula's range starts at 1 lx, and 0 tells a controller the
// reading is under it.
func LuxValue(lux float64) (uint16, error) {
	if math.IsNaN(lux) || math.IsInf(lux, 0) || lux < 0 {
		return 0, ErrLux
	}
	if lux < 1 {
		return 0, nil
	}
	v := math.Round(10000*math.Log10(lux) + 1)
	if v >= MaxIlluminance {
		return MaxIlluminance, nil
	}
	return uint16(v), nil
}

// Lux converts a MeasuredValue back to lux: 10^((v-1)/10000); 0 is 0.
func Lux(v uint16) float64 {
	if v == 0 {
		return 0
	}
	return math.Pow(10, float64(v-1)/10000)
}

// ReportLux sets MeasuredValue of an illuminance server from lux (LuxValue); safe from
// any goroutine. Above MaxMeasuredValue it is MaxMeasuredValue (the sensor saturates),
// below MinMeasuredValue it is 0 (too low for this sensor to measure).
func (s *Server) ReportLux(lux float64) error {
	if s.kind.cluster != il.ID {
		return fmt.Errorf("measurement: ReportLux on cluster 0x%04X", s.kind.cluster)
	}
	v, err := LuxValue(lux)
	if err != nil {
		return err
	}
	return s.Env.Run(func() {
		x := int32(v)
		if hi, ok := s.max.Get(); ok && x > hi {
			x = hi
		}
		if lo, ok := s.min.Get(); ok && x < lo {
			x = 0
		}
		if err := s.SetMeasuredValue(dm.NonNull(x)); err != nil {
			s.Env.Log("endpoint %d: illuminance %g lx: %v", s.Env.Endpoint, lux, err)
		}
	})
}

// ReportRaw sets MeasuredValue of an illuminance server to v as the cluster encodes it;
// safe from any goroutine. A value out of range is logged and dropped.
func (s *Server) ReportRaw(v uint16) error {
	if s.kind.cluster != il.ID {
		return fmt.Errorf("measurement: ReportRaw on cluster 0x%04X", s.kind.cluster)
	}
	return s.Report(int32(v))
}

// LightSensorType returns the LightSensorType attribute and whether it is served.
func (s *Server) LightSensorType() (dm.Nullable[il.LightSensorTypeEnum], bool) { return s.lst.Get() }
