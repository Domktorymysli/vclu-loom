package main

import (
	"sync"
	"time"

	"github.com/Domktorymysli/vclu-loom/behaviors/windowcovering"
)

// coverMotor simulates a roller shutter with slats: each axis travels 200 per 100 ms (a
// full travel in 5 s, under the 6 s PIXIT.WNCV.FULLMOTION of the WNCV tests) and reports
// its position and motion as vclu does.
type coverMotor struct {
	logf   func(string, ...any)
	cover  *windowcovering.Server
	mu     sync.Mutex
	pos    [2]uint16
	target [2]uint16
	moving [2]bool
	timer  *time.Timer
}

func (m *coverMotor) goTo(axis int, p uint16) error {
	m.logf("cover: axis %d to %d", axis, p)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.target[axis], m.moving[axis] = p, m.pos[axis] != p
	m.reportLocked(axis)
	if m.timer == nil {
		m.timer = time.AfterFunc(100*time.Millisecond, m.tick)
	}
	return nil
}

func (m *coverMotor) stop() error {
	m.logf("cover: stop")
	m.mu.Lock()
	defer m.mu.Unlock()
	m.moving = [2]bool{}
	if m.timer != nil {
		m.timer.Stop()
		m.timer = nil
	}
	m.reportLocked(0)
	m.reportLocked(1)
	return nil
}

func (m *coverMotor) motion(axis int) windowcovering.Motion {
	switch {
	case !m.moving[axis]:
		return windowcovering.Stopped
	case m.target[axis] < m.pos[axis]:
		return windowcovering.Opening
	}
	return windowcovering.Closing
}

// reportLocked reports the motion of one axis only, so the other's target stays.
func (m *coverMotor) reportLocked(axis int) {
	if axis == 0 {
		_ = m.cover.ReportLiftMotion(m.motion(0))
	} else {
		_ = m.cover.ReportTiltMotion(m.motion(1))
	}
}

func (m *coverMotor) tick() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.timer = nil
	for a := range 2 {
		if !m.moving[a] {
			continue
		}
		p, t := int(m.pos[a]), int(m.target[a])
		if t > p {
			p = min(p+200, t)
		} else {
			p = max(p-200, t)
		}
		m.pos[a] = uint16(p)
		if a == 0 {
			_ = m.cover.ReportLift(m.pos[a])
		} else {
			_ = m.cover.ReportTilt(m.pos[a])
		}
		if m.pos[a] == m.target[a] {
			m.moving[a] = false
			m.reportLocked(a)
		}
	}
	if m.moving[0] || m.moving[1] {
		m.timer = time.AfterFunc(100*time.Millisecond, m.tick)
	}
}
