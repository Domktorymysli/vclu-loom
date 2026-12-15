//go:build !linux && !darwin && !freebsd && !netbsd && !openbsd

package mdns

// setSockopts leaves the defaults: no multicast loopback, so responders on the
// same host do not hear us.
func setSockopts(uintptr, bool) {}
