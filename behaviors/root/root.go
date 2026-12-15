// Package root implements the cluster servers of the root node endpoint 0 that
// commissioning needs (spec chapter 11): Descriptor, Basic Information, General
// Commissioning with the fail-safe, Operational Credentials, Network Commissioning
// (Ethernet), General Diagnostics, Access Control, Administrator Commissioning and
// Group Key Management. They share one state: the fabric table, the Access Control List,
// the fail-safe context and the commissioning window. matter.js counterpart:
// node/src/behaviors (root clusters). CONFORMANCE.md lists the tests.
//
// Everything runs on the node loop; nothing here is safe for concurrent use.
package root

import (
	"crypto/rand"
	"encoding/binary"
	"io"
	"strings"
	"time"

	"github.com/Domktorymysli/vclu-loom/access"
	"github.com/Domktorymysli/vclu-loom/clock"
	gd "github.com/Domktorymysli/vclu-loom/clusters/generaldiagnostics"
	"github.com/Domktorymysli/vclu-loom/fabric"
	"github.com/Domktorymysli/vclu-loom/failsafe"
	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/mcrypto"
	"github.com/Domktorymysli/vclu-loom/securechannel"
	"github.com/Domktorymysli/vclu-loom/session"
	"github.com/Domktorymysli/vclu-loom/storage"
)

// Fail-safe defaults (11.10.5.4 BasicCommissioningInfo; 5.5 step 6 for PASE).
const (
	DefaultFailSafeExpiry = 60 * time.Second
	MaxCumulativeFailSafe = 900 * time.Second
	PASEFailSafe          = 60 * time.Second
)

// BasicInfo is the fixed part of the Basic Information cluster (11.1.5).
type BasicInfo struct {
	VendorName            string
	VendorID              uint16
	ProductName           string
	ProductID             uint16
	HardwareVersion       uint16
	HardwareVersionString string
	SoftwareVersion       uint32
	SoftwareVersionString string
	SerialNumber          string // optional; empty leaves the attribute out
	UniqueID              string
}

// Attestation is the device's attestation material (6.2, 6.3).
type Attestation struct {
	DAC, PAI []byte // DER
	Key      *mcrypto.PrivateKey
	CD       []byte // CMS-signed Certification Declaration
}

// Window controls the commissioning window (5.4.2, 11.19); the node implements it.
type Window interface {
	// OpenBasic opens a Basic Commissioning Method window with the default passcode.
	OpenBasic(timeout time.Duration) error
	// OpenEnhanced opens an Enhanced Commissioning Method window with a verifier.
	OpenEnhanced(timeout time.Duration, v securechannel.PasscodeVerifier, discriminator uint16) error
	// Close closes the window.
	Close()
	// IsOpen reports whether a window is open.
	IsOpen() bool
}

// Config configures the root clusters.
type Config struct {
	Fabrics  *fabric.Table
	ACL      *access.Table
	Sessions *session.Manager
	Clock    clock.Clock
	// Post runs timer callbacks on the node loop; nil calls them directly.
	Post  func(func())
	Store storage.Store // NodeLabel, Location, RegulatoryConfig; nil keeps them in memory
	Rand  io.Reader     // nil is crypto/rand
	Info  BasicInfo
	Att   Attestation
	// Window is the commissioning window; nil means none can be opened.
	Window Window
	// Interface names the Ethernet network interface (Network Commissioning NetworkID).
	Interface string
	// NetworkInterfaces is General Diagnostics NetworkInterfaces; nil lists Interface by name only.
	NetworkInterfaces func() []gd.NetworkInterface
	// Parts lists the endpoints other than 0 (Descriptor PartsList).
	Parts func() []uint16
	// Now returns the time for attestation timestamps; nil uses Clock.
	Now func() time.Time
	// Events records the root clusters' events (11.1.6, 9.10.9); nil records none.
	Events *im.EventStore
}

// Root holds the endpoint 0 clusters and their shared state.
type Root struct {
	cfg      Config
	FailSafe *failsafe.Context

	pending pendingOps // state of the commissioning commands under the fail-safe

	basic      *basicInformation
	general    *generalCommissioning
	opCreds    *operationalCredentials
	network    *networkCommissioning
	diag       *generalDiagnostics
	acl        *accessControl
	admin      *adminCommissioning
	groupKeys  *groupKeyManagement
	descriptor *descriptorCluster

	// OnCommissioned is told about a fabric committed by CommissioningComplete.
	OnCommissioned func(*fabric.Fabric)
	// OnFabricsChanged is told when a fabric is added, removed or reverted (operational advertising).
	OnFabricsChanged func()
	// OnFailSafeExpired is told after the fail-safe cleanup ran.
	OnFailSafeExpired func()
}

// pendingOps is what CSRRequest, AddTrustedRootCertificate and AddNOC leave for later commands.
type pendingOps struct {
	key     *mcrypto.PrivateKey // operational key from CSRRequest
	keySess *session.Secure     // the session the CSR came on (11.18.6.7.2: MissingCsr)
	root    []byte              // RCAC from AddTrustedRootCertificate
}

// New builds the root clusters; the fail-safe cleanup is wired to the fabric table,
// the ACL and the sessions (11.10.7.2.2).
func New(cfg Config) (*Root, error) {
	if cfg.Rand == nil {
		cfg.Rand = rand.Reader
	}
	if cfg.Post == nil {
		cfg.Post = func(f func()) { f() }
	}
	if cfg.Now == nil {
		cfg.Now = cfg.Clock.Now
	}
	r := &Root{cfg: cfg}
	r.FailSafe = failsafe.New(cfg.Clock, cfg.Post, MaxCumulativeFailSafe)
	r.FailSafe.OnExpire = r.cleanup
	var err error
	r.basic, err = newBasicInformation(r)
	if err != nil {
		return nil, err
	}
	r.general = newGeneralCommissioning(r)
	r.opCreds = newOperationalCredentials(r)
	r.network = newNetworkCommissioning(r)
	r.diag = newGeneralDiagnostics(r)
	r.acl = newAccessControl(r)
	r.admin = newAdminCommissioning(r)
	r.groupKeys = newGroupKeyManagement(r)
	r.descriptor = newDescriptor(r)
	cfg.Fabrics.OnRemove(func(f *fabric.Fabric) {
		_ = cfg.ACL.RemoveFabric(f.Index())
		r.opCreds.bump()
		r.groupKeys.bump()
		r.admin.fabricRemoved(f.Index())
		if r.OnFabricsChanged != nil {
			r.OnFabricsChanged()
		}
	})
	// ACL entries of a fabric that is not in the table (a reverted or crashed AddNOC) are dropped.
	for _, e := range cfg.ACL.Entries() {
		if cfg.Fabrics.Get(e.FabricIndex) == nil {
			_ = cfg.ACL.RemoveFabric(e.FabricIndex)
		}
	}
	return r, nil
}

// Clusters returns the endpoint 0 cluster servers in cluster ID order.
func (r *Root) Clusters() []im.Cluster {
	return []im.Cluster{r.descriptor, r.acl, r.basic, r.general, r.network, r.diag, r.admin, r.opCreds, r.groupKeys}
}

// PartsChanged bumps the Descriptor's data version after an endpoint was added or removed.
func (r *Root) PartsChanged() { r.descriptor.bump() }

// ArmForPASE arms the fail-safe for 60 s after a PASE session is established (5.5 step 6).
func (r *Root) ArmForPASE() {
	if !r.FailSafe.Armed() {
		_ = r.FailSafe.Arm(0, PASEFailSafe)
	}
}

// cleanup is the fail-safe expiry of 11.10.7.2.2, steps 2-10.
func (r *Root) cleanup(s failsafe.State) {
	r.cfg.Sessions.ClosePASE()           // 2, 3
	if s.NOCInvoked() && s.Fabric != 0 { // 4
		r.cfg.Sessions.CloseFabric(s.Fabric)
	}
	if s.AddNOC && r.cfg.Fabrics.Pending() != nil { // 7: OnRemove drops its ACL entries
		r.cfg.Fabrics.Revert()
	}
	r.pending = pendingOps{} // 8, 9
	r.general.breadcrumb = 0 // 10
	r.general.bump()
	r.opCreds.bump()
	if r.OnFailSafeExpired != nil {
		r.OnFailSafeExpired()
	}
}

// version is a cluster's data version, starting at a random value (7.10.3).
type version uint32

func newVersion(rd io.Reader) version {
	var b [4]byte
	_, _ = io.ReadFull(rd, b[:])
	return version(binary.LittleEndian.Uint32(b[:]))
}

func (v *version) bump()               { *v++ }
func (v *version) DataVersion() uint32 { return uint32(*v) }

// privilege maps a data model XML privilege name.
func privilege(s string) access.Privilege {
	switch s {
	case "view":
		return access.View
	case "proxyView":
		return access.ProxyView
	case "operate":
		return access.Operate
	case "manage":
		return access.Manage
	case "admin":
		return access.Administer
	}
	return 0
}

func attrs(s string) map[string]string {
	out := map[string]string{}
	for _, kv := range strings.Fields(s) {
		k, v, _ := strings.Cut(kv, "=")
		out[k] = v
	}
	return out
}

// attributeInfo reads an attribute's access and qualities from the generated
// metadata (access="read=true write=true readPrivilege=... writePrivilege=...").
func attributeInfo(id uint32, typ, accessAttrs, quality string) im.AttributeInfo {
	a := attrs(accessAttrs)
	info := im.AttributeInfo{ID: id, List: strings.HasPrefix(typ, "list"), FabricScoped: a["fabricScoped"] == "true",
		Timed: a["timed"] == "true", Fixed: strings.Contains(quality, "persistence=fixed")}
	if a["read"] == "true" {
		info.Read = access.View
		if p := privilege(a["readPrivilege"]); p != 0 {
			info.Read = p
		}
	}
	if a["write"] == "true" {
		info.Write = access.Operate
		if p := privilege(a["writePrivilege"]); p != 0 {
			info.Write = p
		}
	}
	return info
}

// eventInfo reads an event's access from the generated metadata (access="readPrivilege=... fabricSensitive=...").
func eventInfo(id uint32, accessAttrs string) im.EventInfo {
	a := attrs(accessAttrs)
	return im.EventInfo{ID: id, Read: privilege(a["readPrivilege"]), FabricSensitive: a["fabricSensitive"] == "true"}
}

// priority maps the generated event priority.
func priority(s string) im.Priority {
	switch s {
	case "critical":
		return im.PriorityCritical
	case "info":
		return im.PriorityInfo
	}
	return im.PriorityDebug
}

// logEvent records an event of an endpoint 0 cluster; a failure only loses the event.
func (r *Root) logEvent(cluster, event uint32, prio string, fabric uint8, data im.Encoder) {
	if r.cfg.Events == nil {
		return
	}
	_, _ = r.cfg.Events.Log(im.ConcreteEventPath{Endpoint: 0, Cluster: cluster, Event: event}, priority(prio), fabric, data)
}

// commandInfo reads a command's access from the generated metadata.
func commandInfo(id uint32, accessAttrs string) im.CommandInfo {
	a := attrs(accessAttrs)
	info := im.CommandInfo{ID: id, Privilege: access.Operate, Timed: a["timed"] == "true", FabricScoped: a["fabricScoped"] == "true"}
	if p := privilege(a["invokePrivilege"]); p != 0 {
		info.Privilege = p
	}
	return info
}
