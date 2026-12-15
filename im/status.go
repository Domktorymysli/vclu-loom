package im

import (
	"errors"
	"fmt"
)

// Status is an Interaction Model status code (spec 8.10.1). A non-success Status is an error.
type Status uint8

// Status codes of spec 8.10.1, Table "Interaction Model Status Code Table".
const (
	Success                   Status = 0x00
	Failure                   Status = 0x01
	InvalidSubscription       Status = 0x7D
	UnsupportedAccess         Status = 0x7E
	UnsupportedEndpoint       Status = 0x7F
	InvalidAction             Status = 0x80
	UnsupportedCommand        Status = 0x81
	InvalidCommand            Status = 0x85
	UnsupportedAttribute      Status = 0x86
	ConstraintError           Status = 0x87
	UnsupportedWrite          Status = 0x88
	ResourceExhausted         Status = 0x89
	NotFound                  Status = 0x8B
	InvalidDataType           Status = 0x8D
	UnsupportedRead           Status = 0x8F
	DataVersionMismatch       Status = 0x92
	Timeout                   Status = 0x94
	UnsupportedNode           Status = 0x9B
	Busy                      Status = 0x9C
	AccessRestricted          Status = 0x9D
	UnsupportedCluster        Status = 0xC3
	NeedsTimedInteraction     Status = 0xC6
	UnsupportedEvent          Status = 0xC7
	PathsExhausted            Status = 0xC8
	TimedRequestMismatch      Status = 0xC9
	FailsafeRequired          Status = 0xCA
	InvalidInState            Status = 0xCB
	NoCommandResponse         Status = 0xCC
	TermsAndConditionsChanged Status = 0xCD
	MaintenanceRequired       Status = 0xCE
	DynamicConstraintError    Status = 0xCF
	AlreadyExists             Status = 0xD0
	InvalidTransportType      Status = 0xD1
)

var statusNames = map[Status]string{
	Success: "SUCCESS", Failure: "FAILURE", InvalidSubscription: "INVALID_SUBSCRIPTION",
	UnsupportedAccess: "UNSUPPORTED_ACCESS", UnsupportedEndpoint: "UNSUPPORTED_ENDPOINT",
	InvalidAction: "INVALID_ACTION", UnsupportedCommand: "UNSUPPORTED_COMMAND",
	InvalidCommand: "INVALID_COMMAND", UnsupportedAttribute: "UNSUPPORTED_ATTRIBUTE",
	ConstraintError: "CONSTRAINT_ERROR", UnsupportedWrite: "UNSUPPORTED_WRITE",
	ResourceExhausted: "RESOURCE_EXHAUSTED", NotFound: "NOT_FOUND", InvalidDataType: "INVALID_DATA_TYPE",
	UnsupportedRead: "UNSUPPORTED_READ", DataVersionMismatch: "DATA_VERSION_MISMATCH", Timeout: "TIMEOUT",
	UnsupportedNode: "UNSUPPORTED_NODE", Busy: "BUSY", AccessRestricted: "ACCESS_RESTRICTED",
	UnsupportedCluster: "UNSUPPORTED_CLUSTER", NeedsTimedInteraction: "NEEDS_TIMED_INTERACTION",
	UnsupportedEvent: "UNSUPPORTED_EVENT", PathsExhausted: "PATHS_EXHAUSTED",
	TimedRequestMismatch: "TIMED_REQUEST_MISMATCH", FailsafeRequired: "FAILSAFE_REQUIRED",
	InvalidInState: "INVALID_IN_STATE", NoCommandResponse: "NO_COMMAND_RESPONSE",
	TermsAndConditionsChanged: "TERMS_AND_CONDITIONS_CHANGED", MaintenanceRequired: "MAINTENANCE_REQUIRED",
	DynamicConstraintError: "DYNAMIC_CONSTRAINT_ERROR", AlreadyExists: "ALREADY_EXISTS",
	InvalidTransportType: "INVALID_TRANSPORT_TYPE",
}

func (s Status) String() string {
	if n, ok := statusNames[s]; ok {
		return n
	}
	return fmt.Sprintf("status 0x%02X", uint8(s))
}

func (s Status) Error() string { return "im: " + s.String() }

// ClusterStatus is a cluster-specific status carried with a Status (StatusIB ClusterStatus, 8.9.5).
type ClusterStatus struct {
	Status  Status
	Cluster uint8
}

func (c ClusterStatus) Error() string {
	return fmt.Sprintf("im: %v, cluster status 0x%02X", c.Status, c.Cluster)
}

// StatusOf maps a handler error to a StatusIB: nil is SUCCESS, a Status or
// ClusterStatus is itself, anything else FAILURE (8.3.1.2).
func StatusOf(err error) StatusIB {
	if err == nil {
		return StatusIB{Status: Success}
	}
	var cs ClusterStatus
	if errors.As(err, &cs) {
		return StatusIB{Status: cs.Status, ClusterStatus: some(cs.Cluster)}
	}
	var s Status
	if errors.As(err, &s) {
		return StatusIB{Status: s}
	}
	return StatusIB{Status: Failure}
}
