// Package securechannel implements the Secure Channel protocol (spec 4.11):
// status reports (Appendix D, 4.11.1.3), CloseSession, Passcode-Authenticated
// Session Establishment (PASE, 4.14.1) and Certificate Authenticated Session
// Establishment (CASE, 4.14.2) with resumption, both roles. A Dispatcher routes
// each new Secure Channel exchange by its first opcode. matter.js counterpart:
// protocol/src/securechannel. CONFORMANCE.md lists the official tests it passes.
//
// Decoders never panic on network input; the state machines run on the node's
// loop like the exchange and session layers below them.
package securechannel

import (
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/Domktorymysli/vclu-loom/message"
)

// Secure Channel protocol opcodes (Table 18).
const (
	OpMsgCounterSyncReq  = 0x00
	OpMsgCounterSyncRsp  = 0x01
	OpStandaloneAck      = 0x10
	OpPBKDFParamRequest  = 0x20
	OpPBKDFParamResponse = 0x21
	OpPake1              = 0x22
	OpPake2              = 0x23
	OpPake3              = 0x24
	OpSigma1             = 0x30
	OpSigma2             = 0x31
	OpSigma3             = 0x32
	OpSigma2Resume       = 0x33
	OpStatusReport       = 0x40
	OpICDCheckIn         = 0x50
)

// GeneralCode is the GeneralCode of a status report (D.3.1).
type GeneralCode uint16

// General status codes (D.3.1).
const (
	Success GeneralCode = iota
	Failure
	BadPrecondition
	OutOfRange
	BadRequest
	Unsupported
	Unexpected
	ResourceExhausted
	Busy
	Timeout
	Continue
	Aborted
	InvalidArgument
	NotFound
	AlreadyExists
	PermissionDenied
	DataLoss
	MessageTooLarge
)

// Secure Channel protocol codes (Table 19) and the D.3.2 placeholder.
const (
	CodeSessionEstablishmentSuccess uint16 = 0x0000
	CodeNoSharedTrustRoots          uint16 = 0x0001
	CodeInvalidParameter            uint16 = 0x0002
	CodeCloseSession                uint16 = 0x0003
	CodeBusy                        uint16 = 0x0004
	CodeGeneralFailure              uint16 = 0xFFFF // no protocol-specific code (D.3.2)
)

// StatusReportSize is the fixed part of a status report (D.3).
const StatusReportSize = 8

// ErrStatusReport is returned for a status report shorter than its fixed part,
// or a BUSY one whose ProtocolData is not a 16-bit wait.
var ErrStatusReport = errors.New("securechannel: malformed status report")

// StatusReport is the Status Report message (Appendix D).
type StatusReport struct {
	General  GeneralCode
	Protocol message.ProtocolID
	Code     uint16
	Data     []byte // ProtocolData, may be empty
}

// Append encodes the report (D.3): little-endian GeneralCode, ProtocolId
// (vendor in the upper 16 bits), ProtocolCode, then ProtocolData.
func (s *StatusReport) Append(b []byte) []byte {
	b = binary.LittleEndian.AppendUint16(b, uint16(s.General))
	b = binary.LittleEndian.AppendUint32(b, uint32(s.Protocol.Vendor)<<16|uint32(s.Protocol.ID))
	b = binary.LittleEndian.AppendUint16(b, s.Code)
	return append(b, s.Data...)
}

// DecodeStatusReport decodes a status report; Data is copied.
func DecodeStatusReport(b []byte) (StatusReport, error) {
	if len(b) < StatusReportSize {
		return StatusReport{}, ErrStatusReport
	}
	p := binary.LittleEndian.Uint32(b[2:])
	s := StatusReport{
		General:  GeneralCode(binary.LittleEndian.Uint16(b)),
		Protocol: message.ProtocolID{Vendor: uint16(p >> 16), ID: uint16(p)},
		Code:     binary.LittleEndian.Uint16(b[6:]),
	}
	if len(b) > StatusReportSize {
		s.Data = append([]byte(nil), b[StatusReportSize:]...)
	}
	if s.IsBusy() && len(s.Data) > 0 && len(s.Data) < 2 {
		return StatusReport{}, ErrStatusReport
	}
	return s, nil
}

// BusyReport is StatusReport(BUSY, SECURE_CHANNEL, BUSY) with the minimum wait
// in milliseconds as 16-bit little-endian ProtocolData (4.11.1.5); longer waits saturate.
func BusyReport(wait time.Duration) StatusReport {
	ms := wait.Milliseconds()
	ms = max(0, min(ms, 0xFFFF))
	return StatusReport{General: Busy, Protocol: message.ProtocolSecureChannel, Code: CodeBusy,
		Data: binary.LittleEndian.AppendUint16(nil, uint16(ms))}
}

// IsBusy reports a Secure Channel BUSY report (4.11.1.5).
func (s *StatusReport) IsBusy() bool {
	return s.General == Busy && s.Protocol == message.ProtocolSecureChannel && s.Code == CodeBusy
}

// MinimumWait returns the wait of a BUSY report.
func (s *StatusReport) MinimumWait() (time.Duration, bool) {
	if !s.IsBusy() || len(s.Data) < 2 {
		return 0, false
	}
	return time.Duration(binary.LittleEndian.Uint16(s.Data)) * time.Millisecond, true
}

// secureChannelReport builds the PASE/CASE reports of 4.11.1.3: SUCCESS for
// code 0 and CLOSE_SESSION, FAILURE otherwise.
func secureChannelReport(code uint16) StatusReport {
	g := Failure
	if code == CodeSessionEstablishmentSuccess || code == CodeCloseSession {
		g = Success
	}
	return StatusReport{General: g, Protocol: message.ProtocolSecureChannel, Code: code}
}

// StatusError is a failure status report received from the peer.
type StatusError struct{ Report StatusReport }

func (e *StatusError) Error() string {
	return fmt.Sprintf("securechannel: peer reported status %d, protocol %04x:%04x code %#04x",
		e.Report.General, e.Report.Protocol.Vendor, e.Report.Protocol.ID, e.Report.Code)
}
