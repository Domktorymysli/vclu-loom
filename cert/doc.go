// Package cert implements the certificates of Matter Core Specification 1.6.1 chapter 6:
// the Matter TLV operational certificate (RCAC, ICAC, NOC) and its X.509 DER form, chain
// validation with an injected time, device attestation (DAC, PAI, PAA), the Certification
// Declaration, and the CSR of the NOCSR procedure.
//
// The signature of a Matter certificate covers its X.509 TBSCertificate (spec 6.5.2), so both
// parsers keep the field order and reject encodings that would not convert back byte for byte.
// CONFORMANCE.md lists the official tests each part passes.
package cert
