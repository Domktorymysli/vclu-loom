// Package fabric keeps a node's fabrics (spec 2.5, 6.4, 11.18): the operational credentials
// of each fabric (RCAC, optional ICAC, NOC and the operational key), fabric index, vendor ID
// and label, persisted through storage; the compressed fabric identifier (4.3.2.2), the IPK
// and operational group keys (4.14.2.6.1, 4.17.2), CASE destination identifiers (4.14.2.4) and
// the Last Known Good UTC Time (3.5.6.1). matter.js counterpart: protocol/src/fabric.
// CONFORMANCE.md lists the official tests it passes.
//
// Identity is the root public key with the fabric ID, never certificate bytes. A Table is not
// safe for concurrent use: the node loop owns it.
package fabric
