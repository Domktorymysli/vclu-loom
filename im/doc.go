// Package im implements the Interaction Model (spec chapter 8) and its TLV
// encoding (chapter 10): message and information block codecs, and a server
// that answers Read, Write, Invoke and Timed requests from a node's data model,
// with wildcard path expansion, access control and chunking; Subscribe requests
// with the report engine (8.5, 8.6) and the event store (7.14). matter.js
// counterpart: protocol/src/interaction.
// CONFORMANCE.md lists the official tests it passes.
//
// Decoders never panic on network input. The server runs on the node's loop,
// like the exchange and session layers below it.
package im
