// Package client is the Interaction Model client of a controller (spec 8, 10): Read with
// chunked reports and list reassembly, Subscribe with a liveness timeout and automatic
// resubscription, Invoke and Write, both optionally timed, Write with list chunking, and
// typed helpers over the generated clusters. matter.js counterpart: protocol/src/interaction
// (InteractionClient); connectedhomeip: src/app/ReadClient, CommandSender, WriteClient,
// BufferedReadCallback. CONFORMANCE.md lists the official tests it passes.
//
// Two layers. Engine works on one loop (like the rest of the stack): its operations take a
// session and a done callback and never block. Node is the blocking API for applications:
// it asks a Peer (the controller) for a session to one node, posts the operation to the
// loop and waits. Reports and status from the device are untrusted: nothing here panics
// on them, and their size is bounded.
package client
