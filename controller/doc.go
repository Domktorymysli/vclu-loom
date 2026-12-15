// Package controller is a Matter commissioner and administrator over IP (spec 5.5, 5.6, 6,
// 11.18, 11.19): its own fabric (root, optional intermediate, NOCs, IPK) kept in a store,
// commissioning of nodes already on the network (discovery by discriminator or a given
// address, PASE, attestation, CSR, NOC, operational discovery, CASE, CommissioningComplete),
// a registry of commissioned nodes, CASE sessions resumed across restarts, enhanced
// commissioning windows for other ecosystems and removal. matter.js counterpart:
// CommissioningController; connectedhomeip: src/controller (AutoCommissioner,
// DeviceCommissioner, SetUpCodePairer, CommissioningWindowOpener). CONFORMANCE.md lists the
// official tests it passes.
//
// One loop owns the controller's state (Config.Post, or its own goroutine); the exported
// methods may be called from any other goroutine. Nodes are controlled through the
// client.Node that Node returns. BLE, Wi-Fi and Thread provisioning are not here (M6).
package controller
