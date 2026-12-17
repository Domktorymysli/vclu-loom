# Recovery of a controller's session after the node restarts

Status: 17.12.2026. Seen with Home Assistant's python-matter-server: after vclu restarts, the
first command fails with CHIP Error 0x32 (timeout) after about 10 s, the second works.

## What happens

Sessions live in memory only (4.13.3.1); after a restart the node has none. The controller sends
its next request on its old CASE session; a message for an unknown session ID is dropped by the
receiver (4.7.2; connectedhomeip `SessionManager::SecureUnicastMessageDispatch`, "Data received on
an unknown session ... Dropping it!"), so nothing on that session can tell the controller.

connectedhomeip (commit 3e201930) on the controller:

- `ExchangeContext::NotifyResponseTimeout` marks a CASE session defunct when the response timeout
  passes without an MRP ack; the next request then makes a new CASE. The timeout is
  `ComputeRoundTripTimeout` plus 2 s of IM processing: with our default SII 500 ms and SAI 300 ms
  (Table 23) the MRP part is about 11.3 × 500 ms + 11.3 × 300 ms, so about 11 s in all: the 0x32.
- `ReadClient::TriggerResubscriptionForLivenessTimeout` marks the session defunct too, at max
  interval plus a round trip after the last report: python-matter-server asks for a 60 s ceiling on
  Wi-Fi/Ethernet nodes (`NODE_SUBSCRIPTION_CEILING_WIFI`), which the node grants. A command after
  that works at once.
- An mDNS announcement does not help: python-matter-server ignores an Updated operational record
  of an available node, and an Added one only speeds up a resubscribe already scheduled
  (`_on_mdns_operational_node_state`).
- `UnsolicitedStatusHandler` (registered by every controller, `CHIPDeviceControllerFactory`) marks
  a session for eviction when it receives CloseSession on it.

## What the node does

`Node.Close` sends CloseSession (4.11.1.4, Secure Channel status report SUCCESS/CLOSE_SESSION,
encrypted on the session, no ack requested) on each active session, after the ShutDown event's
report. The controller forgets the session and makes a new CASE for its next command, resumed from
the stored resumption record. A planned restart (SIGTERM, update) no longer loses the first command.

Not covered: a crash or power loss (no Close). Then the first command within about 70 s of the
restart still times out. Shorter advertised MRP intervals (SII/SAI) would shorten that timeout,
but also make every retransmission to the node more eager; left at the defaults.
