// Package mdns is the DNS-SD responder and browser of the stack (spec 4.3) over
// Multicast DNS (RFC 6762, RFC 6763): the DNS message codec, Matter service names
// and TXT keys, a responder that probes, announces, answers and says goodbye, and a
// browser that resolves instances. The network is injected (Network): UDPNetwork
// for real multicast, MemNetwork for tests. Timers run on an injected clock.
package mdns
