package fabric

import (
	"crypto/hmac"
	"encoding/binary"

	"github.com/Domktorymysli/vclu-loom/cert"
	"github.com/Domktorymysli/vclu-loom/mcrypto"
)

// EpochKeySize is the length of an epoch key and of an operational group key (4.17.3).
const EpochKeySize = mcrypto.SymmetricKeySize

// MaxEpochKeys is the number of epoch keys in a group key set (4.17.3, EpochKey0-2).
const MaxEpochKeys = 3

// groupKeyInfo is the group security info "GroupKey v1.0" (4.17.2.1).
var groupKeyInfo = []byte("GroupKey v1.0")

// EpochKey is one epoch key of a group key set with its EpochStartTime (4.17.3).
type EpochKey struct {
	StartTime uint64
	Key       []byte
}

// CompressedID is the compressed fabric identifier of spec 4.3.2.2.
func CompressedID(rootPublicKey []byte, fabricID uint64) (uint64, error) {
	return cert.CompressedFabricID(rootPublicKey, fabricID)
}

// OperationalGroupKey derives an operational group key from an epoch key (4.17.2): the salt is
// the compressed fabric identifier in big-endian order.
func OperationalGroupKey(epochKey []byte, compressedFabricID uint64) ([]byte, error) {
	if len(epochKey) != EpochKeySize {
		return nil, mcrypto.ErrInvalid
	}
	salt := binary.BigEndian.AppendUint64(nil, compressedFabricID)
	return mcrypto.KDF(epochKey, salt, groupKeyInfo, EpochKeySize)
}

// DestinationID computes the CASE destination identifier of 4.14.2.4: HMAC with the IPK over
// initiatorRandom || rootPublicKey || fabricID || nodeID, the IDs little-endian.
func DestinationID(ipk, initiatorRandom, rootPublicKey []byte, fabricID, nodeID uint64) []byte {
	msg := make([]byte, 0, len(initiatorRandom)+len(rootPublicKey)+16)
	msg = append(msg, initiatorRandom...)
	msg = append(msg, rootPublicKey...)
	msg = binary.LittleEndian.AppendUint64(msg, fabricID)
	msg = binary.LittleEndian.AppendUint64(msg, nodeID)
	return mcrypto.HMAC(ipk, msg)
}

// initiatorIPKIndex picks the epoch key an initiator uses for the destination identifier: the
// second newest when there are several, else the only one (4.14.2.6.1).
func initiatorIPKIndex(n int) int {
	if n > 1 {
		return n - 2
	}
	return 0
}

// equalID compares two destination identifiers in constant time.
func equalID(a, b []byte) bool { return hmac.Equal(a, b) }
