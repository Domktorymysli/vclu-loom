package mcrypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

// hx decodes hex with optional spaces and colons.
func hx(s string) []byte {
	b, err := hex.DecodeString(strings.NewReplacer(" ", "", ":", "", "\n", "", "\t", "").Replace(s))
	if err != nil {
		panic(err)
	}
	return b
}

// testBlock builds the AES under mustCCM; TestOfficialVectorsAESCT swaps in the constant-time one.
var testBlock = func(key []byte) (cipher.Block, error) { return aes.NewCipher(key) }

func mustCCM(t *testing.T, key []byte, tagSize, nonceSize int) *ccm {
	t.Helper()
	b, err := testBlock(key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := newCCM(b, tagSize, nonceSize)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// checkCCM seals and opens one vector both ways.
func checkCCM(t *testing.T, origin string, c *ccm, nonce, aad, pt, ctTag []byte) {
	t.Helper()
	if got := c.Seal(nil, nonce, pt, aad); !bytes.Equal(got, ctTag) {
		t.Errorf("%s: Seal\n got %x\nwant %x", origin, got, ctTag)
	}
	got, err := c.Open(nil, nonce, ctTag, aad)
	if err != nil || !bytes.Equal(got, pt) {
		t.Errorf("%s: Open = %x, %v; want %x", origin, got, err, pt)
	}
}

// connectedhomeip src/crypto/tests/AES_CCM_128_test_vectors.h, run as
// TestChipCryptoPAL.cpp TestAES_CCM_128EncryptTestVectors (line 456) and
// TestAES_CCM_128DecryptTestVectors (line 506).
func TestCHIPAESCCM(t *testing.T) {
	f := loadC(t, "AES_CCM_128_test_vectors.h")
	vs := f.vectors(t, "ccm_128_test_vectors")
	matter := 0
	for _, v := range vs {
		if v.ident("result") != "CHIP_NO_ERROR" {
			t.Errorf("%s: listed vector expects %s", v, v.ident("result"))
			continue
		}
		key := v.b("key", "key_len")
		nonce := v.b("nonce", "nonce_len")
		tag := v.b("tag", "tag_len")
		c := mustCCM(t, key, len(tag), len(nonce))
		checkCCM(t, v.String(), c, nonce, v.b("aad", "aad_len"), v.b("pt", "pt_len"), append(v.b("ct", "ct_len"), tag...))
		if len(nonce) == AEADNonceSize && len(tag) == AEADMICSize {
			matter++
			// the same vectors through the Matter constructor
			a, err := NewAEAD(key)
			if err != nil {
				t.Fatal(err)
			}
			if got := a.Seal(nil, nonce, v.b("pt", "pt_len"), v.b("aad", "aad_len")); !bytes.Equal(got, append(v.b("ct", "ct_len"), tag...)) {
				t.Errorf("%s: NewAEAD Seal = %x", v, got)
			}
		}
	}
	if len(vs) != 53 || matter != 17 {
		t.Errorf("ran %d vectors, %d with Matter parameters; want 53 and 17", len(vs), matter)
	}
}

// The two vectors defined in AES_CCM_128_test_vectors.h with result
// CHIP_ERROR_INTERNAL but left out of ccm_128_test_vectors: decryption must fail.
func TestCHIPAESCCMUnlisted(t *testing.T) {
	f := loadC(t, "AES_CCM_128_test_vectors.h")
	for _, name := range []string{"chiptest_dac9e1195a0d_test_vector_259", "chiptest_dac9e1195a0d_test_vector_266"} {
		v := vec{f: f, name: name, line: f.decls[name].line, fields: f.decls[name].fields, t: t}
		nonce, tag := v.b("nonce", "nonce_len"), v.b("tag", "tag_len")
		c := mustCCM(t, v.b("key", "key_len"), len(tag), len(nonce))
		if _, err := c.Open(nil, nonce, append(v.b("ct", "ct_len"), tag...), v.b("aad", "aad_len")); !errors.Is(err, ErrAuth) {
			t.Errorf("%s: Open err = %v, want ErrAuth", v, err)
		}
	}
}

// RFC 3610 section 8, Packet Vectors #1-#24: 13-byte nonce and q = 2 as in Matter,
// MIC of 8 or 10 bytes. The first hdr octets are the associated data.
var rfc3610Vectors = []struct {
	n        int
	key      string
	nonce    string
	hdr, mic int
	in, out  string
}{
	{1, "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf", "00000003020100a0a1a2a3a4a5", 8, 8,
		"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e",
		"0001020304050607588c979a61c663d2f066d0c2c0f989806d5f6b61dac38417e8d12cfdf926e0"},
	{2, "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf", "00000004030201a0a1a2a3a4a5", 8, 8,
		"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
		"000102030405060772c91a36e135f8cf291ca894085c87e3cc15c439c9e43a3ba091d56e10400916"},
	{3, "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf", "00000005040302a0a1a2a3a4a5", 8, 8,
		"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
		"000102030405060751b1e5f44a197d1da46b0f8e2d282ae871e838bb64da8596574adaa76fbd9fb0c5"},
	{4, "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf", "00000006050403a0a1a2a3a4a5", 12, 8,
		"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e",
		"000102030405060708090a0ba28c6865939a9a79faaa5c4c2a9d4a91cdac8c96c861b9c9e61ef1"},
	{5, "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf", "00000007060504a0a1a2a3a4a5", 12, 8,
		"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
		"000102030405060708090a0bdcf1fb7b5d9e23fb9d4e131253658ad86ebdca3e51e83f077d9c2d93"},
	{6, "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf", "00000008070605a0a1a2a3a4a5", 12, 8,
		"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
		"000102030405060708090a0b6fc1b011f006568b5171a42d953d469b2570a4bd87405a0443ac91cb94"},
	{7, "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf", "00000009080706a0a1a2a3a4a5", 8, 10,
		"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e",
		"00010203040506070135d1b2c95f41d5d1d4fec185d166b8094e999dfed96c048c56602c97acbb7490"},
	{8, "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf", "0000000a090807a0a1a2a3a4a5", 8, 10,
		"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
		"00010203040506077b75399ac0831dd2f0bbd75879a2fd8f6cae6b6cd9b7db24c17b4433f434963f34b4"},
	{9, "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf", "0000000b0a0908a0a1a2a3a4a5", 8, 10,
		"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
		"000102030405060782531a60cc24945a4b8279181ab5c84df21ce7f9b73f42e197ea9c07e56b5eb17e5f4e"},
	{10, "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf", "0000000c0b0a09a0a1a2a3a4a5", 12, 10,
		"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e",
		"000102030405060708090a0b07342594157785152b074098330abb141b947b566aa9406b4d999988dd"},
	{11, "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf", "0000000d0c0b0aa0a1a2a3a4a5", 12, 10,
		"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
		"000102030405060708090a0b676bb20380b0e301e8ab79590a396da78b834934f53aa2e9107a8b6c022c"},
	{12, "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf", "0000000e0d0c0ba0a1a2a3a4a5", 12, 10,
		"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20",
		"000102030405060708090a0bc0ffa0d6f05bdb67f24d43a4338d2aa4bed7b20e43cd1aa31662e7ad65d6db"},
	{13, "d7828d13b2b0bdc325a76236df93cc6b", "00412b4ea9cdbe3c9696766cfa", 8, 8,
		"0be1a88bace018b108e8cf97d820ea258460e96ad9cf5289054d895ceac47c",
		"0be1a88bace018b14cb97f86a2a4689a877947ab8091ef5386a6ffbdd080f8e78cf7cb0cddd7b3"},
	{14, "d7828d13b2b0bdc325a76236df93cc6b", "0033568ef7b2633c9696766cfa", 8, 8,
		"63018f76dc8a1bcb9020ea6f91bdd85afa0039ba4baff9bfb79c7028949cd0ec",
		"63018f76dc8a1bcb4ccb1e7ca981befaa0726c55d378061298c85c92814abc33c52ee81d7d77c08a"},
	{15, "d7828d13b2b0bdc325a76236df93cc6b", "00103fe41336713c9696766cfa", 8, 8,
		"aa6cfa36cae86b40b916e0eacc1c00d7dcec68ec0b3bbb1a02de8a2d1aa346132e",
		"aa6cfa36cae86b40b1d23a2220ddc0ac900d9aa03c61fcf4a559a4417767089708a776796edb723506"},
	{16, "d7828d13b2b0bdc325a76236df93cc6b", "00764c63b8058e3c9696766cfa", 12, 8,
		"d0d0735c531e1becf049c24412daac5630efa5396f770ce1a66b21f7b2101c",
		"d0d0735c531e1becf049c24414d253c3967b70609b7cbb7c499160283245269a6f49975bcadeaf"},
	{17, "d7828d13b2b0bdc325a76236df93cc6b", "00f8b678094e3b3c9696766cfa", 12, 8,
		"77b60f011c03e1525899bcaee88b6a46c78d63e52eb8c546efb5de6f75e9cc0d",
		"77b60f011c03e1525899bcae5545ff1a085ee2efbf52b2e04bee1e2336c73e3f762c0c7744fe7e3c"},
	{18, "d7828d13b2b0bdc325a76236df93cc6b", "00d560912d3f703c9696766cfa", 12, 8,
		"cd9044d2b71fdb8120ea60c06435acbafb11a82e2f071d7ca4a5ebd93a803ba87f",
		"cd9044d2b71fdb8120ea60c0009769ecabdf48625594c59251e6035722675e04c847099e5ae0704551"},
	{19, "d7828d13b2b0bdc325a76236df93cc6b", "0042fff8f1951c3c9696766cfa", 8, 10,
		"d85bc7e69f944fb88a19b950bcf71a018e5e6701c91787659809d67dbedd18",
		"d85bc7e69f944fb8bc218daa947427b6db386a99ac1aef23ade0b52939cb6a637cf9bec2408897c6ba"},
	{20, "d7828d13b2b0bdc325a76236df93cc6b", "00920f40e56cdc3c9696766cfa", 8, 10,
		"74a0ebc9069f5b371761433c37c5a35fc1f39f406302eb907c6163be38c98437",
		"74a0ebc9069f5b375810e6fd25874022e80361a478e3e9cf484ab04f447efff6f0a477cc2fc9bf548944"},
	{21, "d7828d13b2b0bdc325a76236df93cc6b", "0027ca0c7120bc3c9696766cfa", 8, 10,
		"44a3aa3aae6475caa434a8e58500c6e41530538862d686ea9e81301b5ae4226bfa",
		"44a3aa3aae6475caf2beed7bc5098e83feb5b31608f8e29c38819a89c8e776f1544d4151a4ed3a8b87b9ce"},
	{22, "d7828d13b2b0bdc325a76236df93cc6b", "005b8ccbcd9af83c9696766cfa", 12, 10,
		"ec46bb63b02520c33c49fd70b96b49e21d621741632875db7f6c9243d2d7c2",
		"ec46bb63b02520c33c49fd7031d750a09da3ed7fddd49a2032aabf17ec8ebf7d22c8088c666be5c197"},
	{23, "d7828d13b2b0bdc325a76236df93cc6b", "003ebe94044b9a3c9696766cfa", 12, 10,
		"47a65ac78b3d594227e85e71e2fcfbb880442c731bf95167c8ffd7895e337076",
		"47a65ac78b3d594227e85e71e882f1dbd38ce3eda7c23f04dd65071eb41342acdf7e00dccec7ae52987d"},
	{24, "d7828d13b2b0bdc325a76236df93cc6b", "008d493b30ae8b3c9696766cfa", 12, 10,
		"6e37a6ef546d955d34ab6059abf21c0b02feb88f856df4a37381bce3cc128517d4",
		"6e37a6ef546d955d34ab6059f32905b88a641b04b9c9ffb58cc390900f3da12ab16dce9e82efa16da62059"},
}

func TestRFC3610(t *testing.T) {
	for _, v := range rfc3610Vectors {
		origin := "RFC 3610 Packet Vector #" + string(rune('0'+v.n/10)) + string(rune('0'+v.n%10))
		in, out := hx(v.in), hx(v.out)
		c := mustCCM(t, hx(v.key), v.mic, 13)
		checkCCM(t, origin, c, hx(v.nonce), in[:v.hdr], in[v.hdr:], out[v.hdr:])
		// the payload is encrypted with the counter blocks of Crypto_Privacy (spec 3.7)
		ct, err := PrivacyEncrypt(hx(v.key), in[v.hdr:], hx(v.nonce))
		if err != nil || !bytes.Equal(ct, out[v.hdr:len(out)-v.mic]) {
			t.Errorf("%s: PrivacyEncrypt = %x, %v", origin, ct, err)
		}
	}
	if len(rfc3610Vectors) != 24 {
		t.Errorf("%d vectors, want 24", len(rfc3610Vectors))
	}
}

// NIST SP 800-38C appendix C, Examples 1-4 (AES-128; C and T concatenated as in the standard).
func TestSP80038C(t *testing.T) {
	key := hx("40414243 44454647 48494a4b 4c4d4e4f")
	// Example 4: the first 256 bytes of A repeated to 524288 bits
	a4 := make([]byte, 65536)
	for i := range a4 {
		a4[i] = byte(i)
	}
	for _, v := range []struct {
		name        string
		tag         int
		nonce, a, p string
		aBytes      []byte
		c           string
	}{
		{"C.1", 4, "10111213 141516", "00010203 04050607", "20212223", nil, "7162015b 4dac255d"},
		{"C.2", 6, "10111213 14151617", "00010203 04050607 08090a0b 0c0d0e0f", "20212223 24252627 28292a2b 2c2d2e2f", nil,
			"d2a1f0e0 51ea5f62 081a7792 073d593d 1fc64fbf accd"},
		{"C.3", 8, "10111213 14151617 18191a1b", "00010203 04050607 08090a0b 0c0d0e0f 10111213",
			"20212223 24252627 28292a2b 2c2d2e2f 30313233 34353637", nil,
			"e3b201a9 f5b71a7a 9b1ceaec cd97e70b 6176aad9 a4428aa5 484392fb c1b09951"},
		{"C.4", 14, "10111213 14151617 18191a1b 1c", "", "20212223 24252627 28292a2b 2c2d2e2f 30313233 34353637 38393a3b 3c3d3e3f", a4,
			"69915dad 1e84c637 6a68c296 7e4dab61 5ae0fd1f aec44cc4 84828529 463ccf72 b4ac6bec 93e8598e 7f0dadbc ea5b"},
	} {
		a := v.aBytes
		if a == nil {
			a = hx(v.a)
		}
		nonce := hx(v.nonce)
		checkCCM(t, "SP 800-38C "+v.name, mustCCM(t, key, v.tag, len(nonce)), nonce, a, hx(v.p), hx(v.c))
	}
}

// connectedhomeip TestChipCryptoPAL.cpp theAesCtrTestVector (line 312; entries at lines 313
// and 321), run by TestAES_CTR_128CryptTestVectors (line 440).
func TestCHIPAESCTR(t *testing.T) {
	for _, v := range []struct {
		line          int
		key, nonce    string
		plain, cipher string
	}{
		{313, "ae6852f8121067cc4bf7a5765577f39e", "00000030000000000000000000",
			"53696e676c6520626c6f636b206d7367", "0d0a6b6dc1f69b4d14ca4c15422242c4"},
		{321, "7e24067817fae0d743d6ce1f32539163", "006cb6dbc0543b59da48d90b00",
			"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
			"4f3df94915884de0dc0e30950de7a6e95a917e1d064222db2f6ec73d994ad95f"},
	} {
		ct, err := PrivacyEncrypt(hx(v.key), hx(v.plain), hx(v.nonce))
		if err != nil || !bytes.Equal(ct, hx(v.cipher)) {
			t.Errorf("TestChipCryptoPAL.cpp:%d: encrypt = %x, %v", v.line, ct, err)
		}
		pt, err := PrivacyDecrypt(hx(v.key), hx(v.cipher), hx(v.nonce))
		if err != nil || !bytes.Equal(pt, hx(v.plain)) {
			t.Errorf("TestChipCryptoPAL.cpp:%d: decrypt = %x, %v", v.line, pt, err)
		}
	}
}

// Spec Appendix F.4, Check-In Protocol test vectors: the nonce is
// Crypto_HMAC(key, counter)[0..12] (4.22.3.1), the payload Crypto_AEAD with no A (4.22.3.2).
func TestSpecCheckIn(t *testing.T) {
	for _, v := range []struct {
		name, key string
		counter   uint32
		app       string
		nonce, ct string
		tag       string
	}{
		{"Test 1", "d9:0e:13:18:0d:00:ba:ad:d2:0c:f5:ed:49:13:d3:ff", 0x0c, "", "45:80:d2:c6:f1:31:0d:c4:eb:64:f1:f8:e8",
			"bd:c2:1f:b5", "19:5d:74:7d:d2:87:9b:2b:0d:43:ce:5b:1c:56:50:78"},
		{"Test 2", "18:fd:bc:ea:ef:01:95:5b:0e:c8:75:ed:a3:ae:6e:e8", 0x0f, "This", "9b:02:ed:21:ee:0c:7b:49:19:85:50:2e:37",
			"2d:bd:7b:3f:8b:4f:8e:3c", "5a:d9:94:19:38:9f:41:a8:d6:09:93:8c:67:a8:6d:65"},
		{"Test 3", "d9:0e:13:18:0d:00:ba:ad:d2:0c:f5:ed:49:13:d3:ff", 0x0b, "This is a", "aa:84:bc:60:88:6a:63:a8:47:5d:5d:be:b5",
			"6d:63:5f:a9:52:85:ae:33:62:66:13:c7:63", "6c:e3:e3:b2:a8:b1:3a:8c:89:be:f7:68:91:e8:e2:96"},
		{"Test 4", "ca:67:d4:1f:f7:11:29:10:fd:d1:8a:1b:f9:9e:a9:74", 0x0b, "This is a longer", "7a:97:72:24:3c:97:c8:7d:5f:3a:31:c4:e6",
			"db:bc:1a:a5:66:c4:43:c2:05:86:06:6b:42:7b:fc:aa:ad:78:da:4a", "10:5a:13:42:ad:bf:3f:47:98:cd:81:b9:ef:97:bb:b7"},
	} {
		key := hx(v.key)
		var ctr [4]byte
		binary.LittleEndian.PutUint32(ctr[:], v.counter)
		if got := HMAC(key, ctr[:])[:AEADNonceSize]; !bytes.Equal(got, hx(v.nonce)) {
			t.Errorf("F.4 %s: nonce = %x", v.name, got)
		}
		a, err := NewAEAD(key)
		if err != nil {
			t.Fatal(err)
		}
		checkCCM(t, "F.4 "+v.name, a.(*ccm), hx(v.nonce), nil, append(ctr[:], v.app...), append(hx(v.ct), hx(v.tag)...))
	}

	key := hx("ca:67:d4:1f:f7:11:29:10:fd:d1:8a:1b:f9:9e:a9:74")
	a, _ := NewAEAD(key)
	// Test 5: "Failed to decrypt Check-In message."
	p5 := hx(`f9:34:67:6e:a6:e0:70:7b:7a:d7:81:4f:f8:2e:5b:18:d1:9a:23:b2:e4:fa:df:82:92:53:51:7f:f3
		:c9:1d:8d:47:84:31:5a:1e:32:08:b8:ec:f6:11:8b:02:1a:5a:4c:d4:e9:d4:13:8d:ff:29:71`)
	if _, err := a.Open(nil, p5[:13], p5[13:], nil); !errors.Is(err, ErrAuth) {
		t.Errorf("F.4 Test 5: err = %v, want ErrAuth", err)
	}
	// Test 6: decrypts; the nonce/counter mismatch is the Check-In layer's to find
	p6 := hx(`06:34:67:6e:a6:e0:70:7b:7a:d7:81:4f:f8:29:5b:18:d1:9a:23:b2:e4:fa:df:82:92:53:51:7f:f3
		:c9:1d:8d:47:84:2e:41:02:3c:03:ad:66:ac:4d:ca:72:47:e0:e4:c6:6b:d9:d3:99:13:e2:3d:82:3
		2:b9:61:fa:92:26`)
	pt, err := a.Open(nil, p6[:13], p6[13:], nil)
	if err != nil || !bytes.Equal(pt, append([]byte{0x0b, 0, 0, 0}, "This is a longer longer string"...)) {
		t.Errorf("F.4 Test 6: Open = %q, %v", pt, err)
	}
}

func TestAEADNegative(t *testing.T) {
	key := hx("d9:0e:13:18:0d:00:ba:ad:d2:0c:f5:ed:49:13:d3:ff")
	a, _ := NewAEAD(key)
	nonce := make([]byte, AEADNonceSize)
	aad := []byte("header")
	sealed := a.Seal(nil, nonce, []byte("payload"), aad)

	for name, c := range map[string]struct{ nonce, ct, aad []byte }{
		"wrong tag":          {nonce, flip(sealed, len(sealed)-1), aad},
		"wrong ciphertext":   {nonce, flip(sealed, 0), aad},
		"wrong aad":          {nonce, sealed, []byte("headex")},
		"missing aad":        {nonce, sealed, nil},
		"wrong nonce":        {flip(nonce, 12), sealed, aad},
		"truncated":          {nonce, sealed[:len(sealed)-1], aad},
		"shorter than a tag": {nonce, sealed[:AEADMICSize-1], aad},
		"empty":              {nonce, nil, aad},
	} {
		if pt, err := a.Open(nil, c.nonce, c.ct, c.aad); err == nil {
			t.Errorf("%s: Open succeeded with %x", name, pt)
		}
	}
	if _, err := a.Open(nil, nonce[:12], sealed, aad); !errors.Is(err, ErrInvalid) {
		t.Errorf("short nonce: err = %v", err)
	}
	// TestChipCryptoPAL.cpp TestAES_CCM_128EncryptInvalidNonceLen (line 649), ...InvalidTagLen (678)
	b, _ := aes.NewCipher(key)
	if _, err := newCCM(b, 13, AEADNonceSize); !errors.Is(err, ErrInvalid) {
		t.Errorf("13-byte tag: err = %v", err)
	}
	if _, err := newCCM(b, AEADMICSize, 0); !errors.Is(err, ErrInvalid) {
		t.Errorf("empty nonce: err = %v", err)
	}
	if _, err := NewAEAD(key[:15]); !errors.Is(err, ErrInvalid) {
		t.Errorf("15-byte key: err = %v", err)
	}
	if _, err := PrivacyEncrypt(key, nil, nonce[:12]); !errors.Is(err, ErrInvalid) {
		t.Errorf("privacy short nonce: err = %v", err)
	}

	// a failed Open leaves no plaintext behind in dst
	buf := append([]byte(nil), sealed...)
	if _, err := a.Open(buf[:0], nonce, flip(buf, 0), aad); err == nil {
		t.Fatal("tampered ciphertext opened")
	}
	if !bytes.Equal(buf[:7], make([]byte, 7)) {
		t.Errorf("failed Open left %x in dst", buf[:7])
	}
	// in place
	in := append([]byte("payload"), make([]byte, AEADMICSize)...)
	out := a.Seal(in[:0], nonce, in[:7], aad)
	if !bytes.Equal(out, sealed) {
		t.Errorf("in-place Seal = %x", out)
	}
	pt, err := a.Open(out[:0], nonce, out, aad)
	if err != nil || string(pt) != "payload" {
		t.Errorf("in-place Open = %q, %v", pt, err)
	}
}

func flip(b []byte, i int) []byte {
	c := append([]byte(nil), b...)
	c[i] ^= 1
	return c
}
