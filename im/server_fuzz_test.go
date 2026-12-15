package im_test

import (
	"testing"

	"github.com/Domktorymysli/vclu-loom/im"
)

// Arbitrary requests against the mock model: no panic, every report chunk fits
// MaxPayload, a response is produced or an error Status.
func FuzzServer(f *testing.F) {
	for _, m := range []interface{ Encode() ([]byte, error) }{
		im.ReadRequest{AttributeRequests: []im.AttributePath{{}}, FabricFiltered: true},
		im.ReadRequest{AttributeRequests: []im.AttributePath{ap(1, testCluster, attrA)}, EventRequests: []im.EventPath{{}}},
		wreq(wdata(ap(1, testCluster, attrA), 1)),
		im.InvokeRequest{InvokeRequests: []im.CommandData{cmd(1, cmdResponse, nil)}},
	} {
		b, _ := m.Encode()
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		m, _ := testModel()
		s := newServer(m)
		for _, sd := range []struct{ fabric uint8 }{{0}, {1}} {
			subject := pase
			subject.FabricIndex = sd.fabric
			if req, err := im.DecodeReadRequest(b); err == nil {
				var chunks [][]byte
				if rep, err := s.Read(&im.Context{Subject: subject}, req); err == nil {
					chunks, _ = rep.Messages()
				}
				for _, c := range chunks {
					if len(c) > im.MaxPayload {
						t.Fatalf("chunk of %d bytes", len(c))
					}
					if _, derr := im.DecodeReportData(c); derr != nil {
						t.Fatalf("own report does not decode: %v", derr)
					}
				}
			}
			if req, err := im.DecodeWriteRequest(b); err == nil {
				if resp, err := s.Write(&im.Context{Subject: subject}, req); err == nil {
					if _, err := resp.Encode(); err != nil {
						t.Fatal(err)
					}
				}
			}
			if req, err := im.DecodeInvokeRequest(b); err == nil {
				if resp, _, err := s.Invoke(&im.Context{Subject: subject}, req); err == nil {
					if _, err := resp.Encode(); err != nil {
						t.Fatal(err)
					}
				}
			}
		}
	})
}
