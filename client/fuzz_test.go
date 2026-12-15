package client

import (
	"testing"
	"time"

	"github.com/Domktorymysli/vclu-loom/im"
	"github.com/Domktorymysli/vclu-loom/internal/stacktest"
)

// FuzzAssembler: arbitrary ReportData chunks never panic, and what comes out is bounded and
// every value is one decodable element.
func FuzzAssembler(f *testing.F) {
	f.Add(crafted("valid", true, false), crafted("noattr", false, false))
	f.Add(enc(f, im.ReportData{AttributeReports: generate([]step{s("C*")})[:20], MoreChunked: true}),
		enc(f, im.ReportData{AttributeReports: generate([]step{s("A"), s("C|e")})}))
	f.Fuzz(func(t *testing.T, a, b []byte) {
		var asm assembler
		for _, p := range [][]byte{a, b} {
			rd, err := im.DecodeReportData(p)
			if err != nil {
				continue
			}
			if asm.add(&rd) != nil {
				return
			}
		}
		rep, err := asm.finish()
		if err != nil {
			return
		}
		for _, v := range rep.Attributes {
			if v.Status == nil {
				if _, err := v.Reader(); err != nil {
					t.Fatalf("undecodable value %x", v.Data)
				}
			}
		}
	})
}

// FuzzResponses: a device answers a read, a subscription, an invoke and a write with arbitrary
// messages of any opcode; the client never panics, every operation ends, and no exchange is
// left once time has passed.
func FuzzResponses(f *testing.F) {
	f.Add(im.OpReportData, crafted("valid", false, false), im.OpStatusResponse, []byte{0x15, 0x24, 0x00, 0x00, 0x18})
	f.Add(im.OpReportData, crafted("valid", false, true), im.OpSubscribeResponse, []byte{0x15, 0x26, 0x00, 0x01, 0, 0, 0, 0x25, 0x02, 0x0A, 0x00, 0x18})
	f.Add(im.OpInvokeResponse, []byte{0x15, 0x28, 0x00, 0x36, 0x01, 0x18, 0x18}, uint8(0), []byte(nil))
	f.Fuzz(func(t *testing.T, op1 uint8, p1 []byte, op2 uint8, p2 []byte) {
		x := newWorld(t)
		x.script(func(uint8, []byte) []stacktest.Msg {
			return []stacktest.Msg{{Opcode: op1, Payload: p1}, {Opcode: op2, Payload: p2}}
		})
		ended := 0
		_, _ = x.e.Read(x.sess, im.ReadRequest{AttributeRequests: []im.AttributePath{path(1, testCluster, 0)}}, func(Report, error) { ended++ })
		_, _ = x.e.Invoke(x.sess, Command{Endpoint: 1, Cluster: testCluster, Command: cmdEcho}, func(InvokeResult, error) { ended++ })
		_, _ = x.e.Write(x.sess, []AttributeWrite{{Endpoint: 1, Cluster: testCluster, Attribute: attrInt32u, Data: []byte{0x04, 1}}}, 0,
			func([]im.AttributeStatus, error) { ended++ })
		sub, _ := x.subscribe(subReq(path(1, testCluster, 0)), true)
		x.w.Run(time.Minute)
		sub.Close()
		x.w.Run(5 * time.Minute)
		if ended != 3 {
			t.Fatalf("%d of 3 operations ended", ended)
		}
		if n := x.ctrl.Ex.Count(); n != 0 {
			t.Fatalf("%d exchanges left", n)
		}
	})
}
