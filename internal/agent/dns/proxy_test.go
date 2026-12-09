package dns

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/faultline-dev/faultline/internal/protocol"
)

func buildTestQuery(id uint16, domain string, qtype uint16) []byte {
	pkt := make([]byte, 12)
	binary.BigEndian.PutUint16(pkt[0:2], id)
	binary.BigEndian.PutUint16(pkt[2:4], 0x0100) // RD=1
	binary.BigEndian.PutUint16(pkt[4:6], 1)      // QDCOUNT=1
	for _, label := range strings.Split(domain, ".") {
		pkt = append(pkt, byte(len(label)))
		pkt = append(pkt, []byte(label)...)
	}
	pkt = append(pkt, 0)
	tail := make([]byte, 4)
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], 1) // IN
	return append(pkt, tail...)
}

func sendDNS(t *testing.T, addr string, query []byte, timeout time.Duration) ([]byte, error) {
	t.Helper()
	conn, err := net.DialTimeout("udp", addr, timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func TestMatchDomain(t *testing.T) {
	if !MatchDomain("*.stripe.com", "api.stripe.com") {
		t.Fatal("expected wildcard match")
	}
	if !MatchDomain("*.stripe.com", "stripe.com.") {
		t.Fatal("expected apex match")
	}
	if MatchDomain("*.stripe.com", "notstripe.com") {
		t.Fatal("unexpected match")
	}
	if !MatchDomain("db.internal", "DB.INTERNAL.") {
		t.Fatal("expected case-insensitive exact match")
	}
}

func TestProxyModesEndToEnd(t *testing.T) {
	// Start mock upstream DNS server that always responds with 9.9.9.9.
	upConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer upConn.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := upConn.ReadFrom(buf)
			if err != nil {
				return
			}
			_, qtype, qEnd, err := parseQuestion(buf[:n])
			if err != nil {
				continue
			}
			resp, _ := buildSpoofResponse(buf[:n], qtype, qEnd, "9.9.9.9")
			_, _ = upConn.WriteTo(resp, addr)
		}
	}()

	proxy := NewProxy("127.0.0.1:0", upConn.LocalAddr().String(), false)
	ctx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		proxy.Close()
	}()

	addr, err := proxy.Start(ctx)
	if err != nil {
		t.Fatalf("proxy.Start: %v", err)
	}

	// 1. Unmatched domain forwards to upstream (9.9.9.9).
	resp, err := sendDNS(t, addr, buildTestQuery(1, "ok.example.com", 1), time.Second)
	if err != nil {
		t.Fatalf("unmatched query failed: %v", err)
	}
	if ip := net.IP(resp[len(resp)-4:]).String(); ip != "9.9.9.9" {
		t.Fatalf("got IP %s, want 9.9.9.9", ip)
	}

	// 2. NXDOMAIN
	if err := proxy.Apply(ctx, protocol.DNSFaultSpec{Match: []string{"*.bad.test"}, Action: "nxdomain"}); err != nil {
		t.Fatalf("Apply nxdomain: %v", err)
	}
	resp, err = sendDNS(t, addr, buildTestQuery(2, "api.bad.test", 1), time.Second)
	if err != nil {
		t.Fatalf("nxdomain query failed: %v", err)
	}
	if rcode := binary.BigEndian.Uint16(resp[2:4]) & 0x000F; rcode != RCodeNXDomain {
		t.Fatalf("got rcode %d, want NXDOMAIN (%d)", rcode, RCodeNXDomain)
	}

	// 3. SERVFAIL
	if err := proxy.Apply(ctx, protocol.DNSFaultSpec{Match: []string{"*.fail.test"}, Action: "servfail"}); err != nil {
		t.Fatalf("Apply servfail: %v", err)
	}
	resp, err = sendDNS(t, addr, buildTestQuery(3, "db.fail.test", 1), time.Second)
	if err != nil {
		t.Fatalf("servfail query failed: %v", err)
	}
	if rcode := binary.BigEndian.Uint16(resp[2:4]) & 0x000F; rcode != RCodeServFail {
		t.Fatalf("got rcode %d, want SERVFAIL (%d)", rcode, RCodeServFail)
	}

	// 4. Spoof
	if err := proxy.Apply(ctx, protocol.DNSFaultSpec{Match: []string{"spoof.test"}, Action: "spoof", SpoofIP: "127.0.0.99"}); err != nil {
		t.Fatalf("Apply spoof: %v", err)
	}
	resp, err = sendDNS(t, addr, buildTestQuery(4, "spoof.test", 1), time.Second)
	if err != nil {
		t.Fatalf("spoof query failed: %v", err)
	}
	if ip := net.IP(resp[len(resp)-4:]).String(); ip != "127.0.0.99" {
		t.Fatalf("got spoof IP %s, want 127.0.0.99", ip)
	}

	// 5. Delay
	if err := proxy.Apply(ctx, protocol.DNSFaultSpec{Match: []string{"slow.test"}, Action: "delay", Delay: "80ms"}); err != nil {
		t.Fatalf("Apply delay: %v", err)
	}
	start := time.Now()
	resp, err = sendDNS(t, addr, buildTestQuery(5, "slow.test", 1), time.Second)
	if err != nil {
		t.Fatalf("delay query failed: %v", err)
	}
	if elapsed := time.Since(start); elapsed < 70*time.Millisecond {
		t.Fatalf("expected delay >= 70ms, got %v", elapsed)
	}
	if ip := net.IP(resp[len(resp)-4:]).String(); ip != "9.9.9.9" {
		t.Fatalf("delay should still forward to upstream, got %s", ip)
	}

	// 6. Timeout
	if err := proxy.Apply(ctx, protocol.DNSFaultSpec{Match: []string{"hang.test"}, Action: "timeout"}); err != nil {
		t.Fatalf("Apply timeout: %v", err)
	}
	if _, err := sendDNS(t, addr, buildTestQuery(6, "hang.test", 1), 120*time.Millisecond); err == nil {
		t.Fatalf("expected timeout error on hang.test")
	}

	// 7. Clear restores pass-through
	if cleared := proxy.Clear(); cleared != 5 {
		t.Fatalf("expected 5 cleared rules, got %d", cleared)
	}
	resp, err = sendDNS(t, addr, buildTestQuery(7, "api.bad.test", 1), time.Second)
	if err != nil {
		t.Fatalf("post-clear query failed: %v", err)
	}
	if ip := net.IP(resp[len(resp)-4:]).String(); ip != "9.9.9.9" {
		t.Fatalf("post-clear expected 9.9.9.9, got %s", ip)
	}
}
