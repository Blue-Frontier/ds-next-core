package dnsres

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/Blue-Frontier/ds-core-go/config"
)

// ---- helpers -------------------------------------------------------------

// flipDNS is a UDP DNS server whose canned answer can change between queries.
// hold delays every reply, which gives a burst of stale hits time to arrive
// before the first refresh answers.
type flipDNS struct {
	pc net.PacketConn

	mu    sync.Mutex
	cfg   testConfig
	count int
	hold  time.Duration
}

func startFlipUDPDNS(t *testing.T, cfg testConfig) *flipDNS {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("udp listen: %v", err)
	}
	t.Cleanup(func() { pc.Close() })

	f := &flipDNS{pc: pc, cfg: cfg}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, raddr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			f.mu.Lock()
			cfg, hold := f.cfg, f.hold
			f.count++
			f.mu.Unlock()
			if hold > 0 {
				time.Sleep(hold)
			}
			_, _ = pc.WriteTo(dnsWireResponse(buf[:n], cfg), raddr)
		}
	}()
	return f
}

func (f *flipDNS) addr() string { return f.pc.LocalAddr().String() }

func (f *flipDNS) set(cfg testConfig) {
	f.mu.Lock()
	f.cfg = cfg
	f.mu.Unlock()
}

func (f *flipDNS) delay(d time.Duration) {
	f.mu.Lock()
	f.hold = d
	f.mu.Unlock()
}

func (f *flipDNS) queries() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.count
}

// udpTestProvider builds one UDP provider speaking to addr.
func udpTestProvider(t *testing.T, addr string) *Provider {
	t.Helper()
	host, port := splitHostPortS(addr)
	p, err := newProvider("unit", &config.DNSProvider{Server: host, Port: atoi(port)}, nil, discardLogger())
	if err != nil || p == nil {
		t.Fatalf("newProvider: %v %v", p, err)
	}
	return p
}

// tcpTestProvider builds one TCP provider speaking to addr.
func tcpTestProvider(t *testing.T, addr string) *Provider {
	t.Helper()
	host, port := splitHostPortS(addr)
	p, err := newProvider("tcp", &config.DNSProvider{Server: host, Port: atoi(port), Type: "tcp"}, nil, discardLogger())
	if err != nil || p == nil {
		t.Fatalf("newProvider: %v %v", p, err)
	}
	return p
}

// ageCache pretends the cached answer of host was fetched age ago, so a test
// reaches the stale and expired states without waiting for real TTLs.
func ageCache(t *testing.T, p *Provider, host string, family int, age time.Duration) {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.cache.get(cacheKey(host, family))
	if e == nil {
		t.Fatalf("no cache entry for %s", host)
	}
	e.fetchedAt = time.Now().Add(-age)
}

// cachedIPs returns the addresses of the cached answer of host.
func cachedIPs(p *Provider, host string, family int) []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if e := p.cache.get(cacheKey(host, family)); e != nil {
		return e.choice.orderedList()
	}
	return nil
}

// waitRefreshDone blocks until no background refresh is in flight.
func waitRefreshDone(t *testing.T, p *Provider) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		p.mu.Lock()
		busy := len(p.refreshing)
		p.mu.Unlock()
		if busy == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("background refresh did not finish")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// ---- TTL parsing ---------------------------------------------------------

// TestMinTTL: the answer's validity is the smallest TTL of the records of the
// queried type, and a missing or zero TTL means "never expires".
func TestMinTTL(t *testing.T) {
	resp := &response{answers: []answer{
		{typ: typeA, ttl: 120},
		{typ: typeA, ttl: 30},
		{typ: typeAAAA, ttl: 5}, // other type: must not shorten the A answer
	}}
	if ttl, ok := resp.minTTL(typeA); !ok || ttl != 30*time.Second {
		t.Fatalf("minTTL(A) = %v %v, want 30s", ttl, ok)
	}
	if ttl, ok := resp.minTTL(typeAAAA); !ok || ttl != 5*time.Second {
		t.Fatalf("minTTL(AAAA) = %v %v, want 5s", ttl, ok)
	}
	if _, ok := resp.minTTL(28 + 1); ok {
		t.Fatal("minTTL must not answer for a type the response lacks")
	}

	zero := &response{answers: []answer{{typ: typeA, ttl: 0}}}
	if _, ok := zero.minTTL(typeA); ok {
		t.Fatal("TTL 0 must be treated as no TTL")
	}
	if got := answerTTL(nil, typeA); got != 0 {
		t.Fatalf("answerTTL(nil) = %v, want 0", got)
	}
}

// TestMinTTLParsesWireAndJSON covers both DoH payload shapes: the TTL must
// survive decoding in either one.
func TestMinTTLParsesWireAndJSON(t *testing.T) {
	wire, err := parseResponse(dnsWireResponse(encodeQuery("a.example", typeA), testConfig{
		replyA: []string{"192.0.2.1"}, ttl: 45,
	}))
	if err != nil {
		t.Fatalf("parseResponse: %v", err)
	}
	if ttl, ok := wire.minTTL(typeA); !ok || ttl != 45*time.Second {
		t.Fatalf("wire ttl = %v %v, want 45s", ttl, ok)
	}

	js, err := parseDohJSON([]byte(`{"Status":0,"Answer":[{"name":"a.example","type":1,"TTL":7,"data":"192.0.2.1"}]}`))
	if err != nil {
		t.Fatalf("parseDohJSON: %v", err)
	}
	if ttl, ok := js.minTTL(typeA); !ok || ttl != 7*time.Second {
		t.Fatalf("json ttl = %v %v, want 7s", ttl, ok)
	}
}

// ---- cache behaviour -----------------------------------------------------

// TestFreshAnswerComesFromCache: inside the TTL the answer is served without
// touching the transport, and a TTL-less answer keeps the old never-expire
// behaviour.
func TestFreshAnswerComesFromCache(t *testing.T) {
	cases := []struct {
		name string
		ttl  uint32
	}{
		{"within ttl", 60},
		{"no ttl", 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := startFlipUDPDNS(t, testConfig{replyA: []string{"192.0.2.1"}, ttl: c.ttl})
			p := udpTestProvider(t, f.addr())
			ctx := context.Background()
			for i := 0; i < 3; i++ {
				ips, err := p.lookup(ctx, "fresh.example", 0)
				if err != nil || len(ips) != 1 || ips[0].String() != "192.0.2.1" {
					t.Fatalf("lookup %d: %v %v", i, ips, err)
				}
			}
			if got := f.queries(); got != 1 {
				t.Fatalf("transport queries = %d, want 1 (the answer never expired)", got)
			}
		})
	}
}

// TestStaleAnswerServedAndRefreshed: past the TTL the old answer is returned at
// once and a background refresh replaces it.
func TestStaleAnswerServedAndRefreshed(t *testing.T) {
	f := startFlipUDPDNS(t, testConfig{replyA: []string{"192.0.2.1"}, ttl: 60})
	p := udpTestProvider(t, f.addr())
	ctx := context.Background()

	if _, err := p.lookup(ctx, "stale.example", 0); err != nil {
		t.Fatalf("warm lookup: %v", err)
	}
	ageCache(t, p, "stale.example", 0, 10*time.Minute) // past 60s, inside 24h
	f.set(testConfig{replyA: []string{"192.0.2.2"}, ttl: 60})

	ips, err := p.lookup(ctx, "stale.example", 0)
	if err != nil {
		t.Fatalf("stale lookup: %v", err)
	}
	if len(ips) != 1 || ips[0].String() != "192.0.2.1" {
		t.Fatalf("stale lookup = %v, want the old answer 192.0.2.1", ips)
	}

	waitRefreshDone(t, p)
	if got := cachedIPs(p, "stale.example", 0); len(got) != 1 || got[0] != "192.0.2.2" {
		t.Fatalf("refreshed cache = %v, want 192.0.2.2", got)
	}
	if got := f.queries(); got != 2 {
		t.Fatalf("transport queries = %d, want 2 (warm-up + one refresh)", got)
	}
}

// TestExpiredAnswerQueriesFirst: past the stale window the lookup waits for a
// live answer instead of serving the old one.
func TestExpiredAnswerQueriesFirst(t *testing.T) {
	f := startFlipUDPDNS(t, testConfig{replyA: []string{"192.0.2.1"}, ttl: 60})
	p := udpTestProvider(t, f.addr())
	ctx := context.Background()

	if _, err := p.lookup(ctx, "old.example", 0); err != nil {
		t.Fatalf("warm lookup: %v", err)
	}
	ageCache(t, p, "old.example", 0, 60*time.Second+staleWindow+time.Hour)
	f.set(testConfig{replyA: []string{"192.0.2.3"}, ttl: 60})

	ips, err := p.lookup(ctx, "old.example", 0)
	if err != nil {
		t.Fatalf("expired lookup: %v", err)
	}
	if len(ips) != 1 || ips[0].String() != "192.0.2.3" {
		t.Fatalf("expired lookup = %v, want the fresh answer 192.0.2.3", ips)
	}
	if got := cachedIPs(p, "old.example", 0); len(got) != 1 || got[0] != "192.0.2.3" {
		t.Fatalf("cache after refresh = %v, want 192.0.2.3", got)
	}
}

// TestStaleAnswerSurvivesFailedRefresh: a background refresh that fails leaves
// the stale answer in place instead of emptying the cache.
func TestStaleAnswerSurvivesFailedRefresh(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tcp listen: %v", err)
	}
	addr := ln.Addr().String()
	go serveFrameListener(ln, nil, testConfig{replyA: []string{"198.51.100.7"}, ttl: 60}, nil)
	p := tcpTestProvider(t, addr)
	ctx := context.Background()

	if _, err := p.lookup(ctx, "fail.example", 0); err != nil {
		t.Fatalf("warm lookup: %v", err)
	}
	ageCache(t, p, "fail.example", 0, 10*time.Minute)
	ln.Close() // every later query is refused

	ips, err := p.lookup(ctx, "fail.example", 0)
	if err != nil || len(ips) != 1 || ips[0].String() != "198.51.100.7" {
		t.Fatalf("stale lookup after the server died = %v %v", ips, err)
	}
	waitRefreshDone(t, p)
	if got := cachedIPs(p, "fail.example", 0); len(got) != 1 || got[0] != "198.51.100.7" {
		t.Fatalf("failed refresh replaced the cache with %v", got)
	}
}

// TestExpiredAnswerSurvivesFailedQuery: past the stale window a failing query
// still yields the old answer rather than an error.
func TestExpiredAnswerSurvivesFailedQuery(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tcp listen: %v", err)
	}
	addr := ln.Addr().String()
	go serveFrameListener(ln, nil, testConfig{replyA: []string{"198.51.100.8"}, ttl: 60}, nil)
	p := tcpTestProvider(t, addr)
	ctx := context.Background()

	if _, err := p.lookup(ctx, "gone.example", 0); err != nil {
		t.Fatalf("warm lookup: %v", err)
	}
	ageCache(t, p, "gone.example", 0, 60*time.Second+staleWindow+time.Hour)
	ln.Close()

	ips, err := p.lookup(ctx, "gone.example", 0)
	if err != nil {
		t.Fatalf("aged-out answer must not turn into an error: %v", err)
	}
	if len(ips) != 1 || ips[0].String() != "198.51.100.8" {
		t.Fatalf("fallback answer = %v, want 198.51.100.8", ips)
	}
}

// ---- family keying -------------------------------------------------------

// TestFamilyCacheIsolation: A and AAAA answers of one host must not overwrite
// each other, and family 0 still shares the A entry.
func TestFamilyCacheIsolation(t *testing.T) {
	f := startFlipUDPDNS(t, testConfig{
		replyA:   []string{"192.0.2.10"},
		replyAAA: []string{"2001:db8::10"},
		ttl:      60,
	})
	p := udpTestProvider(t, f.addr())
	ctx := context.Background()

	v4, err := p.lookup(ctx, "dual.example", 4)
	if err != nil || len(v4) != 1 || v4[0].String() != "192.0.2.10" {
		t.Fatalf("A lookup = %v %v", v4, err)
	}
	v6, err := p.lookup(ctx, "dual.example", 6)
	if err != nil || len(v6) != 1 || v6[0].String() != "2001:db8::10" {
		t.Fatalf("AAAA lookup = %v %v", v6, err)
	}
	// family 0 means A: it must hit the A entry, not the AAAA one.
	v4again, err := p.lookup(ctx, "dual.example", 0)
	if err != nil || len(v4again) != 1 || v4again[0].String() != "192.0.2.10" {
		t.Fatalf("A lookup through family 0 = %v %v", v4again, err)
	}
	if got := f.queries(); got != 2 {
		t.Fatalf("transport queries = %d, want 2 (one per family)", got)
	}
}

// TestCountFindsEntryForHost: dial feedback arrives without a family and must
// still reach the cached answer of that host.
func TestCountFindsEntryForHost(t *testing.T) {
	f := startFlipUDPDNS(t, testConfig{replyA: []string{"192.0.2.11", "192.0.2.12"}, ttl: 60})
	p := udpTestProvider(t, f.addr())
	ctx := context.Background()

	if _, err := p.lookup(ctx, "note.example", 4); err != nil {
		t.Fatalf("lookup: %v", err)
	}
	p.count("note.example", "192.0.2.11", true)
	if got := cachedIPs(p, "note.example", 4); got[0] != "192.0.2.12" {
		t.Fatalf("the failing address should sink, got %v", got)
	}
}

// ---- single flight -------------------------------------------------------

// TestStaleRefreshIsSingleFlight: a burst of stale hits runs one refresh, not
// one query per request.
func TestStaleRefreshIsSingleFlight(t *testing.T) {
	f := startFlipUDPDNS(t, testConfig{replyA: []string{"192.0.2.20"}, ttl: 60})
	p := udpTestProvider(t, f.addr())
	ctx := context.Background()

	if _, err := p.lookup(ctx, "burst.example", 0); err != nil {
		t.Fatalf("warm lookup: %v", err)
	}
	ageCache(t, p, "burst.example", 0, 10*time.Minute)
	f.delay(200 * time.Millisecond)

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := p.lookup(ctx, "burst.example", 0); err != nil {
				t.Errorf("stale lookup: %v", err)
			}
		}()
	}
	wg.Wait()
	waitRefreshDone(t, p)

	if got := f.queries(); got != 2 {
		t.Fatalf("transport queries = %d, want 2 (warm-up + one shared refresh)", got)
	}
}

// ---- preset --------------------------------------------------------------

// TestPresetAnswerHasNoTTL: preset addresses are configuration, so they never
// expire and never reach a transport.
func TestPresetAnswerHasNoTTL(t *testing.T) {
	r := testResolver(t, &config.Server{
		PreSetIPList: map[string]config.IPList{"preset.example": {"10.0.0.9"}},
	})
	p := r.preset
	ctx := context.Background()

	if _, err := p.lookup(ctx, "preset.example", 0); err != nil {
		t.Fatalf("lookup: %v", err)
	}
	p.mu.Lock()
	e := p.cache.get(cacheKey("preset.example", 0))
	p.mu.Unlock()
	if e == nil || e.ttl != 0 {
		t.Fatalf("preset entry = %+v, want ttl 0", e)
	}
	if e.state(time.Now().Add(100*24*time.Hour)) != cacheFresh {
		t.Fatal("a preset answer must never expire")
	}
	if got := p.counted(); got != 0 {
		t.Fatalf("preset lookup touched a transport %d times", got)
	}
}
