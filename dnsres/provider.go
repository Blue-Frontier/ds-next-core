package dnsres

import (
	"cmp"
	"context"
	"crypto/x509"
	"errors"
	"log/slog"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Blue-Frontier/ds-core-go/config"
	"github.com/Blue-Frontier/ds-core-go/hostmatch"
)

// dotPort is the default DNS-over-TLS port (RFC 7858).
const dotPort = 853

// Cache timing. Answers carry their own TTL; one that ran out is still served
// while a refresh runs in the background ("stale-while-revalidate"), so the
// first request after the expiry never waits for a query that may time out.
// The window bounds how long a known-dead answer lives: past it the answer is
// only a fallback for a failed query, never the primary answer.
const (
	staleWindow    = 24 * time.Hour
	refreshTimeout = 10 * time.Second
)

// cacheState says how usable the cached answer of one host+family still is.
type cacheState int

const (
	cacheMiss cacheState = iota
	cacheFresh
	cacheStale
	cacheExpired
)

// dnsEntry is the cached answer of one host+family: the candidate list plus the
// TTL bookkeeping that decides whether it may still be served.
type dnsEntry struct {
	choice    *ipChoice
	fetchedAt time.Time
	ttl       time.Duration // 0 = the answer carried no TTL and never expires
}

// state classifies the entry at now.
func (e *dnsEntry) state(now time.Time) cacheState {
	if e.ttl <= 0 {
		// TTL missing or 0: keep the behaviour from before TTLs were tracked.
		return cacheFresh
	}
	age := now.Sub(e.fetchedAt)
	switch {
	case age < e.ttl:
		return cacheFresh
	case age < e.ttl+staleWindow:
		return cacheStale
	default:
		return cacheExpired
	}
}

// presetEntry is one preSetIpList row.
type presetEntry struct {
	pattern string
	ips     []net.IP
}

// presetIndex holds the shared preSetIpList (longest pattern first).
type presetIndex struct {
	entries []presetEntry
}

func newPresetIndex(lists map[string]config.IPList) *presetIndex {
	p := &presetIndex{}
	for pattern, list := range lists {
		e := presetEntry{pattern: pattern}
		for _, raw := range list {
			if ip := net.ParseIP(strings.TrimSpace(raw)); ip != nil {
				e.ips = append(e.ips, ip)
			}
		}
		if len(e.ips) > 0 {
			p.entries = append(p.entries, e)
		}
	}
	slices.SortStableFunc(p.entries, func(a, b presetEntry) int {
		return cmp.Compare(len(b.pattern), len(a.pattern))
	})
	return p
}

// matchList returns the preset addresses whose pattern matches host, or nil.
func (p *presetIndex) matchList(host string) []net.IP {
	if p == nil {
		return nil
	}
	h := hostmatch.Normalize(host)
	if h == "" {
		return nil
	}
	for _, e := range p.entries {
		if hostmatch.Match(e.pattern, h) {
			return e.ips
		}
	}
	return nil
}

// Provider is one DNS service (DoH / DoT / TCP / UDP / PreSet) with its own
// cache and IP preference state.
type Provider struct {
	// choice persists this provider's per-host verdicts, when caching is on.
	choice *choiceCache
	Name   string
	typ    string

	preset  *presetIndex // checked first, as on the desktop kernel
	cache   *lru         // host+family -> *dnsEntry
	log     *slog.Logger
	rootCAs *x509.CertPool

	server string // bare host, no scheme, no port
	port   int
	family int    // preferred address family of the DNS server connection
	sni    string // SNI rewrite of the DNS connection itself

	doh *dohClient

	mu sync.Mutex

	// refreshing marks the cache keys with a background refresh in flight, so a
	// burst of stale hits runs one query instead of one query per request.
	refreshing map[string]struct{}
	// gen counts network resets. A refresh started before one describes a
	// network that is gone and must not write its answer back.
	gen int

	transportQueries int // test observability: transport hits (guarded by mu)
}

// counted reports how many real transport queries this provider served.
// Test-only observability; cheap enough to keep in production.
func (p *Provider) counted() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.transportQueries
}

// newProvider builds one provider from its configuration; (nil, nil) marks a
// definition without a usable server, (nil, err) a broken one.
func newProvider(name string, conf *config.DNSProvider, rootCAs *x509.CertPool, log *slog.Logger) (*Provider, error) {
	// The desktop kernel strippess all whitespace from the server string
	// before the scheme sniffing.
	raw := strings.ToLower(strings.Join(strings.Fields(conf.StdServer()), ""))
	if raw == "" {
		return nil, nil
	}

	p := &Provider{
		Name:    name,
		cache:   newLRU(conf.CacheSize),
		log:     log,
		family:  conf.Family,
		sni:     conf.SNIOverride(),
		rootCAs: rootCAs,
	}

	typ := classifyType(raw, conf.Type)
	if typ == "" {
		return nil, nil
	}
	p.typ = typ

	var server string
	switch typ {
	case typDoH:
		c, err := newDohClient(raw, p.sni, p.family, rootCAs)
		if err != nil {
			return nil, err
		}
		p.doh = c
		server = c.host()
		p.port = atoi(c.port())
	case typDoT:
		server = strings.TrimPrefix(raw, "tls://")
		server = strings.TrimPrefix(server, "dot://")
		p.port = defaultPortFor(dotPort, conf.Port)
	case typTCP:
		server = strings.TrimPrefix(raw, "tcp://")
		p.port = defaultPortFor(53, conf.Port)
	case typUDP:
		server = strings.TrimPrefix(raw, "udp://")
		p.port = defaultPortFor(53, conf.Port)
	}
	// IPv6 literals may carry bracketed ports; extract them.
	if i := strings.LastIndex(server, "]"); i >= 0 && strings.Contains(server[:i], "[") {
		if h, port, err := net.SplitHostPort(server); err == nil {
			server, p.port = h, atoi(port)
		} else {
			server = strings.Trim(server, "[]")
		}
	} else if !strings.HasPrefix(server, "[") {
		if h, port, err := net.SplitHostPort(server); err == nil && port != "" {
			server, p.port = h, atoi(port)
		}
	}
	server = strings.Trim(server, "[]")
	if net.ParseIP(server) == nil && server == "" {
		return nil, nil
	}
	p.server = server
	if p.family == 0 {
		if ip := net.ParseIP(server); ip != nil && ip.To4() == nil {
			p.family = 6
		}
	}
	return p, nil
}

// classifyType mirrors index.js: an explicit type wins (with the desktop
// kernel's aliases), otherwise the server scheme decides.
func classifyType(server, typ string) string {
	normalize := func(t string) string {
		switch t {
		case "https", "doh", "dns-over-https":
			return typDoH
		case "tls", "dot", "dns-over-tls":
			return typDoT
		case "tcp":
			return typTCP
		case "udp":
			return typUDP
		}
		return ""
	}
	if typ = strings.ToLower(strings.TrimSpace(typ)); typ != "" {
		return normalize(typ)
	}
	switch {
	case strings.HasPrefix(server, "https://") || strings.HasPrefix(server, "http://"):
		return typDoH
	case strings.HasPrefix(server, "tls://") || strings.HasPrefix(server, "dot://"):
		return typDoT
	case strings.HasPrefix(server, "tcp://"):
		return typTCP
	case strings.HasPrefix(server, "udp://"):
		return typUDP
	case strings.Contains(server, "://"):
		// Desktop kernel throws; the Go kernel skips the provider instead.
		return ""
	default:
		return typUDP
	}
}

// defaultPortFor keeps an explicit port and otherwise falls back to def.
func defaultPortFor(def, explicit int) int {
	if explicit > 0 {
		return explicit
	}
	return def
}

// newPreSetProvider builds the static provider of the preSetIpList.
func newPreSetProvider(idx *presetIndex, log *slog.Logger) *Provider {
	return &Provider{
		Name:   "PreSet",
		typ:    typPreSet,
		preset: idx,
		cache:  newLRU(1024),
		log:    log,
	}
}

// describe renders server settings for the startup log.
func (p *Provider) describe() string {
	switch p.typ {
	case typDoH:
		return p.doh.server
	default:
		return net.JoinHostPort(p.server, strconv.Itoa(p.port))
	}
}

// cacheKey names the cache entry of host for family. family 0 and 4 are the
// same query (A) and share an entry. The family belongs in the key because a
// host-only key served an AAAA answer to an A lookup as soon as both were
// cached.
func cacheKey(host string, family int) string {
	if family == 6 {
		return host + "|6"
	}
	return host + "|4"
}

// cacheRead is one cache read: the entry, its addresses already in preference
// order, and the generation it belongs to. Copying the list here keeps the
// candidate state from being walked outside the provider lock.
type cacheRead struct {
	entry *dnsEntry
	ips   []string
	gen   int
	state cacheState
}

// readCache classifies the cached answer of key.
func (p *Provider) readCache(key string) cacheRead {
	p.mu.Lock()
	defer p.mu.Unlock()
	r := cacheRead{gen: p.gen, state: cacheMiss}
	e := p.cache.get(key)
	if e == nil {
		return r
	}
	r.entry, r.ips, r.state = e, e.choice.orderedList(), e.state(time.Now())
	return r
}

// lookup resolves host through preset, cache, then the transport, and honors
// the answer's TTL: a fresh answer comes straight from the cache, a stale one
// is served at once with a background refresh, and an answer past the stale
// window is only a fallback when the query fails. family forces 4 (A) or 6
// (AAAA) when the mapping asks for it; 0 means A (as on the desktop kernel,
// where a missing family resolves IPv4 only).
func (p *Provider) lookup(ctx context.Context, host string, family int) ([]net.IP, error) {
	if p == nil {
		return nil, errors.New("dnsres: nil provider")
	}
	key := cacheKey(host, family)
	c := p.readCache(key)

	switch c.state {
	case cacheFresh:
		return stringsToIPs(c.ips), nil
	case cacheStale:
		// The old answer is still usable. Refreshing it in the background keeps
		// this request from paying for a query that may time out.
		refresh := "already running"
		if p.startRefresh(ctx, key, host, family, c.gen) {
			refresh = "started"
		}
		p.log.Debug("dnsres: stale answer served",
			"dns", p.Name, "host", host, "family", family,
			"ttl", c.entry.ttl, "age", time.Since(c.entry.fetchedAt), "refresh", refresh)
		return stringsToIPs(c.ips), nil
	}

	// Cache miss, or an answer so old that a live one is worth waiting for.
	ips, ttl, err := p.queryTransport(ctx, host, family)
	if err != nil {
		if c.entry == nil {
			return nil, err
		}
		// Never fail a request just because the answer aged out: its addresses
		// are still the best guess we have, and the next lookup retries.
		p.log.Info("dnsres: stale answer kept, query failed",
			"dns", p.Name, "host", host, "err", err)
		return stringsToIPs(c.ips), nil
	}
	if len(ips) == 0 {
		// NXDOMAIN and friends: nothing new to cache. An older answer stays in
		// place, since a provider that lost the name may still recover.
		return nil, nil
	}
	return p.store(key, host, ips, ttl, c.gen), nil
}

// store rebuilds the candidate list for a transport answer and, unless the
// network changed meanwhile, replaces the cached entry with it.
func (p *Provider) store(key, host string, ips []string, ttl time.Duration, gen int) []net.IP {
	// Cache the choice list (real addresses only; fallback to system DNS is
	// the resolver chain's job, not a fake candidate here).
	c := newIPChoice(ips)
	if p.choice != nil {
		if seeded := p.choice.seed(host, ips); len(seeded) > 0 {
			c.stats = seeded
			c.doRank()
		}
		choice := p.choice
		c.onChange = func(ip string, isError bool) { choice.record(host, ip, isError) }
	}
	out := stringsToIPs(c.orderedList())

	p.mu.Lock()
	if p.gen == gen {
		p.cache.set(key, &dnsEntry{choice: c, fetchedAt: time.Now(), ttl: ttl})
	}
	p.mu.Unlock()
	return out
}

// startRefresh queries a stale entry in the background, at most once per cache
// key at a time. It reports whether a refresh was started.
func (p *Provider) startRefresh(parent context.Context, key, host string, family, gen int) bool {
	p.mu.Lock()
	if p.refreshing == nil {
		p.refreshing = map[string]struct{}{}
	}
	if _, busy := p.refreshing[key]; busy {
		p.mu.Unlock()
		return false
	}
	p.refreshing[key] = struct{}{}
	p.mu.Unlock()

	// The refresh belongs to the cache, not to the request that noticed the
	// stale entry: that request's cancellation must not stop it. The timeout
	// keeps a blackholed provider from leaving the goroutine behind.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), refreshTimeout)
	go func() {
		defer cancel()
		ips, ttl, err := p.queryTransport(ctx, host, family)

		p.mu.Lock()
		delete(p.refreshing, key)
		p.mu.Unlock()

		switch {
		case err != nil:
			p.log.Info("dnsres: stale answer refresh failed", "dns", p.Name, "host", host, "err", err)
		case len(ips) == 0:
			p.log.Debug("dnsres: stale answer refresh got no address", "dns", p.Name, "host", host)
		default:
			p.store(key, host, ips, ttl, gen)
			p.log.Debug("dnsres: stale answer refreshed",
				"dns", p.Name, "host", host, "ttl", ttl, "ips", ips)
		}
	}()
	return true
}

// queryTransport consults the preset list, then the transport. The returned
// TTL is 0 when the answer must not expire.
func (p *Provider) queryTransport(ctx context.Context, host string, family int) ([]string, time.Duration, error) {
	// Preset addresses bypass the transport (desktop _lookupWithPreSetIpList).
	if list := p.preset.matchList(host); list != nil {
		ips := make([]string, 0, len(list))
		for _, ip := range list {
			ips = append(ips, ip.String())
		}
		// A preset list is configuration rather than a DNS answer, so there is
		// no TTL to expire it.
		return ips, 0, nil
	}

	switch p.typ {
	case typPreSet:
		// PreSet without a preset entry knows nothing: fall back to the
		// trailing hostname item (desktop DNSOverPreSetIpList._lookup).
		return nil, 0, nil
	}

	p.mu.Lock()
	p.transportQueries++
	p.mu.Unlock()

	qtype := uint16(typeA)
	if family == 6 {
		qtype = typeAAAA
	}
	pkg := encodeQuery(host, qtype)

	var raw []byte
	var err error
	switch p.typ {
	case typUDP:
		raw, err = queryUDP(ctx, p.server, strconv.Itoa(p.port), p.family, pkg)
	case typTCP:
		raw, err = queryTCP(ctx, p.server, strconv.Itoa(p.port), p.family, pkg)
	case typDoT:
		raw, err = queryDoT(ctx, p.server, strconv.Itoa(p.port), p.sni, p.family, p.rootCAs, pkg)
	case typDoH:
		var resp *response
		resp, err = p.doh.queryWire(ctx, pkg)
		if err == nil && resp.truncated {
			// Desktop kernel falls back to the JSON API when the wire
			// format cannot serve this query over this pipe.
			resp, err = p.doh.queryJSON(ctx, host, typeName(qtype))
		}
		if err == nil {
			return answerStrings(resp, qtype), answerTTL(resp, qtype), nil
		}
	}
	if err != nil {
		return nil, 0, err
	}
	resp, err := parseResponse(raw)
	if err != nil {
		return nil, 0, err
	}
	if resp.rcode != 0 {
		return nil, 0, nil // NXDOMAIN & friends: no addresses
	}
	return answerStrings(resp, qtype), answerTTL(resp, qtype), nil
}

// queryRaw runs one query of an arbitrary type and returns the first RDATA of
// that type. It bypasses the address cache: these answers are not addresses.
func (p *Provider) queryRawList(ctx context.Context, host string, qtype uint16) ([][]byte, error) {
	pkg := encodeQuery(host, qtype)

	switch p.typ {
	case typDoH:
		resp, err := p.doh.queryWire(ctx, pkg)
		if err != nil {
			return nil, err
		}
		if resp.truncated || resp.rcode != 0 {
			return nil, nil
		}
		return resp.answerAll(qtype), nil
	}

	var raw []byte
	var err error
	switch p.typ {
	case typUDP:
		raw, err = queryUDP(ctx, p.server, strconv.Itoa(p.port), p.family, pkg)
	case typTCP:
		raw, err = queryTCP(ctx, p.server, strconv.Itoa(p.port), p.family, pkg)
	case typDoT:
		raw, err = queryDoT(ctx, p.server, strconv.Itoa(p.port), p.sni, p.family, p.rootCAs, pkg)
	default:
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	resp, err := parseResponse(raw)
	if err != nil {
		return nil, err
	}
	if resp.rcode != 0 {
		return nil, nil
	}
	return resp.answerAll(qtype), nil
}

// answerStrings extracts the addresses of qtype records, in wire order.
func answerStrings(resp *response, qtype uint16) []string {
	if resp == nil {
		return nil
	}
	return resp.answerIPs(qtype)
}

// answerTTL reports how long the answer of qtype stays valid; 0 means the
// records carried no TTL and the answer may be kept indefinitely.
func answerTTL(resp *response, qtype uint16) time.Duration {
	if resp == nil {
		return 0
	}
	if ttl, ok := resp.minTTL(qtype); ok {
		return ttl
	}
	return 0
}

// count reports a dial result for the choice of host. The verdict arrives with
// the address but not the family it came from, so it is filed under whichever
// family entry holds that address.
func (p *Provider) count(host, ip string, isError bool) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, family := range [...]int{4, 6} {
		if e := p.cache.get(cacheKey(host, family)); e != nil && e.choice.contains(ip) {
			e.choice.count(ip, isError)
			return
		}
	}
}

// typeName names a query type for the DoH JSON API.
func typeName(qtype uint16) string {
	if qtype == typeAAAA {
		return "AAAA"
	}
	return "A"
}

// stringsToIPs converts address strings, skipping unparseable ones.
func stringsToIPs(list []string) []net.IP {
	out := make([]net.IP, 0, len(list))
	for _, s := range list {
		if ip := net.ParseIP(s); ip != nil {
			out = append(out, ip)
		}
	}
	return out
}

// forgetChoices drops cached candidate lists, used when the network changed and
// previous verdicts no longer apply. Bumping the generation also discards the
// answers of refreshes still in flight: they describe the network that just
// went away.
func (p *Provider) forgetChoices() {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.cache = newLRU(0)
	p.gen++
	p.mu.Unlock()
}
