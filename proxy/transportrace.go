package proxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/Blue-Frontier/ds-core-go/config"
	"github.com/Blue-Frontier/ds-core-go/hostmatch"
	"github.com/Blue-Frontier/ds-core-go/rules"
)

// strategy names one upstream handshake policy.
//
// The kernel used to derive the policy from the rule alone: ECH when the host
// has a configuration, otherwise the rule's sni, otherwise the real name. That
// is a decision made from what the configuration *says*, not from what the
// network *accepts* — and a disguised name is often the very thing that gets
// reset. Racing the candidates answers the question by trying it.
type strategy string

const (
	// strategyAuto is the historical single policy, kept as the default: ECH
	// when available, otherwise the rule's disguise, otherwise the real name.
	strategyAuto   strategy = ""
	strategyECH    strategy = "ech"
	strategySNI    strategy = "sni"
	strategyDirect strategy = "direct"
)

// raceDefaultMemory is how long a winner is reused before the host races again.
// Five minutes is short enough to notice a network change and long enough that
// a page's assets do not each pay for the race.
const raceDefaultMemory = 300 * time.Second

// raceState is the compiled form of "server.setting.transportRace".
type raceState struct {
	enabled    bool
	strategies []strategy
	memory     time.Duration
}

func newRaceState(cfg config.TransportRace) raceState {
	st := raceState{enabled: bool(cfg.Enabled), memory: raceDefaultMemory}
	if cfg.MemorySeconds > 0 {
		st.memory = time.Duration(cfg.MemorySeconds) * time.Second
	}
	if !st.enabled {
		return st
	}
	for _, name := range cfg.Strategies {
		switch s := strategy(strings.ToLower(strings.TrimSpace(name))); s {
		case strategyECH, strategySNI, strategyDirect:
			st.strategies = append(st.strategies, s)
		}
	}
	return st
}

// dialPolicy is one dial's handshake choice. note lets a failed attempt demote
// the address in the DNS preference; a racing candidate suppresses it, because
// a handshake the network refuses says nothing about the address itself.
type dialPolicy struct {
	strategy strategy
	note     bool
}

// raceMemory remembers which strategy won for a host and until when.
type raceMemory struct {
	strategy strategy
	until    time.Time
}

// raceRemembered returns the remembered winner, or strategyAuto when the host
// has none or the memory expired.
func (s *Server) raceRemembered(host string) strategy {
	s.raceMu.Lock()
	defer s.raceMu.Unlock()
	entry, ok := s.raceMem[host]
	if !ok {
		return strategyAuto
	}
	if time.Now().After(entry.until) {
		delete(s.raceMem, host)
		return strategyAuto
	}
	return entry.strategy
}

// raceRemember records the winner for the configured window.
func (s *Server) raceRemember(host string, won strategy, memory time.Duration) {
	if host == "" || won == strategyAuto {
		return
	}
	if memory <= 0 {
		memory = raceDefaultMemory
	}
	s.raceMu.Lock()
	if s.raceMem == nil {
		s.raceMem = make(map[string]raceMemory)
	}
	s.raceMem[host] = raceMemory{strategy: won, until: time.Now().Add(memory)}
	s.raceMu.Unlock()
}

// raceForget drops a winner that stopped working. One failure is enough: the
// caller races again immediately, so keeping a failing winner would only cost
// every later request a doomed dial first.
func (s *Server) raceForget(host string) {
	s.raceMu.Lock()
	delete(s.raceMem, host)
	s.raceMu.Unlock()
}

// raceCandidates lists the strategies worth trying for this host, in the
// configured order, filtered to what the host and its rule actually allow.
func (s *Server) raceCandidates(ctx context.Context, host string, action rules.Action, matched bool) []strategy {
	st := s.st()
	configured := st.race.strategies
	if len(configured) == 0 {
		configured = []strategy{strategyECH, strategySNI, strategyDirect}
	}

	applicable := map[strategy]bool{strategyDirect: true}
	if matched && strings.TrimSpace(action.Rule.SNI) != "" &&
		hostmatch.Normalize(action.Rule.SNI) != hostmatch.Normalize(host) {
		applicable[strategySNI] = true
	}
	// The ECH probe costs a DNS lookup, so it only runs when a candidate could
	// actually use the answer.
	for _, cand := range configured {
		if cand == strategyECH {
			if len(s.echConfigList(ctx, host)) > 0 {
				applicable[strategyECH] = true
			}
			break
		}
	}

	out := make([]strategy, 0, len(configured))
	for _, cand := range configured {
		if applicable[cand] {
			out = append(out, cand)
			delete(applicable, cand) // a repeated name in the config must not double-dial
		}
	}
	return out
}

// raceTransports dials every candidate at once and keeps the first usable
// connection. Losers are cancelled; their sockets are closed and their
// goroutines drained before this returns, so a lost race leaves nothing behind.
func (s *Server) raceTransports(ctx context.Context, host, port, scheme string, action rules.Action, matched bool) (net.Conn, string, strategy, error) {
	candidates := s.raceCandidates(ctx, host, action, matched)
	if len(candidates) == 0 {
		// The configuration filtered every strategy out; the historical policy
		// is still the sane answer rather than failing the request.
		return s.dialUpstreamWith(ctx, host, port, scheme, action, matched,
			dialPolicy{strategy: strategyAuto, note: true})
	}
	if len(candidates) == 1 {
		// Nothing to race against: the only candidate runs with the DNS
		// preference intact.
		return s.dialUpstreamWith(ctx, host, port, scheme, action, matched,
			dialPolicy{strategy: candidates[0], note: true})
	}

	started := time.Now()
	rctx, cancel := context.WithCancel(ctx)
	defer cancel()

	type outcome struct {
		strategy strategy
		conn     net.Conn
		ip       string
		err      error
	}
	results := make(chan outcome, len(candidates))
	for _, cand := range candidates {
		go func(cand strategy) {
			conn, ip, effective, err := s.dialUpstreamWith(rctx, host, port, scheme, action, matched,
				dialPolicy{strategy: cand, note: false})
			results <- outcome{strategy: effective, conn: conn, ip: ip, err: err}
		}(cand)
	}

	var (
		winner   net.Conn
		winnerIP string
		wonWith  strategy
		errs     []error
	)
	for range candidates {
		r := <-results
		switch {
		case r.err == nil && winner == nil && r.conn != nil:
			winner, winnerIP, wonWith = r.conn, r.ip, r.strategy
			// Stop the rest: their dials and handshakes abort on the context,
			// and any socket that still arrives is closed in the drain below.
			cancel()
		case r.conn != nil:
			r.conn.Close() // a second usable connection; discard it
		}
		if r.err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", r.strategy, r.err))
		}
	}
	if winner == nil {
		// Every candidate failed, so no strategy is to blame: the preset list is
		// the common denominator and the next request should skip it, exactly
		// like the single-policy path does after its own failure.
		if s.st().dns.UsesPreset(host) {
			s.markPresetDead(host)
		}
		if len(errs) == 0 {
			return nil, "", "", errors.New("transport race: no candidate connected")
		}
		return nil, "", "", errors.Join(errs...)
	}
	s.Log.Debug("transport race won", "host", host, "strategy", string(wonWith),
		"ms", time.Since(started).Milliseconds())
	return winner, winnerIP, wonWith, nil
}
