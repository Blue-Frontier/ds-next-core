package proxy

import (
	"reflect"
	"testing"
	"time"

	"github.com/Blue-Frontier/ds-core-go/config"
)

// The winner is a hint with a deadline, and a failing one is dropped at once.
func TestRaceMemoryExpiresAndForgets(t *testing.T) {
	var s Server
	if got := s.raceRemembered("example.com"); got != strategyAuto {
		t.Fatalf("empty memory = %q", got)
	}

	s.raceRemember("example.com", strategySNI, 20*time.Millisecond)
	if got := s.raceRemembered("example.com"); got != strategySNI {
		t.Fatalf("remembered = %q, want sni", got)
	}
	time.Sleep(30 * time.Millisecond)
	if got := s.raceRemembered("example.com"); got != strategyAuto {
		t.Fatalf("expired memory = %q, want none", got)
	}

	s.raceRemember("example.com", strategyECH, time.Minute)
	s.raceForget("example.com")
	if got := s.raceRemembered("example.com"); got != strategyAuto {
		t.Fatalf("forgotten memory = %q, want none", got)
	}
}

// The switch stays off by default, and the configured order is kept while
// unknown names are ignored.
func TestNewRaceStateDefaults(t *testing.T) {
	off := newRaceState(config.TransportRace{})
	if off.enabled || off.strategies != nil {
		t.Fatalf("default state = %+v, want disabled", off)
	}

	on := newRaceState(config.TransportRace{Enabled: true})
	if !on.enabled || on.memory != raceDefaultMemory || len(on.strategies) != 0 {
		t.Fatalf("defaults = %+v", on)
	}

	named := newRaceState(config.TransportRace{
		Enabled:       true,
		Strategies:    config.StringList{"Direct", "ech", "bogus"},
		MemorySeconds: 7,
	})
	if want := []strategy{strategyDirect, strategyECH}; !reflect.DeepEqual(named.strategies, want) {
		t.Fatalf("strategies = %v, want %v", named.strategies, want)
	}
	if named.memory != 7*time.Second {
		t.Fatalf("memory = %v", named.memory)
	}
}
