package config

import "testing"

// The transport race is opt-in, and a plain boolean enables it like the other
// switches. The values the kernel needs (candidate order, memory window) come
// straight from the file.
func TestTransportRaceParse(t *testing.T) {
	cfg, err := Parse([]byte(`
{
server: {
  setting: {
    transportRace: {
      enabled: true,
      strategies: ['direct', 'sni'],
      memorySeconds: 60,
    },
  },
},
}
`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	race := cfg.Server.Setting.TransportRace
	if !bool(race.Enabled) {
		t.Fatal("enabled was not read")
	}
	if len(race.Strategies) != 2 || race.Strategies[0] != "direct" || race.Strategies[1] != "sni" {
		t.Fatalf("strategies = %v", race.Strategies)
	}
	if race.MemorySeconds != 60 {
		t.Fatalf("memorySeconds = %d", race.MemorySeconds)
	}

	// Absent means off: the kernel must behave exactly as before.
	plain, err := Parse([]byte(`{"server":{}}`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if plain.Server.Setting.TransportRace.Enabled {
		t.Fatal("transportRace is on by default")
	}

	// A bare true is accepted, with the rest left at their defaults.
	bare, err := Parse([]byte(`{"server":{"setting":{"transportRace":true}}}`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !bool(bare.Server.Setting.TransportRace.Enabled) || bare.Server.Setting.TransportRace.MemorySeconds != 0 {
		t.Fatalf("bare switch = %+v", bare.Server.Setting.TransportRace)
	}
}
