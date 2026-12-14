package proxy_test

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/Blue-Frontier/ds-core-go/config"
)

// sniRecorder remembers the server names the kernel offered on a connection.
// The race and its memory are only observable through what was actually sent.
// The mutex matters: the race's candidates reach GetCertificate concurrently.
type sniRecorder struct {
	mu   sync.Mutex
	seen []string
}

func (r *sniRecorder) add(name string) {
	r.mu.Lock()
	r.seen = append(r.seen, name)
	r.mu.Unlock()
}

// take drains the record. It runs after the request returned, when the loser's
// handshake has already been cancelled, so the names are stable.
func (r *sniRecorder) take() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := r.seen
	r.seen = nil
	return out
}

// startSNIGatedServer serves TLS and decides per server name: it can delay a
// handshake or refuse it outright. That is how a network treats a name it
// recognises, and it makes each strategy's outcome deterministic in a test.
func startSNIGatedServer(t *testing.T, names []string, delay func(string) time.Duration, accept func(string) bool) (string, *x509.CertPool, *sniRecorder) {
	t.Helper()

	der, key, err := genCertDER(names)
	if err != nil {
		t.Fatalf("genCertDER: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	served := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}

	rec := &sniRecorder{}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	hs := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Close after every response: a pooled socket would hide whether
			// the next request raced or used the remembered winner.
			w.Header().Set("Connection", "close")
			_, _ = fmt.Fprintf(w, "ok:%s", r.Host)
		}),
		TLSConfig: &tls.Config{
			GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
				rec.add(hello.ServerName)
				if delay != nil {
					if d := delay(hello.ServerName); d > 0 {
						time.Sleep(d)
					}
				}
				if accept != nil && !accept(hello.ServerName) {
					return nil, fmt.Errorf("handshake refused for name %q", hello.ServerName)
				}
				return served, nil
			},
		},
	}
	go func() { _ = hs.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { _ = hs.Close() })

	return ln.Addr().String(), roots, rec
}

// The race exists for the case the single policy gets wrong: a rule that
// disguises the name on a network that only lets the real name through. With
// the switch off nothing changes, so the historical policy still fails there.
func TestTransportRacePicksTheWorkingStrategy(t *testing.T) {
	const disguise = "disguise.example"
	// The origin only answers the name it really is; the disguise is refused.
	// The direct candidate sends no SNI at all because the test dials an IP
	// literal, which is exactly how the kernel reaches the origin under the
	// real name.
	upAddr, roots, rec := startSNIGatedServer(t, []string{"127.0.0.1", disguise}, nil,
		func(name string) bool { return name != disguise })
	host := hostOf(t, upAddr)

	intercepts := map[string]map[string]config.Rule{
		host: {".*": {SNI: disguise, UnVerifySsl: true}},
	}

	t.Run("off keeps the historical single policy", func(t *testing.T) {
		addr, ca, _ := startProxyServer(t, intercepts, roots, &config.Server{})
		resp, err := clientFor(addr, ca).Get("https://" + upAddr + "/")
		if err == nil {
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusBadGateway {
				t.Fatalf("status = %d, want 502 (the disguise is refused)", resp.StatusCode)
			}
		}
	})

	t.Run("on finds the name the origin accepts", func(t *testing.T) {
		addr, ca, _ := startProxyServer(t, intercepts, roots, &config.Server{
			Setting: config.Setting{TransportRace: config.TransportRace{Enabled: true}},
		})
		rec.take()
		resp, err := clientFor(addr, ca).Get("https://" + upAddr + "/")
		if err != nil {
			t.Fatalf("GET: %v", err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK || string(body) != "ok:"+upAddr {
			t.Fatalf("status=%d body=%q", resp.StatusCode, body)
		}
		if seen := rec.take(); !containsName(seen, "") {
			t.Fatalf("direct candidate was never tried: %q", seen)
		}
	})
}

// The first handshake that completes wins, and the winner is reused for a while
// so a page's assets do not each pay for the race.
func TestTransportRaceKeepsTheFasterWinner(t *testing.T) {
	const disguise = "disguise.example"
	const slow = 2 * time.Second
	// Both names are accepted, but the real name takes two seconds: the
	// disguise must win, and must do so without waiting for it.
	upAddr, roots, rec := startSNIGatedServer(t, []string{"127.0.0.1", disguise},
		func(name string) time.Duration {
			if name == disguise {
				return 0
			}
			return slow
		}, nil)
	host := hostOf(t, upAddr)

	addr, ca, _ := startProxyServer(t, map[string]map[string]config.Rule{
		host: {".*": {SNI: disguise, UnVerifySsl: true}},
	}, roots, &config.Server{Setting: config.Setting{
		TransportRace: config.TransportRace{Enabled: true},
	}})
	client := clientFor(addr, ca)

	started := time.Now()
	resp, err := client.Get("https://" + upAddr + "/first")
	elapsed := time.Since(started)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if elapsed >= slow/2 {
		t.Fatalf("request took %v; it waited for the slow candidate instead of racing", elapsed)
	}
	if seen := rec.take(); !containsName(seen, disguise) {
		t.Fatalf("the disguise never reached the origin: %v", seen)
	}

	// Second request: the winner is remembered, so the losing candidate is not
	// dialed at all. The short settle lets a cancelled candidate's ClientHello,
	// if one was already on the wire, land before the record is cleared.
	time.Sleep(100 * time.Millisecond)
	rec.take()
	resp, err = client.Get("https://" + upAddr + "/second")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if seen := rec.take(); len(seen) != 1 || seen[0] != disguise {
		t.Fatalf("second request raced again instead of using the winner: %v", seen)
	}
}

// Racing must not weaken the certificate checks: each candidate is verified by
// the same rule it would use alone, so a disguise without verifyHost or
// unVerifySsl still cannot smuggle an unverified chain.
func TestTransportRaceKeepsCertificateChecks(t *testing.T) {
	const name = "only-this.example"
	upAddr, cert := tlsServerForName(t, name)
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	host := hostOf(t, upAddr)

	raceOn := func() *config.Server {
		return &config.Server{Setting: config.Setting{
			TransportRace: config.TransportRace{Enabled: true},
		}}
	}

	t.Run("a disguise without verifyHost or unVerifySsl is rejected", func(t *testing.T) {
		addr, ca, _ := startProxyServer(t, map[string]map[string]config.Rule{
			host: {".*": {SNI: name}},
		}, roots, raceOn())
		resp, err := clientFor(addr, ca).Get("https://" + upAddr + "/")
		if err == nil {
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusBadGateway {
				t.Fatalf("status = %d, want 502", resp.StatusCode)
			}
		}
	})

	t.Run("verifyHost lets the chain pass", func(t *testing.T) {
		addr, ca, _ := startProxyServer(t, map[string]map[string]config.Rule{
			host: {".*": {SNI: name, VerifyHost: name}},
		}, roots, raceOn())
		resp, err := clientFor(addr, ca).Get("https://" + upAddr + "/")
		if err != nil {
			t.Fatalf("GET: %v", err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK || string(body) != "verifyok" {
			t.Fatalf("status=%d body=%q", resp.StatusCode, body)
		}
	})

	t.Run("unVerifySsl skips the chain check", func(t *testing.T) {
		addr, ca, _ := startProxyServer(t, map[string]map[string]config.Rule{
			host: {".*": {SNI: name, UnVerifySsl: true}},
		}, roots, raceOn())
		resp, err := clientFor(addr, ca).Get("https://" + upAddr + "/")
		if err != nil {
			t.Fatalf("GET: %v", err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK || string(body) != "verifyok" {
			t.Fatalf("status=%d body=%q", resp.StatusCode, body)
		}
	})
}

func containsName(names []string, want string) bool {
	for _, name := range names {
		if name == want {
			return true
		}
	}
	return false
}
