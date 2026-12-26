package kernel_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/goccy/go-linux/internal/kernel"
	"github.com/goccy/go-linux/internal/netstack"
	"github.com/goccy/go-linux/internal/session"
)

// internet is a made-up outside world for the guest: one name, one
// address, and the services at its ports, each really served on the
// host's loopback.
type internet struct {
	mu       sync.Mutex
	services map[uint16]string // port -> the loopback address serving it
}

const (
	internetName = "example.test"
	internetAddr = "93.184.216.34"
)

func (n *internet) serve(port uint16, addr string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.services == nil {
		n.services = map[uint16]string{}
	}
	n.services[port] = addr
}

func (n *internet) Lookup(_ context.Context, name string) ([]netip.Addr, error) {
	if name != internetName {
		return nil, netstack.ErrNotFound
	}
	return []netip.Addr{netip.MustParseAddr(internetAddr)}, nil
}

func (n *internet) dial(network string, addr netip.AddrPort) (netstack.Conn, error) {
	n.mu.Lock()
	target, ok := n.services[addr.Port()]
	n.mu.Unlock()
	if !ok || addr.Addr().String() != internetAddr {
		return nil, netstack.ErrDenied
	}
	return net.Dial(network, target)
}

func (n *internet) DialTCP(_ context.Context, addr netip.AddrPort) (netstack.Conn, error) {
	return n.dial("tcp", addr)
}

func (n *internet) DialUDP(_ context.Context, addr netip.AddrPort) (netstack.Conn, error) {
	return n.dial("udp", addr)
}

// sh runs a shell script in the guest and returns its output.
func sh(t *testing.T, k *kernel.Kernel, script string) (stdout, stderr string, code int) {
	t.Helper()
	stdout, stderr, status := run(t, k, session.Command{Args: []string{"sh", "-c", script}}, "")
	return stdout, stderr, status.Code
}

func TestGuestNetworkGoesThroughTheBackend(t *testing.T) {
	big := make([]byte, 4<<20)
	for i := range big {
		big[i] = byte(i * 7)
	}
	bigSum := sha256.Sum256(big)
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/hello":
			if _, err := io.WriteString(w, "hello from the host\n"); err != nil {
				t.Errorf("serve /hello: %v", err)
			}
		case "/big":
			if _, err := w.Write(big); err != nil {
				t.Errorf("serve /big: %v", err)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer web.Close()

	// A service that answers what it was sent with its digest, once
	// the sender has finished.
	digest, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// The server's goroutines end before the test does, as they report
	// with t.Errorf: its end closes the connections they serve, which
	// is no failure of theirs.
	var serving sync.WaitGroup
	var accepted struct {
		sync.Mutex
		conns []net.Conn
	}
	t.Cleanup(func() {
		if err := digest.Close(); err != nil {
			t.Error(err)
		}
		accepted.Lock()
		for _, conn := range accepted.conns {
			if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				t.Error(err)
			}
		}
		accepted.Unlock()
		serving.Wait()
	})
	serving.Go(func() {
		for {
			conn, err := digest.Accept()
			if err != nil {
				return
			}
			accepted.Lock()
			accepted.conns = append(accepted.conns, conn)
			accepted.Unlock()
			serving.Go(func() {
				defer func() {
					if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
						t.Errorf("close a digest connection: %v", err)
					}
				}()
				h := sha256.New()
				if _, err := io.Copy(h, conn); err != nil {
					if !errors.Is(err, net.ErrClosed) {
						t.Errorf("read what the guest sends for its digest: %v", err)
					}
					return
				}
				if _, err := fmt.Fprintf(conn, "%s\n", hex.EncodeToString(h.Sum(nil))); err != nil {
					t.Errorf("send the digest: %v", err)
				}
			})
		}
	})

	echo, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// The digest's cleanup, which runs after this one, waits for the
	// goroutines of both servers.
	t.Cleanup(func() {
		if err := echo.Close(); err != nil {
			t.Error(err)
		}
	})
	serving.Go(func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := echo.ReadFrom(buf)
			if err != nil {
				return
			}
			if _, err := echo.WriteTo(buf[:n], from); err != nil {
				t.Errorf("echo a datagram: %v", err)
			}
		}
	})

	world := &internet{}
	world.serve(80, strings.TrimPrefix(web.URL, "http://"))
	world.serve(9, digest.Addr().String())
	world.serve(7, echo.LocalAddr().String())
	k := start(t, kernel.Config{Network: func(deliver func([]byte)) kernel.Network {
		return netstack.New(world, deliver)
	}})

	if _, stderr, code := sh(t, k, "/usr/lib/kw/net wait"); code != 0 {
		t.Fatalf("the guest got no network: %s", stderr)
	}
	if out, stderr, code := sh(t, k, "ip -4 -o addr show eth0 && ip route"); code != 0 || !strings.Contains(out, "10.0.2.15/24") || !strings.Contains(out, "default via 10.0.2.2") {
		t.Fatalf("guest addresses: %q %q", out, stderr)
	}
	if out, stderr, code := sh(t, k, "wget -qO- http://example.test/hello"); code != 0 || out != "hello from the host\n" {
		t.Fatalf("fetch by name: %q %q (exit %d)", out, stderr, code)
	}
	if out, stderr, code := sh(t, k, "wget -qO- http://example.test/big | sha256sum"); code != 0 || !strings.HasPrefix(out, hex.EncodeToString(bigSum[:])) {
		t.Fatalf("large download: %q %q (exit %d)", out, stderr, code)
	}
	out, stderr, code := sh(t, k, "head -c 3000000 /dev/urandom > /tmp/up && sha256sum < /tmp/up && nc example.test 9 < /tmp/up")
	if lines := strings.Fields(out); code != 0 || len(lines) != 3 || lines[0] != lines[2] {
		t.Fatalf("large upload: local and remote digests %q %q (exit %d)", out, stderr, code)
	}
	if out, stderr, code := sh(t, k, "echo ping | nc -u -w 2 "+internetAddr+" 7"); code != 0 || out != "ping\n" {
		t.Fatalf("datagram echo: %q %q (exit %d)", out, stderr, code)
	}
	if _, stderr, code := sh(t, k, "ping -c 1 -W 2 10.0.2.2"); code != 0 {
		t.Fatalf("ping the gateway: %s", stderr)
	}

	// What the backend does not carry fails in the guest.
	for _, script := range []string{
		"wget -T 5 -qO- http://other.test/",      // no such name
		"wget -T 5 -qO- http://93.184.216.35/",   // an address the backend denies
		"wget -T 5 -qO- http://example.test:81/", // a port the backend denies
		"wget -T 5 -qO- http://10.0.2.2/",        // the gateway serves nothing
		"ping -c 1 -W 2 " + internetAddr,         // echo requests do not leave
	} {
		if out, _, code := sh(t, k, script); code == 0 {
			t.Errorf("%s succeeded: %q", script, out)
		}
	}
}

// zeroSums is a Network whose DHCP replies all have the UDP checksum 0:
// a reply repeats the flags of the message it answers, so the flags are
// set to what the checksum is without them. By itself it comes out so for
// one transaction ID in 65536, which a client keeps when it asks again.
type zeroSums struct {
	kernel.Network
	backend netstack.Backend
}

func (z *zeroSums) Input(frame []byte) {
	const (
		protocol, udp       = 14 + 9, 17
		destination, server = 14 + 20 + 2, 67
		checksum            = 14 + 20 + 6
		flags               = 14 + 20 + 8 + 10
	)
	if len(frame) > flags+2 && frame[protocol] == udp && binary.BigEndian.Uint16(frame[destination:]) == server {
		clear(frame[flags : flags+2])
		probe := netstack.New(z.backend, func(reply []byte) { copy(frame[flags:flags+2], reply[checksum:]) })
		probe.Input(bytes.Clone(frame))
		probe.Close()
	}
	z.Network.Input(frame)
}

// The guest's DHCP client takes the replies whose checksum is 0.
func TestGuestTakesADHCPReplyWhoseChecksumIsZero(t *testing.T) {
	world := &internet{}
	var zeros atomic.Int32
	k := start(t, kernel.Config{Network: func(deliver func([]byte)) kernel.Network {
		return &zeroSums{Network: netstack.New(world, func(frame []byte) {
			if checksum := frame[14+20+6:]; checksum[0] == 0 && checksum[1] == 0 {
				zeros.Add(1)
			}
			deliver(frame)
		}), backend: world}
	}})
	if _, stderr, code := sh(t, k, "/usr/lib/kw/net wait"); code != 0 {
		t.Fatalf("the guest got no network: %s", stderr)
	}
	// The offer and the acknowledgement.
	if n := zeros.Load(); n < 2 {
		t.Errorf("%d replies had the checksum 0, want 2", n)
	}
}

func TestGuestHasNoNetworkDeviceWithoutABackend(t *testing.T) {
	k := start(t, kernel.Config{})
	if out, _, code := sh(t, k, "ls /sys/class/net"); code != 0 || out != "lo\n" {
		t.Fatalf("network interfaces without a network: %q", out)
	}
}
