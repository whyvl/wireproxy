package wireproxy

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

func newTestKey(t *testing.T) (private, public string) {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(key.Bytes()), hex.EncodeToString(key.PublicKey().Bytes())
}

func listenLoopback(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func pump(c *net.UDPConn, handle func(packet []byte, from netip.AddrPort)) {
	buf := make([]byte, 65535)
	for {
		n, from, err := c.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		handle(buf[:n], from)
	}
}

func uapiValue(t *testing.T, dev *device.Device, key string) string {
	t.Helper()
	state, err := dev.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(state, "\n") {
		if value, ok := strings.CutPrefix(line, key+"="); ok {
			return value
		}
	}
	return ""
}

func waitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(15 * time.Second); !done(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// The configured endpoint is a relay in front of the server. The server then starts
// a handshake over its own direct path, on which the client's replies are lost.
func TestDisableRoaming(t *testing.T) {
	for _, disableRoaming := range []bool{false, true} {
		t.Run(fmt.Sprintf("DisableRoaming=%t", disableRoaming), func(t *testing.T) {
			t.Parallel()
			testRoaming(t, disableRoaming)
		})
	}
}

func testRoaming(t *testing.T, disableRoaming bool) {
	clientPrivate, clientPublic := newTestKey(t)
	serverPrivate, serverPublic := newTestKey(t)
	clientIP, serverIP := netip.MustParseAddr("10.9.0.2"), netip.MustParseAddr("10.9.0.1")

	serverTun, serverNet, err := netstack.CreateNetTUN([]netip.Addr{serverIP}, nil, 1420)
	if err != nil {
		t.Fatal(err)
	}
	server := device.NewDevice(serverTun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "server "))
	t.Cleanup(server.Close)
	err = server.IpcSet(fmt.Sprintf("private_key=%s\npublic_key=%s\nallowed_ip=%s/32\n", serverPrivate, clientPublic, clientIP))
	if err != nil {
		t.Fatal(err)
	}
	if err = server.Up(); err != nil {
		t.Fatal(err)
	}
	loopback := func(port string) netip.AddrPort { return netip.MustParseAddrPort("127.0.0.1:" + port) }
	serverAddr := loopback(uapiValue(t, server, "listen_port"))

	// Relay: forwards both ways between the client and the server.
	relay, relayUpstream := listenLoopback(t), listenLoopback(t)
	var relayClient atomic.Pointer[netip.AddrPort]
	go pump(relay, func(p []byte, from netip.AddrPort) {
		relayClient.Store(&from)
		_, _ = relayUpstream.WriteToUDPAddrPort(p, serverAddr)
	})
	go pump(relayUpstream, func(p []byte, _ netip.AddrPort) {
		if to := relayClient.Load(); to != nil {
			_, _ = relay.WriteToUDPAddrPort(p, *to)
		}
	})
	relayAddr := relay.LocalAddr().String()

	client, err := StartWireguard(&Configuration{
		Device: &DeviceConfig{
			SecretKey:      clientPrivate,
			Endpoint:       []netip.Addr{clientIP},
			MTU:            1420,
			DisableRoaming: disableRoaming,
			Peers: []PeerConfig{{
				PublicKey:    serverPublic,
				PreSharedKey: strings.Repeat("0", 64),
				Endpoint:     &relayAddr,
				AllowedIPs:   []netip.Prefix{netip.PrefixFrom(serverIP, 32)},
			}},
		},
		Resolve: &ResolveConfig{ResolveStrategy: "auto"},
	}, device.LogLevelError)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Dev.Close)
	clientAddr := loopback(uapiValue(t, client.Dev, "listen_port"))

	// Direct path: the server reaches the client from another address, but whatever
	// the client sends to that address is dropped.
	directIn, directOut := listenLoopback(t), listenLoopback(t)
	var delivered, dropped atomic.Int32
	go pump(directIn, func(p []byte, _ netip.AddrPort) {
		delivered.Add(1)
		_, _ = directOut.WriteToUDPAddrPort(p, clientAddr)
	})
	go pump(directOut, func([]byte, netip.AddrPort) { dropped.Add(1) })

	listener, err := serverNet.ListenTCP(&net.TCPAddr{Port: 80})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	echo := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		c, err := client.Tnet.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(serverIP, 80))
		if err != nil {
			return err
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(15 * time.Second))
		if _, err = c.Write([]byte("ping")); err != nil {
			return err
		}
		_, err = io.ReadFull(c, make([]byte, 4))
		return err
	}
	if err = echo(); err != nil {
		t.Fatalf("tunnel does not work through the relay: %v", err)
	}

	serverHandshake := func() string {
		return uapiValue(t, server, "last_handshake_time_sec") + "." + uapiValue(t, server, "last_handshake_time_nsec")
	}
	firstHandshake := serverHandshake()

	// Handshakes are rate limited, so wait before the server starts its own.
	time.Sleep(device.RekeyTimeout + 200*time.Millisecond)
	err = server.IpcSet(fmt.Sprintf("public_key=%s\nupdate_only=true\nendpoint=%s\n", clientPublic, directIn.LocalAddr()))
	if err != nil {
		t.Fatal(err)
	}
	var clientKey device.NoisePublicKey
	if err = clientKey.FromHex(clientPublic); err != nil {
		t.Fatal(err)
	}
	if err = server.LookupPeer(clientKey).SendHandshakeInitiation(false); err != nil {
		t.Fatal(err)
	}

	if !disableRoaming {
		waitFor(t, "the endpoint to roam to the direct path", func() bool {
			return uapiValue(t, client.Dev, "endpoint") == directOut.LocalAddr().String()
		})
		return
	}
	// The server only completes its handshake if the reply went through the relay.
	waitFor(t, "the server's handshake to complete", func() bool { return serverHandshake() != firstHandshake })
	if delivered.Load() == 0 {
		t.Error("the server never used the direct path")
	}
	if got := uapiValue(t, client.Dev, "endpoint"); got != relayAddr {
		t.Errorf("endpoint moved to %s, want relay %s", got, relayAddr)
	}
	if n := dropped.Load(); n != 0 {
		t.Errorf("client sent %d packets to the direct path", n)
	}
	if err = echo(); err != nil {
		t.Errorf("tunnel is dead after the server's handshake: %v", err)
	}
}
