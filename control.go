package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Each trial has a fresh connection, challenge and authenticated message sequence.
type wire struct {
	net.Conn
	key []byte
	seq byte
}
type message struct {
	Op, Mode, Public, Error string
	Timeout                 bool
}

func random(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}
func mac(key, data []byte) []byte { h := hmac.New(sha256.New, key); h.Write(data); return h.Sum(nil) }
func channel(c net.Conn, key []byte, server bool) (*wire, error) {
	mine, other := random(32), make([]byte, 32)
	if _, e := c.Write(mine); e != nil {
		return nil, e
	}
	if _, e := io.ReadFull(c, other); e != nil {
		return nil, e
	}
	if !server {
		mine, other = other, mine
	}
	return &wire{c, mac(key, append(mine, other...)), 0}, nil
}
func (w *wire) send(m message) error {
	data, e := json.Marshal(m)
	if e != nil {
		return e
	}
	if len(data) > 4096 {
		return errors.New("frame too long")
	}
	w.seq++
	frame := []byte{byte(len(data) >> 8), byte(len(data))}
	frame = append(frame, mac(w.key, append([]byte{w.seq}, data...))...)
	_, e = w.Write(append(frame, data...))
	return e
}
func (w *wire) read() (m message, e error) {
	header := make([]byte, 34)
	if _, e = io.ReadFull(w, header); e != nil {
		return
	}
	n := int(header[0])*256 + int(header[1])
	if n > 4096 {
		return m, errors.New("bad size")
	}
	data := make([]byte, n)
	if _, e = io.ReadFull(w, data); e != nil {
		return
	}
	w.seq++
	if !hmac.Equal(header[2:], mac(w.key, append([]byte{w.seq}, data...))) {
		return m, errors.New("authentication failed")
	}
	e = json.Unmarshal(data, &m)
	if e == nil && m.Timeout {
		e = context.DeadlineExceeded
	} else if e == nil && m.Error != "" {
		e = errors.New(m.Error)
	}
	return
}
func (w *wire) ask(m message) (message, error) {
	if e := w.send(m); e != nil {
		return message{}, e
	}
	return w.read()
}
func (w *wire) tunnel(server bool) *tunnel {
	la := w.LocalAddr().(*net.TCPAddr).AddrPort()
	ra := w.RemoteAddr().(*net.TCPAddr).AddrPort()
	port := ra.Port()
	if server {
		port = la.Port()
	}
	seed := sha256.Sum256(w.key)
	return &tunnel{local: la.Addr().Unmap(), peer: ra.Addr().Unmap(), port: strconv.Itoa(int(port)), dev: "at" + hex.EncodeToString(seed[:5]), id: strconv.Itoa(1 + int(seed[0])*4096 + int(seed[1])*16 + int(seed[2])/16)}
}
func endpoint(a netip.Addr, p string) string { return net.JoinHostPort(a.String(), p) }
func family(a netip.Addr) string {
	if a.Is4() {
		return "4"
	}
	return "6"
}
func timeout(e error) bool {
	var n net.Error
	return errors.Is(e, context.DeadlineExceeded) || errors.As(e, &n) && n.Timeout()
}
func (w *wire) respond(e error) {
	if e != nil {
		w.send(message{Error: e.Error(), Timeout: timeout(e)})
	} else {
		w.send(message{Op: "ok"})
	}
}
func (t *tunnel) udp(server bool, key []byte) error {
	c, e := net.ListenPacket("udp"+family(t.local), endpoint(t.local, t.port))
	if e != nil {
		return e
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	target := endpoint(t.peer, t.port)
	data := mac(key, []byte("echo"))
	buf := make([]byte, 64)
	if !server {
		a, e := net.ResolveUDPAddr("udp", target)
		if e != nil {
			return e
		}
		if _, e = c.WriteTo(data, a); e != nil {
			return e
		}
	}
	for {
		n, a, e := c.ReadFrom(buf)
		if e != nil {
			return e
		}
		if a.String() == target && hmac.Equal(data, buf[:n]) {
			if server {
				_, e = c.WriteTo(data, a)
			}
			return e
		}
	}
}
func serveTrial(ctx context.Context, w *wire, m message) {
	t := w.tunnel(true)
	if m.Op == "udp" {
		if w.send(message{Op: "ready"}) == nil {
			w.respond(t.udp(true, w.key))
		}
		return
	}
	if !slices.Contains(modes(t.local.Is4(), true), m.Mode) || (m.Op != "ping" && m.Op != "speed") {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	var proc *exec.Cmd
	stop := func() {
		if proc != nil {
			proc.Process.Kill()
			proc.Wait()
			proc = nil
		}
	}
	finish := func() error { stop(); return t.close() }
	defer finish()
	priv, pub, e := keys(ctx, m.Mode)
	if e == nil {
		e = t.setup(ctx, m.Mode, priv, m.Public, true)
	}
	if e != nil {
		finish()
		w.respond(e)
		return
	}
	if w.send(message{Op: "ready", Public: pub}) != nil {
		return
	}
	for i := 0; i < 3; i++ {
		req, e := w.read()
		if e != nil {
			return
		}
		if req.Op == "end" {
			w.respond(finish())
			return
		}
		if req.Op != "iperf" || m.Op != "speed" || i >= 2 {
			return
		}
		stop()
		cmd := exec.CommandContext(ctx, "iperf3", "-s", "-1", "-B", t.a, "--bind-dev", t.dev, "-p", "5201")
		if e = cmd.Start(); e != nil {
			w.respond(e)
			return
		}
		proc = cmd
		time.Sleep(100 * time.Millisecond)
		if w.send(message{Op: "ready"}) != nil {
			return
		}
	}
}
func listen(ctx context.Context, addr netip.AddrPort, allow netip.Addr) error {
	l, e := net.Listen("tcp"+family(addr.Addr()), addr.String())
	if e != nil {
		return e
	}
	defer l.Close()
	closeListener := context.AfterFunc(ctx, func() { l.Close() })
	defer closeListener()
	key := random(32)
	fmt.Printf("Private link (one session)\nali-tun://%s#%x\n", addr, key)
	var active netip.Addr
	for {
		if active.IsValid() {
			l.(*net.TCPListener).SetDeadline(time.Now().Add(30 * time.Second))
		}
		c, e := l.Accept()
		if e != nil {
			return e
		}
		peer := c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
		if peer == addr.Addr() || allow.IsValid() && peer != allow || active.IsValid() && peer != active {
			c.Close()
			continue
		}
		c.SetDeadline(time.Now().Add(limit))
		w, e := channel(c, key, true)
		if e != nil {
			c.Close()
			continue
		}
		m, e := w.read()
		if e != nil {
			c.Close()
			continue
		}
		if m.Op == "hello" && !active.IsValid() {
			active = peer
			fmt.Println("Authenticated client (Iran):", active)
			w.respond(nil)
		} else if active == peer {
			if m.Op == "quit" {
				w.respond(nil)
				c.Close()
				return nil
			}
			stop := context.AfterFunc(ctx, func() { c.Close() })
			serveTrial(ctx, w, m)
			stop()
		}
		c.Close()
	}
}

type client struct {
	addr  netip.AddrPort
	local netip.Addr
	key   []byte
}

func parseLink(s string) (client, error) {
	host, k, ok := strings.Cut(strings.TrimPrefix(strings.TrimSpace(s), "ali-tun://"), "#")
	ap, e := netip.ParseAddrPort(host)
	key, err := hex.DecodeString(k)
	if !ok || e != nil || err != nil || len(key) != 32 || ap.Port() == 0 || !valid(ap.Addr()) {
		return client{}, errors.New("invalid Ali-tun link")
	}
	return client{addr: ap, key: key}, nil
}
func (c client) connect(ctx context.Context) (*wire, error) {
	d := net.Dialer{}
	if c.local.IsValid() {
		d.LocalAddr = &net.TCPAddr{IP: c.local.AsSlice()}
	}
	conn, e := d.DialContext(ctx, "tcp"+family(c.addr.Addr()), c.addr.String())
	if e != nil {
		return nil, e
	}
	end, _ := ctx.Deadline()
	conn.SetDeadline(end)
	w, e := channel(conn, c.key, false)
	if e != nil {
		conn.Close()
		return nil, e
	}
	return w, nil
}
