package main

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

func TestMenu(t *testing.T) {
	for _, v4 := range []bool{true, false} {
		a, e := choose("", v4)
		if e != nil || len(a) != 14 {
			t.Fatal(a, e)
		}
		b, e := choose("1,1,2", v4)
		if e != nil || len(b) != 2 {
			t.Fatal(b, e)
		}
		if _, e = choose("not-a-mode", v4); e == nil {
			t.Fatal("invalid mode accepted")
		}
	}
}
func TestLink(t *testing.T) {
	for _, host := range []string{"192.0.2.2:52080", "[2001:db8::2]:52080"} {
		c, e := parseLink("ali-tun://" + host + "#" + strings.Repeat("a", 64))
		if e != nil || c.addr.String() != host {
			t.Fatal(e)
		}
	}
	if _, e := parseLink("ali-tun://192.0.2.2:52080#bad"); e == nil {
		t.Fatal("short token")
	}
}
func TestMessages(t *testing.T) {
	for _, key := range []string{"match", "mismatch"} {
		a, b := net.Pipe()
		a.SetDeadline(time.Now().Add(time.Second))
		b.SetDeadline(time.Now().Add(time.Second))
		x, y := wire{Conn: a, key: []byte("match")}, wire{Conn: b, key: []byte(key)}
		go x.send(message{Op: "ping"})
		m, e := y.read()
		a.Close()
		b.Close()
		if key == "match" && (e != nil || m.Op != "ping") {
			t.Fatal(e)
		}
		if key == "mismatch" && e == nil {
			t.Fatal("accepted invalid authentication")
		}
	}
}
func TestDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, e := run(ctx, "", "sleep", "2")
	if !timeout(e) {
		t.Fatal(e)
	}
}
