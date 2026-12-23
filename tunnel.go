package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

const limit = 5 * time.Second

func modes(v4, all bool) []string {
	ip, g, t := "ipip6", "ip6gre", "ip6gretap"
	if v4 {
		ip, g, t = "ipip", "gre", "gretap"
	}
	list := []string{ip, g, t, "vxlan", "geneve", "l2tp-udp", "l2tp-ip", "wireguard"}
	for _, k := range []string{ip, "gre", "gretap"} {
		list = append(list, k+"-fou", k+"-gue")
	}
	if !v4 && all {
		list = append(list, "ip6ip6")
	}
	return list
}
func run(ctx context.Context, input, name string, args ...string) (string, error) {
	c := exec.CommandContext(ctx, name, args...)
	c.Stdin = strings.NewReader(input)
	out, err := c.CombinedOutput()
	v := strings.TrimSpace(string(out))
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if err != nil {
		return v, fmt.Errorf("%s: %w %.300s", name, err, v)
	}
	return v, nil
}
func keys(ctx context.Context, m string) (string, string, error) {
	if m != "wireguard" {
		return "", "", nil
	}
	priv, e := run(ctx, "", "wg", "genkey")
	if e != nil {
		return "", "", e
	}
	pub, e := run(ctx, priv+"\n", "wg", "pubkey")
	return priv, pub, e
}

type tunnel struct {
	local, peer         netip.Addr
	port, dev, id, a, b string
	undo                []string
}

func (t *tunnel) close() error {
	var errs []error
	for i := len(t.undo) - 1; i >= 0; i-- {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, e := run(ctx, "", "ip", strings.Fields(t.undo[i])...)
		cancel()
		if e != nil {
			errs = append(errs, e)
		}
	}
	t.undo = nil
	return errors.Join(errs...)
}
func (t *tunnel) setup(ctx context.Context, mode, priv, pub string, server bool) error {
	outer := "-6"
	if t.local.Is4() {
		outer = "-4"
	}
	family, sub := "-4", "10.254.1.0/30"
	if mode == "ip6ip6" {
		family = "-6"
		sub = "fd42:" + t.dev[2:6] + ":" + t.dev[6:10] + "::/126"
	}
	prefix := netip.MustParsePrefix(sub)
	if prefix.Contains(t.peer) || prefix.Contains(t.local) {
		return errors.New("tunnel overlaps endpoint")
	}
	t.a = prefix.Addr().Next().String()
	t.b = prefix.Addr().Next().Next().String()
	if server {
		t.a, t.b = t.b, t.a
	}
	routes, e := run(ctx, "", "ip", "-j", family, "route", "show", "table", "all")
	if e != nil {
		return e
	}
	var rs []struct{ Dst string }
	if e = json.Unmarshal([]byte(routes), &rs); e != nil {
		return e
	}
	for _, r := range rs {
		p, _ := netip.ParsePrefix(r.Dst)
		a, _ := netip.ParseAddr(r.Dst)
		if (p.Bits() > 0 && prefix.Overlaps(p)) || prefix.Contains(a) {
			return fmt.Errorf("route overlaps %s", sub)
		}
	}
	ip := func(cmd string) error { _, err := run(ctx, "", "ip", strings.Fields(cmd)...); return err }
	add := func(cmd, undo string) error {
		if err := ip(cmd); err != nil {
			return err
		}
		t.undo = append(t.undo, undo)
		return nil
	}
	ends := " local " + t.local.String() + " remote " + t.peer.String()
	port, d, id := t.port, t.dev, t.id
	kind, enc, _ := strings.Cut(mode, "-")
	if kind == "l2tp" {
		ids := " tunnel_id " + id
		opt := ""
		if enc == "udp" {
			opt = " udp_sport " + port + " udp_dport " + port
		}
		if e = add("l2tp add tunnel"+ids+" peer_tunnel_id "+id+ends+" encap "+enc+opt, "l2tp del tunnel"+ids); e != nil {
			return e
		}
		ids += " session_id " + id
		if e = add("l2tp add session"+ids+" peer_session_id "+id+" name "+d, "l2tp del session"+ids); e != nil {
			return e
		}
	} else {
		var opts string
		switch mode {
		case "wireguard":
			key, err := base64.StdEncoding.DecodeString(pub)
			if err != nil || len(key) != 32 {
				return errors.New("invalid peer key")
			}
			opts = "wireguard"
		case "vxlan", "geneve":
			opts = mode + " id " + id + ends + " dstport " + port
			if mode == "vxlan" {
				opts += " nolearning"
			}
		default:
			opts = kind + ends + " ttl 64"
			if outer == "-6" {
				typ := kind
				if kind == "ipip6" || kind == "ip6ip6" {
					typ = "ip6tnl mode " + kind
				} else if !strings.HasPrefix(kind, "ip6") {
					typ = "ip6" + kind
				}
				opts = typ + ends + " encaplimit none hoplimit 64"
			}
			if enc != "" {
				proto := "ipproto 47"
				if strings.HasPrefix(kind, "ipip") {
					proto = "ipproto 4"
				}
				if enc == "gue" {
					proto = "gue"
				}
				bind := " port " + port + " local " + t.local.String()
				if e = add(outer+" fou add"+bind+" "+proto, outer+" fou del"+bind); e != nil {
					return e
				}
				opts += " encap " + enc + " encap-sport " + port + " encap-dport " + port + " encap-csum"
				if outer == "-6" {
					opts += "6"
				}
			}
		}
		create := "link add " + d + " type "
		e = add(create+opts, "link del "+d)
		if e != nil && mode == "geneve" {
			route, _ := run(ctx, "", "ip", outer, "route", "get", t.peer.String())
			if strings.Contains(route+" ", "src "+t.local.String()+" ") {
				e = add(create+"geneve id "+id+" remote "+t.peer.String()+" dstport "+port, "link del "+d)
			}
		}
		if e != nil {
			return e
		}
		if mode == "wireguard" {
			_, e = run(ctx, priv+"\n", "wg", "set", d, "private-key", "/dev/stdin", "listen-port", port, "peer", pub, "allowed-ips", t.b+"/32", "endpoint", endpoint(t.peer, port))
			if e != nil {
				return e
			}
		}
	}
	if e = ip("link set " + d + " mtu 1280 up"); e != nil {
		return e
	}
	cmd := family + " addr add " + t.a + "/" + strconv.Itoa(prefix.Bits()) + " dev " + d
	if family == "-6" {
		cmd += " nodad"
	}
	if e = ip(cmd); e != nil {
		return e
	}
	route, e := run(ctx, "", "ip", family, "route", "get", t.b)
	if e != nil {
		return e
	}
	if !strings.Contains(route+" ", "dev "+d+" ") {
		return errors.New("unexpected route")
	}
	return nil
}
