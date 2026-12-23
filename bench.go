package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

type result struct {
	Mode, Ping, Speed   string
	RTT, Loss, Up, Down float64
	Details             string `json:",omitempty"`
}
type report struct {
	Version, Local, Remote, UDP string
	Seconds                     int
	Results                     []*result
}

func (c client) control(ctx context.Context, op string) error {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	w, e := c.connect(ctx)
	if e != nil {
		return e
	}
	defer w.Close()
	if _, e = w.ask(message{Op: op}); e != nil {
		return e
	}
	if op == "udp" {
		if e = w.tunnel(false).udp(false, w.key); e != nil {
			return e
		}
		_, e = w.read()
	}
	return e
}

var rtt = regexp.MustCompile(`= [0-9.]+/([0-9.]+)/`)
var loss = regexp.MustCompile(`([0-9.]+)% packet loss`)

func (c client) trial(parent context.Context, row *result, op string, sec int) (err error) {
	ctx, cancel := context.WithTimeout(parent, limit)
	defer cancel()
	priv, pub, e := keys(ctx, row.Mode)
	if e != nil {
		return e
	}
	w, e := c.connect(ctx)
	if e != nil {
		return e
	}
	defer w.Close()
	stop := context.AfterFunc(parent, func() { w.Close() })
	defer stop()
	t := w.tunnel(false)
	msg, e := w.ask(message{Op: op, Mode: row.Mode, Public: pub})
	if e != nil {
		return e
	}
	// Always tear down locally. Closing this connection also releases the peer.
	defer func() {
		cleanup := t.close()
		if ctx.Err() == nil {
			_, remote := w.ask(message{Op: "end"})
			if cleanup == nil {
				cleanup = remote
			}
		}
		if err == nil {
			err = cleanup
		}
		if ctx.Err() != nil {
			err = ctx.Err()
		}
	}()
	if e = t.setup(ctx, row.Mode, priv, msg.Public, false); e != nil {
		return e
	}
	if op == "ping" {
		out, e := run(ctx, "", "ping", "-n", "-I", t.dev, "-W", "2", "-c", "5", "-i", "0.3", t.b)
		if e != nil {
			return e
		}
		a, b := rtt.FindStringSubmatch(out), loss.FindStringSubmatch(out)
		if len(a) < 2 || len(b) < 2 {
			return fmt.Errorf("no ping reply")
		}
		row.RTT, _ = strconv.ParseFloat(a[1], 64)
		row.Loss, _ = strconv.ParseFloat(b[1], 64)
		return nil
	}
	for i, dst := range []*float64{&row.Up, &row.Down} {
		if _, e = w.ask(message{Op: "iperf"}); e != nil {
			return e
		}
		args := []string{"-J", "-c", t.b, "-B", t.a, "--bind-dev", t.dev, "-p", "5201", "-t", strconv.Itoa(sec)}
		if i == 1 {
			args = append(args, "-R")
		}
		out, e := run(ctx, "", "iperf3", args...)
		if e != nil {
			return e
		}
		var data struct {
			End struct {
				Sum struct {
					Rate *float64 `json:"bits_per_second"`
				} `json:"sum_received"`
			}
		}
		if json.Unmarshal([]byte(out), &data) != nil || data.End.Sum.Rate == nil {
			return fmt.Errorf("invalid iperf3 result")
		}
		*dst = *data.End.Sum.Rate / 1e6
	}
	return nil
}
func (c client) bench(ctx context.Context, selected []string, sec int) error {
	if !c.local.IsValid() {
		s, e := netProbe(c.addr)
		if e != nil {
			return e
		}
		c.local = s
	}
	if c.local == c.addr.Addr() {
		return fmt.Errorf("choose two different hosts")
	}
	if e := c.control(ctx, "hello"); e != nil {
		return fmt.Errorf("listener unavailable or link invalid: %w", e)
	}
	defer c.control(ctx, "quit")
	rep := report{Version: version, Local: c.local.String(), Remote: c.addr.String(), Seconds: sec, UDP: "OK"}
	if e := c.control(ctx, "udp"); e != nil {
		rep.UDP = e.Error()
	}
	for _, m := range selected {
		rep.Results = append(rep.Results, &result{Mode: m, Speed: "SKIP"})
	}
	path := fmt.Sprintf("ali-tun-%x.json", random(5))
	save := func() error {
		b, e := json.MarshalIndent(rep, "", "  ")
		if e != nil {
			return e
		}
		return os.WriteFile(path, b, 0600)
	}
	for j, op := range []string{"ping", "speed"} {
		fmt.Println([]string{"\n[1/2] Ping", "\n[2/2] iperf3"}[j])
		count := 0
		for _, r := range rep.Results {
			if j == 1 && r.Ping != "OK" {
				continue
			}
			count++
			fmt.Printf("%-16s", r.Mode)
			e := c.trial(ctx, r, op, sec)
			status := "OK"
			if e != nil {
				status = "FAIL"
				if timeout(e) {
					status = "TIMEOUT"
				}
				r.Details = strings.TrimSpace(e.Error())
			}
			if j == 0 {
				r.Ping = status
			} else {
				r.Speed = status
			}
			fmt.Printf("[%s]", status)
			if j == 1 && e == nil {
				fmt.Printf("  Up %.2f  Down %.2f Mbps", r.Up, r.Down)
			}
			fmt.Println()
			_ = save()
			if ctx.Err() != nil {
				return ctx.Err()
			}
		}
		if count == 0 {
			fmt.Println("No tunnels passed ping.")
		}
	}
	ranked := append([]*result(nil), rep.Results...)
	sort.SliceStable(ranked, func(i, j int) bool { return min(ranked[i].Up, ranked[i].Down) > min(ranked[j].Up, ranked[j].Down) })
	rank := 0
	for _, r := range ranked {
		if r.Speed == "OK" {
			rank++
			if rank == 1 {
				fmt.Println("\nRank  Protocol         RTT ms   Loss %  Up Mbps  Down Mbps")
			}
			fmt.Printf("%4d  %-14s %8.2f %7.1f %8.2f %10.2f\n", rank, r.Mode, r.RTT, r.Loss, r.Up, r.Down)
		}
	}
	if e := save(); e != nil {
		return fmt.Errorf("report: %w", e)
	}
	fmt.Println("Report:", path)
	return nil
}
