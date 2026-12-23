package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

var version = "dev"
var input = bufio.NewScanner(os.Stdin)

func prompt(s string) string {
	fmt.Print(s)
	if !input.Scan() {
		os.Exit(0)
	}
	return strings.TrimSpace(input.Text())
}
func linkPrompt() string {
	cmd := exec.Command("stty", "-echo")
	cmd.Stdin = os.Stdin
	if cmd.Run() == nil {
		defer func() { x := exec.Command("stty", "echo"); x.Stdin = os.Stdin; x.Run(); fmt.Println() }()
	}
	fmt.Print("Paste private link: ")
	if !input.Scan() {
		return ""
	}
	return strings.TrimSpace(input.Text())
}
func valid(a netip.Addr) bool {
	return a.IsValid() && a.IsGlobalUnicast() && !a.Is4In6() && a.Zone() == ""
}
func netProbe(dst netip.AddrPort) (netip.Addr, error) {
	c, e := net.DialUDP("udp"+family(dst.Addr()), nil, net.UDPAddrFromAddrPort(dst))
	if e != nil {
		return netip.Addr{}, e
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap(), nil
}
func localIP(v4 bool) string {
	var ips []string
	list, _ := net.InterfaceAddrs()
	for _, x := range list {
		p, e := netip.ParsePrefix(x.String())
		if e == nil && valid(p.Addr()) && p.Addr().Is4() == v4 {
			ips = append(ips, p.Addr().String())
			fmt.Printf("%d) %s\n", len(ips), ips[len(ips)-1])
		}
	}
	s := prompt("Local IP or number [1]: ")
	if s == "" && len(ips) > 0 {
		return ips[0]
	}
	i, _ := strconv.Atoi(s)
	if i > 0 && i <= len(ips) {
		return ips[i-1]
	}
	return s
}
func choose(s string, v4 bool) ([]string, error) {
	avail := modes(v4, true)
	if s == "" {
		return modes(v4, false), nil
	}
	if s == "all" {
		return avail, nil
	}
	var result []string
	for _, x := range strings.Split(s, ",") {
		x = strings.TrimSpace(x)
		i, _ := strconv.Atoi(x)
		if i > 0 && i <= len(avail) {
			x = avail[i-1]
		}
		if !slices.Contains(avail, x) {
			return nil, fmt.Errorf("unknown mode %q", x)
		}
		if !slices.Contains(result, x) {
			result = append(result, x)
		}
	}
	return result, nil
}
func session(role string, v4 bool, foreign, iran, selection string, port, sec int) error {
	if sec < 1 || sec > 2 || port < 1 || port > 65535 {
		return errors.New("use port 1..65535 and seconds 1 or 2")
	}
	for _, cmd := range []string{"ip", "ping", "iperf3"} {
		if _, e := exec.LookPath(cmd); e != nil {
			return e
		}
	}
	var ip netip.Addr
	if iran != "" {
		ip, _ = netip.ParseAddr(iran)
		if !valid(ip) {
			return errors.New("invalid client IP")
		}
	}
	if role == "listen" {
		if foreign == "" {
			foreign = localIP(v4)
		}
		addr, _ := netip.ParseAddr(foreign)
		if !valid(addr) || ip.IsValid() && ip.Is4() != addr.Is4() {
			return errors.New("invalid listener IP or mismatched address families")
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return listen(ctx, netip.AddrPortFrom(addr, uint16(port)), ip)
	}
	c, e := parseLink(linkPrompt())
	if e != nil {
		return e
	}
	ctx, done := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer done()
	if ip.IsValid() {
		c.local = ip
	}
	if v4 != c.addr.Addr().Is4() && selection != "" && strings.ContainsAny(selection[:1], "0123456789") {
		fmt.Println("Using defaults for link address family")
		selection = ""
	}
	selected, e := choose(selection, c.addr.Addr().Is4())
	if e != nil {
		return e
	}
	return c.bench(ctx, selected, sec)
}
func main() {
	syscall.Umask(0077)
	os.Setenv("LC_ALL", "C")
	role := ""
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version", "--version":
			fmt.Println("Ali-tun", version)
			return
		case "listen", "test":
			role = os.Args[1]
			os.Args = append(os.Args[:1], os.Args[2:]...)
		}
	}
	v4 := flag.Bool("4", false, "IPv4")
	port := flag.Int("port", 52080, "control and UDP port")
	iran := flag.String("iran", "", "optional client IP")
	foreign := flag.String("foreign", "", "listener IP")
	sel := flag.String("modes", "", "comma-separated modes")
	sec := flag.Int("seconds", 1, "iperf3 seconds per direction (1 or 2)")
	flag.Parse()
	if flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "Usage: ali-tun [listen|test|version] [options]")
		os.Exit(2)
	}
	if role != "" {
		if e := session(role, *v4, *foreign, *iran, *sel, *port, *sec); e != nil {
			fmt.Fprintln(os.Stderr, e)
			os.Exit(1)
		}
		return
	}
	for {
		chosen, e := choose(*sel, *v4)
		if e != nil {
			fmt.Println(e)
			*sel = ""
			continue
		}
		v, other := 6, 4
		if *v4 {
			v, other = 4, 6
		}
		fmt.Printf("\n==================================\n Ali-tun %s | IPv%d Tunnel Tester\n %d protocols | 5s timeout per stage\n==================================\n1) Run Benchmark (Paste Link)\n2) Start Listener (Server)\n3) Benchmark Settings\n4) Switch to IPv%d\n0) Exit\n----------------------------------\n", version, v, len(chosen), other)
		choice := prompt("Select option: ")
		switch choice {
		case "0":
			return
		case "4":
			*v4 = !*v4
			*sel = ""
			*foreign = ""
			*iran = ""
		case "3":
			for i, m := range modes(*v4, true) {
				fmt.Printf("%2d) %s\n", i+1, m)
			}
			if s := prompt("Numbers, comma separated, or all [keep]: "); s != "" {
				if _, err := choose(s, *v4); err != nil {
					fmt.Println(err)
					continue
				}
				*sel = s
			}
			if s := prompt("Seconds per direction (1/2) [keep]: "); s == "1" || s == "2" {
				*sec, _ = strconv.Atoi(s)
			}
		case "1", "2":
			role = "test"
			if choice == "2" {
				role = "listen"
				s := prompt(fmt.Sprintf("Port [%d]: ", *port))
				if s != "" {
					n, _ := strconv.Atoi(s)
					if n < 1 || n > 65535 {
						fmt.Println("Invalid port")
						continue
					}
					*port = n
				}
			}
			if err := session(role, *v4, *foreign, *iran, *sel, *port, *sec); err != nil {
				fmt.Println(err)
			}
			prompt("Press Enter to return to menu...")
		}
	}
}
