package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/logger"
)

func parseTUNPrefixes(inet4Str string, inet6Str string) ([]netip.Prefix, []netip.Prefix, error) {
	p4, err := netip.ParsePrefix(strings.TrimSpace(inet4Str))
	if err != nil || !p4.Addr().Is4() {
		return nil, nil, fmt.Errorf("invalid -inet4 prefix %q: %w", inet4Str, err)
	}
	v4 := []netip.Prefix{p4}
	var v6 []netip.Prefix
	trimmed6 := strings.TrimSpace(inet6Str)
	if trimmed6 != "" {
		p6, err := netip.ParsePrefix(trimmed6)
		if err != nil || !p6.Addr().Is6() {
			return nil, nil, fmt.Errorf("invalid -inet6 prefix %q: %w", inet6Str, err)
		}
		v6 = []netip.Prefix{p6}
	}
	return v4, v6, nil
}

func main() {
	tunName := flag.String("tun", "utun", "TUN interface name")
	inet4 := flag.String("inet4", "172.19.0.1/30", "IPv4 address prefix")
	inet6 := flag.String("inet6", "fdfe:dcba:9876::1/126", "IPv6 address prefix (empty to disable)")
	mtu := flag.Uint("mtu", 9000, "TUN MTU")
	stackName := flag.String("stack", "gvisor", "TUN stack (gvisor|system|mixed)")
	upstream := flag.String("upstream", "127.0.0.1:11400", "Initial SOCKS5 upstream address")
	dnsAddr := flag.String("dns", "127.0.0.1:1053", "DNS forward target (UDP)")
	allowExternalDNS := flag.Bool("allow-external-dns", false, "Allow non-loopback -dns target when -auto-route is enabled")
	controlAddr := flag.String("control", "127.0.0.1:11409", "HTTP control listen address")
	ruleSocks := flag.String("rule-socks", "127.0.0.1:12345", "Rule-mode SOCKS5 frontend listen address (empty to disable)")
	proxySocks := flag.String("proxy-socks", "127.0.0.1:12346", "Proxy-mode SOCKS5 frontend listen address (empty to disable)")
	autoRoute := flag.Bool("auto-route", true, "Enable sing-tun auto route")
	strictRoute := flag.Bool("strict-route", false, "Enable strict route")
	udpTimeout := flag.Duration("udp-timeout", 5*time.Minute, "UDP NAT timeout")
	canaryAddr := flag.String("canary-addr", "", "Post-TUN TCP canary address (defaults to -upstream)")
	canaryTimeout := flag.Duration("canary-timeout", 8*time.Second, "Post-TUN canary timeout")
	disableCanary := flag.Bool("disable-canary", false, "Disable post-TUN connectivity canary")
	flag.Parse()

	v4Prefixes, v6Prefixes, err := parseTUNPrefixes(*inet4, *inet6)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
	if err := ValidateDNSLoopGuard(*dnsAddr, *autoRoute, *allowExternalDNS); err != nil {
		fmt.Fprintf(os.Stderr, "invalid -dns config: %v\n", err)
		os.Exit(1)
	}

	if err := CheckUpstreamReachable(*upstream, 3*time.Second); err != nil {
		fmt.Fprintf(os.Stderr, "pre-flight failed: %v\n", err)
		os.Exit(1)
	}

	log := logger.NOP()
	handler, err := NewBridgeHandler(*upstream, *dnsAddr, log)
	if err != nil {
		fmt.Fprintf(os.Stderr, "bridge init failed: %v\n", err)
		os.Exit(1)
	}
	handler.ConfigureFrontend(FrontendTUN, *tunName, true)
	tunAddrs := make([]netip.Addr, 0, len(v4Prefixes)+len(v6Prefixes))
	for _, p := range v4Prefixes {
		tunAddrs = append(tunAddrs, p.Addr())
	}
	for _, p := range v6Prefixes {
		tunAddrs = append(tunAddrs, p.Addr())
	}
	handler.SetTUNAddrs(tunAddrs)

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	if strings.TrimSpace(*ruleSocks) != "" {
		ruleFe, err := StartSocksFrontend(ctx, FrontendRuleSOCKS, strings.TrimSpace(*ruleSocks), handler, *udpTimeout)
		if err != nil {
			fmt.Fprintf(os.Stderr, "rule-socks frontend failed: %v\n", err)
			os.Exit(1)
		}
		defer ruleFe.Close()
	}

	if strings.TrimSpace(*proxySocks) != "" {
		proxyFe, err := StartSocksFrontend(ctx, FrontendProxySOCKS, strings.TrimSpace(*proxySocks), handler, *udpTimeout)
		if err != nil {
			fmt.Fprintf(os.Stderr, "proxy-socks frontend failed: %v\n", err)
			os.Exit(1)
		}
		defer proxyFe.Close()
	}

	var ctrlSrv *http.Server
	if *controlAddr != "" {
		ctrlSrv = &http.Server{
			Addr:              *controlAddr,
			Handler:           NewControlMux(handler),
			ReadHeaderTimeout: 5 * time.Second,
		}
		go func() {
			if err := ctrlSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				fmt.Fprintf(os.Stderr, "control server error: %v\n", err)
				cancel()
			}
		}()
	}

	tunOpts := tun.Options{
		Name:         *tunName,
		Inet4Address: v4Prefixes,
		Inet6Address: v6Prefixes,
		MTU:          uint32(*mtu),
		AutoRoute:    *autoRoute,
		StrictRoute:  *strictRoute,
		Logger:       log,
	}

	tunDev, err := tun.New(tunOpts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "tun.New failed: %v\n", err)
		os.Exit(1)
	}
	defer tunDev.Close()

	stack, err := tun.NewStack(*stackName, tun.StackOptions{
		Context:    ctx,
		Tun:        tunDev,
		TunOptions: tunOpts,
		UDPTimeout: *udpTimeout,
		Handler:    handler,
		Logger:     log,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "tun.NewStack failed: %v\n", err)
		os.Exit(1)
	}

	if err := stack.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "stack.Start failed: %v\n", err)
		os.Exit(1)
	}
	defer stack.Close()

	if !*disableCanary {
		target := strings.TrimSpace(*canaryAddr)
		if target == "" {
			target = *upstream
		}
		canaryErr := RunPostStartCanary(ctx, func(cCtx context.Context) error {
			var d net.Dialer
			c, dialErr := d.DialContext(cCtx, "tcp", target)
			if dialErr != nil {
				return dialErr
			}
			_ = c.Close()
			return nil
		}, *canaryTimeout, func(reason string) {
			fmt.Fprintf(os.Stderr, "canary auto-teardown: %s\n", reason)
			_ = stack.Close()
			_ = tunDev.Close()
			if ctrlSrv != nil {
				shutCtx, shutCancel := context.WithTimeout(context.Background(), 2*time.Second)
				_ = ctrlSrv.Shutdown(shutCtx)
				shutCancel()
			}
		})
		if canaryErr != nil {
			os.Exit(1)
		}
	}

	fmt.Printf("agy-sing-tun started: tun=%s stack=%s inet4=%s inet6=%s upstream=%s ruleSocks=%s proxySocks=%s control=%s\n", *tunName, *stackName, *inet4, *inet6, *upstream, *ruleSocks, *proxySocks, *controlAddr)
	<-ctx.Done()

	if ctrlSrv != nil {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = ctrlSrv.Shutdown(shutCtx)
		shutCancel()
	}
}
