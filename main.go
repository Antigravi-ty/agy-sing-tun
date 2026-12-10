package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/logger"
)

func main() {
	tunName := flag.String("tun", "utun", "TUN interface name")
	inet4 := flag.String("inet4", "172.19.0.1/30", "IPv4 address prefix")
	mtu := flag.Uint("mtu", 9000, "TUN MTU")
	stackName := flag.String("stack", "gvisor", "TUN stack (gvisor|system|mixed)")
	upstream := flag.String("upstream", "127.0.0.1:11400", "Initial SOCKS5 upstream address")
	dnsAddr := flag.String("dns", "127.0.0.1:1053", "DNS forward target (UDP)")
	controlAddr := flag.String("control", "127.0.0.1:11409", "HTTP control listen address")
	autoRoute := flag.Bool("auto-route", true, "Enable sing-tun auto route")
	strictRoute := flag.Bool("strict-route", false, "Enable strict route")
	udpTimeout := flag.Duration("udp-timeout", 5*time.Minute, "UDP NAT timeout")
	flag.Parse()

	prefix, err := netip.ParsePrefix(*inet4)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid -inet4 prefix: %v\n", err)
		os.Exit(1)
	}

	log := logger.NOP()
	handler, err := NewBridgeHandler(*upstream, *dnsAddr, log)
	if err != nil {
		fmt.Fprintf(os.Stderr, "bridge init failed: %v\n", err)
		os.Exit(1)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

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
		Inet4Address: []netip.Prefix{prefix},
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

	fmt.Printf("agy-sing-tun started: tun=%s stack=%s upstream=%s control=%s\n", *tunName, *stackName, *upstream, *controlAddr)
	<-ctx.Done()

	if ctrlSrv != nil {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = ctrlSrv.Shutdown(shutCtx)
		shutCancel()
	}
}
