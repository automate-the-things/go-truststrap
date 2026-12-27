// Copyright 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package dnssectest

import (
	"net"
	"net/netip"
	"testing"

	"github.com/miekg/dns"
)

// Net is a set of authoritative test servers on loopback addresses
// (127.0.0.0/8), all on one free port, as servers on the Internet are all on
// port 53. Each address listens on UDP and TCP, and stops with the test.
type Net struct {
	// Port is the port of every address.
	Port    uint16
	t       testing.TB
	conns   map[string]net.PacketConn
	lns     map[string]net.Listener
	running map[string][]*dns.Server
}

// NewNet listens on one free port at every address in ips. An address takes
// queries and answers none until Serve gives it a handler.
func NewNet(t testing.TB, ips ...string) *Net {
	t.Helper()
	for range 20 {
		n := &Net{t: t, conns: map[string]net.PacketConn{}, lns: map[string]net.Listener{}, running: map[string][]*dns.Server{}}
		probe, err := new(net.ListenConfig).ListenPacket(t.Context(), "udp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("probe port: %v", err)
		}
		n.Port = must(netip.ParseAddrPort(probe.LocalAddr().String())).Port()
		_ = probe.Close()
		if n.bind(ips) {
			t.Cleanup(n.close)
			return n
		}
		n.close()
	}
	t.Fatal("no free port on every loopback address")
	return nil
}

func (n *Net) bind(ips []string) bool {
	for _, ip := range ips {
		addr := n.Addr(ip).String()
		pc, err := new(net.ListenConfig).ListenPacket(n.t.Context(), "udp", addr)
		if err != nil {
			return false
		}
		n.conns[ip] = pc
		ln, err := new(net.ListenConfig).Listen(n.t.Context(), "tcp", addr)
		if err != nil {
			return false
		}
		n.lns[ip] = ln
	}
	return true
}

func (n *Net) close() {
	for ip := range n.conns {
		n.Stop(ip)
	}
}

// Addr returns the address and port of ip. It panics when ip is no address.
func (n *Net) Addr(ip string) netip.AddrPort {
	return netip.AddrPortFrom(netip.MustParseAddr(ip), n.Port)
}

// Serve answers the queries to ip with h, over UDP and TCP, from now on.
func (n *Net) Serve(ip string, h dns.Handler) {
	n.t.Helper()
	pc, ln := n.conns[ip], n.lns[ip]
	if pc == nil || ln == nil {
		n.t.Fatalf("address %s is not one of the net", ip)
	}
	for _, srv := range []*dns.Server{
		{PacketConn: pc, Handler: h},
		{Listener: ln, Handler: h},
	} {
		started := make(chan struct{})
		srv.NotifyStartedFunc = func() { close(started) }
		go func() { _ = srv.ActivateAndServe() }()
		<-started
		n.running[ip] = append(n.running[ip], srv)
	}
}

// Stop ends the server at ip: from now on nothing listens there.
func (n *Net) Stop(ip string) {
	for _, srv := range n.running[ip] {
		_ = srv.Shutdown()
	}
	delete(n.running, ip)
	if pc := n.conns[ip]; pc != nil {
		_ = pc.Close()
	}
	if ln := n.lns[ip]; ln != nil {
		_ = ln.Close()
	}
}

// Rcode answers every query with a response code and nothing else.
type Rcode int

// ServeDNS implements dns.Handler.
func (rc Rcode) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	m := new(dns.Msg)
	m.SetRcode(r, int(rc))
	_ = w.WriteMsg(m)
}

// Silent takes queries and never answers.
type Silent struct{}

// ServeDNS implements dns.Handler.
func (Silent) ServeDNS(dns.ResponseWriter, *dns.Msg) {}
