package torclient

import (
	"context"
	"net"
	"strings"
	"testing"

	"gonion/internal/testsocks"
)

func TestCheckIsTor(t *testing.T) {
	proxy, err := testsocks.Start("127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.Close()
	if err := CheckIsTor(context.Background(), proxy.Addr()); err != nil {
		t.Fatalf("Tor-like proxy rejected: %v", err)
	}
	proxy.NotTor.Store(true)
	if err := CheckIsTor(context.Background(), proxy.Addr()); err == nil || !strings.Contains(err.Error(), "does not identify as Tor") {
		t.Fatalf("non-Tor proxy accepted: %v", err)
	}

	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	if err := CheckIsTor(context.Background(), addr); err == nil || !strings.Contains(err.Error(), "9150") {
		t.Fatalf("closed port: %v", err)
	}
}
