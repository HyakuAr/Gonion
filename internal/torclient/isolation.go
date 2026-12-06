package torclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
)

// checkURL is the Tor Project's own exit check: it reports whether the
// request arrived over Tor and from which exit IP.
const checkURL = "https://check.torproject.org/api/ip"

type exitInfo struct {
	IsTor bool   `json:"IsTor"`
	IP    string `json:"IP"`
}

func (c *Config) exitIP(ctx context.Context) (string, error) {
	cl, err := c.NewClient()
	if err != nil {
		return "", err
	}
	defer cl.Close()
	req, err := cl.NewRequest(ctx, checkURL)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept-Encoding", "identity") // the JSON is read as is
	resp, err := cl.HTTP.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("exit check returned HTTP %d", resp.StatusCode)
	}
	var info exitInfo
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&info); err != nil {
		return "", fmt.Errorf("exit check: %w", err)
	}
	if !info.IsTor {
		return "", errors.New("traffic is NOT leaving through Tor; is the SOCKS port really Tor?")
	}
	if net.ParseIP(info.IP) == nil {
		return "", errors.New("exit check returned an invalid IP")
	}
	return info.IP, nil
}

// VerifyIsolation confirms the SOCKS port is Tor and that two different
// identities get two different circuits (different exit IPs). The same
// exit can be picked by chance, so one more identity is tried first.
func (c *Config) VerifyIsolation(ctx context.Context) error {
	type result struct {
		ip  string
		err error
	}
	ch := make(chan result, 2)
	for range 2 {
		go func() {
			ip, err := c.exitIP(ctx)
			ch <- result{ip, err}
		}()
	}
	a, b := <-ch, <-ch
	if a.err != nil {
		return a.err
	}
	if b.err != nil {
		return b.err
	}
	if a.ip != b.ip {
		return nil
	}
	third, err := c.exitIP(ctx)
	if err != nil {
		return err
	}
	if third != a.ip {
		return nil
	}
	return fmt.Errorf("three SOCKS identities all exited from %s: add IsolateSOCKSAuth to your torrc SocksPort line", a.ip)
}
