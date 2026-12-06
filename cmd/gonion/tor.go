package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"runtime"
	"strings"
	"time"

	"gonion/internal/config"
	"gonion/internal/torclient"
	"gonion/internal/torlaunch"
)

var wellKnownSocks = []string{"127.0.0.1:9050", "127.0.0.1:9150"}

// resolveTor decides which Tor to use, in this order:
//  1. the --socks address, if one was given (flag or settings file);
//  2. a Tor already running on 9050 (Tor service) or 9150 (Tor Browser);
//  3. otherwise a private Tor that gonion starts and stops itself, from
//     the newest trustworthy Tor binary installed.
//
// Each port is used only after the local is-it-Tor check passes.
func resolveTor(ctx context.Context, o *options, bridges torlaunch.BridgeOptions, infof func(string, ...any), progress io.Writer, stderr io.Writer) (string, *torlaunch.Instance, error) {
	info := func(format string, a ...any) {
		if infof != nil {
			infof(format, a...)
		}
	}
	detail := func(format string, a ...any) {
		if o.verbose {
			info(format, a...)
		}
	}
	if o.socksExplicit || o.skipTorCheck {
		if !o.skipTorCheck {
			if err := torclient.CheckIsTor(ctx, o.socks); err != nil {
				return "", nil, err
			}
		}
		return o.socks, nil, nil
	}
	// A running Tor would ignore our bridges, so with bridges gonion always
	// starts its own.
	if o.torPath == "" && !bridges.Enabled() {
		for _, addr := range wellKnownSocks {
			if torclient.CheckIsTor(ctx, addr) == nil {
				info("using the Tor already running on %s", addr)
				return addr, nil, nil
			}
		}
		if o.noTorAutostart {
			return "", nil, fmt.Errorf("no Tor is running on %s, and --no-tor-autostart is set", strings.Join(wellKnownSocks, " or "))
		}
	}

	fo := torlaunch.FindOptions{Forced: o.torPath, Remembered: o.torLastUsed, FullScan: o.torFound}
	if o.torPath == "" {
		// Search every time, so a Tor installed or updated since the last
		// run is considered.
		info("looking for Tor installs on this computer...")
		res := torlaunch.Search(ctx)
		fo.Searched = res.Paths
		if !res.Complete {
			info("the search stopped early after %s; if your Tor was missed, give it with --tor-path", res.Took.Round(time.Second))
		}
	}
	found, rejected := torlaunch.Find(ctx, fo)
	for _, r := range rejected {
		if len(found) == 0 {
			info("not using %s: %s", r.Path, r.Reason) // shown by default: they explain the failure
		} else {
			detail("not using %s: %s", r.Path, r.Reason)
		}
	}
	if len(found) == 0 {
		if len(rejected) > 0 {
			return "", nil, errors.New("no running Tor, and no usable Tor installed (reasons above). " + installHint())
		}
		return "", nil, errors.New("no running Tor and no Tor installed. " + installHint())
	}
	best := found[0]
	var bridgeSetup *torlaunch.Bridges
	if bridges.Enabled() {
		if bridges.Builtin != "" {
			// The list may come from any install; see BuiltinBridges.
			set, err := torlaunch.BuiltinBridges(found, bridges.Builtin)
			if err != nil {
				return "", nil, err
			}
			bridges.Lines = append(bridges.Lines, set...)
			bridges.Builtin = ""
		}
		// Bridges need transport programs, which come with Tor Browser and
		// the Expert Bundle but not with every tor: take the newest Tor
		// that has what the bridges need.
		var firstErr error
		for i, c := range found {
			b, err := torlaunch.PrepareBridges(c, bridges)
			if err == nil {
				if i > 0 {
					info("using Tor %s at %s: newer installs lack what the bridges need (%v)", c.Version, c.Path, firstErr)
				}
				best, bridgeSetup = c, b
				break
			}
			if firstErr == nil {
				firstErr = err
			}
			detail("not using %s for bridges: %v", c.Path, err)
		}
		if bridgeSetup == nil {
			return "", nil, firstErr
		}
		info("connecting through %d bridge(s)", len(bridgeSetup.Lines))
	}
	for _, other := range found {
		if other.Path != best.Path {
			detail("also found Tor %s at %s (not used)", other.Version, other.Path)
		}
	}
	newest := best.Path == found[0].Path
	if n := len(found) - 1 + len(rejected); n > 0 && !o.verbose && newest {
		info("picked the newest of %d Tor installs found (-v lists them)", n+1)
	}
	if o.torPath == "" && o.configFile != "" && !samePath(best.Path, o.torLastUsed) {
		if err := config.SetKey(o.configFile, "tor-last-used", best.Path); err != nil {
			info("could not record the Tor location in %s: %v", o.configFile, err)
		} else if o.torLastUsed != "" && newest {
			info("switching from %s to %s, the newest Tor found", o.torLastUsed, best.Path)
		}
	}

	dataDir, err := torlaunch.DefaultDataDir()
	if err != nil {
		return "", nil, err
	}
	info("starting Tor %s from %s", best.Version, best.Path)
	timeout := 5 * time.Minute
	if bridgeSetup != nil {
		timeout = 10 * time.Minute // transports such as snowflake are slow to connect
	}
	inst, err := torlaunch.Start(ctx, torlaunch.Options{
		Tor: best, DataDir: dataDir, Timeout: timeout, Bridges: bridgeSetup,
		Progress: func(pct int, summary string) {
			switch {
			case progress != nil:
				fmt.Fprintf(progress, "\r[*] connecting to Tor: %3d%% %-50s", pct, summary)
				if pct >= 100 {
					fmt.Fprintln(progress)
				}
			case infof != nil:
				infof("connecting to Tor: %d%% %s", pct, summary)
			}
		},
	})
	if err != nil {
		if progress != nil {
			fmt.Fprintln(progress)
		}
		return "", nil, fmt.Errorf("could not start Tor: %w", err)
	}
	switch inst.VersionStatus {
	case "obsolete", "unrecommended", "old":
		// Shown even with --quiet: this is a security warning.
		fmt.Fprintf(stderr, "[!] warning: the Tor network rates Tor %s as %q, so it may lack security fixes. Please update %s\n",
			best.Version, inst.VersionStatus, best.Path)
	}
	if err := torclient.CheckIsTor(ctx, inst.SocksAddr); err != nil {
		inst.Close()
		return "", nil, err
	}
	return inst.SocksAddr, inst, nil
}

func samePath(a, b string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func installHint() string {
	switch runtime.GOOS {
	case "windows":
		return "Install Tor Browser or the Tor Expert Bundle from https://www.torproject.org/download/, or point --tor-path at tor.exe."
	case "darwin":
		return "Install it with 'brew install tor' or install Tor Browser, or point --tor-path at a tor binary."
	}
	return "Install your distribution's tor package (e.g. 'sudo apt install tor') or Tor Browser, or point --tor-path at a tor binary."
}
