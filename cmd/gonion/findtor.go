package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"gonion/internal/config"
	"gonion/internal/torlaunch"
)

// runFindTor implements "gonion --find-tor": scan every local disk, find the
// newest usable Tor, and save it as tor-found in the settings file. Normal
// runs then consider it alongside everything their quick search finds, so a
// newer Tor installed later still wins.
//
// It accepts no other arguments, on purpose: it is a one-off maintenance
// step, not a download option.
func runFindTor(args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(stderr, "gonion: --find-tor takes no other arguments or options")
		return exitUsage
	}
	confPath := config.DefaultPath()
	if confPath == "" {
		fmt.Fprintln(stderr, "gonion: cannot find your home folder for the settings file")
		return exitFail
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	live := isTerminal(os.Stderr) && stderr == io.Writer(os.Stderr)
	fmt.Fprintln(stderr, "[*] scanning every local disk for Tor (this can take several minutes; Ctrl+C stops)")
	res := torlaunch.FullSearch(ctx, func(dirs int64, hits int) {
		if live {
			fmt.Fprintf(stderr, "\r[*] %d folders scanned, %d Tor found", dirs, hits)
		}
	})
	if live {
		fmt.Fprintln(stderr)
	}
	if ctx.Err() != nil {
		fmt.Fprintln(stderr, "gonion: stopped; nothing was saved")
		return exitInterrupt
	}
	fmt.Fprintf(stderr, "[*] scanned %d folders in %s\n", res.Dirs, res.Took.Round(time.Second))
	if !res.Complete {
		fmt.Fprintln(stderr, "[!] the scan hit a limit before finishing; results may be incomplete")
	}

	found, rejected := torlaunch.Find(ctx, torlaunch.FindOptions{Searched: res.Paths})
	for _, c := range found {
		fmt.Fprintf(stdout, "  Tor %-14s %s\n", c.Version, c.Path)
	}
	for _, r := range rejected {
		fmt.Fprintf(stdout, "  not usable     %s: %s\n", r.Path, r.Reason)
	}
	if len(found) == 0 {
		fmt.Fprintln(stderr, "gonion: no usable Tor found on this computer. "+installHint())
		return exitFail
	}
	best := found[0]
	if err := config.SetKey(confPath, "tor-found", best.Path); err != nil {
		fmt.Fprintf(stderr, "gonion: could not save to %s: %v\n", confPath, err)
		return exitFail
	}
	fmt.Fprintf(stdout, "[+] newest: Tor %s at %s\n    saved as tor-found in %s\n", best.Version, best.Path, confPath)
	return exitOK
}
