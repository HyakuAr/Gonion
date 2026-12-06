//go:build !windows

package torlaunch

func shortPath(string) (string, bool) { return "", false }
