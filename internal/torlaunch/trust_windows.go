//go:build windows

package torlaunch

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// checkTrusted applies the checks possible without third-party code:
// a regular local .exe file, not on a network share. Windows ACLs are not
// inspected; binaries under Program Files are protected by the OS, those
// in your profile only by your own account.
func checkTrusted(path string) error {
	if strings.HasPrefix(path, `\\`) {
		return errors.New("refusing a binary on a network share")
	}
	if !strings.EqualFold(filepath.Ext(path), ".exe") {
		return errors.New("not an .exe file")
	}
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return errors.New("not a regular file")
	}
	return nil
}

// checkDataDir: the directory lives in the user's profile, which Windows
// already restricts to that user.
func checkDataDir(dir string, fi os.FileInfo) error { return nil }
