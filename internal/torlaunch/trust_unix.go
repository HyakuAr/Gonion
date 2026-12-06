//go:build !windows

package torlaunch

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// checkTrusted refuses binaries that another local user could have swapped
// out: the file and its directory must be owned by root or by us, and
// must not be writable by group or others (a sticky world-writable dir
// such as /tmp is still refused).
func checkTrusted(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return errors.New("not a regular file")
	}
	if fi.Mode().Perm()&0o111 == 0 {
		return errors.New("not executable")
	}
	if err := ownedSafely(fi, "file"); err != nil {
		return err
	}
	di, err := os.Stat(filepath.Dir(path))
	if err != nil {
		return err
	}
	return ownedSafely(di, "directory")
}

func ownedSafely(fi os.FileInfo, what string) error {
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s is writable by other users", what)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("cannot read %s ownership", what)
	}
	if st.Uid != 0 && int(st.Uid) != os.Getuid() {
		return fmt.Errorf("%s is owned by another user (uid %d)", what, st.Uid)
	}
	return nil
}

// checkDataDir requires the Tor data directory to be ours and private;
// Tor itself also insists on mode 0700.
func checkDataDir(dir string, fi os.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Getuid() {
		return fmt.Errorf("%s is not owned by you", dir)
	}
	if fi.Mode().Perm() != 0o700 {
		return os.Chmod(dir, 0o700)
	}
	return nil
}
