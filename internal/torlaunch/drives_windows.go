package torlaunch

import (
	"syscall"
	"unsafe"
)

var (
	kernel32         = syscall.NewLazyDLL("kernel32.dll")
	getLogicalDrives = kernel32.NewProc("GetLogicalDrives")
	getDriveType     = kernel32.NewProc("GetDriveTypeW")
)

const driveFixed = 3 // DRIVE_FIXED

// fixedDrives lists local hard-disk roots such as `D:\`. Network, removable
// and optical drives are left out: they can be slow, absent, or not ours.
func fixedDrives() []string {
	mask, _, _ := getLogicalDrives.Call()
	var out []string
	for i := 0; i < 26; i++ {
		if mask&(1<<i) == 0 {
			continue
		}
		root := string(rune('A'+i)) + `:\`
		p, err := syscall.UTF16PtrFromString(root)
		if err != nil {
			continue
		}
		if t, _, _ := getDriveType.Call(uintptr(unsafe.Pointer(p))); t == driveFixed {
			out = append(out, root)
		}
	}
	return out
}
