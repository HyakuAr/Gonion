package torlaunch

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// SearchTimeout bounds the quick search done on every start.
var SearchTimeout = 20 * time.Second

// FullSearchTimeout bounds FullSearch (gonion --find-tor).
var FullSearchTimeout = 2 * time.Hour

const searchWorkers = 16

// quickSkipDirs are never entered by the quick search: caches, package
// stores and system folders, which are large and never hold a Tor anyone
// means to run. Compared case-insensitively.
var quickSkipDirs = map[string]bool{
	"node_modules": true, ".git": true, ".hg": true, ".svn": true,
	"__pycache__": true, "site-packages": true, ".venv": true, "venv": true,
	".cache": true, "cache": true, "temp": true, "tmp": true,
	".gradle": true, ".m2": true, ".nuget": true, ".rustup": true, ".cargo": true,
	".vs": true, ".idea": true, "packages": true, "microsoft": true,
	"windows": true, "$recycle.bin": true, "system volume information": true,
}

// fullSkipDirs are skipped even by the full scan: the recycle bin and
// Windows' own volume metadata (unreadable anyway).
var fullSkipDirs = map[string]bool{
	"$recycle.bin": true, "system volume information": true,
}

// fullSkipPaths are Unix pseudo file systems: not files on any disk, and
// reading some of them can block.
var fullSkipPaths = map[string]bool{
	"/proc": true, "/sys": true, "/dev": true, "/run": true,
}

// searchRoots and fullSearchRoots list where the searches look; tests
// replace them.
var (
	searchRoots     = defaultSearchRoots
	fullSearchRoots = defaultFullSearchRoots
)

// SearchResult is what a search found.
type SearchResult struct {
	Paths    []string // every file named tor / tor.exe, sorted
	Complete bool     // false if a limit stopped the search early
	Took     time.Duration
	Dirs     int64 // folders looked at
}

type walkConfig struct {
	roots    []string
	maxDepth int
	maxDirs  int64
	maxHits  int
	timeout  time.Duration
	skip     func(path, name string) bool
	progress func(dirs int64, hits int)
}

// Search walks the usual top-level folders for files named like Tor, 8
// folders deep, skipping caches. It takes a few seconds and runs on every
// start. It only lists files: nothing is read or run here.
func Search(ctx context.Context) SearchResult {
	return walk(ctx, walkConfig{
		roots: searchRoots(), maxDepth: 8, maxDirs: 1_000_000, maxHits: 64,
		timeout: SearchTimeout,
		skip:    func(_, name string) bool { return quickSkipDirs[strings.ToLower(name)] },
	})
}

// FullSearch walks every local disk completely, with no depth limit, for
// gonion --find-tor. It can take minutes; progress, if not nil, is called a
// few times a second.
func FullSearch(ctx context.Context, progress func(dirs int64, hits int)) SearchResult {
	return walk(ctx, walkConfig{
		roots: fullSearchRoots(), maxDepth: 256, maxDirs: 100_000_000, maxHits: 10_000,
		timeout: FullSearchTimeout, progress: progress,
		skip: func(path, name string) bool {
			return fullSkipDirs[strings.ToLower(name)] || fullSkipPaths[path]
		},
	})
}

type walkItem struct {
	dir   string
	depth int
}

// walk lists files named like Tor under the roots. A fixed pool of workers
// shares one queue, so memory stays small however many folders there are.
// Symbolic links and junctions are never followed, so the walk cannot loop
// or leave its roots.
func walk(ctx context.Context, cfg walkConfig) SearchResult {
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, cfg.timeout)
	defer cancel()

	var (
		mu      sync.Mutex
		cond    = sync.NewCond(&mu)
		queue   []walkItem
		pending int // queued + being read
		hits    = map[string]string{}
		visited atomic.Int64
		stopped atomic.Bool
		name    = exeName()
	)
	push := func(it walkItem) { // mu held
		queue = append(queue, it)
		pending++
		cond.Signal()
	}
	mu.Lock()
	for _, r := range cfg.roots {
		push(walkItem{r, 0})
	}
	mu.Unlock()

	// Wake the workers when the deadline passes or the caller cancels.
	go func() {
		<-ctx.Done()
		mu.Lock()
		cond.Broadcast()
		mu.Unlock()
	}()

	var wg sync.WaitGroup
	for i := 0; i < searchWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				mu.Lock()
				for len(queue) == 0 && pending > 0 && ctx.Err() == nil {
					cond.Wait()
				}
				if len(queue) == 0 || ctx.Err() != nil {
					mu.Unlock()
					return
				}
				it := queue[len(queue)-1] // depth first keeps the queue short
				queue = queue[:len(queue)-1]
				mu.Unlock()

				var subdirs []walkItem
				var found []string
				if visited.Add(1) > cfg.maxDirs {
					stopped.Store(true)
				} else if entries, err := os.ReadDir(it.dir); err == nil {
					for _, e := range entries {
						t := e.Type()
						p := filepath.Join(it.dir, e.Name())
						switch {
						case t.IsDir():
							if it.depth < cfg.maxDepth && !cfg.skip(p, e.Name()) {
								subdirs = append(subdirs, walkItem{p, it.depth + 1})
							}
						case t.IsRegular() && sameName(e.Name(), name):
							found = append(found, p)
						}
					}
				}

				mu.Lock()
				for _, p := range found {
					if len(hits) < cfg.maxHits {
						hits[sameFileKey(p)] = p
					} else {
						stopped.Store(true)
					}
				}
				if !stopped.Load() {
					for _, s := range subdirs {
						push(s)
					}
				}
				pending--
				if pending == 0 {
					cond.Broadcast()
				}
				mu.Unlock()
			}
		}()
	}

	// Wait for the workers, but never past the deadline: a hung network
	// drive must not hang gonion. A worker still blocked there is abandoned
	// and ends with the process.
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	var tick <-chan time.Time
	if cfg.progress != nil {
		t := time.NewTicker(250 * time.Millisecond)
		defer t.Stop()
		tick = t.C
	}
	report := func() {
		if cfg.progress != nil {
			mu.Lock()
			n := len(hits)
			mu.Unlock()
			cfg.progress(visited.Load(), n)
		}
	}
wait:
	for {
		select {
		case <-done:
			break wait
		case <-ctx.Done():
			// Give workers a moment to notice, then stop waiting.
			select {
			case <-done:
			case <-time.After(2 * time.Second):
			}
			break wait
		case <-tick:
			report()
		}
	}
	report()

	mu.Lock()
	res := SearchResult{
		Complete: !stopped.Load() && ctx.Err() == nil && pending == 0,
		Took:     time.Since(start),
		Dirs:     visited.Load(),
	}
	for _, p := range hits {
		res.Paths = append(res.Paths, p)
	}
	mu.Unlock()
	sort.Strings(res.Paths)
	return res
}

func sameName(a, b string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func defaultSearchRoots() []string {
	home, _ := os.UserHomeDir()
	var roots []string
	add := func(p string) {
		if p != "" && filepath.IsAbs(p) {
			roots = append(roots, filepath.Clean(p))
		}
	}
	add(home)
	switch runtime.GOOS {
	case "windows":
		add(os.Getenv("ProgramFiles"))
		if x86 := os.Getenv("ProgramFiles(x86)"); !strings.EqualFold(x86, os.Getenv("ProgramFiles")) {
			add(x86)
		}
		// Every other local fixed drive, whole. The system drive is
		// covered by the folders above; its root is mostly Windows itself.
		sys := strings.ToUpper(os.Getenv("SystemDrive"))
		for _, d := range fixedDrives() {
			if !strings.EqualFold(strings.TrimSuffix(d, `\`), sys) {
				add(d)
			}
		}
	case "darwin":
		add("/Applications")
		add("/opt")
		add("/usr/local")
	default:
		add("/opt")
		add("/usr/local")
		add("/usr/bin")
		add("/usr/sbin")
		add("/snap/bin")
	}
	return dedupeRoots(roots)
}

// defaultFullSearchRoots is every local fixed drive on Windows (network,
// USB and optical drives are left out), or / elsewhere.
func defaultFullSearchRoots() []string {
	if runtime.GOOS == "windows" {
		return fixedDrives()
	}
	return []string{"/"}
}

// dedupeRoots drops roots that sit inside another root.
func dedupeRoots(roots []string) []string {
	sort.Slice(roots, func(i, j int) bool { return len(roots[i]) < len(roots[j]) })
	var out []string
	for _, r := range roots {
		inside := false
		for _, o := range out {
			if within(r, o) {
				inside = true
				break
			}
		}
		if !inside {
			out = append(out, r)
		}
	}
	return out
}

func within(p, root string) bool {
	rel, err := filepath.Rel(sameFileKey(root), sameFileKey(p))
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
