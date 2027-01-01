package main

import (
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Class says who a file belongs to, which decides what PC Check lets you do with it.
type Class uint8

const (
	Yours     Class = iota // can go to the Recycle Bin or be deleted for good
	AppData                // belongs to a program: Recycle Bin only, with a warning
	Protected              // Windows, installed programs, other people's files: never deleted
)

const (
	flagCloud = 1 << iota // stored online only, takes no space here
	flagOneDrive
	flagDeleted
)

type dirEnt struct {
	parent int32
	name   string
	class  Class
	one    bool // inside OneDrive
}

type fileEnt struct {
	size  int64
	name  string
	dir   int32
	mod   uint32 // seconds since 1970
	used  uint32 // newest of opened, changed and created
	kind  uint8
	flags uint8
	class Class
}

type Index struct {
	dirs  []dirEnt
	files []fileEnt
	gen   int64
	all   bool // the whole PC, not only the user's own folders
	built time.Time
	took  time.Duration
}

func (x *Index) dirPath(d int32) string {
	var parts []string
	for d >= 0 {
		parts = append(parts, x.dirs[d].name)
		d = x.dirs[d].parent
	}
	slices.Reverse(parts)
	p := strings.Join(parts, `\`)
	if len(parts) == 1 {
		p += `\`
	}
	return p
}

func (x *Index) path(i int) string {
	return strings.TrimSuffix(x.dirPath(x.files[i].dir), `\`) + `\` + x.files[i].name
}

// ---------- who does a folder belong to ----------

type places struct {
	home     string   // C:\Users\me
	oneDrive []string // OneDrive folders
}

var systemDirs = map[string]bool{"windows": true, "windows.old": true, "program files": true, "program files (x86)": true, "programdata": true,
	"recovery": true, "system volume information": true, "boot": true, "efi": true, "perflogs": true, "msocache": true, "config.msi": true, "documents and settings": true}

func under(p, root string) bool {
	return root != "" && (p == root || strings.HasPrefix(p, root+`\`))
}

func (pl places) classify(dir string) (Class, bool) {
	p := low(strings.TrimSuffix(dir, `\`))
	one := false
	for _, o := range pl.oneDrive {
		one = one || under(p, low(strings.TrimSuffix(o, `\`)))
	}
	parts := strings.Split(p, `\`)
	if len(parts) < 2 || systemDirs[parts[1]] || strings.HasPrefix(parts[1], "$") {
		return Protected, one
	}
	home := low(strings.TrimSuffix(pl.home, `\`))
	if parts[1] == "users" {
		if len(parts) == 2 {
			return Protected, one
		}
		if home != "" && under(p, home) {
			if rest := strings.Split(strings.TrimPrefix(strings.TrimPrefix(p, home), `\`), `\`); rest[0] == "appdata" {
				return AppData, one
			}
		} else if parts[2] != "public" {
			return Protected, one
		}
	}
	for _, c := range parts[1:] {
		if strings.HasPrefix(c, ".") || c == "node_modules" {
			return AppData, one
		}
		if strings.HasPrefix(c, "$") {
			return Protected, one
		}
	}
	return Yours, one
}

// leadsHome: C:\Users is protected itself, but the user's own folder is inside it.
func leadsHome(dir string) bool { return len(dir) > 2 && low(dir[2:]) == `\users` }

// ---------- kinds of file ----------

var kindNames = []string{"other", "video", "image", "audio", "document", "archive", "installer"}
var kindExt = map[string]uint8{}

func init() {
	for k, exts := range map[uint8]string{
		1: "mp4 mkv avi mov wmv webm m4v flv mpg mpeg ts",
		2: "jpg jpeg png gif bmp webp heic heif tif tiff raw cr2 nef arw dng psd svg",
		3: "mp3 wav flac m4a aac ogg wma opus",
		4: "pdf doc docx xls xlsx csv ppt pptx txt md odt ods odp rtf epub pbix",
		5: "zip rar 7z tar gz bz2 xz tgz zst",
		6: "exe msi msix appx msixbundle appxbundle iso img apk aab dmg vhd vhdx",
	} {
		for _, e := range strings.Fields(exts) {
			kindExt[e] = k
		}
	}
}

func kindOf(name string) uint8 {
	i := strings.LastIndexByte(name, '.')
	if i < 0 || len(name)-i > 12 {
		return 0
	}
	return kindExt[low(name[i+1:])]
}

// ---------- walking the disk, several folders at once ----------

type entry struct {
	name      string
	dir       bool
	skip      bool // a link to somewhere else
	system    bool
	cloud     bool
	size      int64
	mod, used uint32
}

// indexWorkers is how many folders are read at the same time. Most of the time is spent waiting for the disk.
var indexWorkers = 64

// buildIndex lists the files. Unless all is set, it skips Windows, programs, app folders and other people's files, which is much quicker.
func buildIndex(roots []string, all bool, pl places, list func(string, func(entry)), count *atomic.Int64) *Index {
	t := time.Now()
	x := &Index{gen: t.UnixNano(), all: all}
	type job struct {
		id    int32
		path  string
		class Class
		one   bool
	}
	var mu sync.Mutex
	cond := sync.NewCond(&mu)
	var stack []job
	busy := 0
	for _, r := range roots {
		r = strings.TrimSuffix(r, `\`)
		c, o := pl.classify(r)
		x.dirs = append(x.dirs, dirEnt{-1, r, c, o})
		stack = append(stack, job{int32(len(x.dirs) - 1), r, c, o})
	}
	workers := indexWorkers
	parts := make([][]fileEnt, workers)
	var wg sync.WaitGroup
	for w := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var files []fileEnt
			var subs []entry
			for {
				mu.Lock()
				for len(stack) == 0 && busy > 0 {
					cond.Wait()
				}
				if len(stack) == 0 {
					mu.Unlock()
					cond.Broadcast()
					break
				}
				j := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				busy++
				mu.Unlock()
				subs = subs[:0]
				n := len(files)
				list(j.path, func(e entry) {
					if e.dir {
						if !e.skip {
							subs = append(subs, e)
						}
						return
					}
					f := fileEnt{size: e.size, name: e.name, dir: j.id, mod: e.mod, used: e.used, kind: kindOf(e.name), class: j.class}
					if e.system || e.skip || strings.HasPrefix(low(e.name), "ntuser.") {
						f.class = Protected
					}
					if e.cloud {
						f.flags |= flagCloud
					}
					if j.one {
						f.flags |= flagOneDrive
					}
					files = append(files, f)
				})
				count.Add(int64(len(files) - n))
				next := make([]job, 0, len(subs))
				names := make([]string, 0, len(subs))
				for _, s := range subs {
					p := j.path + `\` + s.name
					c, o := pl.classify(p)
					if all || c == Yours || c == Protected && leadsHome(p) {
						next = append(next, job{0, p, c, o})
						names = append(names, s.name)
					}
				}
				mu.Lock()
				for i := range next {
					x.dirs = append(x.dirs, dirEnt{j.id, names[i], next[i].class, next[i].one})
					next[i].id = int32(len(x.dirs) - 1)
				}
				stack = append(stack, next...)
				busy--
				mu.Unlock()
				cond.Broadcast()
			}
			parts[w] = files
		}()
	}
	wg.Wait()
	x.files = slices.Concat(parts...)
	x.built, x.took = time.Now(), time.Since(t)
	return x
}

// ---------- searching ----------

type Query struct {
	Text     string
	Kind     int // -1 for any
	MinSize  int64
	Sort     string // size, new, old, name
	Mine     bool   // only the user's own files
	UnusedBy uint32 // only files last used before this time
	Limit    int
}

type Row struct {
	ID       int    `json:"id"`
	Name     string `json:"name"`
	Folder   string `json:"folder"`
	Size     int64  `json:"size"`
	Mod      uint32 `json:"mod"`
	Used     uint32 `json:"used"`
	Class    Class  `json:"cls"`
	Cloud    bool   `json:"cloud"`
	OneDrive bool   `json:"oneDrive"`
}

type Result struct {
	Rows  []Row `json:"rows"`
	Count int   `json:"count"`
	Bytes int64 `json:"bytes"`
	Gen   int64 `json:"gen,string"`
}

func ascii(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func lowByte(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + 32
	}
	return c
}

// containsFold: does s contain sub, ignoring case? sub is already lower case.
func containsFold(s, sub string, subASCII bool) bool {
	if sub == "" {
		return true
	}
	if !subASCII || !ascii(s) {
		return strings.Contains(low(s), sub)
	}
	for i := 0; i+len(sub) <= len(s); i++ {
		if lowByte(s[i]) != sub[0] {
			continue
		}
		j := 1
		for j < len(sub) && lowByte(s[i+j]) == sub[j] {
			j++
		}
		if j == len(sub) {
			return true
		}
	}
	return false
}

func (x *Index) search(q Query) Result {
	type word struct {
		s string
		a bool
	}
	var words []word
	for _, w := range strings.Fields(low(strings.ReplaceAll(q.Text, "*", " "))) {
		words = append(words, word{w, ascii(w)})
	}
	limit := min(max(q.Limit, 1), 2000)
	cmp := func(a, b int32) int {
		f, g := &x.files[a], &x.files[b]
		d := 0
		switch q.Sort {
		case "new":
			d = int(int64(g.mod) - int64(f.mod))
		case "old":
			d = int(int64(f.used) - int64(g.used))
		case "name":
			d = strings.Compare(low(f.name), low(g.name))
		}
		if d == 0 {
			if f.size != g.size {
				if f.size > g.size {
					return -1
				}
				return 1
			}
			return int(a) - int(b)
		}
		return d
	}
	n := len(x.files)
	workers := max(1, runtime.NumCPU())
	tops := make([][]int32, workers)
	counts, sums := make([]int, workers), make([]int64, workers)
	var wg sync.WaitGroup
	for w := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var top []int32
		next:
			for i := n * w / workers; i < n*(w+1)/workers; i++ {
				f := &x.files[i]
				if f.flags&flagDeleted != 0 || f.size < q.MinSize || q.Kind >= 0 && int(f.kind) != q.Kind || q.Mine && f.class != Yours ||
					q.UnusedBy > 0 && f.used >= q.UnusedBy || len(words) == 0 && f.flags&flagCloud != 0 {
					continue
				}
				for _, t := range words {
					if !containsFold(f.name, t.s, t.a) {
						continue next
					}
				}
				counts[w]++
				if f.flags&flagCloud == 0 {
					sums[w] += f.size
				}
				top = append(top, int32(i))
				if len(top) >= limit*4+1024 {
					slices.SortFunc(top, cmp)
					top = top[:limit]
				}
			}
			tops[w] = top
		}()
	}
	wg.Wait()
	all := slices.Concat(tops...)
	slices.SortFunc(all, cmp)
	r := Result{Gen: x.gen, Rows: []Row{}}
	for w := range workers {
		r.Count += counts[w]
		r.Bytes += sums[w]
	}
	for _, i := range all[:min(limit, len(all))] {
		f := &x.files[i]
		r.Rows = append(r.Rows, Row{int(i), f.name, x.dirPath(f.dir), f.size, f.mod, f.used, f.class, f.flags&flagCloud != 0, f.flags&flagOneDrive != 0})
	}
	return r
}
