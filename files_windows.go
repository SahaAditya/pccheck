package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	shell32      = windows.NewLazySystemDLL("shell32.dll")
	pFindFirstEx = kernel.NewProc("FindFirstFileExW")
	pFindNext    = kernel.NewProc("FindNextFileW")
	pFileOp      = shell32.NewProc("SHFileOperationW")
	pBinQuery    = shell32.NewProc("SHQueryRecycleBinW")
	pBinEmpty    = shell32.NewProc("SHEmptyRecycleBinW")
)

// ---------- reading folders quickly ----------

type findData struct {
	attr                  uint32
	create, access, write windows.Filetime
	sizeHigh, sizeLow     uint32
	reserved0, reserved1  uint32
	name                  [260]uint16
	alt                   [14]uint16
}

func unixSec(t windows.Filetime) uint32 {
	s := t.Nanoseconds() / 1e9
	if s < 0 || s > 1<<32-1 {
		return 0
	}
	return uint32(s)
}

func toEntry(d *findData) entry {
	const nameSurrogate = 0x20000000 // the folder is really a link to another folder
	reparse := d.attr&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
	return entry{
		name: windows.UTF16ToString(d.name[:]), dir: d.attr&windows.FILE_ATTRIBUTE_DIRECTORY != 0,
		skip: reparse && d.reserved0&nameSurrogate != 0, system: d.attr&windows.FILE_ATTRIBUTE_SYSTEM != 0,
		cloud: d.attr&(0x400000|0x40000|windows.FILE_ATTRIBUTE_OFFLINE) != 0,
		size:  int64(d.sizeHigh)<<32 | int64(d.sizeLow), mod: unixSec(d.write), used: max(unixSec(d.write), unixSec(d.access), unixSec(d.create)),
	}
}

func listDir(dir string, add func(entry)) {
	p, err := windows.UTF16PtrFromString(`\\?\` + dir + `\*`)
	if err != nil {
		return
	}
	var d findData
	h, _, _ := pFindFirstEx.Call(uintptr(unsafe.Pointer(p)), 1, uintptr(unsafe.Pointer(&d)), 0, 0, 2) // basic info, large fetch
	if windows.Handle(h) == windows.InvalidHandle {
		return
	}
	defer windows.FindClose(windows.Handle(h))
	for {
		if e := toEntry(&d); e.name != "." && e.name != ".." {
			add(e)
		}
		if r, _, _ := pFindNext.Call(h, uintptr(unsafe.Pointer(&d))); r == 0 {
			return
		}
	}
}

func fixedDrives() []string {
	var out []string
	mask, _ := windows.GetLogicalDrives()
	for i := range 26 {
		if mask&(1<<i) == 0 {
			continue
		}
		r := string(rune('A'+i)) + `:\`
		p, _ := windows.UTF16PtrFromString(r)
		if windows.GetDriveType(p) == windows.DRIVE_FIXED {
			out = append(out, r)
		}
	}
	return out
}

func myPlaces() places {
	h, _ := os.UserHomeDir()
	pl := places{home: h}
	for _, e := range []string{"OneDrive", "OneDriveConsumer", "OneDriveCommercial"} {
		if v := os.Getenv(e); v != "" && !slices.Contains(pl.oneDrive, v) {
			pl.oneDrive = append(pl.oneDrive, v)
		}
	}
	return pl
}

// opensRecorded: does Windows note when files are opened? On many PCs it doesn't.
func opensRecorded() bool {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\FileSystem`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue("NtfsDisableLastAccessUpdate")
	return err == nil && v&1 == 0
}

// ---------- deleting ----------

type store struct {
	mu       sync.Mutex
	x        *Index
	building bool
	count    atomic.Int64
}

func (s *store) build(roots []string, all bool) {
	s.mu.Lock()
	if s.building {
		s.mu.Unlock()
		return
	}
	s.building = true
	s.count.Store(0)
	s.mu.Unlock()
	x := buildIndex(roots, all, myPlaces(), listDir, &s.count)
	s.mu.Lock()
	s.x, s.building = x, false
	s.mu.Unlock()
	runtime.GC()
}

type DeleteResult struct {
	Done   int      `json:"done"`
	Bytes  int64    `json:"bytes"`
	Failed []string `json:"failed"`
	Gone   []int    `json:"gone"`
}

var errBlocked = errors.New("PC Check doesn't delete files that belong to Windows, installed programs or other people")

// realPath follows every link in the path, so a link can't lead PC Check to a protected file.
func realPath(p string) (string, error) {
	w, err := windows.UTF16PtrFromString(`\\?\` + p)
	if err != nil {
		return "", err
	}
	h, err := windows.CreateFile(w, windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	b := make([]uint16, 32768)
	n, err := windows.GetFinalPathNameByHandle(h, &b[0], uint32(len(b)), 0)
	if err != nil {
		return "", err
	}
	return strings.TrimPrefix(windows.UTF16ToString(b[:n]), `\\?\`), nil
}

// deleteFiles takes row numbers from the last search, never a path, and checks each file again first.
func (s *store) deleteFiles(gen int64, ids []int, forever bool) (DeleteResult, error) {
	r := DeleteResult{Failed: []string{}, Gone: []int{}}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.x == nil || s.x.gen != gen || s.building {
		return r, errors.New("The file list has changed. Search again, then choose the files once more.")
	}
	if len(ids) > 500 {
		return r, errors.New("Choose 500 files or fewer at a time.")
	}
	pl := myPlaces()
	for _, id := range ids {
		if id < 0 || id >= len(s.x.files) {
			continue
		}
		f := &s.x.files[id]
		p := s.x.path(id)
		fail := func(e error) { r.Failed = append(r.Failed, f.name+": "+plain(e)) }
		if f.flags&flagDeleted != 0 {
			continue
		}
		if f.class == Protected {
			fail(errBlocked)
			continue
		}
		if forever && f.class != Yours {
			fail(errors.New("it belongs to an app, so it can only go to the Recycle Bin"))
			continue
		}
		rp, err := realPath(p)
		if err != nil {
			fail(err)
			continue
		}
		if c, _ := pl.classify(filepath.Dir(rp)); c == Protected || c > f.class {
			fail(errBlocked)
			continue
		}
		st, err := os.Lstat(p)
		if err != nil {
			fail(err)
			continue
		}
		if !st.Mode().IsRegular() && f.flags&flagOneDrive == 0 || st.IsDir() || st.Size() != f.size || uint32(st.ModTime().Unix()) != f.mod {
			fail(errors.New("it has changed since the search"))
			continue
		}
		if forever {
			err = os.Remove(p)
		} else {
			err = recycle(p)
		}
		if err != nil {
			fail(err)
			continue
		}
		f.flags |= flagDeleted
		r.Done++
		if f.flags&flagCloud == 0 {
			r.Bytes += f.size
		}
		r.Gone = append(r.Gone, id)
	}
	return r, nil
}

func plain(e error) string {
	var n syscall.Errno
	if errors.As(e, &n) {
		switch n {
		case windows.ERROR_SHARING_VIOLATION, windows.ERROR_LOCK_VIOLATION:
			return "it's open in another program"
		case windows.ERROR_ACCESS_DENIED:
			return "Windows didn't allow it"
		case windows.ERROR_FILE_NOT_FOUND, windows.ERROR_PATH_NOT_FOUND:
			return "it's no longer there"
		}
	}
	return e.Error()
}

// recycle sends one file to the Recycle Bin. If it can't fit there, Windows itself asks before deleting it for good.
func recycle(p string) error {
	if len(p) >= 260 {
		return errors.New("its path is too long for the Recycle Bin")
	}
	u, err := windows.UTF16FromString(p)
	if err != nil {
		return err
	}
	u = append(u, 0) // the list ends with two zeros
	op := struct {
		hwnd     uintptr
		fn       uint32
		from, to *uint16
		flags    uint16
		aborted  int32
		names    uintptr
		title    *uint16
	}{fn: 3, from: &u[0], flags: 0x0040 | 0x0010 | 0x0004 | 0x0400 | 0x4000} // undo, no confirm, silent, no error box, warn if it would be permanent
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED) == nil {
		defer windows.CoUninitialize()
	}
	r, _, _ := pFileOp.Call(uintptr(unsafe.Pointer(&op)))
	runtime.KeepAlive(u)
	if op.aborted != 0 {
		return errors.New("you cancelled it")
	}
	if r != 0 {
		if r == 0x78 || r == 5 {
			return windows.ERROR_ACCESS_DENIED
		}
		if r == 32 {
			return windows.ERROR_SHARING_VIOLATION
		}
		return fmt.Errorf("Windows couldn't move it (code %#x)", r)
	}
	if _, err := os.Lstat(p); err == nil {
		return errors.New("Windows left it in place")
	}
	return nil
}

// ---------- clean up ----------

type CleanItem struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Info    string `json:"info"`
	Size    int64  `json:"size"`
	Files   int64  `json:"files"`
	Blocked string `json:"blocked,omitempty"`
}

type target struct {
	id, name, info string
	dirs           []string
	minAge         time.Duration
	exe, app       string // must be closed first
}

// tempDir is always the user's own Temp folder, whatever the TEMP setting says, so a wrong setting can't point clean up elsewhere.
func tempDir() string {
	if l := os.Getenv("LOCALAPPDATA"); l != "" {
		return filepath.Join(l, "Temp")
	}
	return ""
}

func cleanTargets() []target {
	local, roam := os.Getenv("LOCALAPPDATA"), os.Getenv("APPDATA")
	var out []target
	if t := tempDir(); t != "" {
		out = append(out, target{id: "temp", name: "Temporary files", info: "Left behind by programs. Anything from the last 24 hours is kept.", dirs: []string{t}, minAge: 24 * time.Hour})
	}
	if local != "" {
		out = append(out, target{id: "windows", name: "Graphics cache and crash reports", info: "Windows makes new ones when it needs them.", minAge: 24 * time.Hour,
			dirs: []string{filepath.Join(local, "D3DSCache"), filepath.Join(local, "CrashDumps"), filepath.Join(local, `Microsoft\Windows\WER\ReportArchive`), filepath.Join(local, `Microsoft\Windows\WER\ReportQueue`)}})
		for _, b := range []struct{ id, name, dir, exe string }{{"edge", "Microsoft Edge", `Microsoft\Edge\User Data`, "msedge.exe"}, {"chrome", "Google Chrome", `Google\Chrome\User Data`, "chrome.exe"}} {
			t := target{id: b.id, name: b.name + " cache", info: "Saved copies of web pages. Passwords, history and sign-ins are kept.", exe: b.exe, app: b.name}
			es, _ := os.ReadDir(filepath.Join(local, b.dir))
			for _, e := range es {
				if e.IsDir() && (e.Name() == "Default" || strings.HasPrefix(e.Name(), "Profile ")) {
					for _, c := range []string{"Cache", "Code Cache", "GPUCache"} {
						t.dirs = append(t.dirs, filepath.Join(local, b.dir, e.Name(), c))
					}
				}
			}
			out = append(out, t)
		}
	}
	if roam != "" {
		for _, a := range []struct{ id, name, dir, exe string }{{"discord", "Discord", "discord", "discord.exe"}, {"vscode", "VS Code", "Code", "code.exe"}, {"slack", "Slack", "Slack", "slack.exe"}, {"claude", "Claude", "Claude", "claude.exe"}} {
			t := target{id: a.id, name: a.name + " cache", info: "Saved pictures and page parts. Your account and settings are kept.", exe: a.exe, app: a.name}
			for _, c := range []string{"Cache", "Code Cache", "GPUCache", "CachedData"} {
				t.dirs = append(t.dirs, filepath.Join(roam, a.dir, c))
			}
			out = append(out, t)
		}
	}
	return out
}

func isLink(e os.DirEntry) bool { return e.Type()&(os.ModeSymlink|os.ModeIrregular) != 0 }

// sweep counts the files in a cache folder and, if del is set, deletes them. It never follows links.
func sweep(root string, minAge time.Duration, del bool) (size, files, kept int64) {
	if st, err := os.Lstat(root); err != nil || !st.IsDir() || st.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return
	}
	self, _ := os.Executable()
	cut := time.Now().Add(-minAge)
	var walk func(string) bool
	walk = func(d string) bool { // true if the folder ended up empty
		es, err := os.ReadDir(d)
		if err != nil {
			return false
		}
		empty := true
		for _, e := range es {
			p := filepath.Join(d, e.Name())
			if isLink(e) {
				empty = false
				continue
			}
			if e.IsDir() {
				i, err := e.Info()
				if walk(p) && del && err == nil && (minAge == 0 || i.ModTime().Before(cut)) && os.Remove(p) == nil {
					continue
				}
				empty = false
				continue
			}
			i, err := e.Info()
			if err != nil || minAge > 0 && i.ModTime().After(cut) || strings.EqualFold(p, self) {
				empty = false
				continue
			}
			if del {
				if os.Remove(p) != nil {
					kept++
					empty = false
					continue
				}
			} else {
				empty = false
			}
			size += i.Size()
			files++
		}
		return empty
	}
	walk(root)
	return
}

// running lists open programs, leaving out PC Check's own window.
func running() map[string]bool {
	out := map[string]bool{}
	ps := listProcs()
	mine := map[uint32]bool{}
	for _, p := range ps {
		if low(p.name) == "msedge.exe" {
			if _, cmd := procDetail(p.pid); strings.Contains(low(cmd), low(windowDir())) {
				mine[p.pid] = true
			}
		}
	}
	for _, p := range ps {
		if !mine[p.pid] && !mine[p.ppid] {
			out[low(p.name)] = true
		}
	}
	return out
}

func binInfo() (size, files int64) {
	q := struct {
		cb     uint32
		_      uint32
		size   int64
		number int64
	}{cb: 24}
	if r, _, _ := pBinQuery.Call(0, uintptr(unsafe.Pointer(&q))); r != 0 {
		return 0, 0
	}
	return q.size, q.number
}

func cleanList() []CleanItem {
	on := running()
	out := []CleanItem{}
	for _, t := range cleanTargets() {
		c := CleanItem{ID: t.id, Name: t.name, Info: t.info}
		for _, d := range t.dirs {
			s, n, _ := sweep(d, t.minAge, false)
			c.Size += s
			c.Files += n
		}
		if t.exe != "" && on[t.exe] {
			c.Blocked = "Close " + t.app + " first, including in the corner of the taskbar, then press Refresh."
		}
		if c.Size >= 1<<20 {
			out = append(out, c)
		}
	}
	if s, n := binInfo(); n > 0 {
		out = append(out, CleanItem{ID: "bin", Name: "Recycle Bin", Info: "Emptying it deletes these files for good.", Size: s, Files: n})
	}
	return out
}

type CleanResult struct {
	Bytes int64    `json:"bytes"`
	Files int64    `json:"files"`
	Kept  int64    `json:"kept"`
	Notes []string `json:"notes"`
}

func clean(ids []string) CleanResult {
	r := CleanResult{Notes: []string{}}
	on := running()
	for _, t := range cleanTargets() {
		if !slices.Contains(ids, t.id) {
			continue
		}
		if t.exe != "" && on[t.exe] {
			r.Notes = append(r.Notes, t.app+" is open, so its cache was left alone.")
			continue
		}
		for _, d := range t.dirs {
			s, n, k := sweep(d, t.minAge, true)
			r.Bytes += s
			r.Files += n
			r.Kept += k
		}
	}
	if slices.Contains(ids, "bin") {
		s, n := binInfo()
		if e, _, _ := pBinEmpty.Call(0, 0, 7); e == 0 { // no question, progress box or sound: the app has already asked
			r.Bytes += s
			r.Files += n
		} else if n > 0 {
			r.Notes = append(r.Notes, "Windows couldn't empty the Recycle Bin.")
		}
	}
	return r
}
