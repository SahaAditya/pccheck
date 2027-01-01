package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A harmless command that only sleeps, with a miner's settings in its text.
func TestFindsMinerCommand(t *testing.T) {
	c := exec.Command("powershell", "-NoProfile", "-Command", "Start-Sleep 60 # -o stratum+tcp://pool.example:3333 --donate-level 1")
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	defer c.Process.Kill()
	time.Sleep(3 * time.Second)
	s := collect(context.Background(), 5*time.Second, time.Second, func(float64, string) {})
	hit := false
	for _, f := range securityFindings(s) {
		t.Logf("%s: %s | %v | %s", f.Level, f.Title, f.Evidence, f.Path)
		hit = hit || f.Level == "danger" && strings.Contains(f.Title, "mining instructions")
	}
	if !hit {
		t.Error("the fake miner was not found")
	}
	for _, f := range speedFindings(s) {
		t.Logf("speed %s: %s", f.Level, f.Title)
	}
	cmds, paths, signed := 0, 0, 0
	for _, p := range s.Procs {
		if p.Cmd != "" {
			cmds++
		}
		if p.Path != "" {
			paths++
		}
		if p.Sig == "ok" {
			signed++
		}
		if p.Sig == "bad" {
			t.Logf("bad signature: %s %s", p.Path, p.Signer)
		}
	}
	t.Logf("%d programs, %d paths, %d commands, %d signed; %d connections, %d startups, %d tasks, %d addresses, %d drivers", len(s.Procs), paths, cmds, signed, len(s.Conns), len(s.Startups), len(s.Tasks), len(s.DNS), len(s.Drivers))
	t.Logf("memory %d%% of %.0f GB, cpu %.0f%% %s, %s, antivirus %d, firewall %d, power %q, admin %v, opens recorded %v, limits tasks=%v dns=%v exclusions=%v", s.MemPct, s.RAMGB, s.CPUPct, s.CPUName, s.OS, s.AV, s.Firewall, s.PowerMode, s.Admin, opensRecorded(), s.TasksRead, s.DNSRead, s.ExclRead)
	if cmds < 10 || signed < 10 || !s.TasksRead || !s.DNSRead || len(s.Drivers) == 0 || s.MemPct == 0 || s.RAMGB == 0 {
		t.Error("something that should be readable was not")
	}
	var mem float64
	for _, p := range s.Procs {
		mem += p.MemMB
	}
	if mem < 200 {
		t.Error("program memory looks wrong", mem)
	}
}

func TestSignatures(t *testing.T) {
	w := os.Getenv("SystemRoot")
	for _, p := range []string{w + `\explorer.exe`, w + `\System32\cmd.exe`, w + `\System32\notepad.exe`, w + `\System32\kernel32.dll`} {
		sig, by := signature(p)
		t.Log(p, sig, by)
		if sig != "ok" {
			t.Error(p, "should be signed")
		}
	}
	me, _ := os.Executable()
	if sig, _ := signature(me); sig != "none" {
		t.Error("this test program is not signed, got", sig)
	}
	b, _ := os.ReadFile(w + `\explorer.exe`)
	b[len(b)/3] ^= 1
	p := filepath.Join(t.TempDir(), "changed.exe")
	os.WriteFile(p, b, 0o600)
	if sig, _ := signature(p); sig != "bad" {
		t.Error("a changed file should have a bad signature, got", sig)
	}
}

func homeTest(t *testing.T) string {
	h, _ := os.UserHomeDir()
	d, err := os.MkdirTemp(h, "pccheck-test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func TestDelete(t *testing.T) {
	d := homeTest(t)
	w := func(n string) string {
		p := filepath.Join(d, n)
		os.MkdirAll(filepath.Dir(p), 0o700)
		if err := os.WriteFile(p, []byte(n), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	bin, gone, changed, open, app := w("to the bin ä.txt"), w("for good.txt"), w("changed.txt"), w("open.txt"), w(`.tool\app.txt`)
	exec.Command("cmd", "/c", "mklink", "/J", filepath.Join(d, "link"), os.Getenv("SystemRoot")).Run()
	var s store
	s.build([]string{d}, true)
	if len(s.x.files) != 5 {
		t.Fatalf("expected 5 files (and no followed link), got %d", len(s.x.files))
	}
	id := func(p string) int {
		for i := range s.x.files {
			if s.x.path(i) == p {
				return i
			}
		}
		t.Fatal("not listed: " + p)
		return 0
	}
	exists := func(p string) bool { _, err := os.Lstat(p); return err == nil }
	del := func(p string, forever bool) DeleteResult {
		r, err := s.deleteFiles(s.x.gen, []int{id(p)}, forever)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	_, before := binInfo()
	if r := del(bin, false); r.Done != 1 || exists(bin) {
		t.Error("recycle", r)
	}
	if _, after := binInfo(); after != before+1 {
		t.Errorf("the Recycle Bin should hold one more file: %d then %d", before, after)
	}
	if r := del(gone, true); r.Done != 1 || exists(gone) {
		t.Error("delete", r)
	}
	os.WriteFile(changed, []byte("something new and longer"), 0o600)
	if r := del(changed, true); r.Done != 0 || !exists(changed) {
		t.Error("a changed file must be kept", r)
	}
	if r := del(app, true); r.Done != 0 || !exists(app) {
		t.Error("an app file must not be deleted for good", r)
	}
	h := exec.Command("powershell", "-NoProfile", "-Command", "$f=[IO.File]::Open('"+open+"','Open','Read','None'); Start-Sleep 30")
	h.Start()
	time.Sleep(4 * time.Second)
	if r := del(open, true); r.Done != 0 || !exists(open) {
		t.Error("an open file must be kept", r)
	} else {
		t.Log(r.Failed)
	}
	h.Process.Kill()
	h.Wait()
	if _, err := s.deleteFiles(s.x.gen+1, []int{0}, true); err == nil {
		t.Error("an old list must be refused")
	}
	var sys store
	sys.build([]string{os.Getenv("SystemRoot") + `\System32\drivers\etc`}, true)
	for i := range sys.x.files {
		if r, _ := sys.deleteFiles(sys.x.gen, []int{i}, false); r.Done != 0 {
			t.Fatal("deleted a Windows file")
		}
	}
}

func TestSweep(t *testing.T) {
	d := homeTest(t)
	old, fresh := filepath.Join(d, "a", "old.tmp"), filepath.Join(d, "a", "fresh.tmp")
	os.Mkdir(filepath.Dir(old), 0o700)
	os.WriteFile(old, make([]byte, 1000), 0o600)
	os.WriteFile(fresh, make([]byte, 10), 0o600)
	past := time.Now().Add(-48 * time.Hour)
	os.Chtimes(old, past, past)
	out := homeTest(t)
	keep := filepath.Join(out, "keep.txt")
	os.WriteFile(keep, []byte("x"), 0o600)
	os.Chtimes(keep, past, past)
	exec.Command("cmd", "/c", "mklink", "/J", filepath.Join(d, "link"), out).Run()
	if s, n, _ := sweep(d, 24*time.Hour, false); s != 1000 || n != 1 {
		t.Error("count", s, n)
	}
	if s, n, _ := sweep(d, 24*time.Hour, true); s != 1000 || n != 1 {
		t.Error("clear", s, n)
	}
	for p, want := range map[string]bool{old: false, fresh: true, keep: true} {
		if _, err := os.Stat(p); (err == nil) != want {
			t.Error(p, "exists should be", want)
		}
	}
	for _, c := range cleanList() {
		t.Logf("%s: %d files, %d bytes %s", c.Name, c.Files, c.Size, c.Blocked)
	}
}

func TestShortcut(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.lnk")
	out, err := exec.Command("powershell", "-NoProfile", "-Command", "$s=(New-Object -ComObject WScript.Shell).CreateShortcut('"+p+"'); $s.TargetPath=$env:SystemRoot+'\\System32\\cmd.exe'; $s.Arguments='/c echo hello'; $s.Description='x'; $s.Save()").CombinedOutput()
	if err != nil {
		t.Fatal(string(out))
	}
	b, _ := os.ReadFile(p)
	if target, args := parseShortcut(b); !strings.EqualFold(target, os.Getenv("SystemRoot")+`\System32\cmd.exe`) || args != "/c echo hello" {
		t.Errorf("%q %q", target, args)
	}
}

func TestListing(t *testing.T) {
	var s store
	s.build(fixedDrives(), false)
	t.Logf("own files: %d in %d folders, listed in %v", len(s.x.files), len(s.x.dirs), s.x.took)
	for _, f := range s.x.files[:min(len(s.x.files), 200000)] {
		if f.class == AppData {
			t.Fatal("app folders should be skipped")
		}
	}
	s.build([]string{os.Getenv("SystemRoot") + `\System32`}, true)
	t.Logf("System32: %d in %d folders, listed in %v", len(s.x.files), len(s.x.dirs), s.x.took)
	at := time.Now()
	r := s.x.search(Query{Kind: -1, Text: "notepad.exe", Limit: 100})
	t.Logf("search took %v, %d found", time.Since(at), r.Count)
	if r.Count == 0 {
		t.Error("notepad.exe not found")
	}
}

// As administrator everything may be readable, which leaves some lists empty. The window needs lists, not null.
func TestEmptyReport(t *testing.T) {
	b, err := json.Marshal(report(&Snapshot{Admin: true, TasksRead: true, DNSRead: true, ExclRead: true, Procs: []Proc{{PID: 9, Name: "a.exe", Cmd: "a"}}}, "quick"))
	if err != nil || strings.Contains(string(b), "null") {
		t.Error(string(b), err)
	}
}
