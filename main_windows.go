package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// testURLFile is only set in test builds (see build.sh); the normal app always opens its own window.
var testURLFile string

//go:embed ui/dist/index.html
var page string

type app struct {
	mu       sync.Mutex
	running  bool
	mode     string
	progress float64
	step     string
	report   map[string]any
	seq      int
	paths    map[string]bool // files named in the last report; only these can be opened
	hashes   map[string]bool
	cancel   context.CancelFunc
	files    store
	beat     atomic.Int64
	leaving  atomic.Int64
}

func (a *app) scan(mode string) {
	a.mu.Lock()
	if a.running {
		a.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	a.running, a.mode, a.progress, a.step, a.cancel = true, mode, 0, "Starting", cancel
	a.mu.Unlock()
	dur, step := 8*time.Second, 2*time.Second
	if mode == "watch" {
		dur, step = 10*time.Minute, 5*time.Second
	}
	s := collect(ctx, dur, step, func(p float64, t string) {
		a.mu.Lock()
		a.progress, a.step = p, t
		a.mu.Unlock()
	})
	var rep map[string]any
	paths, hashes := map[string]bool{}, map[string]bool{}
	if s != nil {
		rep = report(s, mode)
		for _, f := range rep["security"].([]Finding) {
			if f.Path != "" {
				paths[f.Path] = true
				hashes[f.Hash] = true
			}
		}
	}
	a.mu.Lock()
	if rep != nil {
		a.report, a.paths, a.hashes = rep, paths, hashes
		a.seq++
	}
	a.running = false
	a.mu.Unlock()
	cancel()
}

func fileHash(p string) string {
	f, err := os.Open(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

func report(s *Snapshot, mode string) map[string]any {
	sec := securityFindings(s)
	for i := range sec {
		if sec[i].Path != "" {
			sec[i].Hash = fileHash(sec[i].Path)
		}
	}
	speed := speedFindings(s)
	if sec == nil {
		sec = []Finding{}
	}
	if speed == nil {
		speed = []Finding{}
	}
	limits := []string{} // an empty list, never null: as administrator there may be nothing to put in it
	cmds := 0
	for _, p := range s.Procs {
		if p.Cmd != "" {
			cmds++
		}
	}
	if cmds == 0 {
		limits = append(limits, "How each program was started, which is one of the main signs of a miner")
	}
	if !s.Admin {
		limits = append(limits, "Defender's list of skipped files, because Windows only shows it to administrators")
		limits = append(limits, "Some system programs and scheduled tasks, for the same reason")
	} else if !s.ExclRead {
		limits = append(limits, "Defender's list of skipped files")
	}
	if !s.TasksRead {
		limits = append(limits, "Scheduled tasks")
	}
	if !s.DNSRead {
		limits = append(limits, "Recently looked-up addresses")
	}
	if s.AV < 0 {
		limits = append(limits, "Whether virus protection is on")
	}
	gs := groups(s.Procs)
	if gs == nil {
		gs = []group{}
	}
	if s.Startups == nil {
		s.Startups = []Startup{}
	}
	return map[string]any{"security": sec, "speed": speed, "limits": limits, "mode": mode, "time": time.Now().Format("2 Jan 2006, 15:04"),
		"seconds": s.Seconds, "admin": s.Admin, "groups": gs, "startups": s.Startups, "procCount": len(s.Procs), "connCount": len(s.Conns), "taskCount": len(s.Tasks),
		"mem": s.MemPct, "ram": s.RAMGB, "cpu": s.CPUPct, "cpuName": s.CPUName, "model": s.Model, "os": s.OS, "diskFree": s.DiskFreeGB, "diskTotal": s.DiskTotalGB,
		"power": s.PowerMode, "battery": s.BatteryPct, "onBattery": s.OnBattery, "uptime": s.UptimeHours}
}

func shell(file, args string) {
	v, _ := windows.UTF16PtrFromString("open")
	f, _ := windows.UTF16PtrFromString(file)
	var ap *uint16
	if args != "" {
		ap, _ = windows.UTF16PtrFromString(args)
	}
	windows.ShellExecute(0, v, f, ap, nil, windows.SW_SHOWNORMAL)
}

var opens = map[string]string{"startup": "ms-settings:startupapps", "power": "ms-settings:powersleep", "storage": "ms-settings:storagesense",
	"update": "ms-settings:windowsupdate", "apps": "ms-settings:appsfeatures", "security": "windowsdefender:", "taskmgr": "taskmgr.exe"}

// windowDir holds the small Edge profile for PC Check's own window. Keeping it apart lets you close Edge to clear its cache.
func windowDir() string {
	d := "window"
	if windows.GetCurrentProcessToken().IsElevated() {
		d = "window-admin"
	}
	return filepath.Join(os.Getenv("LOCALAPPDATA"), "PC Check", d)
}

func openWindow(u string) {
	var edge string
	for _, r := range []registry.Key{registry.CURRENT_USER, registry.LOCAL_MACHINE} {
		if p := regStr(r, `SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\msedge.exe`, ""); p != "" {
			edge = strings.Trim(p, `"`)
		}
	}
	if edge == "" {
		edge = filepath.Join(os.Getenv("ProgramFiles(x86)"), `Microsoft\Edge\Application\msedge.exe`)
	}
	if _, err := os.Stat(edge); err == nil {
		if exec.Command(edge, "--app="+u, "--window-size=1180,860", "--user-data-dir="+windowDir(), "--no-first-run", "--no-default-browser-check", "--disable-sync", "--disable-extensions").Start() == nil {
			return
		}
	}
	shell(u, "")
}

func main() {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t, _ := windows.UTF16PtrFromString("PC Check couldn't open its window. Please restart the PC and try again.")
		c, _ := windows.UTF16PtrFromString("PC Check")
		windows.MessageBox(0, t, c, windows.MB_ICONERROR)
		return
	}
	b := make([]byte, 24)
	rand.Read(b)
	token := hex.EncodeToString(b)
	host := l.Addr().String()
	a := &app{}
	a.beat.Store(time.Now().Unix())

	// Every request needs the one-time key, and must be addressed to this exact address.
	guard := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Host != host || r.URL.Query().Get("t") != token {
				http.Error(w, "no", http.StatusForbidden)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Referrer-Policy", "no-referrer")
			h(w, r)
		}
	}
	post := func(h http.HandlerFunc) http.HandlerFunc {
		return guard(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "POST" {
				http.Error(w, "no", http.StatusMethodNotAllowed)
				return
			}
			h(w, r)
		})
	}
	http.HandleFunc("/", guard(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src data:; font-src data:; frame-ancestors 'none'")
		io.WriteString(w, page)
	}))
	http.HandleFunc("/state", guard(func(w http.ResponseWriter, r *http.Request) {
		a.beat.Store(time.Now().Unix())
		a.leaving.Store(0)
		a.mu.Lock()
		defer a.mu.Unlock()
		m := map[string]any{"running": a.running, "mode": a.mode, "progress": a.progress, "step": a.step, "seq": a.seq}
		if r.URL.Query().Get("seq") != "" && r.URL.Query().Get("seq") != jsonInt(a.seq) {
			m["report"] = a.report
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(m)
	}))
	http.HandleFunc("/scan", post(func(w http.ResponseWriter, r *http.Request) {
		mode := "quick"
		if r.URL.Query().Get("mode") == "watch" {
			mode = "watch"
		}
		go a.scan(mode)
	}))
	http.HandleFunc("/stop", post(func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		if a.cancel != nil {
			a.cancel()
		}
		a.mu.Unlock()
	}))
	http.HandleFunc("/open", post(func(w http.ResponseWriter, r *http.Request) {
		if u := opens[r.URL.Query().Get("what")]; u != "" {
			shell(u, "")
		}
	}))
	http.HandleFunc("/reveal", post(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Query().Get("path")
		a.mu.Lock()
		ok := a.paths[p]
		a.mu.Unlock()
		if id, err := strconv.Atoi(r.URL.Query().Get("id")); err == nil {
			a.files.mu.Lock()
			if x := a.files.x; x != nil && id >= 0 && id < len(x.files) && strconv.FormatInt(x.gen, 10) == r.URL.Query().Get("gen") {
				p, ok = x.path(id), true
			}
			a.files.mu.Unlock()
		}
		if ok && !strings.Contains(p, `"`) {
			c := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "explorer.exe"))
			c.SysProcAttr = &syscall.SysProcAttr{CmdLine: `explorer.exe /select,"` + p + `"`}
			c.Start()
		}
	}))
	http.HandleFunc("/lookup", post(func(w http.ResponseWriter, r *http.Request) {
		h := r.URL.Query().Get("hash")
		a.mu.Lock()
		ok := len(h) == 64 && a.hashes[h]
		a.mu.Unlock()
		if ok {
			shell("https://www.virustotal.com/gui/file/"+url.PathEscape(h), "")
		}
	}))
	http.HandleFunc("/admin", post(func(w http.ResponseWriter, r *http.Request) {
		me, err := os.Executable()
		if err != nil {
			return
		}
		v, _ := windows.UTF16PtrFromString("runas")
		f, _ := windows.UTF16PtrFromString(me)
		if windows.ShellExecute(0, v, f, nil, nil, windows.SW_SHOWNORMAL) == nil {
			io.WriteString(w, "ok")
			go func() { time.Sleep(500 * time.Millisecond); os.Exit(0) }()
		}
	}))
	reply := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(v)
	}
	http.HandleFunc("/index", guard(func(w http.ResponseWriter, r *http.Request) {
		a.files.mu.Lock()
		x, b := a.files.x, a.files.building
		a.files.mu.Unlock()
		if r.Method == "POST" && !b && (x == nil || r.URL.Query().Get("again") != "" || r.URL.Query().Get("all") != "" && !x.all) {
			go a.files.build(fixedDrives(), r.URL.Query().Get("all") != "" || x != nil && x.all)
			b = true
		}
		m := map[string]any{"building": b, "count": a.files.count.Load(), "ready": x != nil, "opens": opensRecorded()}
		if x != nil {
			m["files"], m["seconds"], m["built"], m["all"] = len(x.files), x.took.Seconds(), x.built.UnixMilli(), x.all
		}
		reply(w, m)
	}))
	http.HandleFunc("/search", guard(func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query()
		num := func(k string) int64 { n, _ := strconv.ParseInt(v.Get(k), 10, 64); return n }
		q := Query{Text: v.Get("q"), Kind: slices.Index(kindNames, v.Get("kind")), MinSize: num("min"), Sort: v.Get("sort"), Mine: v.Get("all") == "", Limit: int(num("limit"))}
		if m := num("unused"); m > 0 {
			q.UnusedBy = uint32(time.Now().AddDate(0, -int(min(m, 120)), 0).Unix())
		}
		a.files.mu.Lock()
		defer a.files.mu.Unlock()
		if a.files.x == nil {
			http.Error(w, "not ready", http.StatusConflict)
			return
		}
		reply(w, a.files.x.search(q))
	}))
	http.HandleFunc("/delete", post(func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			Gen     int64 `json:"gen,string"`
			IDs     []int `json:"ids"`
			Forever bool  `json:"forever"`
		}
		if json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&q) != nil {
			http.Error(w, "no", http.StatusBadRequest)
			return
		}
		res, err := a.files.deleteFiles(q.Gen, q.IDs, q.Forever)
		if err != nil {
			reply(w, map[string]string{"error": err.Error()})
			return
		}
		reply(w, res)
	}))
	http.HandleFunc("/clean", guard(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			reply(w, cleanList())
			return
		}
		var ids []string
		if json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&ids) != nil {
			http.Error(w, "no", http.StatusBadRequest)
			return
		}
		reply(w, clean(ids))
	}))
	http.HandleFunc("/bye", post(func(w http.ResponseWriter, r *http.Request) { a.leaving.Store(time.Now().Unix()) }))

	u := "http://" + host + "/?t=" + token
	if f := testURLFile; f != "" {
		os.WriteFile(f, []byte(u), 0o600)
	} else {
		go openWindow(u)
	}
	go func() { // quit when the window is closed
		quiet, last := 0, int64(0) // counted in ticks, so time asleep doesn't close the app
		for range time.Tick(time.Second) {
			if b := a.beat.Load(); b != last {
				quiet, last = 0, b
			}
			quiet++
			if lv := a.leaving.Load(); lv > 0 && time.Now().Unix()-lv > 5 || quiet > 1800 {
				os.Exit(0)
			}
		}
	}()
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second}
	srv.Serve(l)
}

func jsonInt(i int) string { b, _ := json.Marshal(i); return string(b) }
