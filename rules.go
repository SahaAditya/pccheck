package main

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
)

// ---------- data collected from the PC ----------

type Proc struct {
	PID, PPID uint32
	Name      string
	Path      string
	Cmd       string
	CPU       float64 // % of the whole processor, averaged over the check
	GPU       float64 // % of the graphics chip, averaged over the check
	MemMB     float64
	Sig       string // ok, none, bad, store, unknown
	Signer    string
	Self      bool
	Ended     bool // closed before the check finished
}

type Conn struct {
	PID  uint32
	IP   string
	Port uint16
}

type Startup struct {
	Name, Command, Where, Path string
	Enabled                    bool
	Sig, Signer                string
}

type Snapshot struct {
	Admin         bool
	Seconds       int
	Procs         []Proc
	Conns         []Conn
	Startups      []Startup
	Tasks         []Startup
	TasksRead     bool
	DNS           []string
	DNSRead       bool
	Drivers       []string
	Hosts         []string
	AV, Firewall  int // 0 good, 1 not monitored, 2 poor, 3 snoozed, -1 unknown
	DefPolicyOff  []string
	Exclusions    []string
	ExclRead      bool
	RAMGB         float64
	MemPct        int
	CPUPct        float64
	CPUName       string
	Model         string
	OS            string
	UptimeHours   float64
	DiskFreeGB    float64
	DiskTotalGB   float64
	PowerMode     string // best, better, balanced, efficient, ""
	OnBattery     bool
	BatteryPct    int
	PendingReboot bool
	TempGB        float64
	Notes         []string
}

// ---------- results ----------

type Finding struct {
	Level    string   `json:"level"` // danger, check, info
	Title    string   `json:"title"`
	Why      string   `json:"why"`
	Evidence []string `json:"evidence"`
	Todo     string   `json:"todo"`
	Path     string   `json:"path,omitempty"`
	Hash     string   `json:"hash,omitempty"`
	Open     string   `json:"open,omitempty"`
	OpenText string   `json:"openText,omitempty"`
}

// ---------- security rules ----------

var minerWords = []string{"xmrig", "xmr-stak", "xmrstak", "nbminer", "lolminer", "phoenixminer", "ethminer", "cgminer",
	"bfgminer", "teamredminer", "gminer", "cpuminer", "nanominer", "srbminer", "ccminer", "wildrig", "bzminer",
	"nicehash", "minergate", "cudominer", "kryptex", "honeyminer", "verusminer", "winminer", "claymore"}
var minerExact = map[string]bool{"t-rex.exe": true, "rigel.exe": true, "minerd.exe": true, "miner.exe": true, "onezerominer.exe": true}

var minerCmd = regexp.MustCompile(`(?i)stratum[0-9]?(\+(tcp|ssl|tls))?://|--donate-level|--cpu-max-threads-hint|--randomx-|--coin[= ]+(monero|xmr)\b|(--algo|-a)[= ]+(rx/|randomx|cn/|cryptonight|kawpow|etchash|ethash|autolykos|octopus|ghostrider)`)

var poolDomains = []string{"supportxmr.com", "minexmr.com", "nanopool.org", "moneroocean.stream", "hashvault.pro", "2miners.com",
	"f2pool.com", "ethermine.org", "nicehash.com", "herominers.com", "minergate.com", "unmineable.com", "c3pool.com", "c3pool.org",
	"xmrpool.eu", "kryptex.network", "woolypooly.com", "viabtc.com", "antpool.com", "coinhive.com", "coin-hive.com", "coinimp.com",
	"crypto-loot.com", "webminepool.com", "zergpool.com", "prohashing.com", "miningpoolhub.com", "rplant.xyz", "zpool.ca", "donate.v2.xmrig.com", "pool.xmr.pt"}

var poolPorts = map[uint16]bool{3333: true, 3334: true, 4444: true, 5555: true, 7777: true, 9999: true, 14433: true, 14444: true,
	45560: true, 45700: true, 10128: true, 10343: true, 20128: true, 13333: true, 19999: true}

// Windows' own programs and the folders they are allowed to run from.
var systemHome = map[string][]string{
	"svchost.exe": {`\windows\system32\`, `\windows\syswow64\`}, "lsass.exe": {`\windows\system32\`}, "csrss.exe": {`\windows\system32\`},
	"winlogon.exe": {`\windows\system32\`}, "services.exe": {`\windows\system32\`}, "smss.exe": {`\windows\system32\`},
	"wininit.exe": {`\windows\system32\`}, "taskhostw.exe": {`\windows\system32\`}, "runtimebroker.exe": {`\windows\system32\`},
	"dwm.exe": {`\windows\system32\`}, "conhost.exe": {`\windows\system32\`, `\windows\syswow64\`}, "spoolsv.exe": {`\windows\system32\`},
	"fontdrvhost.exe": {`\windows\system32\`}, "sihost.exe": {`\windows\system32\`}, "dllhost.exe": {`\windows\system32\`, `\windows\syswow64\`},
	"ctfmon.exe": {`\windows\system32\`}, "audiodg.exe": {`\windows\system32\`}, "explorer.exe": {`\windows\`, `\windows\syswow64\`},
	"searchindexer.exe": {`\windows\system32\`, `\windows\syswow64\`},
}

// Small Windows tools that miners like to hide inside. They have no reason to be both busy and online.
var hollowHosts = map[string]bool{"notepad.exe": true, "attrib.exe": true, "regasm.exe": true, "regsvcs.exe": true, "installutil.exe": true,
	"addinprocess.exe": true, "addinprocess32.exe": true, "vbc.exe": true, "dialer.exe": true, "nslookup.exe": true, "conhost.exe": true,
	"dllhost.exe": true, "msbuild.exe": true, "cmd.exe": true, "jsc.exe": true, "aspnet_compiler.exe": true, "ctfmon.exe": true, "sihost.exe": true}

var remoteTools = map[string]string{"anydesk": "AnyDesk", "teamviewer": "TeamViewer", "rustdesk": "RustDesk", "screenconnect": "ScreenConnect",
	"ultraviewer": "UltraViewer", "logmein": "LogMeIn", "supremo": "Supremo", "ammyy": "Ammyy Admin", "remoteutilities": "Remote Utilities",
	"rutserv": "Remote Utilities", "netsupport": "NetSupport", "client32": "NetSupport", "atera": "Atera", "dwagent": "DWService", "tvnserver": "TightVNC", "winvnc": "VNC server"}

var scriptDanger = regexp.MustCompile(`(?i)(powershell|pwsh)[^|]*(downloadstring|downloadfile|invoke-webrequest|\biwr\b|\biex\b|invoke-expression|frombase64string)|mshta(\.exe)?["']?\s+["']?(https?:|javascript:|vbscript:)|regsvr32[^|]*/i:https?:`)
var scriptCheck = regexp.MustCompile(`(?i)(powershell|pwsh)(\.exe)?["']?\s.*-e(c|nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{40,}|(wscript|cscript|mshta)(\.exe)?["']?\s.*\\(appdata|temp|programdata|public)\\`)

var secHosts = []string{"microsoft.com", "windowsupdate.com", "windows.com", "virustotal.com", "malwarebytes.com", "kaspersky.com", "bitdefender.com",
	"avast.com", "avg.com", "eset.com", "norton.com", "mcafee.com", "sophos.com", "f-secure.com", "trendmicro.com", "avira.com"}

func low(s string) string { return strings.ToLower(s) }

func trusted(sig string) bool { return sig == "ok" || sig == "store" }

var riskyDir = regexp.MustCompile(`(?i)^[a-z]:\\(windows\\)?temp\\|\\appdata\\local\\temp\\|^[a-z]:\\users\\public\\|^[a-z]:\\programdata\\[^\\]+$|\\appdata\\(roaming|local)\\[^\\]+$|\\\$recycle\.bin\\|^[a-z]:\\perflogs\\|^[a-z]:\\windows\\(fonts|debug|tasks|help)\\|\\start menu\\programs\\startup\\`)
var userDir = regexp.MustCompile(`(?i)^[a-z]:\\users\\|^[a-z]:\\programdata\\`)

func isMinerName(name string) bool {
	n := low(name)
	if minerExact[n] {
		return true
	}
	for _, w := range minerWords {
		if strings.Contains(n, w) {
			return true
		}
	}
	return false
}

func isPoolDomain(h string) string {
	h = strings.TrimSuffix(low(h), ".")
	for _, d := range poolDomains {
		if h == d || strings.HasSuffix(h, "."+d) {
			return d
		}
	}
	return ""
}

func publicIP(s string) bool {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return false
	}
	a = a.Unmap()
	return a.IsGlobalUnicast() && !a.IsPrivate()
}

func oneOff(a, b string) bool { // true if a and b differ by exactly one edit or one swap
	if a == b {
		return false
	}
	la, lb := len(a), len(b)
	if la > lb {
		a, b, la, lb = b, a, lb, la
	}
	if lb-la > 1 {
		return false
	}
	i := 0
	for i < la && a[i] == b[i] {
		i++
	}
	if la == lb {
		if a[i+1:] == b[i+1:] {
			return true
		}
		return i+1 < la && a[i] == b[i+1] && a[i+1] == b[i] && a[i+2:] == b[i+2:]
	}
	return a[i:] == b[i+1:]
}

func imitates(name string) string {
	n := low(name)
	if _, real := systemHome[n]; real || n == "taskhost.exe" {
		return ""
	}
	for s := range systemHome {
		if len(s) >= 10 && oneOff(n, s) {
			return s
		}
	}
	return ""
}

func sigText(sig, signer string) string {
	switch sig {
	case "ok":
		if signer != "" {
			return "Signed by " + signer
		}
		return "Digitally signed"
	case "store":
		return "Installed from the Microsoft Store"
	case "none":
		return "No digital signature, so the maker can't be confirmed"
	case "bad":
		return "Its digital signature is not valid"
	}
	return "Windows did not let me check its signature"
}

func short(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

const scanAdvice = "If you don't recognise it, run a full scan in Windows Security and don't open the file."

func securityFindings(s *Snapshot) []Finding {
	var out []Finding
	conns := map[uint32][]Conn{}
	for _, c := range s.Conns {
		if publicIP(c.IP) {
			conns[c.PID] = append(conns[c.PID], c)
		}
	}
	type agg struct {
		level, title, why, todo string
		ev                      []string
		p                       Proc
		n                       int
	}
	found := map[string]*agg{}
	var order []string

	for _, p := range s.Procs {
		if p.Self || p.PID <= 4 {
			continue
		}
		n, path := low(p.Name), low(p.Path)
		cs := conns[p.PID]
		level, title, why, todo := "", "", "", scanAdvice
		var ev []string
		hit := func(l, t, w string) {
			rank := map[string]int{"": 0, "info": 1, "check": 2, "danger": 3}
			if rank[l] > rank[level] {
				level, title, why = l, t, w
			}
		}

		if isMinerName(n) {
			hit("danger", p.Name+" looks like crypto mining software", "Its name matches a known mining program. Miners use your processor, battery and electricity to earn money, usually for someone else.")
			ev = append(ev, "Name matches a known miner")
			todo = "If you didn't install it yourself, run a full scan in Windows Security, then a Microsoft Defender Offline scan."
		}
		if m := minerCmd.FindString(p.Cmd); m != "" {
			hit("danger", p.Name+" was started with mining instructions", "The command that started it contains settings that only mining programs use, whatever the program calls itself.")
			ev = append(ev, "Start command contains “"+short(m, 60)+"”")
			todo = "Run a full scan in Windows Security, then a Microsoft Defender Offline scan."
		}
		if homes, ok := systemHome[n]; ok && p.Path != "" {
			good := false
			for _, h := range homes {
				if len(path) > 2 && path[2:] == h+n {
					good = true
				}
			}
			if !good {
				hit("danger", p.Name+" is running from the wrong folder", "This is the name of a Windows program, but the real one only runs from the Windows folder. Malware often borrows these names.")
				ev = append(ev, "Expected under C:"+homes[0])
			}
		} else if im := imitates(n); im != "" && !trusted(p.Sig) {
			hit("danger", p.Name+" has a name made to look like "+im, "The name is one letter away from a real Windows program and nobody has signed it.")
		}
		if p.Sig == "bad" {
			hit("check", p.Name+" has an invalid signature", "The file may have been changed after its maker signed it, or the certificate isn't trusted on this PC.")
		}
		for _, c := range cs {
			if poolPorts[c.Port] && !trusted(p.Sig) {
				l := "check"
				if p.CPU > 20 || p.GPU > 30 {
					l = "danger"
				}
				hit(l, p.Name+" is connected to a port that mining pools use", "Mining programs send their work to a pool over a small set of port numbers. Some games and developer tools use them too.")
				ev = append(ev, fmt.Sprintf("Connected to %s, port %d", c.IP, c.Port))
				break
			}
		}
		if hollowHosts[n] && p.CPU > 15 && len(cs) > 0 {
			hit("check", p.Name+" is unusually busy and online", "This small Windows tool normally sits idle. Hidden miners sometimes run inside it.")
			ev = append(ev, fmt.Sprintf("Connected to %s, port %d", cs[0].IP, cs[0].Port))
		}
		if p.Sig == "none" && riskyDir.MatchString(p.Path) {
			hit("check", p.Name+" is running from an unusual folder", "Ordinary programs rarely run from here, and this one has no signature. Installers do it briefly, and malware does it often.")
		}
		if !trusted(p.Sig) && p.Path != "" && (p.CPU > 25 || p.GPU > 50) {
			hit("check", p.Name+" is working hard and nobody has signed it", "Heavy, steady use by an unsigned program is how hidden miners behave. Games, emulators and your own code can look the same.")
		}
		if scriptDanger.MatchString(p.Cmd) {
			hit("danger", p.Name+" is running a script that downloads or unpacks code", "Malware commonly starts this way. Some installers and developer tools do it too.")
			ev = append(ev, "Command: "+short(p.Cmd, 220))
		} else if scriptCheck.MatchString(p.Cmd) {
			hit("check", p.Name+" is running a hidden or scrambled script", "The command is encoded, or the script sits in a temporary folder.")
			ev = append(ev, "Command: "+short(p.Cmd, 220))
		}
		if level == "" {
			continue
		}
		k := n + "|" + path + "|" + title
		if a, ok := found[k]; ok {
			a.n++
			a.p.CPU += p.CPU
			a.p.GPU += p.GPU
			continue
		}
		found[k] = &agg{level, title, why, todo, ev, p, 1}
		order = append(order, k)
	}
	for _, k := range order {
		a := found[k]
		ev := a.ev
		ev = append(ev, sigText(a.p.Sig, a.p.Signer))
		use := fmt.Sprintf("Average processor use %.0f%%", a.p.CPU)
		if a.p.GPU >= 1 {
			use += fmt.Sprintf(", graphics %.0f%%", a.p.GPU)
		}
		ev = append(ev, use)
		if a.p.Ended {
			ev = append(ev, "It closed again during the check")
		}
		out = append(out, Finding{Level: a.level, Title: a.title, Why: a.why, Evidence: ev, Todo: a.todo, Path: a.p.Path, Open: "security", OpenText: "Open Windows Security"})
	}

	// remote control tools
	seen := map[string]bool{}
	for _, p := range s.Procs {
		for w, label := range remoteTools {
			if strings.HasPrefix(low(p.Name), w) && !seen[label] {
				seen[label] = true
				out = append(out, Finding{Level: "check", Title: label + " is running", Path: p.Path,
					Why:      "This is a normal remote control program, but it lets someone else see and use your PC. Scammers often ask people to install one.",
					Evidence: []string{sigText(p.Sig, p.Signer)}, Todo: "Uninstall it if you don't use it.", Open: "apps", OpenText: "Open installed apps"})
			}
		}
	}

	// things that start by themselves
	for i, list := range [][]Startup{s.Startups, s.Tasks} {
		kind := "starts with Windows"
		if i == 1 {
			kind = "runs as a scheduled task"
		}
		for _, e := range list {
			if !e.Enabled {
				continue
			}
			base := low(e.Path[strings.LastIndex(e.Path, `\`)+1:])
			f := Finding{Path: e.Path, Evidence: []string{"Listed in: " + e.Where}, Todo: scanAdvice, Open: "security", OpenText: "Open Windows Security"}
			switch {
			case isMinerName(base) || minerCmd.MatchString(e.Command):
				f.Level, f.Title, f.Why = "danger", e.Name+" "+kind+" and looks like a miner", "Something set mining software to start by itself."
			case scriptDanger.MatchString(e.Command):
				f.Level, f.Title, f.Why = "danger", e.Name+" "+kind+" and downloads or unpacks code", "Malware uses this to come back after every restart."
			case scriptCheck.MatchString(e.Command):
				f.Level, f.Title, f.Why = "check", e.Name+" "+kind+" with a hidden or scrambled script", "The command is encoded, or the script sits in a temporary folder."
			case riskyDir.MatchString(e.Path) && !trusted(e.Sig) && e.Sig != "unknown":
				f.Level, f.Title, f.Why = "check", e.Name+" "+kind+" from an unusual folder", "Ordinary programs rarely start from here, and this one has no valid signature."
			default:
				continue
			}
			f.Evidence = append(f.Evidence, "Command: "+short(e.Command, 220))
			out = append(out, f)
		}
	}

	// mining pool addresses looked up recently
	pools := map[string]bool{}
	for _, h := range s.DNS {
		if d := isPoolDomain(h); d != "" {
			pools[d] = true
		}
	}
	if len(pools) > 0 {
		var l []string
		for d := range pools {
			l = append(l, d)
		}
		sort.Strings(l)
		out = append(out, Finding{Level: "check", Title: "This PC recently looked up a mining address",
			Why:      "A program or web page asked for the address of a mining service. Simply visiting such a site in your browser also causes this.",
			Evidence: []string{strings.Join(l, ", ")}, Todo: "If you haven't visited those sites, leave the PC idle and use “Watch for 10 minutes”, then run a full scan.", Open: "security", OpenText: "Open Windows Security"})
	}
	for _, d := range s.Drivers {
		if strings.HasPrefix(low(d), "winring0") {
			out = append(out, Finding{Level: "check", Title: "The WinRing0 driver is loaded", Evidence: []string{d},
				Why:  "The XMRig miner installs this driver. Fan control, RGB lighting and temperature programs use the same one.",
				Todo: "Fine if you use a program like that. Otherwise run a full scan.", Open: "security", OpenText: "Open Windows Security"})
		}
	}

	// protection switched off
	if s.AV > 0 {
		out = append(out, Finding{Level: "danger", Title: "Antivirus protection is off or out of date", Why: "Windows reports a problem with virus protection. Malware often switches it off first.",
			Todo: "Open Windows Security and follow what it says under Virus & threat protection.", Open: "security", OpenText: "Open Windows Security"})
	}
	if s.Firewall > 0 {
		out = append(out, Finding{Level: "check", Title: "The firewall is off", Why: "Windows reports that the firewall isn't protecting this PC.",
			Todo: "Turn it back on in Windows Security.", Open: "security", OpenText: "Open Windows Security"})
	}
	if len(s.DefPolicyOff) > 0 {
		out = append(out, Finding{Level: "danger", Title: "A hidden setting turns Defender off", Why: "This setting isn't visible in the normal menus. Malware and some “tweak” tools add it.",
			Evidence: s.DefPolicyOff, Todo: "Run a Microsoft Defender Offline scan. If a school or employer manages this PC, ask them first.", Open: "security", OpenText: "Open Windows Security"})
	}
	if len(s.Exclusions) > 0 {
		out = append(out, Finding{Level: "check", Title: "Defender is told to skip some files", Why: "Miners often add themselves here so they're never scanned. Developer tools such as Android Studio add folders here too.",
			Evidence: s.Exclusions, Todo: "Remove anything you don't recognise, under Virus & threat protection, Manage settings, Exclusions.", Open: "security", OpenText: "Open Windows Security"})
	}
	var bad []string
	for _, h := range s.Hosts {
		for _, f := range strings.Fields(low(h))[1:] {
			for _, d := range secHosts {
				if f == d || strings.HasSuffix(f, "."+d) {
					bad = append(bad, h)
				}
			}
		}
	}
	if len(bad) > 0 {
		out = append(out, Finding{Level: "danger", Title: "Security websites are being redirected", Why: "The hosts file on this PC blocks or redirects Microsoft or antivirus sites. Malware does this to stop updates, and some ad or telemetry blockers do too.",
			Evidence: bad, Todo: "If you didn't add these lines, run a Microsoft Defender Offline scan.", Open: "security", OpenText: "Open Windows Security"})
	}
	rank := map[string]int{"danger": 0, "check": 1, "info": 2}
	sort.SliceStable(out, func(i, j int) bool { return rank[out[i].Level] < rank[out[j].Level] })
	return out
}

// ---------- speed suggestions ----------

var startupTips = []struct{ word, label, tip string }{
	{"edge", "Microsoft Edge", "It still opens normally when you click it."},
	{"chrome", "Google Chrome", "It still opens normally when you click it."},
	{"qbittorrent", "qBittorrent", "Torrents won't resume until you open it."},
	{"utorrent", "uTorrent", "Torrents won't resume until you open it."},
	{"whatsapp", "WhatsApp", "Messages won't show on this PC until you open it."},
	{"discord", "Discord", "You'll appear offline until you open it."},
	{"teams", "Microsoft Teams", "You won't get calls on this PC until you open it."},
	{"spotify", "Spotify", "It still opens normally when you click it."},
	{"steam", "Steam", "Games update when you open it."},
	{"epicgames", "Epic Games", "Games update when you open it."},
	{"skype", "Skype", "You won't get calls on this PC until you open it."},
	{"ollama", "Ollama", "Start it when you want to run a local AI model."},
	{"docker", "Docker Desktop", "Start it when you need containers."},
	{"adobe", "Adobe helper", "Adobe programs still work without it."},
	{"claude", "Claude", "Claude can't reach this PC until you open the app."},
}

type group struct {
	Name   string  `json:"name"`
	Count  int     `json:"count"`
	MemMB  float64 `json:"mem"`
	CPU    float64 `json:"cpu"`
	GPU    float64 `json:"gpu"`
	Sig    string  `json:"sig"`
	Signer string  `json:"signer"`
	Path   string  `json:"path"`
}

func groups(ps []Proc) []group {
	m := map[string]*group{}
	for _, p := range ps {
		if p.PID == 0 || p.Ended {
			continue
		}
		k := low(p.Name) + "|" + low(p.Path)
		g := m[k]
		if g == nil {
			g = &group{Name: p.Name, Sig: p.Sig, Signer: p.Signer, Path: p.Path}
			m[k] = g
		}
		g.Count++
		g.MemMB += p.MemMB
		g.CPU += p.CPU
		g.GPU += p.GPU
	}
	var out []group
	for _, g := range m {
		out = append(out, *g)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].MemMB != out[j].MemMB {
			return out[i].MemMB > out[j].MemMB
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func gb(mb float64) string {
	if mb >= 1000 {
		return fmt.Sprintf("%.1f GB", mb/1024)
	}
	return fmt.Sprintf("%.0f MB", mb)
}

var browsers = map[string]string{"msedge.exe": "Edge", "chrome.exe": "Chrome", "firefox.exe": "Firefox", "brave.exe": "Brave", "opera.exe": "Opera"}

func speedFindings(s *Snapshot) []Finding {
	var out []Finding
	gs := groups(s.Procs)

	for _, g := range gs {
		if b, ok := browsers[low(g.Name)]; ok && g.MemMB > 1400 {
			out = append(out, Finding{Level: "check", Title: fmt.Sprintf("Close %s tabs you don't need", b),
				Why: fmt.Sprintf("%s is using %s of memory across %d processes.", b, gb(g.MemMB), g.Count), Todo: "Each tab and extension you close gives memory back straight away."})
		}
	}
	if s.MemPct >= 80 {
		var top []string
		for _, g := range gs {
			if len(top) < 4 {
				top = append(top, g.Name+" "+gb(g.MemMB))
			}
		}
		out = append(out, Finding{Level: "danger", Title: fmt.Sprintf("Memory is nearly full (%d%%)", s.MemPct), Why: "When memory runs out, Windows moves data to the disk and everything slows down.",
			Evidence: top, Todo: "Close the biggest programs you aren't using.", Open: "taskmgr", OpenText: "Open Task Manager"})
	}
	var tips []string
	seen := map[string]bool{}
	for _, e := range s.Startups {
		if !e.Enabled {
			continue
		}
		t := low(e.Name + " " + e.Path)
		if strings.Contains(t, "onedrive") {
			continue
		}
		for _, k := range startupTips {
			hay := t
			if k.word == "edge" {
				hay = strings.ReplaceAll(t, "edgewebview", "")
			}
			if strings.Contains(hay, k.word) {
				if !seen[k.label] {
					seen[k.label] = true
					tips = append(tips, k.label+": "+k.tip)
				}
				break
			}
		}
	}
	if len(tips) > 0 {
		out = append(out, Finding{Level: "check", Title: fmt.Sprintf("Turn off %d startup app%s you may not need", len(tips), plural(len(tips))),
			Why: "These open every time you sign in, which slows the start and uses memory all day.", Evidence: tips, Todo: "Switch off the ones you don't need right away. You can switch them back on at any time.", Open: "startup", OpenText: "Open startup apps"})
	}
	if s.PowerMode != "" && s.PowerMode != "best" {
		now := map[string]string{"better": "Better performance", "balanced": "Balanced or Recommended", "efficient": "Best power efficiency"}[s.PowerMode]
		l := "info"
		if s.PowerMode == "efficient" {
			l = "check"
		}
		out = append(out, Finding{Level: l, Title: "Set power mode to Best performance", Why: "It's now on " + now + ", which holds the processor back a little.",
			Todo: "Worth it when plugged in. It uses more battery and makes the laptop warmer.", Open: "power", OpenText: "Open power settings"})
	}
	if s.PendingReboot {
		out = append(out, Finding{Level: "check", Title: "Restart to finish an update", Why: "Windows has installed something that needs a restart.", Todo: "Save your work and restart.", Open: "update", OpenText: "Open Windows Update"})
	} else if s.UptimeHours > 24*5 {
		out = append(out, Finding{Level: "check", Title: fmt.Sprintf("Restart the PC (it's been on for %.0f days)", s.UptimeHours/24), Why: "A restart clears programs and memory that build up over time.", Todo: "Choose Restart, not Shut down. Shut down keeps part of Windows loaded."})
	}
	if s.DiskTotalGB > 0 && s.DiskFreeGB/s.DiskTotalGB < .15 {
		out = append(out, Finding{Level: "danger", Title: fmt.Sprintf("The disk is nearly full (%.0f GB free)", s.DiskFreeGB), Why: "Windows needs free space for updates and temporary files.", Todo: "Remove large files or programs you don't use.", Open: "storage", OpenText: "Open storage"})
	} else if s.TempGB > 1 {
		out = append(out, Finding{Level: "info", Title: fmt.Sprintf("Clear %.1f GB of temporary files", s.TempGB), Why: "This frees space but won't make a big difference to speed.", Todo: "Use the Clean up page. Files from the last 24 hours are kept.", Open: "page:clean", OpenText: "Go to Clean up"})
	}
	for _, g := range gs {
		if g.CPU > 20 && !strings.HasPrefix(low(g.Name), "pc check") {
			out = append(out, Finding{Level: "check", Title: fmt.Sprintf("%s is using %.0f%% of the processor", g.Name, g.CPU), Why: "This was the average over the whole check, not a short spike.", Todo: "If you aren't using it, close it.", Open: "taskmgr", OpenText: "Open Task Manager"})
		}
	}
	return out
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}
