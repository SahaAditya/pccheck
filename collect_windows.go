package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	iphlp    = windows.NewLazySystemDLL("iphlpapi.dll")
	kernel   = windows.NewLazySystemDLL("kernel32.dll")
	powrprof = windows.NewLazySystemDLL("powrprof.dll")
	wscapi   = windows.NewLazySystemDLL("wscapi.dll")
	psapi    = windows.NewLazySystemDLL("psapi.dll")
	wintrust = windows.NewLazySystemDLL("wintrust.dll")
	pdh      = windows.NewLazySystemDLL("pdh.dll")

	pTcp         = iphlp.NewProc("GetExtendedTcpTable")
	pMem         = kernel.NewProc("GlobalMemoryStatusEx")
	pSysTimes    = kernel.NewProc("GetSystemTimes")
	pPowerStatus = kernel.NewProc("GetSystemPowerStatus")
	pOverlay     = powrprof.NewProc("PowerGetActualOverlayScheme")
	pWsc         = wscapi.NewProc("WscGetSecurityProviderHealth")
	pEnumDrv     = psapi.NewProc("EnumDeviceDrivers")
	pDrvName     = psapi.NewProc("GetDeviceDriverBaseNameW")
	pProvData    = wintrust.NewProc("WTHelperProvDataFromStateData")
	pProvSigner  = wintrust.NewProc("WTHelperGetProvSignerFromChain")
	pProvCert    = wintrust.NewProc("WTHelperGetProvCertFromChain")
	pCatAcquire  = wintrust.NewProc("CryptCATAdminAcquireContext2")
	pCatRelease  = wintrust.NewProc("CryptCATAdminReleaseContext")
	pCatHash     = wintrust.NewProc("CryptCATAdminCalcHashFromFileHandle2")
	pCatEnum     = wintrust.NewProc("CryptCATAdminEnumCatalogFromHash")
	pCatRelCat   = wintrust.NewProc("CryptCATAdminReleaseCatalogContext")
	pPdhOpen     = pdh.NewProc("PdhOpenQueryW")
	pPdhAdd      = pdh.NewProc("PdhAddEnglishCounterW")
	pPdhCollect  = pdh.NewProc("PdhCollectQueryData")
	pPdhArray    = pdh.NewProc("PdhGetFormattedCounterArrayW")
	pPdhClose    = pdh.NewProc("PdhCloseQuery")
)

func has(p *windows.LazyProc) bool { return p.Find() == nil }

// ---------- processes ----------

type rawProc struct {
	pid, ppid   uint32
	name        string
	create, cpu int64
	mem         int64
}
type pkey struct {
	pid    uint32
	create int64
}

func listProcs() []rawProc {
	size := uint32(1 << 20)
	for try := 0; try < 8; try++ {
		buf := make([]uint64, size/8) // 8-byte aligned
		var need uint32
		err := windows.NtQuerySystemInformation(windows.SystemProcessInformation, unsafe.Pointer(&buf[0]), size, &need)
		if err != nil {
			size = max(size*2, need+65536) &^ 7
			continue
		}
		var out []rawProc
		base := unsafe.Pointer(&buf[0])
		for off := uintptr(0); off < uintptr(size); {
			p := (*windows.SYSTEM_PROCESS_INFORMATION)(unsafe.Add(base, off))
			mem := p.WorkingSetPrivateSize
			if mem == 0 {
				mem = int64(p.WorkingSetSize)
			}
			out = append(out, rawProc{uint32(p.UniqueProcessID), uint32(p.InheritedFromUniqueProcessID), p.ImageName.String(), p.CreateTime, p.UserTime + p.KernelTime, mem})
			if p.NextEntryOffset == 0 {
				break
			}
			off += uintptr(p.NextEntryOffset)
		}
		return out
	}
	return nil
}

func procDetail(pid uint32) (path, cmd string) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return
	}
	defer windows.CloseHandle(h)
	b := make([]uint16, 32768)
	n := uint32(len(b))
	if windows.QueryFullProcessImageName(h, 0, &b[0], &n) == nil {
		path = windows.UTF16ToString(b[:n])
	}
	buf := make([]uint64, 9000)
	var got uint32
	if windows.NtQueryInformationProcess(h, 60, unsafe.Pointer(&buf[0]), uint32(len(buf)*8), &got) == nil {
		cmd = (*windows.NTUnicodeString)(unsafe.Pointer(&buf[0])).String()
	}
	return
}

func sysTimes() (idle, total int64) {
	var i, k, u windows.Filetime
	pSysTimes.Call(uintptr(unsafe.Pointer(&i)), uintptr(unsafe.Pointer(&k)), uintptr(unsafe.Pointer(&u)))
	f := func(t windows.Filetime) int64 { return int64(t.HighDateTime)<<32 | int64(t.LowDateTime) }
	return f(i), f(k) + f(u) // kernel time already contains idle time
}

// ---------- network ----------

func tcpConns() []Conn {
	var out []Conn
	if !has(pTcp) {
		return nil
	}
	for _, fam := range []uintptr{windows.AF_INET, windows.AF_INET6} {
		size := uint32(1 << 16)
		for try := 0; try < 5; try++ {
			b := make([]byte, size)
			r, _, _ := pTcp.Call(uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&size)), 0, fam, 5, 0)
			if r == 122 {
				size += 8192
				continue
			}
			if r != 0 {
				break
			}
			n := int(binary.LittleEndian.Uint32(b))
			row := 24
			if fam == windows.AF_INET6 {
				row = 56
			}
			for i := 0; i < n && 4+(i+1)*row <= len(b); i++ {
				e := b[4+i*row:]
				if fam == windows.AF_INET {
					if binary.LittleEndian.Uint32(e) == 5 {
						out = append(out, Conn{binary.LittleEndian.Uint32(e[20:]), netip.AddrFrom4([4]byte(e[12:16])).String(), binary.BigEndian.Uint16(e[16:])})
					}
				} else if binary.LittleEndian.Uint32(e[48:]) == 5 {
					out = append(out, Conn{binary.LittleEndian.Uint32(e[52:]), netip.AddrFrom16([16]byte(e[24:40])).Unmap().String(), binary.BigEndian.Uint16(e[44:])})
				}
			}
			break
		}
	}
	return out
}

// ---------- graphics chip use per process ----------

type gpuMeter struct{ q, c uintptr }

func newGPU() *gpuMeter {
	g := &gpuMeter{}
	if !has(pPdhOpen) || !has(pPdhAdd) {
		return nil
	}
	if r, _, _ := pPdhOpen.Call(0, 0, uintptr(unsafe.Pointer(&g.q))); r != 0 {
		return nil
	}
	p, _ := windows.UTF16PtrFromString(`\GPU Engine(*)\Utilization Percentage`)
	if r, _, _ := pPdhAdd.Call(g.q, uintptr(unsafe.Pointer(p)), 0, uintptr(unsafe.Pointer(&g.c))); r != 0 {
		pPdhClose.Call(g.q)
		return nil
	}
	pPdhCollect.Call(g.q)
	return g
}

var gpuPid = regexp.MustCompile(`^pid_(\d+)_`)

// read returns, per process, the busiest single engine (the way Task Manager shows it).
func (g *gpuMeter) read() map[uint32]float64 {
	out := map[uint32]float64{}
	if g == nil {
		return out
	}
	if r, _, _ := pPdhCollect.Call(g.q); r != 0 {
		return out
	}
	var size, n uint32
	pPdhArray.Call(g.c, 0x200, uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&n)), 0)
	if size == 0 {
		return out
	}
	size += 4096
	buf := make([]uint64, size/8+1)
	if r, _, _ := pPdhArray.Call(g.c, 0x200, uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(&buf[0]))); r != 0 {
		return out
	}
	type item struct {
		name   *uint16
		status uint32
		_      uint32
		val    float64
	}
	for _, it := range unsafe.Slice((*item)(unsafe.Pointer(&buf[0])), n) {
		if it.status > 1 {
			continue
		}
		if m := gpuPid.FindStringSubmatch(windows.UTF16PtrToString(it.name)); m != nil {
			var pid uint32
			fmt.Sscan(m[1], &pid)
			out[pid] = max(out[pid], min(it.val, 100))
		}
	}
	return out
}

func (g *gpuMeter) close() {
	if g != nil {
		pPdhClose.Call(g.q)
	}
}

// ---------- digital signatures ----------

type sigResult struct{ sig, signer string }

var sigCache sync.Map

func signature(path string) (string, string) {
	if path == "" {
		return "unknown", ""
	}
	k := low(path)
	if v, ok := sigCache.Load(k); ok {
		r := v.(sigResult)
		return r.sig, r.signer
	}
	r := checkSig(path)
	if strings.Contains(k, `\program files\windowsapps\`) && r.sig == "none" {
		r.sig = "store"
	}
	sigCache.Store(k, r)
	return r.sig, r.signer
}

func checkSig(path string) sigResult {
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return sigResult{"unknown", ""}
	}
	h, err := windows.CreateFile(p16, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return sigResult{"unknown", ""}
	}
	defer windows.CloseHandle(h)
	fi := &windows.WinTrustFileInfo{FilePath: p16, File: h}
	fi.Size = uint32(unsafe.Sizeof(*fi))
	d := &windows.WinTrustData{UIChoice: windows.WTD_UI_NONE, RevocationChecks: windows.WTD_REVOKE_NONE, UnionChoice: windows.WTD_CHOICE_FILE,
		FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(fi), StateAction: windows.WTD_STATEACTION_VERIFY, ProvFlags: windows.WTD_CACHE_ONLY_URL_RETRIEVAL}
	d.Size = uint32(unsafe.Sizeof(*d))
	err = windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, d)
	signer := signerName(d.StateData)
	d.StateAction = windows.WTD_STATEACTION_CLOSE
	windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, d)
	if err == nil {
		return sigResult{"ok", signer}
	}
	if inCatalog(h) {
		return sigResult{"ok", "Microsoft Windows or a driver maker (Windows catalogue)"}
	}
	e, _ := err.(syscall.Errno)
	switch uint32(e) {
	case 0x800B0100, 0x800B0003, 0x800B0001: // no signature
		return sigResult{"none", ""}
	case 0x80096010, 0x800B0109, 0x800B010A, 0x800B0111, 0x800B010C: // changed file, untrusted or revoked certificate
		return sigResult{"bad", signer}
	}
	return sigResult{"unknown", signer}
}

func signerName(state windows.Handle) string {
	if state == 0 || !has(pProvData) || !has(pProvSigner) || !has(pProvCert) {
		return ""
	}
	prov, _, _ := pProvData.Call(uintptr(state))
	if prov == 0 {
		return ""
	}
	s, _, _ := pProvSigner.Call(prov, 0, 0, 0)
	if s == 0 {
		return ""
	}
	c, _, _ := pProvCert.Call(s, 0)
	if c == 0 {
		return ""
	}
	type provCert struct {
		size uint32
		cert *windows.CertContext
	}
	pc := *(**provCert)(unsafe.Pointer(&c))
	if pc.cert == nil {
		return ""
	}
	b := make([]uint16, 256)
	windows.CertGetNameString(pc.cert, windows.CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nil, &b[0], uint32(len(b)))
	return windows.UTF16ToString(b)
}

// inCatalog: most Windows files carry their signature in a separate catalogue, looked up by file hash.
func inCatalog(h windows.Handle) bool {
	if !has(pCatAcquire) || !has(pCatHash) || !has(pCatEnum) {
		return false
	}
	for _, alg := range []string{"SHA256", "SHA1"} {
		a, _ := windows.UTF16PtrFromString(alg)
		var ctx uintptr
		if r, _, _ := pCatAcquire.Call(uintptr(unsafe.Pointer(&ctx)), 0, uintptr(unsafe.Pointer(a)), 0, 0); r == 0 {
			continue
		}
		var n uint32 = 64
		hash := make([]byte, n)
		windows.Seek(h, 0, 0)
		r, _, _ := pCatHash.Call(ctx, uintptr(h), uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(&hash[0])), 0)
		ok := false
		if r != 0 {
			if cat, _, _ := pCatEnum.Call(ctx, uintptr(unsafe.Pointer(&hash[0])), uintptr(n), 0, 0); cat != 0 {
				ok = true
				pCatRelCat.Call(ctx, cat, 0)
			}
		}
		pCatRelease.Call(ctx, 0)
		if ok {
			return true
		}
	}
	return false
}

// ---------- startup ----------

var exeIn = regexp.MustCompile(`(?i)^\s*"([^"]+)"|^\s*(.+?\.(?:exe|cmd|bat|vbs|js|ps1|scr|com|lnk))(?:\s|$|,)`)

func cmdPath(c string) string {
	if x, err := registry.ExpandString(c); err == nil {
		c = x
	}
	c = strings.TrimSpace(c)
	p := ""
	if m := exeIn.FindStringSubmatch(c); m != nil {
		p = m[1] + m[2]
	} else if f := strings.Fields(c); len(f) > 0 {
		p = f[0]
	}
	if p != "" && !strings.Contains(p, `\`) {
		if q, err := exec.LookPath(p); err == nil {
			p = q
		}
	}
	return p
}

func startups() []Startup {
	var out []Startup
	approved := func(root registry.Key, sub, name string) bool {
		k, err := registry.OpenKey(root, `Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\`+sub, registry.QUERY_VALUE)
		if err != nil {
			return true
		}
		defer k.Close()
		b, _, err := k.GetBinaryValue(name)
		return err != nil || len(b) == 0 || b[0]&1 == 0
	}
	type loc struct {
		root       registry.Key
		path, appr string
		label      string
	}
	for _, l := range []loc{
		{registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Run`, "Run", "your sign-in list"},
		{registry.LOCAL_MACHINE, `Software\Microsoft\Windows\CurrentVersion\Run`, "Run", "the sign-in list for all users"},
		{registry.LOCAL_MACHINE, `Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run`, "Run32", "the sign-in list for all users (32-bit)"},
		{registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\RunOnce`, "", "your run-once list"},
		{registry.LOCAL_MACHINE, `Software\Microsoft\Windows\CurrentVersion\RunOnce`, "", "the run-once list for all users"},
	} {
		k, err := registry.OpenKey(l.root, l.path, registry.QUERY_VALUE|registry.WOW64_64KEY)
		if err != nil {
			continue
		}
		names, _ := k.ReadValueNames(-1)
		for _, n := range names {
			v, _, err := k.GetStringValue(n)
			if err != nil || v == "" {
				continue
			}
			out = append(out, Startup{Name: n, Command: v, Where: l.label, Path: cmdPath(v), Enabled: l.appr == "" || approved(l.root, l.appr, n)})
		}
		k.Close()
	}
	for _, f := range []struct {
		dir  string
		root registry.Key
	}{{filepath.Join(os.Getenv("APPDATA"), `Microsoft\Windows\Start Menu\Programs\Startup`), registry.CURRENT_USER},
		{filepath.Join(os.Getenv("ProgramData"), `Microsoft\Windows\Start Menu\Programs\Startup`), registry.LOCAL_MACHINE}} {
		es, _ := os.ReadDir(f.dir)
		for _, e := range es {
			if e.IsDir() || low(e.Name()) == "desktop.ini" {
				continue
			}
			p := filepath.Join(f.dir, e.Name())
			s := Startup{Name: strings.TrimSuffix(e.Name(), ".lnk"), Command: p, Where: "the Startup folder", Path: p, Enabled: approved(f.root, "StartupFolder", e.Name())}
			if low(filepath.Ext(p)) == ".lnk" { // look at what the shortcut opens, not at the shortcut
				b, _ := os.ReadFile(p)
				target, args := parseShortcut(b)
				if target == "" {
					s.Sig = "unknown"
				} else {
					s.Path, s.Command = target, strings.TrimSpace(target+" "+args)
				}
			}
			out = append(out, s)
		}
	}
	// Microsoft Store apps
	const pk = `Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData`
	if k, err := registry.OpenKey(registry.CURRENT_USER, pk, registry.ENUMERATE_SUB_KEYS); err == nil {
		pkgs, _ := k.ReadSubKeyNames(-1)
		k.Close()
		for _, p := range pkgs {
			pkgKey, err := registry.OpenKey(registry.CURRENT_USER, pk+`\`+p, registry.ENUMERATE_SUB_KEYS)
			if err != nil {
				continue
			}
			tasks, _ := pkgKey.ReadSubKeyNames(-1)
			pkgKey.Close()
			for _, t := range tasks {
				tk, err := registry.OpenKey(registry.CURRENT_USER, pk+`\`+p+`\`+t, registry.QUERY_VALUE)
				if err != nil {
					continue
				}
				st, _, e1 := tk.GetIntegerValue("State")
				_, _, e2 := tk.GetIntegerValue("LastDisabledTime")
				tk.Close()
				if e1 != nil || (e2 != nil && st != 2 && st != 4) {
					continue
				}
				n, _, _ := strings.Cut(p, "_")
				if i := strings.LastIndex(n, "."); i >= 0 {
					n = n[i+1:]
				}
				out = append(out, Startup{Name: n, Command: p, Where: "Store apps", Enabled: st == 2 || st == 4, Sig: "store"})
			}
		}
	}
	for i := range out {
		if out[i].Sig == "" {
			out[i].Sig, out[i].Signer = signature(out[i].Path)
		}
	}
	return out
}

func quiet(name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, filepath.Join(sysDir(), name), args...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	return c.Output()
}

func sysDir() string {
	d, err := windows.GetSystemDirectory()
	if err != nil {
		return `C:\Windows\System32`
	}
	return d
}

func decode(b []byte) string {
	if len(b) > 2 && b[0] == 0xff && b[1] == 0xfe || bytes.Count(b, []byte{0}) > len(b)/4 {
		b = bytes.TrimPrefix(b, []byte{0xff, 0xfe})
		u := make([]uint16, len(b)/2)
		for i := range u {
			u[i] = binary.LittleEndian.Uint16(b[i*2:])
		}
		return string(utf16.Decode(u))
	}
	return strings.ToValidUTF8(string(b), "?")
}

func scheduledTasks() ([]Startup, bool) {
	b, err := quiet("schtasks.exe", "/query", "/xml", "ONE")
	if err != nil && len(b) == 0 {
		return nil, false
	}
	out := parseTasks(decode(b))
	for i := range out {
		out[i].Path = cmdPath(out[i].Path)
		// Only look closely at files outside the Windows folder, to keep the check quick.
		if riskyDir.MatchString(out[i].Path) {
			out[i].Sig, out[i].Signer = signature(out[i].Path)
		}
	}
	return out, len(out) > 0
}

// ---------- everything else ----------

func dnsNames() ([]string, bool) {
	b, err := quiet("ipconfig.exe", "/displaydns")
	if err != nil {
		return nil, false
	}
	return dnsWords(decode(b)), true
}

func drivers() []string {
	a := make([]uintptr, 2048)
	var need uint32
	if r, _, _ := pEnumDrv.Call(uintptr(unsafe.Pointer(&a[0])), uintptr(len(a)*8), uintptr(unsafe.Pointer(&need))); r == 0 {
		return nil
	}
	var out []string
	b := make([]uint16, 260)
	for _, d := range a[:min(int(need/8), len(a))] {
		if d == 0 {
			continue
		}
		if n, _, _ := pDrvName.Call(d, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b))); n > 0 {
			out = append(out, windows.UTF16ToString(b[:n]))
		}
	}
	return out
}

func wsc(provider uintptr) int {
	if !has(pWsc) {
		return -1
	}
	var v int32
	if r, _, _ := pWsc.Call(provider, uintptr(unsafe.Pointer(&v))); r != 0 {
		return -1
	}
	return int(v)
}

func regStr(root registry.Key, path, name string) string {
	k, err := registry.OpenKey(root, path, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return ""
	}
	defer k.Close()
	s, _, _ := k.GetStringValue(name)
	return strings.TrimSpace(s)
}

func defender(s *Snapshot) {
	for _, v := range [][2]string{{`SOFTWARE\Policies\Microsoft\Windows Defender`, "DisableAntiSpyware"}, {`SOFTWARE\Policies\Microsoft\Windows Defender`, "DisableAntiVirus"},
		{`SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection`, "DisableRealtimeMonitoring"}, {`SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection`, "DisableBehaviorMonitoring"}} {
		if k, err := registry.OpenKey(registry.LOCAL_MACHINE, v[0], registry.QUERY_VALUE|registry.WOW64_64KEY); err == nil {
			if n, _, err := k.GetIntegerValue(v[1]); err == nil && n == 1 {
				s.DefPolicyOff = append(s.DefPolicyOff, v[1]+" is switched on")
			}
			k.Close()
		}
	}
	if !s.Admin {
		return // Windows only shows the skip list to administrators
	}
	for _, t := range []string{"Paths", "Processes", "Extensions"} {
		for _, base := range []string{`SOFTWARE\Microsoft\Windows Defender\Exclusions\`, `SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\`} {
			k, err := registry.OpenKey(registry.LOCAL_MACHINE, base+t, registry.QUERY_VALUE|registry.WOW64_64KEY)
			if err != nil {
				continue
			}
			s.ExclRead = true
			n, _ := k.ReadValueNames(-1)
			k.Close()
			s.Exclusions = append(s.Exclusions, n...)
		}
	}
}

func machine(s *Snapshot) {
	type memStatus struct {
		size, load                        uint32
		total, avail, tp, ap, tv, av, ext uint64
	}
	m := memStatus{}
	m.size = uint32(unsafe.Sizeof(m))
	pMem.Call(uintptr(unsafe.Pointer(&m)))
	s.MemPct, s.RAMGB = int(m.load), float64(m.total)/(1<<30)
	s.CPUName = regStr(registry.LOCAL_MACHINE, `HARDWARE\DESCRIPTION\System\CentralProcessor\0`, "ProcessorNameString")
	s.Model = regStr(registry.LOCAL_MACHINE, `HARDWARE\DESCRIPTION\System\BIOS`, "SystemProductName")
	v := windows.RtlGetVersion()
	n := "Windows 10"
	if v.BuildNumber >= 22000 {
		n = "Windows 11"
	}
	s.OS = strings.TrimSpace(fmt.Sprintf("%s %s", n, regStr(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, "DisplayVersion")))
	s.UptimeHours = windows.DurationSinceBoot().Hours()
	drive := os.Getenv("SystemDrive")
	if drive == "" {
		drive = "C:"
	}
	var free, total, tf uint64
	d, _ := windows.UTF16PtrFromString(drive + `\`)
	if windows.GetDiskFreeSpaceEx(d, &free, &total, &tf) == nil {
		s.DiskFreeGB, s.DiskTotalGB = float64(free)/(1<<30), float64(total)/(1<<30)
	}
	if has(pOverlay) {
		var g windows.GUID
		if r, _, _ := pOverlay.Call(uintptr(unsafe.Pointer(&g))); r == 0 {
			switch low(g.String()) {
			case "{ded574b5-45a0-4f42-8737-46345c09c238}":
				s.PowerMode = "best"
			case "{3af9b8d9-7c97-431d-ad78-34a8bfea439f}":
				s.PowerMode = "better"
			case "{961cc777-2547-4f9d-8174-7d86181b8a7a}":
				s.PowerMode = "efficient"
			case "{00000000-0000-0000-0000-000000000000}":
				s.PowerMode = "balanced"
			}
		}
	}
	var ps struct {
		ac, flag, pct, sys byte
		life, full         uint32
	}
	pPowerStatus.Call(uintptr(unsafe.Pointer(&ps)))
	s.BatteryPct = -1
	if ps.pct <= 100 && ps.flag&128 == 0 {
		s.BatteryPct, s.OnBattery = int(ps.pct), ps.ac == 0
	}
	for _, p := range []string{`SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired`, `SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending`} {
		if k, err := registry.OpenKey(registry.LOCAL_MACHINE, p, registry.QUERY_VALUE|registry.WOW64_64KEY); err == nil {
			k.Close()
			s.PendingReboot = true
		}
	}
	end := time.Now().Add(6 * time.Second)
	var sum int64
	filepath.WalkDir(tempDir(), func(_ string, e os.DirEntry, err error) error {
		if time.Now().After(end) {
			return filepath.SkipAll
		}
		if err == nil && !e.IsDir() {
			if i, err := e.Info(); err == nil {
				sum += i.Size()
			}
		}
		return nil
	})
	s.TempGB = float64(sum) / (1 << 30)
	if b, err := os.ReadFile(filepath.Join(sysDir(), `drivers\etc\hosts`)); err == nil {
		s.Hosts = hostLines(string(b))
	}
}

// collect runs the whole check. It only reads; it never changes, closes or deletes anything.
func collect(ctx context.Context, dur, step time.Duration, progress func(float64, string)) *Snapshot {
	s := &Snapshot{Admin: windows.GetCurrentProcessToken().IsElevated(), Seconds: int(dur.Seconds())}
	type acc struct {
		r           rawProc
		first, last int64
		path, cmd   string
		gpu         float64
		tick        int
	}
	seen := map[pkey]*acc{}
	conns := map[Conn]bool{}
	gpu := newGPU()
	defer gpu.close()
	gpuTicks, tick := 0, 0
	sample := func() {
		tick++
		for _, r := range listProcs() {
			k := pkey{r.pid, r.create}
			a := seen[k]
			if a == nil {
				a = &acc{r: r, first: r.cpu}
				if tick > 1 {
					a.first = 0 // started during the check, so all its time counts
				}
				if r.pid > 4 {
					a.path, a.cmd = procDetail(r.pid)
				}
				seen[k] = a
			}
			a.last, a.r.mem, a.tick = r.cpu, r.mem, tick
		}
		for _, c := range tcpConns() {
			conns[c] = true
		}
	}
	progress(0.02, "Measuring what's running")
	i0, t0 := sysTimes()
	start := time.Now()
	sample()
	for ctx.Err() == nil && time.Since(start) < dur {
		select {
		case <-ctx.Done(): // stopped early: report on what was seen so far
		case <-time.After(step):
		}
		sample()
		g := gpu.read()
		gpuTicks++
		for k, a := range seen {
			a.gpu += g[k.pid]
		}
		progress(0.02+0.6*min(1, time.Since(start).Seconds()/dur.Seconds()), "Measuring what's running")
	}
	s.Seconds = int(time.Since(start).Seconds())
	i1, t1 := sysTimes()
	total := float64(t1 - t0)
	if total > 0 {
		s.CPUPct = 100 * (1 - float64(i1-i0)/total)
	}

	progress(0.65, "Checking who made each program")
	paths := map[string]bool{}
	for _, a := range seen {
		paths[a.path] = true
	}
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)
	for p := range paths {
		wg.Add(1)
		go func() { defer wg.Done(); sem <- struct{}{}; signature(p); <-sem }()
	}
	wg.Wait()
	me := uint32(os.Getpid())
	mine := map[uint32]bool{} // PC Check's own window
	for k, a := range seen {
		if low(a.r.name) == "msedge.exe" && strings.Contains(low(a.cmd), low(windowDir())) {
			if sig, _ := signature(a.path); sig == "ok" {
				mine[k.pid] = true
			}
		}
	}
	for k, a := range seen {
		if k.pid == 0 {
			continue
		}
		name := a.r.name
		if name == "" {
			name = "System"
		}
		p := Proc{PID: k.pid, PPID: a.r.ppid, Name: name, Path: a.path, Cmd: a.cmd, MemMB: float64(a.r.mem) / (1 << 20), Self: k.pid == me || mine[k.pid], Ended: a.tick < tick}
		if mine[k.pid] {
			p.Name = "PC Check window"
		}
		if total > 0 {
			p.CPU = max(0, min(100, 100*float64(a.last-a.first)/total))
		}
		if gpuTicks > 0 {
			p.GPU = a.gpu / float64(gpuTicks)
		}
		p.Sig, p.Signer = signature(a.path)
		s.Procs = append(s.Procs, p)
	}
	for c := range conns {
		s.Conns = append(s.Conns, c)
	}
	progress(0.8, "Checking what starts by itself")
	s.Startups = startups()
	s.Tasks, s.TasksRead = scheduledTasks()
	progress(0.9, "Checking protection and settings")
	s.DNS, s.DNSRead = dnsNames()
	s.Drivers = drivers()
	s.AV, s.Firewall = wsc(4), wsc(1)
	defender(s)
	machine(s)
	return s
}
