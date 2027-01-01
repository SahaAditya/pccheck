package main

import (
	"encoding/binary"
	"html"
	"regexp"
	"strings"
	"unicode/utf16"
)

var (
	reURI   = regexp.MustCompile(`(?s)<URI>(.*?)</URI>`)
	reNote  = regexp.MustCompile(`<!--\s*(\\.*?)\s*-->\s*(?:<\?xml[^>]*>\s*)?$`)
	reExec  = regexp.MustCompile(`(?s)<Exec[ >].*?</Exec>|<Exec>.*?</Exec>`)
	reCmd   = regexp.MustCompile(`(?s)<Command>(.*?)</Command>`)
	reArgs  = regexp.MustCompile(`(?s)<Arguments>(.*?)</Arguments>`)
	reSet   = regexp.MustCompile(`(?s)<Settings>.*?</Settings>`)
	dnsName = regexp.MustCompile(`(?i)\b([a-z0-9_-]+\.)+[a-z]{2,}\b`)
)

func one(re *regexp.Regexp, s string) string {
	if m := re.FindStringSubmatch(s); m != nil {
		return strings.TrimSpace(html.UnescapeString(m[1]))
	}
	return ""
}

func parseTasks(x string) []Startup {
	var out []Startup
	parts := strings.Split(x, "<Task ")
	for i := 1; i < len(parts); i++ {
		t := parts[i]
		if e := strings.Index(t, "</Task>"); e >= 0 {
			t = t[:e]
		}
		name := one(reNote, parts[i-1])
		if name == "" {
			name = one(reURI, t)
		}
		on := !strings.Contains(reSet.FindString(t), "<Enabled>false</Enabled>")
		for _, e := range reExec.FindAllString(t, -1) {
			c, a := strings.Trim(one(reCmd, e), `"`), one(reArgs, e)
			out = append(out, Startup{Name: name[strings.LastIndex(name, `\`)+1:], Where: "Task Scheduler, " + name, Path: `"` + c + `"`, Command: strings.TrimSpace(c + " " + a), Enabled: on})
		}
	}
	return out
}

func dnsWords(s string) []string {
	m := map[string]bool{}
	for _, d := range dnsName.FindAllString(s, -1) {
		m[strings.ToLower(d)] = true
	}
	var out []string
	for d := range m {
		out = append(out, d)
	}
	return out
}

func hostLines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		l, _, _ = strings.Cut(l, "#")
		if f := strings.Fields(l); len(f) >= 2 {
			out = append(out, strings.Join(f, " "))
		}
	}
	return out
}

// parseShortcut reads the program and its settings out of a Windows .lnk file. It returns "" if it can't.
func parseShortcut(b []byte) (target, args string) {
	defer func() {
		if recover() != nil { // a damaged shortcut
			target, args = "", ""
		}
	}()
	u16 := func(i int) int { return int(binary.LittleEndian.Uint16(b[i:])) }
	u32 := func(i int) int { return int(binary.LittleEndian.Uint32(b[i:])) }
	if u32(0) != 0x4c {
		return
	}
	flags, at := u32(20), 0x4c
	if flags&1 != 0 {
		at += 2 + u16(at)
	}
	wide := func(i int) string {
		var u []uint16
		for ; u16(i) != 0; i += 2 {
			u = append(u, binary.LittleEndian.Uint16(b[i:]))
		}
		return string(utf16.Decode(u))
	}
	if flags&2 != 0 {
		if u32(at+8)&1 != 0 {
			if u32(at+4) >= 0x24 {
				target = wide(at+u32(at+28)) + wide(at+u32(at+32))
			} else {
				thin := func(i int) string { return string(b[i : i+strings.IndexByte(string(b[i:]), 0)]) }
				target = thin(at+u32(at+16)) + thin(at+u32(at+24))
			}
		}
		at += u32(at)
	}
	for bit := 4; bit <= 32; bit <<= 1 { // name, relative path, folder, settings
		if flags&bit == 0 {
			continue
		}
		n := u16(at)
		at += 2
		size := n
		if flags&128 != 0 {
			size *= 2
		}
		if bit == 32 {
			if flags&128 == 0 {
				args = string(b[at : at+n])
			} else {
				u := make([]uint16, n)
				for i := range u {
					u[i] = binary.LittleEndian.Uint16(b[at+i*2:])
				}
				args = string(utf16.Decode(u))
			}
		}
		at += size
	}
	return
}
