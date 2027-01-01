package main

import (
	"html"
	"regexp"
	"strings"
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
