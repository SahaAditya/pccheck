package main

import (
	"fmt"
	"sync/atomic"
	"testing"
	"time"
)

var me = places{home: `C:\Users\Me`, oneDrive: []string{`C:\Users\Me\OneDrive`}}

func TestClassify(t *testing.T) {
	for p, want := range map[string]Class{
		`C:`: Protected, `C:\Windows\Temp`: Protected, `C:\Program Files\x`: Protected, `C:\ProgramData\x`: Protected, `C:\$Recycle.Bin\S-1`: Protected,
		`C:\Users`: Protected, `C:\Users\Other\Documents`: Protected, `C:\Users\Mel`: Protected, `C:\Users\Public\Videos`: Yours,
		`C:\Users\Me`: Yours, `C:\users\me\Downloads`: Yours, `C:\Users\Me\dev\site`: Yours, `C:\games`: Yours,
		`C:\Users\Me\AppData\Local\x`: AppData, `C:\Users\Me\.gradle\caches`: AppData, `C:\Users\Me\dev\site\node_modules\x`: AppData, `C:\Users\Me\dev\site\.git`: AppData,
	} {
		if c, _ := me.classify(p); c != want {
			t.Errorf("%s: %d want %d", p, c, want)
		}
	}
	if _, o := me.classify(`C:\Users\Me\OneDrive\a`); !o {
		t.Error("onedrive")
	}
	if _, o := me.classify(`C:\Users\Me\OneDriveOld`); o {
		t.Error("not onedrive")
	}
}

func fakeDisk(p string, add func(entry)) {
	switch p {
	case `C:`:
		add(entry{name: "Users", dir: true})
		add(entry{name: "Windows", dir: true})
		add(entry{name: "pagefile.sys", size: 9e9, system: true})
	case `C:\Users`:
		add(entry{name: "Me", dir: true})
	case `C:\Users\Me`:
		add(entry{name: "Downloads", dir: true})
		add(entry{name: "Loop", dir: true, skip: true})
		add(entry{name: "NTUSER.DAT", size: 5})
	case `C:\Users\Me\Downloads`:
		add(entry{name: "Big Movie.MP4", size: 500, mod: 50, used: 60})
		add(entry{name: "Ääni.mp3", size: 100, mod: 90, used: 90})
		add(entry{name: "online.zip", size: 900, cloud: true})
		add(entry{name: "notes.txt", size: 10, mod: 10, used: 10})
	case `C:\Windows`:
		add(entry{name: "big.dll", size: 800})
	case `C:\Users\Me\Loop`:
		panic("followed a link")
	}
}

func TestIndex(t *testing.T) {
	var n atomic.Int64
	if y := buildIndex([]string{`C:\`}, false, me, fakeDisk, new(atomic.Int64)); len(y.files) != 6 {
		t.Fatal("quick list", len(y.files)) // everything except big.dll
	}
	x := buildIndex([]string{`C:\`}, true, me, fakeDisk, &n)
	if len(x.files) != 7 || n.Load() != 7 {
		t.Fatal(len(x.files), n.Load())
	}
	names := func(q Query) (s string) {
		if q.Limit == 0 {
			q.Limit = 50
		}
		for _, r := range x.search(q).Rows {
			s += r.Name + "|"
		}
		return
	}
	for _, c := range []struct {
		q    Query
		want string
	}{
		{Query{Kind: -1, Mine: true}, "Big Movie.MP4|Ääni.mp3|notes.txt|"},
		{Query{Kind: -1, Limit: 2}, "pagefile.sys|big.dll|"},
		{Query{Kind: -1, Text: "movie BIG"}, "Big Movie.MP4|"},
		{Query{Kind: -1, Text: "ÄÄNI"}, "Ääni.mp3|"},
		{Query{Kind: -1, Text: "*.zip"}, "online.zip|"},
		{Query{Kind: 1}, "Big Movie.MP4|"},
		{Query{Kind: -1, Mine: true, Sort: "new"}, "Ääni.mp3|Big Movie.MP4|notes.txt|"},
		{Query{Kind: -1, Mine: true, UnusedBy: 61, MinSize: 100}, "Big Movie.MP4|"},
	} {
		if got := names(c.q); got != c.want {
			t.Errorf("%+v: %s", c.q, got)
		}
	}
	for i, f := range x.files {
		if f.name == "Big Movie.MP4" && x.path(i) != `C:\Users\Me\Downloads\Big Movie.MP4` {
			t.Error(x.path(i))
		}
		if (f.name == "NTUSER.DAT" || f.name == "pagefile.sys") && f.class != Protected {
			t.Error(f.name, "must be protected")
		}
	}
}

func TestSearchSpeed(t *testing.T) {
	x := &Index{dirs: []dirEnt{{-1, "C:", Yours, false}}}
	for i := range 1_000_000 {
		x.files = append(x.files, fileEnt{size: int64(i * 7919 % 1000003), name: fmt.Sprintf("Some File Name %d.dat", i)})
	}
	for _, q := range []Query{{Kind: -1, Limit: 200}, {Kind: -1, Limit: 200, Text: "name 99"}} {
		s := time.Now()
		r := x.search(q)
		d := time.Since(s)
		t.Logf("%q over 1,000,000 files: %v, %d found", q.Text, d, r.Count)
		if d > 3*time.Second {
			t.Error("too slow")
		}
		for i := 1; i < len(r.Rows); i++ {
			if r.Rows[i].Size > r.Rows[i-1].Size {
				t.Fatal("not sorted")
			}
		}
	}
}
