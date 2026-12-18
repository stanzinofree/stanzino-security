package f2b

import (
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"fmt"
	"html/template"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/stanzinofree/stanzino-security/banlog"
	"github.com/stanzinofree/stanzino-security/finding"
)

// The page is one self-contained file: CSS inlined and allowed by hash,
// charts as server-rendered SVG, no script at all. CSP default-src 'none'.

//go:embed report.css
var reportCSS string

//go:embed report.html.tmpl
var reportTmpl string

var page = template.Must(template.New("report").Funcs(template.FuncMap{
	"add": func(a, b float64) float64 { return a + b },
}).Parse(strings.Replace(reportTmpl, "/*CSS*/", reportCSS, 1))) // static text: never escaped, so the CSP hash holds

const (
	maxSeries = 4 // jails drawn in their own colour; the rest fold into "other"
	heatSteps = 7
	topNets   = 10
)

type sevView struct {
	Glyph, Label, Class string
	N                   int
}

var sevOrder = []finding.Severity{finding.SevHigh, finding.SevMedium, finding.SevLow, finding.SevInfo, finding.SevOK}

var sevGlyph = map[finding.Severity]string{finding.SevHigh: "■", finding.SevMedium: "▲", finding.SevLow: "●", finding.SevInfo: "○", finding.SevOK: "✓"}

type findingView struct {
	Sev sevView
	finding.Finding
}

type view struct {
	CSP      string
	Target   string
	Date     string
	Counts   []sevView
	Findings []findingView
	Passed   []findingView
	Bans     *banView
	Schema   int
}

// WriteHTML renders one audit run as a static page.
func WriteHTML(w io.Writer, res *Result) error {
	sum := sha256.Sum256([]byte(reportCSS))
	v := view{
		CSP:    "default-src 'none'; style-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'; base-uri 'none'; form-action 'none'",
		Target: res.Report.Target,
		Date:   res.Report.ScannedAt.Format("2006-01-02 15:04 UTC"),
		Schema: res.Report.Schema,
	}
	counts := res.Report.Counts()
	for _, s := range sevOrder {
		v.Counts = append(v.Counts, sevOf(s, counts[s]))
	}
	rank := map[finding.Severity]int{}
	for i, s := range sevOrder {
		rank[s] = i
	}
	fs := append([]finding.Finding(nil), res.Report.Findings...)
	sort.SliceStable(fs, func(i, j int) bool { return rank[fs[i].Severity] < rank[fs[j].Severity] })
	for _, f := range fs {
		fv := findingView{Sev: sevOf(f.Severity, 0), Finding: f}
		if f.Severity == finding.SevOK {
			v.Passed = append(v.Passed, fv)
		} else {
			v.Findings = append(v.Findings, fv)
		}
	}
	if res.Bans != nil {
		v.Bans = buildBans(res.Bans, res.Now)
	}
	return page.Execute(w, v)
}

func sevOf(s finding.Severity, n int) sevView {
	return sevView{Glyph: sevGlyph[s], Label: string(s), Class: "sev-" + string(s), N: n}
}

type banView struct {
	From, To string
	Total    int
	Series   []seriesView
	Daily    dailyChart
	Heat     heatChart
	Top      topChart
}

type seriesView struct {
	Name, Class string
	Total       int
}

// Daily stacked bars, geometry precomputed so the template only prints numbers.
type dailyChart struct {
	W, H, PlotTop, PlotBottom, PlotLeft float64
	Bars                                []dayBar
	Ticks                               []tick
	Labels                              []tick
}

type dayBar struct {
	Day  string
	Segs []seg
	N    int
	Rows []int // per series, for the data table
}

type seg struct {
	X, Y, W, H float64
	Class      string
	Title      string
}

type tick struct {
	Pos   float64
	Label string
}

type heatChart struct {
	W, H  float64
	Cells []seg
	Rows  []tick // weekday labels
	Cols  []tick // hour labels
	Max   int
	Table [7][24]int
	Days  []string
}

type topChart struct {
	W, H float64
	Bars []topBar
}

type topBar struct {
	Net     string
	N       int
	Y, BarW float64
	LabelY  float64
	CountX  float64
}

func buildBans(events []banlog.Event, now time.Time) *banView {
	loc := now.Location()
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, loc)
	first := today.AddDate(0, 0, -29)
	bans := []banlog.Event{}
	for _, e := range events {
		if (e.Action == "ban" || e.Action == "restore") && !e.Time.Before(first) {
			bans = append(bans, e)
		}
	}
	bv := &banView{From: first.Format("2006-01-02"), To: today.Format("2006-01-02"), Total: len(bans)}
	bv.Series = series(bans)
	bv.Daily = daily(bans, bv.Series, first, loc)
	bv.Heat = heat(bans, loc)
	bv.Top = top(bans)
	return bv
}

// series: the busiest jails keep a colour of their own, in fixed slot order;
// everything else is "other". Colour follows the jail, never its rank on a day.
func series(bans []banlog.Event) []seriesView {
	per := map[string]int{}
	for _, e := range bans {
		per[e.Jail]++
	}
	names := make([]string, 0, len(per))
	for n := range per {
		names = append(names, n)
	}
	sort.Slice(names, func(i, j int) bool {
		if per[names[i]] != per[names[j]] {
			return per[names[i]] > per[names[j]]
		}
		return names[i] < names[j]
	})
	var out []seriesView
	other := 0
	for i, n := range names {
		if i < maxSeries {
			out = append(out, seriesView{Name: n, Class: fmt.Sprintf("s%d", i+1), Total: per[n]})
		} else {
			other += per[n]
		}
	}
	if other > 0 {
		out = append(out, seriesView{Name: "other", Class: "s-other", Total: other})
	}
	return out
}

func seriesIndex(s []seriesView, jail string) int {
	for i, sv := range s {
		if sv.Name == jail {
			return i
		}
	}
	return len(s) - 1 // folded into "other"
}

func daily(bans []banlog.Event, s []seriesView, first time.Time, loc *time.Location) dailyChart {
	c := dailyChart{W: 960, H: 260, PlotTop: 12, PlotBottom: 228, PlotLeft: 44}
	const days = 30
	grid := make([][]int, days)
	for i := range grid {
		grid[i] = make([]int, len(s))
	}
	for _, e := range bans {
		d := int(e.Time.In(loc).Sub(first).Hours() / 24)
		if d >= 0 && d < days {
			grid[d][seriesIndex(s, e.Jail)]++
		}
	}
	peak := 1
	for _, row := range grid {
		if n := total(row); n > peak {
			peak = n
		}
	}
	top := niceCeil(peak)
	plotH := c.PlotBottom - c.PlotTop
	slot := (c.W - c.PlotLeft) / days
	for d, row := range grid {
		day := first.AddDate(0, 0, d)
		b := dayBar{Day: day.Format("Jan 2"), N: total(row), Rows: row}
		y := c.PlotBottom
		for i, n := range row {
			if n == 0 {
				continue
			}
			h := float64(n) / float64(top) * plotH
			y -= h
			b.Segs = append(b.Segs, seg{X: c.PlotLeft + float64(d)*slot + 2, Y: y, W: slot - 4, H: h, Class: s[i].Class,
				Title: fmt.Sprintf("%s · %s: %d bans", b.Day, s[i].Name, n)})
		}
		c.Bars = append(c.Bars, b)
		if (days-1-d)%7 == 0 { // weekly, anchored on today so the last label never collides
			c.Labels = append(c.Labels, tick{Pos: c.PlotLeft + float64(d)*slot + slot/2, Label: b.Day})
		}
	}
	for _, v := range []int{0, top / 2, top} {
		c.Ticks = append(c.Ticks, tick{Pos: c.PlotBottom - float64(v)/float64(top)*plotH, Label: fmt.Sprint(v)})
	}
	return c
}

func heat(bans []banlog.Event, loc *time.Location) heatChart {
	const cell, gap, left, topPad = 30.0, 2.0, 40.0, 20.0
	c := heatChart{W: left + 24*(cell+gap), H: topPad + 7*(cell+gap),
		Days: []string{"Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"}}
	for _, e := range bans {
		t := e.Time.In(loc)
		wd := (int(t.Weekday()) + 6) % 7 // Monday first
		c.Table[wd][t.Hour()]++
	}
	for _, row := range c.Table {
		for _, n := range row {
			c.Max = max(c.Max, n)
		}
	}
	for wd, row := range c.Table {
		y := topPad + float64(wd)*(cell+gap)
		c.Rows = append(c.Rows, tick{Pos: y + cell/2, Label: c.Days[wd]})
		for h, n := range row {
			step := 0
			if n > 0 && c.Max > 0 {
				step = 1 + (n-1)*heatSteps/c.Max // 1..7, never 0 for a non-zero cell
				step = min(step, heatSteps)
			}
			c.Cells = append(c.Cells, seg{X: left + float64(h)*(cell+gap), Y: y, W: cell, H: cell,
				Class: fmt.Sprintf("h%d", step), Title: fmt.Sprintf("%s %02d:00: %d bans", c.Days[wd], h, n)})
		}
	}
	for h := 0; h < 24; h += 3 {
		c.Cols = append(c.Cols, tick{Pos: left + float64(h)*(cell+gap) + cell/2, Label: fmt.Sprintf("%02d", h)})
	}
	return c
}

// top lists the most banned networks. Always masked (/24, /48), whatever
// the export flags: the page is made to be shared.
func top(bans []banlog.Event) topChart {
	per := map[string]int{}
	for _, e := range bans {
		per[banlog.Mask(e.IP)]++
	}
	nets := make([]string, 0, len(per))
	for n := range per {
		nets = append(nets, n)
	}
	sort.Slice(nets, func(i, j int) bool {
		if per[nets[i]] != per[nets[j]] {
			return per[nets[i]] > per[nets[j]]
		}
		return nets[i] < nets[j]
	})
	if len(nets) > topNets {
		nets = nets[:topNets]
	}
	const rowH, labelW, barMax = 26.0, 190.0, 640.0
	c := topChart{W: labelW + barMax + 60, H: rowH * float64(len(nets))}
	peak := 1
	if len(nets) > 0 {
		peak = per[nets[0]]
	}
	for i, n := range nets {
		y := float64(i) * rowH
		w := float64(per[n]) / float64(peak) * barMax
		c.Bars = append(c.Bars, topBar{Net: n, N: per[n], Y: y + 5, BarW: max(w, 2), LabelY: y + rowH/2 + 4, CountX: labelW + max(w, 2) + 8})
	}
	return c
}

func total(row []int) int {
	n := 0
	for _, v := range row {
		n += v
	}
	return n
}

// niceCeil rounds an axis maximum up to 1, 2 or 5 × 10^k (and to an even
// number so the midpoint tick is whole).
func niceCeil(n int) int {
	if n <= 2 {
		return 2
	}
	for p := 1; ; p *= 10 {
		for _, m := range []int{1, 2, 4, 5} {
			if m*p >= n && (m*p)%2 == 0 {
				return m * p
			}
		}
	}
}
