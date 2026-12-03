// srcsel is the command-line entry point: it runs the baseline simulation,
// prints the rule-by-rule and remediation reports, and can serve the web UI.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"sort"

	"srcsel/internal/fixes"
	"srcsel/internal/gen"
	"srcsel/internal/selection"
	"srcsel/internal/sim"
	"srcsel/internal/web"
)

func main() {
	var (
		hostsPerOS = flag.Int("hosts-per-os", 100, "hosts generated per operating system")
		serve      = flag.Bool("web", false, "serve the dashboard instead of printing a report")
		addr       = flag.String("listen", ":8080", "web listen address")
		dumpJSON   = flag.Bool("json", false, "emit the full report as JSON")
		seed       = flag.Uint64("seed", 2026, "dataset seed")
	)
	flag.Parse()

	if *serve {
		srv := web.NewServer(*hostsPerOS)
		mux := http.NewServeMux()
		srv.Routes(mux)
		fmt.Printf("srcsel dashboard on http://localhost%s\n", *addr)
		if err := http.ListenAndServe(*addr, mux); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	tp := gen.Build(gen.Options{HostsPerOS: *hostsPerOS, Seed: *seed})
	fmt.Printf("拓扑: %s — %d 台主机, %d 台路由器, %d 家运营商, %d 个目的, 仿真 %dh\n",
		tp.Name, len(tp.Hosts), len(tp.Routers), len(tp.Carriers),
		len(tp.Destinations), tp.SimDuration/3600)

	base, baseSc := fixes.Baseline(tp)
	printReport("基线", base, baseSc)

	for _, sc := range []struct {
		name string
		run  func() (*sim.Report, fixes.ScenarioResult)
	}{
		{"RA 调优", func() (*sim.Report, fixes.ScenarioResult) { return fixes.RATuning(tp, base) }},
		{"主机策略表", func() (*sim.Report, fixes.ScenarioResult) { return fixes.HostPolicy(tp, base) }},
		{"源地址选路 SADR", func() (*sim.Report, fixes.ScenarioResult) { return fixes.SADR(tp, base) }},
		{"组合方案", func() (*sim.Report, fixes.ScenarioResult) { return fixes.Combined(tp, base) }},
	} {
		r, s := sc.run()
		printReport(sc.name, r, s)
	}

	fmt.Println("\n事件切换时间:")
	for _, o := range base.Outcomes {
		fmt.Printf("  t=%6ds %-16s %-4s 受影响主机=%3d 新连接切换=%4ds 最慢=%4ds "+
			"旧连接中断=%3d 最长黑洞=%5ds 最重连=%5ds\n",
			o.Event.T, o.Event.Type, o.Event.Router, o.AffectedHosts,
			o.NewConnSwitch, o.MaxNewSwitch, o.OldConnBroken,
			o.OldConnBlackholeMax, o.ReconnectMax)
	}

	fmt.Println("\n操作系统差异（规则 3/5/7 profile）:")
	for name, p := range selection.Profiles() {
		fmt.Printf("  %-8s rule3Strict=%-5v rule7=%d ifOutWeight=%d\n",
			name, p.Rule3Strict, p.Rule7Default, p.IfOutWeight)
	}

	if *dumpJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(base)
	}
}

func printReport(name string, r *sim.Report, sc fixes.ScenarioResult) {
	fmt.Printf("\n=== %s ===\n", name)
	fmt.Printf("探测总数=%d  丢弃=%d (%.2f%%)  长连接中断=%d\n",
		r.TotalProbes, r.DroppedProbes,
		100*float64(r.DroppedProbes)/float64(r.TotalProbes), r.LongConnsBroken)
	reasons := make([]string, 0, len(r.DropByReason))
	for k := range r.DropByReason {
		reasons = append(reasons, k)
	}
	sort.Strings(reasons)
	for _, k := range reasons {
		fmt.Printf("  丢弃原因 %-16s %8d\n", k, r.DropByReason[k])
	}
	fmt.Printf("只看路由表能发现=%d  本仿真多解释(BCP38/白名单)=%d\n",
		r.RouteTableOnly["flagged"], r.ExplainedExtra)
	if sc.Name != "baseline" {
		fmt.Printf("相对基线减少不通连接=%d  最慢切换=%ds\n",
			sc.Reduction, sc.MaxSwitchS)
	}
}
