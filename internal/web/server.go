// Package web serves the simulation dashboard: JSON APIs for topology
// inspection, point-in-time replay of host source selection, event
// comparison and remediation scenarios, plus an embedded single-page UI.
package web

import (
	"embed"
	"encoding/json"
	"net/http"
	"strconv"

	"srcsel/internal/fixes"
	"srcsel/internal/gen"
	"srcsel/internal/sim"
	"srcsel/internal/topo"
)

//go:embed static/*
var staticFS embed.FS

// Server holds the precomputed baseline runs for all scenarios.
type Server struct {
	topo       *topo.Topology
	base       *sim.Report
	scenarios  []fixes.ScenarioResult
	scenarioRE map[string]*sim.Report
}

// NewServer builds the dataset once and runs every scenario up front; the
// point-in-time host views use fresh lightweight engines on demand.
func NewServer(hostsPerOS int) *Server {
	tp := gen.Build(gen.Options{HostsPerOS: hostsPerOS, Seed: 2026})
	s := &Server{topo: tp, scenarioRE: map[string]*sim.Report{}}
	base, baseSc := fixes.Baseline(tp)
	s.base = base
	s.scenarios = append(s.scenarios, baseSc)
	s.scenarioRE["baseline"] = base
	if r, sc := fixes.RATuning(tp, base); true {
		s.scenarios = append(s.scenarios, sc)
		s.scenarioRE["ra_tuning"] = r
	}
	if r, sc := fixes.HostPolicy(tp, base); true {
		s.scenarios = append(s.scenarios, sc)
		s.scenarioRE["host_policy"] = r
	}
	if r, sc := fixes.SADR(tp, base); true {
		s.scenarios = append(s.scenarios, sc)
		s.scenarioRE["sadr"] = r
	}
	if r, sc := fixes.Combined(tp, base); true {
		s.scenarios = append(s.scenarios, sc)
		s.scenarioRE["combined"] = r
	}
	return s
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

// Routes registers all HTTP endpoints.
func (s *Server) Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/overview", s.handleOverview)
	mux.HandleFunc("GET /api/hosts", s.handleHosts)
	mux.HandleFunc("GET /api/host", s.handleHost)
	mux.HandleFunc("GET /api/events", s.handleEvents)
	mux.HandleFunc("GET /api/scenarios", s.handleScenarios)
	mux.HandleFunc("GET /api/topology", s.handleTopology)
	mux.Handle("GET /", http.FileServer(http.FS(staticFS)))
}

func (s *Server) handleTopology(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.topo)
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]any{
		"host_count":     len(s.topo.Hosts),
		"router_count":   len(s.topo.Routers),
		"carriers":       s.topo.Carriers,
		"destinations":   s.topo.Destinations,
		"baseline":       s.base,
		"sim_duration_s": s.topo.SimDuration,
		"probe_interval": sim.DefaultOptions().ProbeInterval,
	})
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.base.Outcomes)
}

func (s *Server) handleScenarios(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.scenarios)
}

// hostView is the detailed point-in-time view for one host.
type hostView struct {
	Time      int64        `json:"time_s"`
	Host      topo.Host    `json:"host"`
	Addresses []addrView   `json:"addresses"`
	Routers   []routerView `json:"routers"`
	Paths     []sim.Path   `json:"paths"`
}

type addrView struct {
	Addr           string `json:"addr"`
	IfIndex        int    `json:"if_index"`
	Kind           string `json:"kind"`
	State          string `json:"state"` // preferred | deprecated | invalid
	PreferredUntil int64  `json:"preferred_until"`
	ValidUntil     int64  `json:"valid_until"`
}

type routerView struct {
	Name     string `json:"name"`
	Carrier  string `json:"carrier"`
	Up       bool   `json:"up"`
	Pref     int    `json:"pref"`
	ExpireAt int64  `json:"expire_at"`
	IfIndex  int    `json:"if_index"`
}

func (s *Server) handleHosts(w http.ResponseWriter, r *http.Request) {
	type row struct {
		Name      string   `json:"name"`
		OS        string   `json:"os"`
		Segments  []string `json:"segments"`
		AddrCount int      `json:"addr_count"`
		Privacy   string   `json:"privacy"`
	}
	rows := make([]row, len(s.topo.Hosts))
	for i, h := range s.topo.Hosts {
		segs := make([]string, len(h.Ifaces))
		for j, f := range h.Ifaces {
			segs[j] = f.Segment
		}
		rows[i] = row{Name: h.Name, OS: h.OS, Segments: segs,
			AddrCount: len(h.Addrs), Privacy: h.PrivacyOverride}
	}
	writeJSON(w, rows)
}

func (s *Server) handleHost(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	t, _ := strconv.ParseInt(r.URL.Query().Get("t"), 10, 64)
	var h *topo.Host
	for i := range s.topo.Hosts {
		if s.topo.Hosts[i].Name == name {
			h = &s.topo.Hosts[i]
		}
	}
	if h == nil {
		http.Error(w, "unknown host", http.StatusNotFound)
		return
	}
	// Fresh engine replayed deterministically to the requested instant.
	eng := sim.New(s.topo, sim.DefaultOptions())
	eng.RunUntil(t)
	st := eng.States()[h.Name]
	view := hostView{Time: t, Host: *h}
	for _, a := range st.Addrs {
		state := "preferred"
		if a.Deprecated(t) {
			state = "deprecated"
		}
		if !a.Valid(t) {
			state = "invalid"
		}
		view.Addresses = append(view.Addresses, addrView{
			Addr: a.Addr.String(), IfIndex: a.IfIndex, Kind: string(a.Kind),
			State: state, PreferredUntil: a.PreferredUntil, ValidUntil: a.ValidUntil,
		})
	}
	for _, rt := range st.Routers {
		view.Routers = append(view.Routers, routerView{
			Name: rt.Name, Carrier: rt.Carrier, Up: rt.Up, Pref: rt.Pref,
			ExpireAt: rt.ExpireAt, IfIndex: rt.IfIndex,
		})
	}
	for _, d := range s.topo.Destinations {
		view.Paths = append(view.Paths, eng.HostPathNow(*h, d))
	}
	writeJSON(w, view)
}
