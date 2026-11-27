package server

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"kestrel/db"
	"kestrel/traffic"
)

// Mullvad egress. The design is ported from the working sentinel-vpn setup:
//
//	KESTREL ──global_proxy──> sing-box :7890 (per-target rules) / :7891 (force)
//	                                │
//	                                └──> gluetun :8888 ──> Mullvad WireGuard
//
// Three properties matter and are all inherited from that design:
//
//   - Nothing on the host is rerouted. The tunnel lives in a container and is
//     reachable only as a localhost proxy, so if it goes down target traffic
//     fails (fail-closed) and the machine's own network is untouched.
//   - The browser is never MITM'd. HSTS, certificate pinning and captcha systems
//     treat an intercepted TLS chain as an attack, so browser traffic goes to the
//     proxy with TLS end-to-end, and every subresource leaves from one exit IP.
//   - The state shown in the dashboard is measured, not assumed: the egress probe
//     goes *through* the proxy (so it reports what a target would see), and the
//     country switch is verified against the WireGuard endpoint in the logs.
//
// The container is managed through the Docker CLI over the mounted socket. When
// Docker or the socket is absent, every endpoint degrades to a status card with
// `docker_available:false` instead of failing.

const (
	vpnContainerName = "kestrel-vpn"
	// gluetun's HTTP proxy always listens on 8888 inside its own container; only the
	// published host port is configurable, so the stack can coexist with another
	// gluetun/sing-box deployment on the same host.
	vpnGlueInternalPort = 8888
	vpnRelayAPI         = "https://api.mullvad.net/public/relays/wireguard/v1/"
	vpnImage            = "qmcgaw/gluetun:latest"
	vpnRulesTTL         = 10 * time.Minute
	vpnRelayTTL         = 24 * time.Hour
	vpnProbeTTL         = 8 * time.Second
)

// Loopback ports the stack owns. Overridable because port collisions are common
// on a host that already runs a VPN router (the standalone Sentinel setup owns
// 8888/7890/7891), and a hard-coded port would make the feature unusable there.
var (
	vpnGluePort  = envPort("KESTREL_VPN_HTTP_PORT", 8888)  // published gluetun proxy
	vpnRulesPort = envPort("KESTREL_VPN_RULES_PORT", 7890) // sing-box, per-target rules
	vpnForcePort = envPort("KESTREL_VPN_FORCE_PORT", 7891) // sing-box, everything
	// vpnProbeURL answers "what does a target see?". A variable so tests can point
	// it at a local server instead of Mullvad's.
	vpnProbeURL = "https://am.i.mullvad.net/json"
)

// envPort reads an integer port override from the environment, falling back to def
// when unset or invalid.
func envPort(name string, def int) int {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 || n > 65535 {
		return def
	}
	return n
}

// gluetun prints the endpoint it actually handshook with on one line
// ("[wireguard] Connecting to 138.199.34.143:51820"); that address is what the
// country switch is verified against, because a healthy container alone proves
// only that a tunnel exists, not where it exits.
var wireguardEndpointRe = regexp.MustCompile(`(?i)(?:connecting to|endpoint)[: ]+([0-9]{1,3}(?:\.[0-9]{1,3}){3}):\d+`)

// pingTimeRe extracts the round-trip time from `ping -c 1` output.
var pingTimeRe = regexp.MustCompile(`time[=<]([0-9.]+)\s*ms`)

// vpnRule is one per-target routing rule. Egress is "vpn" or "direct"; a rule
// matches on domain suffixes and/or IP CIDRs, mirroring the router config.
type vpnRule struct {
	Egress       string   `json:"egress"`
	DomainSuffix []string `json:"domain_suffix,omitempty"`
	IPCIDR       []string `json:"ip_cidr,omitempty"`
	Note         string   `json:"note,omitempty"`
}

// vpnRelay is one Mullvad WireGuard relay.
type vpnRelay struct {
	Hostname string `json:"hostname"`
	IPv4     string `json:"ipv4"`
	PubKey   string `json:"pubkey"`
	Country  string `json:"country"`
	Code     string `json:"code"`
	City     string `json:"city"`
}

type vpnRelayCache struct {
	FetchedAt time.Time  `json:"fetched_at"`
	Relays    []vpnRelay `json:"relays"`
}

// vpnEgress is what a target would see, measured through the proxy.
type vpnEgress struct {
	IP        string `json:"ip"`
	Country   string `json:"country"`
	City      string `json:"city"`
	Mullvad   bool   `json:"mullvad"`
	LatencyMS int64  `json:"latency_ms"`
	Error     string `json:"error,omitempty"`
	CheckedAt string `json:"checked_at,omitempty"`
}

// vpnServer identifies the relay the tunnel actually handshook with.
type vpnServer struct {
	Hostname string `json:"hostname"`
	City     string `json:"city"`
	Country  string `json:"country"`
	Endpoint string `json:"endpoint"`
}

type vpnContainer struct {
	Exists    bool   `json:"exists"`
	Status    string `json:"status"`
	Health    string `json:"health"`
	StartedAt string `json:"started_at,omitempty"`
}

// vpnJobState is the asynchronous connect / country-switch job. Sentinel learned
// the hard way that holding an HTTP request open for 20-40 s (container recreate +
// handshake) gets dropped by proxies mid-flight, so the PUT returns at once and the
// UI polls this state.
type vpnJobState struct {
	State     string         `json:"state"` // idle | running | done | failed
	Action    string         `json:"action,omitempty"`
	Country   string         `json:"country,omitempty"`
	StartedAt string         `json:"started_at,omitempty"`
	Finished  string         `json:"finished_at,omitempty"`
	Error     string         `json:"error,omitempty"`
	Result    *vpnStatusBody `json:"result,omitempty"`
}

type vpnStatusBody struct {
	DockerAvailable bool         `json:"docker_available"`
	Enabled         bool         `json:"enabled"`
	Mode            string       `json:"mode"` // off | vpn | rules
	Container       vpnContainer `json:"container"`
	AccountSet      bool         `json:"account_set"`
	KeySet          bool         `json:"key_set"`
	Country         string       `json:"country"`
	GlobalProxy     string       `json:"global_proxy"`
	Proxy           struct {
		Mode      string `json:"mode"` // force | rules | off
		URL       string `json:"url"`  // what global_proxy points at when connected
		Listening bool   `json:"listening"`
	} `json:"proxy"`
	Router struct {
		Running bool  `json:"running"` // the ports answer
		Managed bool  `json:"managed"` // the answering process is ours
		Ports   []int `json:"ports"`
	} `json:"router"`
	Egress        *vpnEgress `json:"egress"`
	Server        *vpnServer `json:"server"`
	Enforced      bool       `json:"enforced"`
	BrowserEgress string     `json:"browser_egress"`
	Targets       struct {
		VPN    int `json:"vpn"`
		Direct int `json:"direct"`
	} `json:"targets"`
	Job      *vpnJobState       `json:"job,omitempty"`
	Rotation *vpnRotationStatus `json:"rotation,omitempty"`
	Warnings []string           `json:"warnings"`
}

// vpnRuntime is the process/state side of the subsystem, kept off Server's main
// struct so the feature can be added without touching every constructor.
type vpnRuntime struct {
	secrets *db.VPNSecretStore

	mu     sync.Mutex
	router *exec.Cmd
	job    *vpnJobState
	// blockSeen counts edge block signals per host inside the rotation window.
	// Guarded by mu; the traffic observer touches it on the proxy response path.
	blockSeen map[string][]time.Time

	probeMu   sync.Mutex
	probeAt   time.Time
	probeURL  string
	probe     *vpnEgress
	relayMu   sync.Mutex
	relayAt   time.Time
	relays    []vpnRelay
	relayNote string
	latMu     sync.Mutex
	latAt     time.Time
	latency   map[string]vpnLatency

	// Mullvad access token: minted from the account number, short-lived, cached
	// until just before expiry. Guarded separately so a token refresh never blocks
	// the status card.
	tokenMu      sync.Mutex
	token        string
	tokenAccount string
	tokenExp     time.Time
}

type vpnLatency struct {
	MS     int64  `json:"ms"`
	IP     string `json:"ip"`
	Server string `json:"server"`
	OK     bool   `json:"ok"`
}

func (s *Server) initVPN(dataDir string) {
	if s.m == nil || s.m.pg == nil {
		return
	}
	s.vpn = &vpnRuntime{secrets: db.NewVPNSecretStore(s.m.pg, s.jwtKey), blockSeen: map[string][]time.Time{}}
	// Edge block signals from every MITM instance (global + per-task) feed the
	// automatic rotation policy. Installed once, process-wide — but only in a
	// process that actually classifies responses. A server built without a traffic
	// recorder (the wiring test, an embedded caller) has no MITM to report from,
	// so installing the observer there would only let a second process act on the
	// deployment's settings with a key it does not hold.
	if s.m.Traffic() != nil {
		traffic.SetBlockObserver(s.onEgressBlock)
	}
	// The status card is what tells the operator the truth about egress, so install
	// the resolver that the browser MCP and the settings card share.
	s.installBrowserEgressResolver()
	// Manager applied the persisted global proxy before this resolver existed, so
	// the browser MCP may still carry the capture proxy from boot. Reconcile it now.
	s.m.SyncBrowserEgress()
	if !s.noBackgroundRuntimes {
		go s.vpnRestore(dataDir)
	}
}

// vpnRestore re-attaches the router after a restart when the tunnel comes back up.
// The container itself is `restart: unless-stopped`, so only the child process and
// the global proxy (in-memory in Manager) need reconciling.
func (s *Server) vpnRestore(dataDir string) {
	time.Sleep(3 * time.Second)
	if s.vpn == nil {
		return
	}
	mode, _, _ := s.m.pg.GetSetting(db.SettingVPNMode)
	if mode != "vpn" && mode != "rules" {
		// The VPN is off, so no router may survive: one left behind by an earlier
		// session still owns 7990/7991 (the next connect cannot bind) and answers
		// every request with a reset because its tunnel container is gone.
		if n := s.killVPNRouterProcesses(filepath.Join(dataDir, "vpn", "sing-box.json")); n > 0 {
			fmt.Fprintf(os.Stderr, "[vpn] removed %d orphaned router process(es) while the VPN is off\n", n)
		}
		return
	}
	// The container is `restart: unless-stopped`, so it is normally back by now. If
	// it is gone (removed by hand, or the daemon lost it), do not point traffic at a
	// router whose upstream does not exist: restore the proxy that was in place
	// before the tunnel and mark the mode off. The card then shows "disconnected"
	// instead of a tunnel that silently drops every request.
	if s.vpnDockerProbe() && !s.vpnContainerState(s.ctx).Exists {
		prev, _, _ := s.m.pg.GetSetting(db.SettingVPNPreviousProxy)
		if err := s.m.SetGlobalProxy(prev); err != nil {
			fmt.Fprintf(os.Stderr, "[vpn] restore global_proxy: %v\n", err)
		}
		_ = s.m.pg.SetSetting(db.SettingVPNMode, "off")
		fmt.Fprintln(os.Stderr, "[vpn] tunnel container is gone; egress restored and VPN marked off")
		return
	}
	cfgPath := filepath.Join(dataDir, "vpn", "sing-box.json")
	if _, err := os.Stat(cfgPath); err != nil {
		return
	}
	if !s.vpnRouterRunning() {
		if err := s.startVPNRouter(cfgPath); err != nil {
			fmt.Fprintf(os.Stderr, "[vpn] router restore failed: %v\n", err)
			return
		}
	}
	// Re-point global_proxy at the router: Manager's copy is in memory and a restart
	// would otherwise leave the tunnel up but unused.
	if err := s.m.SetGlobalProxy(vpnProxyURL(mode)); err != nil {
		fmt.Fprintf(os.Stderr, "[vpn] restore global_proxy: %v\n", err)
	}
}

// vpnProxyURL is the local proxy a mode routes target traffic to.
func vpnProxyURL(mode string) string {
	if mode == "rules" {
		return fmt.Sprintf("http://127.0.0.1:%d", vpnRulesPort)
	}
	return fmt.Sprintf("http://127.0.0.1:%d", vpnForcePort)
}

// ---------- docker ----------

// vpnDocker runs the Docker CLI over the mounted socket. A short timeout keeps a
// hung daemon from stalling the status card.
func (s *Server) vpnDocker(ctx context.Context, args ...string) (string, error) {
	if _, err := exec.LookPath("docker"); err != nil {
		return "", errDockerUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return stdout.String(), errors.New(msg)
	}
	return stdout.String(), nil
}

var errDockerUnavailable = errors.New("docker CLI or socket not available (mount /var/run/docker.sock and install the docker client)")

// vpnContainerState inspects the tunnel container. A missing container is not an
// error: it means "not connected yet".
func (s *Server) vpnContainerState(ctx context.Context) vpnContainer {
	out, err := s.vpnDocker(ctx, "inspect", "--format", "{{json .State}}", vpnContainerName)
	if err != nil {
		return vpnContainer{}
	}
	var st struct {
		Status    string `json:"Status"`
		StartedAt string `json:"StartedAt"`
		Health    *struct {
			Status string `json:"Status"`
		} `json:"Health"`
	}
	if json.Unmarshal([]byte(strings.TrimSpace(out)), &st) != nil {
		return vpnContainer{}
	}
	c := vpnContainer{Exists: true, Status: st.Status, StartedAt: st.StartedAt}
	if st.Health != nil {
		c.Health = st.Health.Status
	}
	return c
}

// vpnCreateContainer (re)creates the gluetun container with the given credentials.
// The app owns the container spec (rather than compose) so a country change is a
// single remove+run, with no compose plugin or working directory to depend on.
func (s *Server) vpnCreateContainer(ctx context.Context, privateKey, address, country string) error {
	_, _ = s.vpnDocker(ctx, "rm", "-f", vpnContainerName)
	args := []string{
		"run", "-d", "--name", vpnContainerName,
		"--cap-add", "NET_ADMIN",
		"--device", "/dev/net/tun:/dev/net/tun",
		"-p", fmt.Sprintf("127.0.0.1:%d:%d", vpnGluePort, vpnGlueInternalPort),
		"-e", "VPN_SERVICE_PROVIDER=mullvad",
		"-e", "VPN_TYPE=wireguard",
		"-e", "WIREGUARD_PRIVATE_KEY=" + privateKey,
		"-e", "WIREGUARD_ADDRESSES=" + address,
		"-e", "HTTPPROXY=on",
		"-e", "TZ=UTC",
		"--health-cmd", "/gluetun-entrypoint healthcheck",
		"--health-interval", "30s",
		"--health-timeout", "10s",
		"--health-retries", "3",
		"--health-start-period", "60s",
		"--restart", "unless-stopped",
	}
	if strings.TrimSpace(country) != "" {
		args = append(args, "-e", "SERVER_COUNTRIES="+country)
	}
	args = append(args, vpnImage)
	_, err := s.vpnDocker(ctx, args...)
	return err
}

// vpnWaitHealthy blocks until the container reports healthy (tunnel up) or the
// deadline passes. A container that exits early fails fast with its last log lines.
func (s *Server) vpnWaitHealthy(ctx context.Context, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		c := s.vpnContainerState(ctx)
		if !c.Exists {
			return errors.New("tunnel container disappeared while starting")
		}
		if c.Status == "exited" || c.Status == "dead" {
			logs, _ := s.vpnDocker(ctx, "logs", "--tail", "20", vpnContainerName)
			return fmt.Errorf("tunnel exited during startup: %s", strings.TrimSpace(logs))
		}
		if c.Health == "healthy" {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(3 * time.Second):
		}
	}
	return fmt.Errorf("tunnel did not become healthy within %s", timeout)
}

// vpnHandshakeEndpoint reads the WireGuard endpoint the container actually
// connected to. A healthy container only proves the tunnel is up, not that it went
// where it was asked, so the country check needs this.
func (s *Server) vpnHandshakeEndpoint(ctx context.Context) (string, error) {
	out, err := s.vpnDocker(ctx, "logs", "--tail", "400", vpnContainerName)
	if err != nil {
		return "", err
	}
	lines := strings.Split(out, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if m := wireguardEndpointRe.FindStringSubmatch(lines[i]); m != nil {
			return m[1], nil
		}
	}
	return "", errors.New("could not find the WireGuard endpoint in the container log")
}

// ---------- relays ----------

func (s *Server) vpnDataDir() string {
	if s.dataDir != "" {
		return s.dataDir
	}
	return "data"
}

func (s *Server) vpnRelayFile() string {
	return filepath.Join(s.vpnDataDir(), "vpn", "relays.json")
}

// vpnLoadRelays returns the relay list, refreshing the on-disk cache when it is
// stale. A network failure falls back to the cached copy and reports why, so the
// country picker keeps working on an isolated host.
func (s *Server) vpnLoadRelays(ctx context.Context, force bool) ([]vpnRelay, string) {
	s.vpn.relayMu.Lock()
	defer s.vpn.relayMu.Unlock()
	if !force && len(s.vpn.relays) > 0 && time.Since(s.vpn.relayAt) < vpnRelayTTL {
		return s.vpn.relays, s.vpn.relayNote
	}
	if !force && len(s.vpn.relays) == 0 {
		if raw, err := os.ReadFile(s.vpnRelayFile()); err == nil {
			var c vpnRelayCache
			if json.Unmarshal(raw, &c) == nil && len(c.Relays) > 0 && time.Since(c.FetchedAt) < vpnRelayTTL {
				s.vpn.relays, s.vpn.relayAt = c.Relays, c.FetchedAt
				return s.vpn.relays, ""
			}
		}
	}
	relays, err := fetchMullvadRelays(ctx)
	if err != nil {
		s.vpn.relayNote = "relay list refresh failed, using the cached copy: " + err.Error()
		if len(s.vpn.relays) == 0 {
			if raw, rerr := os.ReadFile(s.vpnRelayFile()); rerr == nil {
				var c vpnRelayCache
				if json.Unmarshal(raw, &c) == nil {
					s.vpn.relays = c.Relays
				}
			}
		}
		return s.vpn.relays, s.vpn.relayNote
	}
	s.vpn.relays, s.vpn.relayAt, s.vpn.relayNote = relays, time.Now(), ""
	_ = os.MkdirAll(filepath.Dir(s.vpnRelayFile()), 0o755)
	if b, err := json.Marshal(vpnRelayCache{FetchedAt: time.Now(), Relays: relays}); err == nil {
		_ = os.WriteFile(s.vpnRelayFile(), b, 0o600)
	}
	return relays, ""
}

// fetchMullvadRelays pulls the public WireGuard relay list. It is unauthenticated
// and stable; nothing about the account is sent.
func fetchMullvadRelays(ctx context.Context) ([]vpnRelay, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, vpnRelayAPI, nil)
	if err != nil {
		return nil, err
	}
	resp, err := (&http.Client{Timeout: 25 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("relay API returned HTTP %d", resp.StatusCode)
	}
	var payload struct {
		Countries []struct {
			Name   string `json:"name"`
			Code   string `json:"code"`
			Cities []struct {
				Name   string `json:"name"`
				Relays []struct {
					Hostname string `json:"hostname"`
					IPv4     string `json:"ipv4_addr_in"`
					PubKey   string `json:"public_key"`
				} `json:"relays"`
			} `json:"cities"`
		} `json:"countries"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, err
	}
	var out []vpnRelay
	for _, c := range payload.Countries {
		for _, city := range c.Cities {
			for _, r := range city.Relays {
				if r.IPv4 == "" || r.PubKey == "" {
					continue
				}
				out = append(out, vpnRelay{Hostname: r.Hostname, IPv4: r.IPv4, PubKey: r.PubKey,
					Country: c.Name, Code: c.Code, City: city.Name})
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("relay API returned no usable relays")
	}
	return out, nil
}

// vpnRelayByIP maps a WireGuard endpoint IP back to its relay, which is how the
// country switch is verified.
func vpnRelayByIP(relays []vpnRelay, ip string) *vpnRelay {
	for i := range relays {
		if relays[i].IPv4 == ip {
			return &relays[i]
		}
	}
	return nil
}

// ---------- router (sing-box) ----------

func (s *Server) vpnRouterConfigPath() string {
	return filepath.Join(s.vpnDataDir(), "vpn", "sing-box.json")
}

// buildSingBoxConfig renders the router config. Inbound 7890 applies the rules;
// 7891 always uses the tunnel, which is what gives the browser one exit IP for
// every domain (a page and its captcha iframe must not split).
func buildSingBoxConfig(defaultEgress string, rules []vpnRule) ([]byte, error) {
	type inbound struct {
		Type       string `json:"type"`
		Tag        string `json:"tag"`
		Listen     string `json:"listen"`
		ListenPort int    `json:"listen_port"`
	}
	type outbound struct {
		Type       string `json:"type"`
		Tag        string `json:"tag"`
		Server     string `json:"server,omitempty"`
		ServerPort int    `json:"server_port,omitempty"`
	}
	if defaultEgress != "vpn" {
		defaultEgress = "direct"
	}
	cfg := map[string]any{
		"log": map[string]any{"level": "warn", "timestamp": true},
		"dns": map[string]any{
			"servers":  []any{map[string]any{"type": "local", "tag": "dns-local"}},
			"final":    "dns-local",
			"strategy": "ipv4_only",
		},
		"inbounds": []inbound{
			{Type: "mixed", Tag: "mixed-in", Listen: "127.0.0.1", ListenPort: vpnRulesPort},
			{Type: "mixed", Tag: "vpn-only-in", Listen: "127.0.0.1", ListenPort: vpnForcePort},
		},
		"outbounds": []outbound{
			{Type: "http", Tag: "vpn-proxy", Server: "127.0.0.1", ServerPort: vpnGluePort},
			{Type: "direct", Tag: "direct"},
		},
	}
	var routeRules []map[string]any
	// Private ranges never belong in the tunnel: they are the engagement's own
	// internal addresses and the platform's local services.
	routeRules = append(routeRules, map[string]any{"ip_is_private": true, "outbound": "direct"})
	// Tailscale's address space must never be swallowed by the tunnel. A broad rule
	// (or the force listener) would otherwise send tailnet traffic to Mullvad, where
	// it can never arrive, and the operator's own tailnet would look "down" while the
	// VPN is connected. This sits above the force listener on purpose: reachability
	// to a tailnet peer is not something a public exit can provide.
	routeRules = append(routeRules, map[string]any{
		"outbound": "direct",
		"ip_cidr":  []string{"100.64.0.0/10", "fd7a:115c:a1e0::/48"},
	})
	routeRules = append(routeRules, map[string]any{"inbound": []string{"vpn-only-in"}, "outbound": "vpn-proxy"})
	// The egress probe must travel through the tunnel even when the default route is
	// direct, otherwise "connected" could only ever be verified in force mode: a
	// probe that leaves from the host IP would (correctly) report "not Mullvad".
	routeRules = append(routeRules, map[string]any{"outbound": "vpn-proxy", "domain_suffix": []string{"am.i.mullvad.net"}})
	for _, r := range rules {
		ob := "direct"
		if r.Egress == "vpn" {
			ob = "vpn-proxy"
		}
		if len(r.DomainSuffix) > 0 {
			routeRules = append(routeRules, map[string]any{"outbound": ob, "domain_suffix": r.DomainSuffix})
		}
		if len(r.IPCIDR) > 0 {
			routeRules = append(routeRules, map[string]any{"outbound": ob, "ip_cidr": r.IPCIDR})
		}
	}
	final := "direct"
	if defaultEgress == "vpn" {
		final = "vpn-proxy"
	}
	cfg["route"] = map[string]any{
		"rules":                   routeRules,
		"final":                   final,
		"auto_detect_interface":   true,
		"default_domain_resolver": "dns-local",
	}
	return json.MarshalIndent(cfg, "", "  ")
}

// vpnSingBoxPath resolves the router binary: env override, then the data dir
// (managed tools convention), then PATH.
func vpnSingBoxPath(dataDir string) string {
	if p := strings.TrimSpace(os.Getenv("KESTREL_SINGBOX_PATH")); p != "" {
		return p
	}
	p := filepath.Join(dataDir, "tools", "sing-box")
	if st, err := os.Stat(p); err == nil && !st.IsDir() {
		return p
	}
	if p, err := exec.LookPath("sing-box"); err == nil {
		return p
	}
	return ""
}

func (s *Server) startVPNRouter(cfgPath string) error {
	s.vpn.mu.Lock()
	defer s.vpn.mu.Unlock()
	if s.vpn.router != nil && s.vpn.router.Process != nil {
		_ = s.vpn.router.Process.Kill()
		s.vpn.router = nil
	}
	// A stale router from an earlier run would hold 7990/7991 and make the bind
	// below fail; clear it first (safe: the config path is this platform's own).
	if n := s.killVPNRouterProcesses(cfgPath); n > 0 {
		log.Printf("[vpn] replaced %d stale router process(es)", n)
	}
	bin := vpnSingBoxPath(s.vpnDataDir())
	if bin == "" {
		return errors.New("sing-box binary not found (set KESTREL_SINGBOX_PATH or install it under data/tools)")
	}
	logPath := filepath.Join(s.vpnDataDir(), "vpn", "sing-box.log")
	_ = os.MkdirAll(filepath.Dir(logPath), 0o755)
	lf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	cmd := exec.Command(bin, "run", "-c", cfgPath)
	cmd.Stdout, cmd.Stderr = lf, lf
	if err := cmd.Start(); err != nil {
		_ = lf.Close()
		return err
	}
	s.vpn.router = cmd
	go func() {
		_ = cmd.Wait()
		_ = lf.Close()
		s.vpn.mu.Lock()
		if s.vpn.router == cmd {
			s.vpn.router = nil
		}
		s.vpn.mu.Unlock()
	}()
	return nil
}

func (s *Server) stopVPNRouter() {
	s.vpn.mu.Lock()
	if s.vpn.router != nil && s.vpn.router.Process != nil {
		_ = s.vpn.router.Process.Kill()
	}
	s.vpn.router = nil
	s.vpn.mu.Unlock()
	// The handle is not the only way a router can exist: a rotation that fails
	// between starting the process and recording it leaves one running with
	// nothing referencing it. Such a process still binds 7990/7991, so the next
	// connect fails with "address already in use" and every request still pointed
	// at those ports is accepted and then reset. Sweep by config path as well.
	if n := s.killVPNRouterProcesses(s.vpnRouterConfigPath()); n > 0 {
		log.Printf("[vpn] stopped %d orphaned router process(es)", n)
	}
}

// vpnRouterPIDs returns the live PIDs whose command line runs cfgPath. Linux-only
// (/proc); on a platform without it the sweep is a no-op and the handle stays the
// only owner, which is the pre-existing behaviour.
func vpnRouterPIDs(cfgPath string) []int {
	if strings.TrimSpace(cfgPath) == "" {
		return nil
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	self := os.Getpid()
	var pids []int
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == self {
			continue
		}
		raw, err := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
		if err != nil || len(raw) == 0 {
			continue
		}
		for _, arg := range strings.Split(string(raw), "\x00") {
			if arg == cfgPath {
				pids = append(pids, pid)
				break
			}
		}
	}
	return pids
}

// killVPNRouterProcesses terminates every process running our router config and
// waits briefly for the listeners to go away, so the caller can bind the ports.
func (s *Server) killVPNRouterProcesses(cfgPath string) int {
	killed := 0
	for _, pid := range vpnRouterPIDs(cfgPath) {
		p, err := os.FindProcess(pid)
		if err != nil {
			continue
		}
		if err := p.Kill(); err == nil {
			killed++
		}
	}
	if killed > 0 {
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if !s.vpnRouterRunning() {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	return killed
}

// vpnRouterRunning reports whether the router's ports answer. On its own this does
// not prove the listener is ours — see vpnRouterManaged.
func (s *Server) vpnRouterRunning() bool {
	for _, port := range []int{vpnRulesPort, vpnForcePort} {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 400*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return true
		}
	}
	return false
}

// vpnRouterManaged reports whether the router process this platform started is
// still alive. A foreign sing-box on the same ports answers the dial test but is
// not the router the configured rules describe.
func (s *Server) vpnRouterManaged() bool {
	if s.vpn == nil {
		return false
	}
	s.vpn.mu.Lock()
	defer s.vpn.mu.Unlock()
	return s.vpn.router != nil && s.vpn.router.Process != nil
}

// writeVPNRouterConfig renders and applies the router config, restarting the
// process because sing-box has no reload.
func (s *Server) writeVPNRouterConfig(mode string, rules []vpnRule) error {
	cfg, err := buildSingBoxConfig(modeToDefaultEgress(mode), rules)
	if err != nil {
		return err
	}
	path := s.vpnRouterConfigPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(path, cfg, 0o600); err != nil {
		return err
	}
	// Own the ports before starting. A sing-box that cannot bind exits immediately,
	// and a foreign listener on the same port would make the failed start look
	// successful — observed live with a second VPN router already on 7890/7891.
	s.stopVPNRouter()
	for _, port := range []int{vpnRulesPort, vpnForcePort} {
		var lerr error
		for attempt := 0; attempt < 10; attempt++ {
			var ln net.Listener
			ln, lerr = net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
			if lerr == nil {
				_ = ln.Close()
				break
			}
			time.Sleep(100 * time.Millisecond) // our own previous router may still be releasing it
		}
		if lerr != nil {
			return fmt.Errorf("port %d is already in use (%v); stop the process using it, or move this stack with KESTREL_VPN_RULES_PORT / KESTREL_VPN_FORCE_PORT", port, lerr)
		}
	}
	if err := s.startVPNRouter(path); err != nil {
		return err
	}
	// Then require the process to stay up: the listener alone proves nothing, since
	// another router could answer on that port.
	for i := 0; i < 25; i++ {
		s.vpn.mu.Lock()
		alive := s.vpn.router != nil
		s.vpn.mu.Unlock()
		if !alive {
			return fmt.Errorf("the router exited during startup (see %s)\n%s",
				filepath.Join(s.vpnDataDir(), "vpn", "sing-box.log"), tailFile(s.vpnDataDir(), "vpn/sing-box.log", 15))
		}
		if s.vpnRouterRunning() && i >= 4 { // ~1 s of listening with the process alive
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return errors.New("the router did not start listening (see data/vpn/sing-box.log)")
}

// tailFile returns the last n lines of dataDir/rel, or "" when it cannot be read.
// Used to surface a router that refused to start without making the operator open
// a log file first.
func tailFile(dataDir, rel string, n int) string {
	raw, err := os.ReadFile(filepath.Join(dataDir, rel))
	if err != nil {
		return ""
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// modeToDefaultEgress: "rules" routes by rule list, "vpn" sends everything through
// the tunnel. Both still honour explicit per-target rules in the router.
func modeToDefaultEgress(mode string) string {
	if mode == "vpn" {
		return "vpn"
	}
	return "direct"
}

// ---------- key registration ----------

// generateWireGuardKey returns a base64 WireGuard private key and its public key.
func generateWireGuardKey() (privB64, pubB64 string, err error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(k.Bytes()),
		base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}

// mullvadDevice is the subset of the device object the tunnel needs.
type mullvadDevice struct {
	ID          string
	IPv4Address string // without the /32 suffix, e.g. 10.64.0.2
}

// The accounts API authenticates with a short-lived ACCESS TOKEN, not the account
// number: the number is exchanged at auth/v1/token first. Posting the account number
// directly now answers INVALID_ACCESS_TOKEN, and the old /app/v1/accounts/... and
// /www/accounts/... paths answer a generic {"code":"NOT_FOUND"} — exactly the error
// that made registration fail before. These are the endpoints the official client
// uses (mullvad-api/src/access.rs, device.rs). Variables so the flow can be tested
// against a local server.
var (
	vpnAuthURL    = "https://api.mullvad.net/auth/v1/token"
	vpnDevicesURL = "https://api.mullvad.net/accounts/v1/devices"
)

// errMullvadTokenInvalid marks a 401 from the accounts API so the caller can
// refresh the token once instead of surfacing an auth error the operator cannot act on.
var errMullvadTokenInvalid = errors.New("mullvad access token rejected")

// mullvadError condenses an API error body into one actionable line.
func mullvadError(status int, raw []byte) error {
	var e struct {
		Code   string `json:"code"`
		Error  string `json:"error"`
		Detail string `json:"detail"`
	}
	_ = json.Unmarshal(raw, &e)
	msg := strings.TrimSpace(e.Detail)
	if msg == "" {
		msg = strings.TrimSpace(e.Error)
	}
	if msg == "" {
		msg = strings.TrimSpace(string(raw))
	}
	if len(msg) > 240 {
		msg = msg[:240] + "..."
	}
	if e.Code != "" {
		msg = e.Code + " (" + msg + ")"
	}
	return fmt.Errorf("Mullvad API returned HTTP %d: %s", status, msg)
}

// mullvadAccessToken exchanges the account number for an access token and caches it
// until a minute before it expires. The token is what authorises device management;
// the account number never leaves this function except as the exchange body.
func (s *Server) mullvadAccessToken(ctx context.Context, account string) (string, error) {
	account = strings.TrimSpace(account)
	if account == "" {
		return "", errors.New("no Mullvad account number saved")
	}
	s.vpn.tokenMu.Lock()
	if s.vpn.token != "" && s.vpn.tokenAccount == account && time.Now().Before(s.vpn.tokenExp.Add(-time.Minute)) {
		tok := s.vpn.token
		s.vpn.tokenMu.Unlock()
		return tok, nil
	}
	s.vpn.tokenMu.Unlock()

	body, _ := json.Marshal(map[string]string{"account_number": account})
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, vpnAuthURL, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := (&http.Client{Timeout: 18 * time.Second}).Do(req)
	if err != nil {
		return "", fmt.Errorf("could not reach Mullvad to exchange the account number: %w", err)
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<14))
	resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", mullvadError(resp.StatusCode, raw)
	}
	var tr struct {
		AccessToken string `json:"access_token"`
		Expiry      string `json:"expiry"`
	}
	if err := json.Unmarshal(raw, &tr); err != nil || strings.TrimSpace(tr.AccessToken) == "" {
		return "", fmt.Errorf("unexpected token response from Mullvad: %s", strings.TrimSpace(string(raw)))
	}
	exp := time.Now().Add(55 * time.Minute)
	if t, perr := time.Parse(time.RFC3339, tr.Expiry); perr == nil {
		exp = t
	}
	s.vpn.tokenMu.Lock()
	s.vpn.token, s.vpn.tokenAccount, s.vpn.tokenExp = tr.AccessToken, account, exp
	s.vpn.tokenMu.Unlock()
	return tr.AccessToken, nil
}

// invalidateMullvadToken forgets the cached token so the next call fetches a new one.
func (s *Server) invalidateMullvadToken() {
	s.vpn.tokenMu.Lock()
	s.vpn.token, s.vpn.tokenAccount, s.vpn.tokenExp = "", "", time.Time{}
	s.vpn.tokenMu.Unlock()
}

// createMullvadDevice registers one WireGuard public key and returns the device with
// the tunnel address Mullvad assigned to it.
func (s *Server) createMullvadDevice(ctx context.Context, token, pubKey string) (*mullvadDevice, error) {
	body, _ := json.Marshal(map[string]any{"pubkey": pubKey, "hijack_dns": false})
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, vpnDevicesURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := (&http.Client{Timeout: 18 * time.Second}).Do(req)
	if err != nil {
		return nil, fmt.Errorf("could not reach Mullvad to register the key: %w", err)
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		return nil, errMullvadTokenInvalid
	}
	if resp.StatusCode != 200 && resp.StatusCode != 201 {
		return nil, mullvadError(resp.StatusCode, raw)
	}
	dev := parseMullvadDevice(raw)
	if dev.IPv4Address == "" {
		return nil, fmt.Errorf("Mullvad created the device but returned no tunnel address: %s", strings.TrimSpace(string(raw)))
	}
	return dev, nil
}

// registerMullvadKey registers a public key, refreshing the access token once if it
// expired between the exchange and the request.
func (s *Server) registerMullvadKey(ctx context.Context, account, pubKey string) (*mullvadDevice, error) {
	token, err := s.mullvadAccessToken(ctx, account)
	if err != nil {
		return nil, err
	}
	dev, err := s.createMullvadDevice(ctx, token, pubKey)
	if errors.Is(err, errMullvadTokenInvalid) {
		s.invalidateMullvadToken()
		if token, terr := s.mullvadAccessToken(ctx, account); terr == nil {
			dev, err = s.createMullvadDevice(ctx, token, pubKey)
		}
	}
	return dev, err
}

// deleteMullvadDevice frees a device slot. Best-effort by design: the caller is
// rotating or forgetting a key, and a stale device is a hygiene problem, not a
// reason to fail the operation the operator asked for.
func (s *Server) deleteMullvadDevice(ctx context.Context, account, id string) error {
	id, account = strings.TrimSpace(id), strings.TrimSpace(account)
	if id == "" || account == "" {
		return nil
	}
	token, err := s.mullvadAccessToken(ctx, account)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, vpnDevicesURL+"/"+url.PathEscape(id), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := (&http.Client{Timeout: 18 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<12))
	resp.Body.Close()
	if resp.StatusCode == 204 || resp.StatusCode == 200 || resp.StatusCode == 404 {
		return nil
	}
	return mullvadError(resp.StatusCode, raw)
}

// vpnProvisionKey creates a device on the account and stores its key and address.
// Any device this platform previously created is deleted first, so repeated
// provisioning (or a restored key file) cannot burn through the account's slots.
func (s *Server) vpnProvisionKey(ctx context.Context, account string) error {
	if old, ok, _ := s.m.pg.GetSetting(db.SettingVPNDeviceID); ok && strings.TrimSpace(old) != "" {
		if err := s.deleteMullvadDevice(ctx, account, old); err != nil {
			fmt.Fprintf(os.Stderr, "[vpn] could not free the previous device: %v\n", err)
		}
	}
	priv, pub, err := generateWireGuardKey()
	if err != nil {
		return err
	}
	dev, err := s.registerMullvadKey(ctx, account, pub)
	if err != nil {
		return err
	}
	if err := s.vpn.secrets.SetPrivateKey(priv); err != nil {
		return err
	}
	addr := strings.TrimSuffix(dev.IPv4Address, "/32")
	if addr == "" {
		addr = "10.64.0.2"
	}
	if err := s.m.pg.SetSetting(db.SettingVPNTunnelAddress, addr+"/32"); err != nil {
		return err
	}
	return s.m.pg.SetSetting(db.SettingVPNDeviceID, dev.ID)
}

// parseMullvadDevice reads the device object (top level, or nested under
// "device"/"data" for older shapes).
func parseMullvadDevice(raw []byte) *mullvadDevice {
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return &mullvadDevice{}
	}
	for _, key := range []string{"device", "data"} {
		if inner, ok := m[key].(map[string]any); ok {
			m = inner
			break
		}
	}
	dev := &mullvadDevice{}
	if v, ok := m["id"].(string); ok {
		dev.ID = v
	}
	for _, key := range []string{"ipv4_address", "ipv4Address", "address"} {
		if v, ok := m[key].(string); ok && v != "" {
			dev.IPv4Address = strings.TrimSuffix(v, "/32")
			break
		}
	}
	return dev
}

// ---------- probe ----------

// probeEgress measures what a target sees when its traffic is sent to proxyURL.
func probeEgress(proxyURL string) *vpnEgress {
	out := &vpnEgress{CheckedAt: time.Now().UTC().Format(time.RFC3339)}
	u, err := url.Parse(proxyURL)
	if err != nil || u.Host == "" {
		out.Error = "invalid proxy URL"
		return out
	}
	tr := &http.Transport{Proxy: http.ProxyURL(u), DisableKeepAlives: true}
	client := &http.Client{Transport: tr, Timeout: 12 * time.Second}
	start := time.Now()
	resp, err := client.Get(vpnProbeURL)
	if err != nil {
		out.Error = err.Error()
		return out
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<15))
	out.LatencyMS = time.Since(start).Milliseconds()
	var payload struct {
		IP            string `json:"ip"`
		Country       string `json:"country"`
		City          string `json:"city"`
		MullvadExitIP bool   `json:"mullvad_exit_ip"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		out.Error = "probe returned unparseable JSON: " + err.Error()
		return out
	}
	out.IP, out.Country, out.City, out.Mullvad = payload.IP, payload.Country, payload.City, payload.MullvadExitIP
	return out
}

// vpnCachedEgress probes at most once per TTL *per proxy*: the card polls, and
// every poll must not become a request through the tunnel. The URL is part of the
// cache key because switching scope or country changes the proxy the card reports.
func (s *Server) vpnCachedEgress(proxyURL string) *vpnEgress {
	s.vpn.probeMu.Lock()
	defer s.vpn.probeMu.Unlock()
	if s.vpn.probe != nil && s.vpn.probeURL == proxyURL && time.Since(s.vpn.probeAt) < vpnProbeTTL {
		return s.vpn.probe
	}
	e := probeEgress(proxyURL)
	s.vpn.probe, s.vpn.probeAt, s.vpn.probeURL = e, time.Now(), proxyURL
	return e
}

// ---------- status ----------

func (s *Server) vpnStatusBody(ctx context.Context) *vpnStatusBody {
	b := &vpnStatusBody{Warnings: []string{}}
	mode, _, _ := s.m.pg.GetSetting(db.SettingVPNMode)
	if mode != "vpn" && mode != "rules" {
		mode = "off"
	}
	b.Mode = mode
	b.Country, _, _ = s.m.pg.GetSetting(db.SettingVPNCountry)
	b.GlobalProxy = s.m.GlobalProxy()
	b.BrowserEgress = s.browserEgressMode()
	acct, aerr := s.vpn.secrets.Account()
	key, kerr := s.vpn.secrets.PrivateKey()
	b.AccountSet, b.KeySet = strings.TrimSpace(acct) != "", strings.TrimSpace(key) != ""
	if aerr != nil || kerr != nil {
		b.Warnings = append(b.Warnings, "vpn secrets could not be decrypted (the JWT key may have changed); re-enter the account number")
	}

	if _, err := exec.LookPath("docker"); err != nil {
		b.Warnings = append(b.Warnings, errDockerUnavailable.Error())
		b.Container = vpnContainer{}
	} else {
		b.DockerAvailable = true
		b.Container = s.vpnContainerState(ctx)
	}
	b.Enabled = b.Container.Exists && b.Container.Status == "running"
	if mode != "off" && !b.Enabled {
		b.Warnings = append(b.Warnings, "a tunnel scope is set but the tunnel container is not running: target traffic is pointed at the router and will fail until you connect")
	}
	b.Router.Running = s.vpnRouterRunning()
	b.Router.Managed = s.vpnRouterManaged()
	b.Router.Ports = []int{vpnRulesPort, vpnForcePort}
	b.Proxy.Mode = "off"
	if mode != "off" {
		b.Proxy.URL = vpnProxyURL(mode)
		b.Proxy.Mode = map[string]string{"vpn": "force", "rules": "rules"}[mode]
		// Only a router we started proves the path is the one the mode describes; a
		// foreign listener on the same port would answer but route by its own rules.
		b.Proxy.Listening = b.Router.Managed && b.Router.Running
	}
	if mode != "off" && b.Router.Running && !b.Router.Managed {
		b.Warnings = append(b.Warnings, fmt.Sprintf("ports %d/%d are answered by another process; this stack's router is not the one serving them", vpnRulesPort, vpnForcePort))
	}
	rules, _ := s.vpnRules()
	for _, r := range rules {
		if r.Egress == "vpn" {
			b.Targets.VPN++
		} else {
			b.Targets.Direct++
		}
	}
	// Per-target scope with no rules means the tunnel is up but nothing uses it:
	// target traffic still leaves from the host's own address. Say so instead of
	// letting "connected" imply the opposite.
	if mode == "rules" && b.Targets.VPN+b.Targets.Direct == 0 {
		b.Warnings = append(b.Warnings, "scope is per-target rules but no rules are set, so target traffic still leaves from the host IP; add rules or switch the scope to everything")
	}

	if mode != "off" && b.Proxy.Listening {
		b.Egress = s.vpnCachedEgress(b.Proxy.URL)
		if b.Egress != nil && b.Egress.Error == "" && !b.Egress.Mullvad {
			b.Warnings = append(b.Warnings, "the proxy answered, but Mullvad does not recognise the exit IP as its own — the tunnel may not be carrying the traffic")
		}
	}
	// Server identity: map the WireGuard endpoint from the container log back to a
	// relay, and compare its country with the requested one.
	if b.Container.Exists && b.Container.Status == "running" {
		if endpoint, err := s.vpnHandshakeEndpoint(ctx); err == nil {
			relays, _ := s.vpnLoadRelays(ctx, false)
			if r := vpnRelayByIP(relays, endpoint); r != nil {
				b.Server = &vpnServer{Hostname: r.Hostname, City: r.City, Country: r.Country,
					Endpoint: endpoint}
				b.Enforced = b.Country == "" || countryMatches(b.Country, r.Country)
				if !b.Enforced {
					b.Warnings = append(b.Warnings, fmt.Sprintf("VPN backend connected to %s (%s) instead of %s — the country change was not enforced", r.Hostname, r.Country, b.Country))
				}
			} else {
				b.Server = &vpnServer{Endpoint: endpoint}
				b.Warnings = append(b.Warnings, "the WireGuard endpoint is not in the relay list, so the exit country cannot be verified")
			}
		}
	}
	b.Job = s.vpnJobSnapshot()
	b.Rotation = s.vpnRotationStatusBody()
	return b
}

// countryMatches compares a requested country name with the relay list's spelling
// (e.g. "USA" vs "United States"). Case-insensitive prefix matching keeps the
// verification honest without a translation table.
func countryMatches(requested, actual string) bool {
	r, a := strings.ToLower(strings.TrimSpace(requested)), strings.ToLower(strings.TrimSpace(actual))
	if r == "" || a == "" {
		return false
	}
	return r == a || strings.HasPrefix(a, r) || strings.HasPrefix(r, a)
}

func (s *Server) vpnRules() ([]vpnRule, error) {
	raw, ok, err := s.m.pg.GetSetting(db.SettingVPNRules)
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return nil, err
	}
	var rules []vpnRule
	if err := json.Unmarshal([]byte(raw), &rules); err != nil {
		return nil, fmt.Errorf("stored vpn rules are not valid JSON: %w", err)
	}
	return rules, nil
}

func (s *Server) browserEgressMode() string {
	v, ok, _ := s.m.pg.GetSetting(db.SettingVPNBrowserEgress)
	if !ok || strings.TrimSpace(v) == "" {
		return "auto"
	}
	return v
}

// ---------- job ----------

func (s *Server) vpnJobSnapshot() *vpnJobState {
	s.vpn.mu.Lock()
	defer s.vpn.mu.Unlock()
	if s.vpn.job == nil {
		return &vpnJobState{State: "idle"}
	}
	cp := *s.vpn.job
	return &cp
}

func (s *Server) vpnJobRunning() bool {
	s.vpn.mu.Lock()
	defer s.vpn.mu.Unlock()
	return s.vpn.job != nil && s.vpn.job.State == "running"
}

func (s *Server) vpnStartJob(action, country string, fn func(context.Context) (*vpnStatusBody, error)) error {
	s.vpn.mu.Lock()
	if s.vpn.job != nil && s.vpn.job.State == "running" {
		s.vpn.mu.Unlock()
		return errors.New("a VPN operation is already running; wait for it to finish")
	}
	job := &vpnJobState{State: "running", Action: action, Country: country,
		StartedAt: time.Now().UTC().Format(time.RFC3339)}
	s.vpn.job = job
	s.vpn.mu.Unlock()

	go func() {
		// The job outlives the request on purpose: a browser that navigates away
		// must not abort a container recreate halfway through.
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
		defer cancel()
		res, err := fn(ctx)
		finished := time.Now().UTC().Format(time.RFC3339)
		s.vpn.mu.Lock()
		defer s.vpn.mu.Unlock()
		job.Finished = finished
		if err != nil {
			job.State, job.Error = "failed", err.Error()
			s.auditWrite(&db.AuditEntry{Channel: "vpn", Action: "vpn." + action,
				Outcome: "error", Error: err.Error()})
			return
		}
		job.State, job.Result = "done", res
		s.auditWrite(&db.AuditEntry{Channel: "vpn", Action: "vpn." + action,
			Outcome: "ok", Detail: auditDetail(map[string]any{"country": country})})
	}()
	return nil
}

// ---------- connect / disconnect ----------

// vpnConnect brings the tunnel up for a country and a mode. It is the whole
// sequence the reference setup runs by hand: key -> container -> healthy ->
// router -> global proxy -> verify.
func (s *Server) vpnConnect(ctx context.Context, country, mode string) (*vpnStatusBody, error) {
	if mode != "vpn" && mode != "rules" {
		return nil, fmt.Errorf("mode must be vpn (everything through the tunnel) or rules (per-target)")
	}
	key, err := s.vpn.secrets.PrivateKey()
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(key) == "" {
		account, aerr := s.vpn.secrets.Account()
		if aerr != nil {
			return nil, aerr
		}
		if strings.TrimSpace(account) == "" {
			return nil, errors.New("no Mullvad account number saved; add one in the VPN card first")
		}
		if perr := s.vpnProvisionKey(ctx, account); perr != nil {
			return nil, fmt.Errorf("registering the WireGuard key with Mullvad failed: %w", perr)
		}
		key, err = s.vpn.secrets.PrivateKey()
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(key) == "" {
			return nil, errors.New("Mullvad accepted the key but it could not be stored; check the JWT key and try again")
		}
	}
	address, _, _ := s.m.pg.GetSetting(db.SettingVPNTunnelAddress)
	if strings.TrimSpace(address) == "" {
		address = "10.64.0.2/32"
	}

	rules, _ := s.vpnRules()
	// Router first: target traffic must be pointed at a listener that exists, or the
	// window between "connected" and "usable" would send requests nowhere.
	if err := s.writeVPNRouterConfig(mode, rules); err != nil {
		return nil, err
	}
	if err := s.vpnCreateContainer(ctx, key, address, country); err != nil {
		s.stopVPNRouter() // nothing points at it yet; do not leave a listener behind
		return nil, fmt.Errorf("starting the tunnel container failed: %w", err)
	}
	if err := s.vpnWaitHealthy(ctx, 150*time.Second); err != nil {
		logs, _ := s.vpnDocker(ctx, "logs", "--tail", "30", vpnContainerName)
		s.stopVPNRouter()
		return nil, fmt.Errorf("%w\n%s", err, strings.TrimSpace(logs))
	}

	// Point target traffic at the router, remembering what was there before. A
	// reconnect while already connected must not record the router itself as the
	// previous proxy — disconnecting would then restore a dead listener.
	prev := s.m.GlobalProxy()
	if prev == vpnProxyURL("vpn") || prev == vpnProxyURL("rules") {
		if saved, ok, _ := s.m.pg.GetSetting(db.SettingVPNPreviousProxy); ok {
			prev = saved
		} else {
			prev = ""
		}
	}
	if err := s.m.pg.SetSetting(db.SettingVPNPreviousProxy, prev); err != nil {
		return nil, err
	}
	if err := s.m.SetGlobalProxy(vpnProxyURL(mode)); err != nil {
		return nil, err
	}
	_ = s.m.pg.SetSetting(db.SettingVPNMode, mode)
	if strings.TrimSpace(country) != "" {
		_ = s.m.pg.SetSetting(db.SettingVPNCountry, country)
	}
	s.m.SyncBrowserEgress()

	// Verify against the endpoint the tunnel actually used.
	status := s.vpnStatusBody(ctx)
	if status.Server != nil && status.Country != "" && !status.Enforced {
		return status, fmt.Errorf("VPN backend connected to %s (%s) instead of %s — the country change was not enforced",
			status.Server.Hostname, status.Server.Country, status.Country)
	}
	if status.Egress == nil || status.Egress.Error != "" {
		e := "the tunnel is up but the egress probe failed"
		if status.Egress != nil && status.Egress.Error != "" {
			e += ": " + status.Egress.Error
		}
		return status, errors.New(e)
	}
	if !status.Egress.Mullvad {
		return status, fmt.Errorf("traffic exits at %s, which Mullvad does not report as one of its exits — not routing through the tunnel", status.Egress.IP)
	}
	return status, nil
}

// vpnDisconnect stops the router, removes the container and puts the previous
// egress proxy back. Traffic returns to normal instead of failing at a dead proxy.
func (s *Server) vpnDisconnect(ctx context.Context) (*vpnStatusBody, error) {
	s.stopVPNRouter()
	_, _ = s.vpnDocker(ctx, "rm", "-f", vpnContainerName)
	prev, _, _ := s.m.pg.GetSetting(db.SettingVPNPreviousProxy)
	if strings.TrimSpace(prev) == s.m.GlobalProxy() {
		prev = ""
	}
	if err := s.m.SetGlobalProxy(prev); err != nil {
		return nil, err
	}
	_ = s.m.pg.SetSetting(db.SettingVPNMode, "off")
	s.m.SyncBrowserEgress()
	return s.vpnStatusBody(ctx), nil
}

// vpnSwitchCountry changes the exit country: rewrite, recreate, wait, verify.
func (s *Server) vpnSwitchCountry(ctx context.Context, country string) (*vpnStatusBody, error) {
	// Every path that recreates the container goes through here, so this is the one
	// place a country has to be validated: a name gluetun does not know makes it
	// exit and restart in a loop, which takes the tunnel down instead of moving it.
	country, err := s.vpnCanonicalCountry(ctx, country)
	if err != nil {
		return nil, err
	}
	key, err := s.vpn.secrets.PrivateKey()
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(key) == "" {
		return nil, errors.New("no WireGuard key yet; connect once first")
	}
	address, _, _ := s.m.pg.GetSetting(db.SettingVPNTunnelAddress)
	if strings.TrimSpace(address) == "" {
		address = "10.64.0.2/32"
	}
	if err := s.vpnCreateContainer(ctx, key, address, country); err != nil {
		return nil, err
	}
	if err := s.vpnWaitHealthy(ctx, 150*time.Second); err != nil {
		return nil, err
	}
	_ = s.m.pg.SetSetting(db.SettingVPNCountry, country)
	status := s.vpnStatusBody(ctx)
	if status.Server != nil && !status.Enforced {
		return status, fmt.Errorf("VPN backend connected to %s (%s) instead of %s — the country change was not enforced",
			status.Server.Hostname, status.Server.Country, country)
	}
	return status, nil
}

// vpnSetMode switches how much traffic the tunnel carries without recreating the
// container: "vpn" sends everything through the tunnel, "rules" applies the
// per-target list. The WireGuard session survives, so this is a ~1 s operation
// rather than the 20-40 s a country switch costs.
func (s *Server) vpnSetMode(ctx context.Context, mode string) error {
	if mode != "vpn" && mode != "rules" {
		return errors.New("mode must be vpn or rules")
	}
	rules, err := s.vpnRules()
	if err != nil {
		return err
	}
	if err := s.writeVPNRouterConfig(mode, rules); err != nil {
		return err
	}
	// Taking ownership of global_proxy here (rather than in connect) must still
	// remember what it replaced, or disconnecting would clear the operator's proxy.
	cur := s.m.GlobalProxy()
	if cur != vpnProxyURL("vpn") && cur != vpnProxyURL("rules") {
		if err := s.m.pg.SetSetting(db.SettingVPNPreviousProxy, cur); err != nil {
			return err
		}
	}
	if err := s.m.SetGlobalProxy(vpnProxyURL(mode)); err != nil {
		return err
	}
	if err := s.m.pg.SetSetting(db.SettingVPNMode, mode); err != nil {
		return err
	}
	s.m.SyncBrowserEgress()
	s.auditWrite(&db.AuditEntry{Channel: "vpn", Action: "vpn.mode", Outcome: "ok",
		Detail: auditDetail(map[string]any{"mode": mode})})
	return nil
}

// vpnDockerProbe reports whether the tunnel can actually be managed: the CLI is
// installed AND the socket answers. Card-only mode (no socket) is a supported
// state, so this is informational, not an error.
func (s *Server) vpnDockerProbe() bool {
	if _, err := exec.LookPath("docker"); err != nil {
		return false
	}
	_, err := s.vpnDocker(context.Background(), "info", "--format", "{{.ServerVersion}}")
	return err == nil
}

// vpnSetAccount validates and stores the account number, registering a key only
// when asked: storing the number alone must not consume a device slot.
func (s *Server) vpnSetAccount(ctx context.Context, account string, register bool) error {
	account = strings.TrimSpace(account)
	if account == "" {
		return errors.New("account number is required")
	}
	if len(account) != 16 || strings.IndexFunc(account, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
		return errors.New("a Mullvad account number is exactly 16 digits")
	}
	if err := s.vpn.secrets.SetAccount(account); err != nil {
		return err
	}
	if !register {
		return nil
	}
	// Replacing the key deletes the device the live tunnel is using, so it has to be
	// an explicit two-step: disconnect, then re-register.
	if s.vpnContainerState(ctx).Exists {
		return errors.New("the tunnel is connected and using the current key; disconnect first, then save the account to register a new one")
	}
	if err := s.vpnProvisionKey(ctx, account); err != nil {
		return fmt.Errorf("registering the WireGuard key failed: %w", err)
	}
	return nil
}

// ---------- latency ----------

// vpnMeasureLatency pings the Mullvad servers themselves, not the tunnel: that is
// the path WireGuard packets take, and it needs no live tunnel. Two servers per
// country are sampled, best wins, because one random server can be an outlier.
func (s *Server) measureLatency(ctx context.Context, refresh bool) (map[string]vpnLatency, string, error) {
	s.vpn.latMu.Lock()
	if !refresh && s.vpn.latency != nil && time.Since(s.vpn.latAt) < vpnRulesTTL {
		out := s.vpn.latency
		s.vpn.latMu.Unlock()
		return out, "", nil
	}
	s.vpn.latMu.Unlock()

	relays, note := s.vpnLoadRelays(ctx, false)
	byCountry := map[string][]vpnRelay{}
	for _, r := range relays {
		byCountry[r.Country] = append(byCountry[r.Country], r)
	}
	out := map[string]vpnLatency{}
	var mu sync.Mutex
	sem := make(chan struct{}, 20)
	var wg sync.WaitGroup
	for country, list := range byCountry {
		country, list := country, list
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			best := vpnLatency{}
			for i := 0; i < len(list) && i < 2; i++ {
				ms, ok := pingOnce(ctx, list[i].IPv4)
				if !ok {
					continue
				}
				if !best.OK || ms < best.MS {
					best = vpnLatency{MS: ms, IP: list[i].IPv4, Server: list[i].Hostname, OK: true}
				}
			}
			mu.Lock()
			out[country] = best
			mu.Unlock()
		}()
	}
	wg.Wait()
	s.vpn.latMu.Lock()
	s.vpn.latency, s.vpn.latAt = out, time.Now()
	s.vpn.latMu.Unlock()
	return out, note, nil
}

func pingOnce(ctx context.Context, ip string) (int64, bool) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ping", "-c", "1", "-W", "2", ip).Output()
	if err != nil {
		return 0, false
	}
	m := pingTimeRe.FindStringSubmatch(string(out))
	if m == nil {
		return 0, false
	}
	f, err := strconv.ParseFloat(m[1], 64)
	if err != nil {
		return 0, false
	}
	return int64(f), true
}

// ---------- browser egress ----------

// installBrowserEgressResolver makes the browser MCP follow the VPN instead of the
// capture proxy. This is the fix for the MITM'd-browser problem: HSTS, pinning and
// captcha treat an intercepted chain as an attack, so the default is to send the
// browser to the force-VPN listener with TLS untouched.
func (s *Server) installBrowserEgressResolver() {
	prev := browserEgressResolver
	browserEgressResolver = func() (string, string) {
		mode := s.browserEgressMode()
		switch mode {
		case "capture":
			return s.m.ProxyAddr(), s.m.ProxyCACert()
		case "direct":
			return "", ""
		case "global":
			// Whatever the settings card points at — the router itself when the VPN
			// owns global_proxy, an operator proxy otherwise.
			return s.m.GlobalProxy(), ""
		case "vpn":
			return fmt.Sprintf("http://127.0.0.1:%d", vpnForcePort), ""
		default: // auto: the VPN when this platform owns it, otherwise the previous behaviour
			// "Port 7891 answers" is not enough: on a host that runs another
			// sing-box (the standalone Sentinel setup does), that listener is
			// not ours and sending the browser there would be a surprise. Require
			// that the tunnel is actually the configured egress.
			if s.vpn != nil && s.vpnRouterManaged() && s.vpnOwnsEgress() {
				return fmt.Sprintf("http://127.0.0.1:%d", vpnForcePort), ""
			}
			if prev != nil {
				return prev()
			}
			return s.m.ProxyAddr(), s.m.ProxyCACert()
		}
	}
}

// vpnOwnsEgress reports whether the platform's tunnel is the configured egress,
// i.e. the operator connected and a scope is set. Used by the "auto" browser
// egress rule so a foreign router on the same ports is never assumed to be ours.
func (s *Server) vpnOwnsEgress() bool {
	if s.m == nil || s.m.pg == nil {
		return false
	}
	mode, _, _ := s.m.pg.GetSetting(db.SettingVPNMode)
	return mode == "vpn" || mode == "rules"
}

// browserEgressResolver lives in manager.go; it is installed here so the browser
// MCP follows the VPN instead of the capture MITM.

func (s *Server) setBrowserEgress(mode string) error {
	switch mode {
	case "auto", "capture", "vpn", "global", "direct":
	default:
		return fmt.Errorf("browser egress must be auto, capture, vpn, global or direct")
	}
	if err := s.m.pg.SetSetting(db.SettingVPNBrowserEgress, mode); err != nil {
		return err
	}
	s.m.SyncBrowserEgress()
	return nil
}
