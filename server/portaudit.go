package server

import (
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"
)

// Unmanaged-listener port audit (the lightweight F13 form: observe only, never act).
// A worker's Bash can start any listener (orphan python -m http.server processes are a
// chronic problem), so the platform scans local listeners every 5 minutes and warns
// about any that are not in the platform ledger and are bound off loopback. It never
// kills anything: killing a legitimate service the platform does not know about is
// worse than a missed report.
//
// Warnings are edge-triggered: each listener is reported once when it first appears
// (and once when it disappears). The host usually runs services the platform will
// never manage (sshd, RDP, a VPN daemon, ...), so re-printing the same list every
// cycle would only bury real findings.

// knownManagedPorts is the set of ledger-owned listening ports: the main service
// (8787, also reused for staged downloads), the traffic-recording proxy (8788),
// SSH (22), plus dynamically registered managed ports (tunnel server listeners
// etc., see registerManagedPort).
func knownManagedPorts() map[int]bool {
	known := map[int]bool{
		8787: true, // main HTTP (UI/API + /s/ managed staged downloads)
		8788: true, // traffic-recording proxy
		22:   true, // sshd
	}
	dynManagedPorts.Range(func(k, _ any) bool {
		known[k.(int)] = true
		return true
	})
	return known
}

// dynManagedPorts holds managed listening ports registered at runtime (tunnel chisel
// server listeners etc.). Managed-resource principle: anything the platform itself
// starts is registered in the ledger so the port audit does not raise false alarms.
var dynManagedPorts sync.Map // map[int]struct{}

// registerManagedPort registers a managed listening port (called when a tunnel
// server starts).
func registerManagedPort(port int) { dynManagedPorts.Store(port, struct{}{}) }

// unregisterManagedPort deregisters a managed listening port (called on tunnel
// teardown/rollback).
func unregisterManagedPort(port int) { dynManagedPorts.Delete(port) }

const portAuditInterval = 5 * time.Minute

// listenSock is one LISTEN-state local socket from /proc/net/tcp{,6}.
type listenSock struct {
	IP   net.IP
	Port int
}

// portAuditMode returns how much the audit reports:
//
//	""/"new"  (default) baseline the first scan silently, then report listeners
//	          that appear afterwards — i.e. what a worker spawned. A host running
//	          on network_mode: host also shows every pre-existing service (VPN,
//	          RDP, container daemons...), and those are none of our business.
//	"all"     report every unmanaged off-loopback listener, including the baseline
//	"off"     disabled entirely
func portAuditMode() string {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("KESTREL_PORT_AUDIT"))) {
	case "off", "0", "false", "no":
		return "off"
	case "all", "1", "true", "yes":
		return "all"
	}
	return "new"
}

// startPortAudit follows the startLLMRecordsRetention pattern: scan once at startup,
// then every 5 minutes. Linux only (/proc/net/tcp{,6}); other platforms skip it.
func (m *Manager) startPortAudit() {
	mode := portAuditMode()
	if runtime.GOOS != "linux" || mode == "off" {
		return
	}
	// last is the previous scan's listener set: warnings are edge-triggered so a
	// stable set of host services is reported once instead of every cycle. The very
	// first scan only seeds the baseline (unless mode=all).
	last := map[string]bool{}
	primed := false
	audit := func() {
		cur := map[string]bool{}
		var order []string
		for _, w := range scanUnmanagedListeners() {
			if !cur[w] {
				cur[w] = true
				order = append(order, w)
			}
		}
		if !primed && mode == "new" {
			primed = true
			last = cur
			if len(cur) > 0 {
				log.Printf("[portaudit] baseline: %d pre-existing unmanaged listener(s) on this host are ignored (set KESTREL_PORT_AUDIT=all to list them)", len(cur))
			}
			return
		}
		primed = true
		for _, w := range order {
			if !last[w] {
				log.Printf("[portaudit] WARN new unmanaged listener: %s (off loopback, not in the platform port ledger; if a worker left this behind, clean it up)", w)
			}
		}
		for w := range last {
			if !cur[w] {
				log.Printf("[portaudit] INFO listener gone: %s (no longer off-loopback or closed)", w)
			}
		}
		last = cur
	}
	audit()
	go func() {
		t := time.NewTicker(portAuditInterval)
		defer t.Stop()
		for range t.C {
			audit()
		}
	}()
}

// scanUnmanagedListeners reads /proc/net/tcp{,6} and returns a description of every
// listener that is "not a ledger port + not loopback". Unreadable files (trimmed
// containers etc.) are skipped silently — a degraded audit must not break the main
// flow.
func scanUnmanagedListeners() []string {
	known := knownManagedPorts()
	var out []string
	seen := map[string]bool{}
	for _, path := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for _, ls := range parseProcNetTCP(string(data)) {
			if known[ls.Port] || ls.IP.IsLoopback() {
				continue
			}
			desc := fmt.Sprintf("%s:%d", ls.IP, ls.Port)
			if !seen[desc] {
				seen[desc] = true
				out = append(out, desc)
			}
		}
	}
	return out
}

// parseProcNetTCP parses the contents of /proc/net/tcp or /proc/net/tcp6 and returns
// the local addresses of LISTEN (state 0A) sockets. Pure function, easy to unit-test
// with a fixture.
func parseProcNetTCP(content string) []listenSock {
	var out []listenSock
	for _, line := range strings.Split(content, "\n") {
		f := strings.Fields(line)
		// columns: sl local_address rem_address st ... (the first data column looks like "  0:")
		if len(f) < 4 || !strings.HasSuffix(f[0], ":") || f[3] != "0A" {
			continue
		}
		ip, port, err := parseProcAddr(f[1])
		if err != nil {
			continue
		}
		out = append(out, listenSock{IP: ip, Port: port})
	}
	return out
}

// parseProcAddr parses a hex address such as "0100007F:1F91". IPv4 is 8 hex digits
// (the whole value little-endian); IPv6 is 32 hex digits (four 32-bit words, each
// little-endian internally).
func parseProcAddr(s string) (net.IP, int, error) {
	host, portHex, ok := strings.Cut(s, ":")
	if !ok {
		return nil, 0, fmt.Errorf("bad addr %q", s)
	}
	var port int
	if _, err := fmt.Sscanf(portHex, "%X", &port); err != nil {
		return nil, 0, err
	}
	raw, err := hex.DecodeString(host)
	if err != nil {
		return nil, 0, err
	}
	switch len(raw) {
	case 4: // IPv4,小端
		return net.IPv4(raw[3], raw[2], raw[1], raw[0]), port, nil
	case 16: // IPv6,按 32 位字小端
		ip := make(net.IP, 16)
		for w := 0; w < 4; w++ {
			ip[w*4+0] = raw[w*4+3]
			ip[w*4+1] = raw[w*4+2]
			ip[w*4+2] = raw[w*4+1]
			ip[w*4+3] = raw[w*4+0]
		}
		return ip, port, nil
	}
	return nil, 0, fmt.Errorf("bad addr len %d", len(raw))
}
