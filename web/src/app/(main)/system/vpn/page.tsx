"use client";

import * as React from "react";
import { toast } from "sonner";
import {
  AlertTriangleIcon,
  CheckCircle2Icon,
  ChevronDownIcon,
  ChevronRightIcon,
  GlobeIcon,
  KeyRoundIcon,
  PlusIcon,
  PowerIcon,
  RefreshCwIcon,
  RouteIcon,
  ShieldCheckIcon,
  Trash2Icon,
  XCircleIcon,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import type { VPNCountryRow, VPNEgress, VPNJob, VPNMode, VPNRule, VPNStatus } from "@/lib/types";
import { cn } from "@/lib/utils";

// Mullvad egress. The card shows what a TARGET would see, not what the host thinks
// it is doing: the exit IP comes from a probe sent through the proxy, and the exit
// country is read back from the WireGuard endpoint the container actually logged.
// Three failure modes therefore look different instead of all reading "connected":
//   - tunnel down            → enabled:false
//   - tunnel up, not Mullvad → egress.mullvad:false + warning
//   - wrong country          → enforced:false + warning naming both countries

const BROWSER_EGRESS = [
  {
    value: "auto",
    label: "Auto (recommended)",
    hint: "Use the VPN when it is up, otherwise keep the previous behaviour. The browser never goes through the capture MITM: HSTS, certificate pinning and captcha systems treat a re-signed chain as an attack, and a page loading assets from several hosts must leave from one IP.",
  },
  {
    value: "vpn",
    label: "Force through the VPN",
    hint: "Always send the browser through the force-VPN listener, even when target traffic uses per-target rules. One exit IP for the whole page.",
  },
  {
    value: "global",
    label: "Follow the global proxy",
    hint: "Whatever the System Settings card points at — the router when the VPN owns global_proxy, otherwise your own proxy.",
  },
  {
    value: "capture",
    label: "Capture proxy (legacy)",
    hint: "Route the browser through the recording MITM. Only use this when you specifically need browser traffic recorded and accept the certificate/captcha breakage it causes.",
  },
  {
    value: "direct",
    label: "Direct (no proxy)",
    hint: "The browser leaves from the host's own address. Useful for a target that binds a session to your real IP.",
  },
];

const MODE_HINT: Record<string, string> = {
  rules: "Only the rules below go through the tunnel; everything else leaves from the host.",
  vpn: "Everything goes through the tunnel; rules marked direct are the exceptions.",
};

function fmtLatency(ms: number, ok: boolean) {
  if (!ok) return "timeout";
  if (ms <= 0) return "—";
  return `${ms} ms`;
}

function CountryLabel({ row }: { row: VPNCountryRow }) {
  return (
    <span className="flex items-center gap-2">
      <span className="font-mono text-[10px] uppercase text-muted-foreground">{row.code || "??"}</span>
      <span>{row.country}</span>
      <span className="text-xs text-muted-foreground">
        · {row.relays} relay{row.relays === 1 ? "" : "s"} · {fmtLatency(row.latency_ms, row.latency_ok)}
      </span>
      {row.current ? <Badge variant="secondary">current</Badge> : null}
    </span>
  );
}

export default function VPNPage() {
  const [status, setStatus] = React.useState<VPNStatus | null>(null);
  const [loadErr, setLoadErr] = React.useState("");
  const [countries, setCountries] = React.useState<VPNCountryRow[]>([]);
  const [countryNote, setCountryNote] = React.useState("");
  const [loadingCountries, setLoadingCountries] = React.useState(false);

  const [job, setJob] = React.useState<VPNJob | null>(null);
  const [busy, setBusy] = React.useState(false);
  const [country, setCountry] = React.useState("");
  const [mode, setMode] = React.useState<Exclude<VPNMode, "off">>("vpn");

  const [account, setAccount] = React.useState("");
  const [registerKey, setRegisterKey] = React.useState(true);
  const [savingAccount, setSavingAccount] = React.useState(false);
  const [showKey, setShowKey] = React.useState(false);
  const [keyInput, setKeyInput] = React.useState("");
  const [addrInput, setAddrInput] = React.useState("");
  const [savingKey, setSavingKey] = React.useState(false);

  const [rules, setRules] = React.useState<VPNRule[]>([]);
  const [savingRules, setSavingRules] = React.useState(false);

  const [probeProxy, setProbeProxy] = React.useState("");
  const [probe, setProbe] = React.useState<VPNEgress | null>(null);
  const [probing, setProbing] = React.useState(false);

  // Adaptive exit rotation policy.
  const [rotAuto, setRotAuto] = React.useState(true);
  const [rotCooldown, setRotCooldown] = React.useState("600");
  const [rotMax, setRotMax] = React.useState("6");
  const [savingRot, setSavingRot] = React.useState(false);
  const [rotating, setRotating] = React.useState(false);

  const applyStatus = React.useCallback((s: VPNStatus) => {
    setStatus(s);
    if (s.mode === "vpn" || s.mode === "rules") setMode(s.mode);
    if (s.country) setCountry((prev) => prev || s.country);
    if (s.job && s.job.state !== "idle") setJob(s.job);
    if (s.rotation) {
      setRotAuto(!!s.rotation.auto);
      setRotCooldown(String(s.rotation.cooldown_seconds ?? 600));
      setRotMax(String(s.rotation.max_per_hour ?? 6));
    }
  }, []);

  const refreshStatus = React.useCallback(async () => {
    try {
      const s = await api.vpnStatus();
      applyStatus(s);
      setLoadErr("");
    } catch (e) {
      setLoadErr(e instanceof Error ? e.message : String(e));
    }
  }, [applyStatus]);

  const loadCountries = React.useCallback(async (refresh = false) => {
    setLoadingCountries(true);
    try {
      const r = await api.vpnCountries(refresh);
      setCountries(r.countries ?? []);
      setCountryNote(r.note ?? "");
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    } finally {
      setLoadingCountries(false);
    }
  }, []);

  React.useEffect(() => {
    void refreshStatus();
    void loadCountries(false);
    api
      .vpnRules()
      .then((r) => setRules(r.rules ?? []))
      .catch(() => undefined);
  }, [refreshStatus, loadCountries]);

  // Poll the job while one is running: a country switch recreates the container and
  // takes 20-40 s, and the browser must not hold a request open for that long.
  React.useEffect(() => {
    if (!job || job.state !== "running") return;
    const id = window.setInterval(async () => {
      try {
        const j = await api.vpnJob();
        setJob(j);
        if (j.state === "done") {
          const msg =
            j.action === "rotate"
              ? `Exit rotated to ${j.result?.country || j.country || "a new country"}`
              : j.action === "country"
                ? `Now exiting from ${j.country}`
                : j.action === "disconnect"
                  ? "VPN disconnected"
                  : "VPN connected";
          toast.success(msg);
          void refreshStatus();
          void loadCountries(false);
        } else if (j.state === "failed") {
          toast.error(j.error || "VPN operation failed");
          void refreshStatus();
        }
      } catch {
        // Transient: the job outlives the page, the next tick will pick it up.
      }
    }, 2000);
    return () => window.clearInterval(id);
  }, [job, refreshStatus, loadCountries]);

  const running = busy || job?.state === "running";

  const connect = async () => {
    setBusy(true);
    try {
      const j = await api.vpnConnect(country, mode);
      setJob(j);
      toast.info("Starting the tunnel — this takes 20-40 seconds");
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const disconnect = async () => {
    setBusy(true);
    try {
      setJob(await api.vpnDisconnect());
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const switchCountry = async () => {
    setBusy(true);
    try {
      setJob(await api.vpnSwitchCountry(country));
      toast.info(`Switching to ${country} — the container is being recreated`);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const saveMode = async (next: Exclude<VPNMode, "off">) => {
    setMode(next);
    if (!status?.enabled) return;
    try {
      applyStatus(await api.vpnSetMode(next));
      toast.success(next === "vpn" ? "All target traffic now uses the tunnel" : "Per-target rules are active");
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
      void refreshStatus();
    }
  };

  const saveAccount = async () => {
    setSavingAccount(true);
    try {
      applyStatus(await api.vpnSetAccount(account.trim(), registerKey));
      setAccount("");
      toast.success(registerKey ? "Account saved and a WireGuard key registered" : "Account saved");
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    } finally {
      setSavingAccount(false);
    }
  };

  const saveKey = async () => {
    setSavingKey(true);
    try {
      applyStatus(await api.vpnSetKey(keyInput.trim(), addrInput.trim() || undefined));
      setKeyInput("");
      toast.success("WireGuard key saved");
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    } finally {
      setSavingKey(false);
    }
  };

  const saveRotation = async () => {
    setSavingRot(true);
    try {
      const r = await api.vpnSetRotation({
        auto: rotAuto,
        cooldown_seconds: Number(rotCooldown) || 600,
        max_per_hour: Number(rotMax) || 6,
      });
      setRotAuto(!!r.auto);
      setRotCooldown(String(r.cooldown_seconds));
      setRotMax(String(r.max_per_hour));
      toast.success(r.auto ? "Automatic exit rotation saved" : "Automatic rotation disabled");
      void refreshStatus();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    } finally {
      setSavingRot(false);
    }
  };

  const rotateNow = async () => {
    setRotating(true);
    try {
      const j = await api.vpnRotate("operator request");
      setJob(j);
      toast.info("Rotating the exit — this takes 20-40 seconds");
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    } finally {
      setRotating(false);
    }
  };

  const runProbe = async () => {
    setProbing(true);
    try {
      const e = await api.vpnProbe(probeProxy.trim());
      setProbe(e);
      if (e.error) toast.error(e.error);
      else if (!e.mullvad) toast.warning(`Exits at ${e.ip}, which Mullvad does not report as its own`);
      else toast.success(`Exits at ${e.ip} (${e.country}) via Mullvad`);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    } finally {
      setProbing(false);
    }
  };

  const updateRule = (i: number, patch: Partial<VPNRule>) =>
    setRules((prev) => prev.map((r, idx) => (idx === i ? { ...r, ...patch } : r)));

  const saveRules = async () => {
    setSavingRules(true);
    try {
      const r = await api.vpnSetRules(rules);
      setRules(r.rules ?? []);
      toast.success("Rules saved");
      void refreshStatus();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    } finally {
      setSavingRules(false);
    }
  };

  const setBrowserEgress = async (v: string) => {
    try {
      applyStatus(await api.vpnBrowserEgress(v));
      toast.success("Browser egress updated");
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    }
  };

  const egress = status?.egress;
  const browserHint = BROWSER_EGRESS.find((b) => b.value === status?.browser_egress)?.hint ?? "";

  return (
    <div className="mx-auto w-full max-w-5xl p-4 md:p-6">
      <div className="mb-4 flex items-start justify-between gap-4 md:mb-6">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-semibold">
            <GlobeIcon className="size-5" />
            VPN Egress
          </h1>
          <p className="mt-1 text-sm text-muted-foreground">
            Mullvad WireGuard tunnel in a container, exposed to the platform as a localhost proxy. The host&apos;s
            own routing is never touched, so a tunnel failure breaks target traffic (fail-closed) instead of the
            desktop&apos;s network.
          </p>
        </div>
        <Button variant="outline" size="sm" onClick={() => void refreshStatus()} disabled={running}>
          <RefreshCwIcon className={cn("size-4", running && "animate-spin")} />
          Refresh
        </Button>
      </div>

      {loadErr ? (
        <div className="mb-4 rounded-lg border border-amber-500/40 bg-amber-500/5 p-3 text-sm">{loadErr}</div>
      ) : null}

      {/* ---------------- connection ---------------- */}
      <Card className="mb-4 md:mb-6">
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <PowerIcon className="size-4" />
            Connection
            {status?.enabled ? (
              <Badge className="border-emerald-500/40 text-emerald-600 dark:text-emerald-400" variant="outline">
                <CheckCircle2Icon className="mr-1 size-3" /> connected
              </Badge>
            ) : (
              <Badge variant="outline" className="text-muted-foreground">
                <XCircleIcon className="mr-1 size-3" /> disconnected
              </Badge>
            )}
            {status && !status.docker_available ? <Badge variant="outline">docker unavailable</Badge> : null}
          </CardTitle>
          <CardDescription>
            The status below is measured, not assumed. Egress IP is what a target sees through the proxy; the server
            is the WireGuard endpoint the container actually logged.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid gap-x-6 gap-y-2 text-sm sm:grid-cols-2">
            <div className="flex justify-between gap-3">
              <span className="text-muted-foreground">Container</span>
              <span className="font-mono text-xs">
                {status?.container?.exists ? `${status.container.status} · ${status.container.health || "no healthcheck"}` : "not created"}
              </span>
            </div>
            <div className="flex justify-between gap-3">
              <span className="text-muted-foreground">Mode</span>
              <span className="font-mono text-xs">
                {status?.mode === "off" ? "off" : status?.mode === "vpn" ? "everything" : "per-target rules"}
              </span>
            </div>
            <div className="flex justify-between gap-3">
              <span className="text-muted-foreground">Router</span>
              <span className="font-mono text-xs">
                {status?.router?.managed
                  ? `listening on ${status.router.ports?.join(", ")}`
                  : status?.router?.running
                    ? `ports ${status.router.ports?.join(", ")} held by another process`
                    : "not running"}
              </span>
            </div>
            <div className="flex justify-between gap-3">
              <span className="text-muted-foreground">Global proxy</span>
              <span className="max-w-[60%] truncate font-mono text-xs" title={status?.global_proxy}>
                {status?.global_proxy || "direct"}
              </span>
            </div>
            <div className="flex justify-between gap-3">
              <span className="text-muted-foreground">Credentials</span>
              <span className="font-mono text-xs">
                {status?.account_set ? "account" : "no account"} · {status?.key_set ? "key" : "no key"}
              </span>
            </div>
            <div className="flex justify-between gap-3">
              <span className="text-muted-foreground">Targets</span>
              <span className="font-mono text-xs">
                {status?.targets?.vpn ?? 0} via VPN · {status?.targets?.direct ?? 0} direct
              </span>
            </div>
          </div>

          {egress || status?.server ? (
            <div className="grid gap-3 rounded-lg border p-3 text-sm sm:grid-cols-2">
              <div>
                <div className="text-xs text-muted-foreground">Exit through the proxy</div>
                {egress?.error ? (
                  <div className="text-red-600 dark:text-red-400">{egress.error}</div>
                ) : egress ? (
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono">{egress.ip}</span>
                    <span>{[egress.city, egress.country].filter(Boolean).join(", ")}</span>
                    <Badge
                      variant="outline"
                      className={cn(
                        egress.mullvad
                          ? "border-emerald-500/40 text-emerald-600 dark:text-emerald-400"
                          : "border-red-500/40 text-red-600 dark:text-red-400",
                      )}
                    >
                      {egress.mullvad ? "verified Mullvad" : "not a Mullvad exit"}
                    </Badge>
                    <span className="text-xs text-muted-foreground">{egress.latency_ms} ms</span>
                  </div>
                ) : (
                  <div className="text-muted-foreground">not probed</div>
                )}
              </div>
              <div>
                <div className="text-xs text-muted-foreground">Tunnel endpoint</div>
                {status?.server ? (
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono">{status.server.hostname || status.server.endpoint}</span>
                    <span>{[status.server.city, status.server.country].filter(Boolean).join(", ")}</span>
                    <Badge
                      variant="outline"
                      className={cn(
                        status.enforced
                          ? "border-emerald-500/40 text-emerald-600 dark:text-emerald-400"
                          : "border-amber-500/40 text-amber-600 dark:text-amber-400",
                      )}
                    >
                      {status.enforced ? "country enforced" : "country NOT enforced"}
                    </Badge>
                  </div>
                ) : (
                  <div className="text-muted-foreground">unknown (no container log)</div>
                )}
              </div>
            </div>
          ) : null}

          {status?.warnings?.length ? (
            <div className="rounded-lg border border-amber-500/40 bg-amber-500/5 p-3 text-sm">
              {status.warnings.map((w, i) => (
                <div key={i} className="flex items-start gap-2">
                  <AlertTriangleIcon className="mt-0.5 size-4 shrink-0 text-amber-600 dark:text-amber-400" />
                  <span>{w}</span>
                </div>
              ))}
            </div>
          ) : null}

          {job?.state === "running" ? (
            <div className="flex items-center gap-2 rounded-lg border p-3 text-sm">
              <RefreshCwIcon className="size-4 animate-spin" />
              {job.action === "country" ? `Switching to ${job.country}` : job.action === "disconnect" ? "Disconnecting" : "Connecting"}
              … container recreate plus handshake takes 20-40 s. This survives a page reload.
            </div>
          ) : null}

          <div className="flex flex-wrap items-end gap-3">
            <div className="min-w-[260px] flex-1">
              <Label className="text-xs text-muted-foreground">Exit country</Label>
              <Select value={country || undefined} onValueChange={setCountry} disabled={running}>
                <SelectTrigger className="mt-1">
                  <SelectValue placeholder={loadingCountries ? "Loading Mullvad relays…" : "Any (provider default)"} />
                </SelectTrigger>
                <SelectContent className="max-h-80">
                  {countries.map((c) => (
                    <SelectItem key={c.country} value={c.country}>
                      <CountryLabel row={c} />
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="w-52">
              <Label className="text-xs text-muted-foreground">Tunnel scope</Label>
              <Select
                value={mode}
                onValueChange={(v) => void saveMode(v as Exclude<VPNMode, "off">)}
                disabled={running}
              >
                <SelectTrigger className="mt-1">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="vpn">Everything through the VPN</SelectItem>
                  <SelectItem value="rules">Only per-target rules</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <Button onClick={() => void connect()} disabled={running}>
              <PowerIcon className="size-4" />
              {status?.enabled ? "Reconnect" : "Connect"}
            </Button>
            {status?.enabled ? (
              <>
                <Button
                  variant="outline"
                  onClick={() => void switchCountry()}
                  disabled={running || !country || country === status.country}
                >
                  <RouteIcon className="size-4" />
                  Switch to {country || "…"}
                </Button>
                <Button variant="ghost" onClick={() => void disconnect()} disabled={running}>
                  Disconnect
                </Button>
              </>
            ) : null}
            <Button variant="ghost" size="sm" onClick={() => void loadCountries(true)} disabled={loadingCountries}>
              <RefreshCwIcon className={cn("size-4", loadingCountries && "animate-spin")} />
              Re-measure relays
            </Button>
          </div>
          <p className="text-xs text-muted-foreground">{MODE_HINT[status?.mode ?? "off"] ?? MODE_HINT.rules}</p>
          {countryNote ? <p className="text-xs text-amber-600 dark:text-amber-400">{countryNote}</p> : null}
        </CardContent>
      </Card>

      {/* ---------------- exit rotation ---------------- */}
      <Card className="mb-4 md:mb-6">
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <RouteIcon className="size-4" />
            Exit rotation
            {status?.rotation?.auto ? (
              <Badge className="border-emerald-500/40 text-emerald-600 dark:text-emerald-400" variant="outline">
                auto
              </Badge>
            ) : (
              <Badge variant="outline" className="text-muted-foreground">
                manual
              </Badge>
            )}
          </CardTitle>
          <CardDescription>
            When the target refuses the current exit (WAF page, captcha, repeated 403/429), the platform can move the
            tunnel to a different country. The traffic proxy counts block signals per host; three inside five minutes,
            inside a cooldown and an hourly budget, start a rotation. Agents can also request one with{" "}
            <code>vpn_rotate</code>. Only the tunnel&apos;s exit changes — host routing, DNS and the tailnet are untouched.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex flex-wrap items-center gap-3">
            <div className="flex items-center gap-2">
              <Switch
                id="vpn-auto-rotate"
                checked={rotAuto}
                onCheckedChange={setRotAuto}
                disabled={!status || savingRot}
              />
              <Label htmlFor="vpn-auto-rotate" className="text-sm font-normal">
                Rotate automatically on block signals
              </Label>
            </div>
            <div className="flex items-center gap-2">
              <span className="text-sm text-muted-foreground">cooldown</span>
              <Input
                type="number"
                min={60}
                className="w-24 font-mono text-sm"
                value={rotCooldown}
                onChange={(e) => setRotCooldown(e.target.value)}
                disabled={!status || savingRot}
              />
              <span className="text-sm text-muted-foreground">s</span>
            </div>
            <div className="flex items-center gap-2">
              <span className="text-sm text-muted-foreground">max</span>
              <Input
                type="number"
                min={1}
                max={24}
                className="w-20 font-mono text-sm"
                value={rotMax}
                onChange={(e) => setRotMax(e.target.value)}
                disabled={!status || savingRot}
              />
              <span className="text-sm text-muted-foreground">/ hour</span>
            </div>
            <Button variant="outline" onClick={() => void saveRotation()} disabled={!status || savingRot}>
              Save policy
            </Button>
            <Button onClick={() => void rotateNow()} disabled={running || rotating || !status?.enabled}>
              <RefreshCwIcon className={cn("size-4", rotating && "animate-spin")} />
              Rotate now
            </Button>
          </div>
          <div className="grid gap-2 text-sm sm:grid-cols-3">
            <div>
              <div className="text-xs text-muted-foreground">Last rotation</div>
              <div className="font-mono text-xs">
                {status?.rotation?.last_at ? new Date(status.rotation.last_at).toLocaleString() : "never"}
              </div>
            </div>
            <div>
              <div className="text-xs text-muted-foreground">Last hour</div>
              <div className="font-mono text-xs">
                {status?.rotation?.count_last_hour ?? 0} / {status?.rotation?.max_per_hour ?? 6}
              </div>
            </div>
            <div>
              <div className="text-xs text-muted-foreground">Blocked hosts (window)</div>
              <div className="font-mono text-xs">
                {Object.entries(status?.rotation?.blocked_hosts ?? {})
                  .map(([h, n]) => `${h} (${n})`)
                  .join(", ") || "none"}
              </div>
            </div>
          </div>
          {status?.rotation?.recent?.length ? (
            <div className="space-y-1 rounded-lg border p-3 text-xs">
              {status.rotation.recent.slice(0, 6).map((r, i) => (
                <div key={`${r.at}-${i}`} className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono">
                    {new Date(r.at).toLocaleTimeString()} · {r.from || "?"} → {r.to}
                  </span>
                  <span className="text-muted-foreground">
                    {r.actor || "operator"}
                    {r.host ? ` · ${r.host}` : ""}
                    {r.reason ? ` · ${r.reason}` : ""}
                  </span>
                  <span
                    className={cn(
                      "font-mono",
                      r.ok ? "text-emerald-600 dark:text-emerald-400" : "text-red-600 dark:text-red-400",
                    )}
                  >
                    {r.ok ? r.ip || "ok" : "failed"}
                  </span>
                </div>
              ))}
            </div>
          ) : null}
        </CardContent>
      </Card>

      {/* ---------------- credentials ---------------- */}
      <Card className="mb-4 md:mb-6">
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <KeyRoundIcon className="size-4" />
            Mullvad account
          </CardTitle>
          <CardDescription>
            The account number is stored AES-GCM encrypted with a key derived from this installation&apos;s JWT key —
            the same protection session and credential secrets use. It is never returned to the browser.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex flex-wrap items-end gap-3">
            <div className="min-w-[240px] flex-1">
              <Label className="text-xs text-muted-foreground">Account number</Label>
              <Input
                className="mt-1 font-mono"
                type="password"
                autoComplete="off"
                placeholder={status?.account_set ? "•••••••••••••••• (saved)" : "16 digits"}
                value={account}
                onChange={(e) => setAccount(e.target.value)}
              />
            </div>
            <div className="flex items-center gap-2 pb-2">
              <Switch checked={registerKey} onCheckedChange={setRegisterKey} id="register-key" />
              <Label htmlFor="register-key" className="text-sm font-normal">
                Register a WireGuard key now
              </Label>
            </div>
            <Button onClick={() => void saveAccount()} disabled={savingAccount || !account.trim()}>
              {savingAccount ? "Saving…" : "Save account"}
            </Button>
            {status?.account_set ? (
              <Button
                variant="ghost"
                onClick={() =>
                  api
                    .vpnForgetAccount()
                    .then(applyStatus)
                    .then(() => toast.success("Account forgotten"))
                    .catch((e) => toast.error(String(e)))
                }
              >
                Forget
              </Button>
            ) : null}
          </div>

          <button
            type="button"
            className="flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground"
            onClick={() => setShowKey((v) => !v)}
          >
            {showKey ? <ChevronDownIcon className="size-3" /> : <ChevronRightIcon className="size-3" />}
            Already have a WireGuard config? Paste the key instead.
          </button>
          {showKey ? (
            <div className="space-y-3 rounded-lg border p-3">
              <div>
                <Label className="text-xs text-muted-foreground">Private key</Label>
                <Input
                  className="mt-1 font-mono"
                  placeholder="44-character base64 key from a Mullvad WireGuard config"
                  value={keyInput}
                  onChange={(e) => setKeyInput(e.target.value)}
                />
              </div>
              <div className="flex flex-wrap items-end gap-3">
                <div className="w-56">
                  <Label className="text-xs text-muted-foreground">Tunnel address</Label>
                  <Input
                    className="mt-1 font-mono"
                    placeholder="10.64.0.2/32"
                    value={addrInput}
                    onChange={(e) => setAddrInput(e.target.value)}
                  />
                </div>
                <Button variant="outline" onClick={() => void saveKey()} disabled={savingKey || !keyInput.trim()}>
                  {savingKey ? "Saving…" : "Save key"}
                </Button>
              </div>
            </div>
          ) : null}
        </CardContent>
      </Card>

      {/* ---------------- rules ---------------- */}
      <Card className="mb-4 md:mb-6">
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <RouteIcon className="size-4" />
            Per-target egress
          </CardTitle>
          <CardDescription>
            Decide per target whether it leaves through the tunnel or from the host. Useful when a target binds a
            session or an allow-list to your own IP: keep that one direct while everything else exits via Mullvad.
            Private ranges always stay direct.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          {rules.length === 0 ? (
            <p className="text-sm text-muted-foreground">
              No rules yet. With none, the mode alone decides: {MODE_HINT[status?.mode ?? "off"] ?? MODE_HINT.rules}
            </p>
          ) : null}
          {rules.map((r, i) => (
            <div key={i} className="grid gap-2 rounded-lg border p-3 sm:grid-cols-[110px_1fr_1fr_auto]">
              <Select value={r.egress} onValueChange={(v) => updateRule(i, { egress: v as "vpn" | "direct" })}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="vpn">via VPN</SelectItem>
                  <SelectItem value="direct">direct</SelectItem>
                </SelectContent>
              </Select>
              <Input
                placeholder="domains: acme.com, *.acme.io"
                value={(r.domain_suffix ?? []).join(", ")}
                onChange={(e) =>
                  updateRule(i, {
                    domain_suffix: e.target.value
                      .split(",")
                      .map((s) => s.trim())
                      .filter(Boolean),
                  })
                }
              />
              <Input
                placeholder="CIDRs: 10.0.0.0/8"
                value={(r.ip_cidr ?? []).join(", ")}
                onChange={(e) =>
                  updateRule(i, {
                    ip_cidr: e.target.value
                      .split(",")
                      .map((s) => s.trim())
                      .filter(Boolean),
                  })
                }
              />
              <Button
                variant="ghost"
                size="icon"
                onClick={() => setRules((prev) => prev.filter((_, idx) => idx !== i))}
                aria-label="Remove rule"
              >
                <Trash2Icon className="size-4" />
              </Button>
              <div className="sm:col-span-4">
                <Input
                  placeholder="Note (why this target is pinned)"
                  value={r.note ?? ""}
                  onChange={(e) => updateRule(i, { note: e.target.value })}
                />
              </div>
            </div>
          ))}
          <div className="flex items-center gap-2">
            <Button
              variant="outline"
              size="sm"
              onClick={() => setRules((prev) => [...prev, { egress: "vpn", domain_suffix: [], ip_cidr: [] }])}
            >
              <PlusIcon className="size-4" />
              Add rule
            </Button>
            <Button size="sm" onClick={() => void saveRules()} disabled={savingRules}>
              {savingRules ? "Saving…" : "Save rules"}
            </Button>
          </div>
        </CardContent>
      </Card>

      {/* ---------------- browser ---------------- */}
      <Card className="mb-4 md:mb-6">
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <ShieldCheckIcon className="size-4" />
            Browser egress
          </CardTitle>
          <CardDescription>{browserHint}</CardDescription>
        </CardHeader>
        <CardContent>
          <Select value={status?.browser_egress ?? "auto"} onValueChange={(v) => void setBrowserEgress(v)}>
            <SelectTrigger className="w-full sm:w-72">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {BROWSER_EGRESS.map((b) => (
                <SelectItem key={b.value} value={b.value}>
                  {b.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </CardContent>
      </Card>

      {/* ---------------- probe ---------------- */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <GlobeIcon className="size-4" />
            Verify an egress path
          </CardTitle>
          <CardDescription>
            Sends a request through the given proxy and asks Mullvad whether the exit IP is one of its own. Works for
            any proxy you already run — for example the sing-box listener of an existing setup — and changes no state.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="flex flex-wrap items-end gap-3">
            <div className="min-w-[240px] flex-1">
              <Label className="text-xs text-muted-foreground">Proxy</Label>
              <Input
                className="mt-1 font-mono"
                placeholder="http://127.0.0.1:8888 (empty = the tunnel's own router)"
                value={probeProxy}
                onChange={(e) => setProbeProxy(e.target.value)}
              />
            </div>
            <Button variant="outline" onClick={() => void runProbe()} disabled={probing}>
              {probing ? "Probing…" : "Test egress"}
            </Button>
          </div>
          {probe ? (
            probe.error ? (
              <p className="text-sm text-red-600 dark:text-red-400">{probe.error}</p>
            ) : (
              <div className="flex flex-wrap items-center gap-2 text-sm">
                <span className="font-mono">{probe.ip}</span>
                <span>{[probe.city, probe.country].filter(Boolean).join(", ")}</span>
                <Badge
                  variant="outline"
                  className={cn(
                    probe.mullvad
                      ? "border-emerald-500/40 text-emerald-600 dark:text-emerald-400"
                      : "border-red-500/40 text-red-600 dark:text-red-400",
                  )}
                >
                  {probe.mullvad ? "Mullvad exit" : "not a Mullvad exit"}
                </Badge>
                <span className="text-xs text-muted-foreground">{probe.latency_ms} ms</span>
              </div>
            )
          ) : null}
        </CardContent>
      </Card>
    </div>
  );
}
