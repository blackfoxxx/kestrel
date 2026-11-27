"use client";

import * as React from "react";

import { CpuIcon, CrosshairIcon, FlaskConicalIcon, KeyboardIcon, KeyRoundIcon, RadioTowerIcon, RefreshCwIcon, SearchIcon, ShieldAlertIcon, TimerResetIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import { CHAT_SEND_MODE_OPTIONS, type ChatSendMode, setChatSendMode, useChatSendMode } from "@/lib/chat-send-mode";
import type { LeakAutoStatus, Settings } from "@/lib/types";

export default function SystemSettingsPage() {
  const [trafficCapture, setTrafficCapture] = React.useState(false);
  const [agentTrafficBinding, setAgentTrafficBinding] = React.useState(false);
  const [webSearch, setWebSearch] = React.useState(false);
  const [backend, setBackend] = React.useState("ddgs");
  const [braveKeySet, setBraveKeySet] = React.useState(false);
  const [braveKeyInput, setBraveKeyInput] = React.useState("");
  const [tavilyKeySet, setTavilyKeySet] = React.useState(false);
  const [tavilyKeyInput, setTavilyKeyInput] = React.useState("");
  const [savingTavilyKey, setSavingTavilyKey] = React.useState(false);
  const [proxyInput, setProxyInput] = React.useState("");
  const [savingProxy, setSavingProxy] = React.useState(false);
  const [globalProxyInput, setGlobalProxyInput] = React.useState("");
  const [savingGlobalProxy, setSavingGlobalProxy] = React.useState(false);
  const [testing, setTesting] = React.useState(false);
  const [loaded, setLoaded] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [savingKey, setSavingKey] = React.useState(false);
  const [pyInterp, setPyInterp] = React.useState("");
  const [workers, setWorkers] = React.useState("3");
  const [savingWorkers, setSavingWorkers] = React.useState(false);
  // Operation constraint injection scope (both on by default).
  const [injectPlanner, setInjectPlanner] = React.useState(true);
  const [injectWorker, setInjectWorker] = React.useState(true);
  // Experimental: noa context compaction (off by default).
  const [noaCompaction, setNoaCompaction] = React.useState(false);
  // Per-task cost budget (0 = off).
  const [budgetEur, setBudgetEur] = React.useState("0");
  const [budgetAction, setBudgetAction] = React.useState<"warn" | "pause">("warn");
  const [savingBudget, setSavingBudget] = React.useState(false);
  // RoE scope enforcement + declared tooling egress.
  const [roeMode, setRoeMode] = React.useState<"off" | "warn" | "deny" | "strict">("warn");
  const [roeAllow, setRoeAllow] = React.useState("");
  const [savingRoe, setSavingRoe] = React.useState(false);
  // Engagement posture: how hard the planner/worker prompts push.
  const [offenseLevel, setOffenseLevel] = React.useState<"standard" | "aggressive">("aggressive");
  const [savingOffense, setSavingOffense] = React.useState(false);
  // Timeout auto-resume: restart a task that hits its deadline, and how often.
  const [autoResume, setAutoResume] = React.useState(true);
  const [autoResumeMax, setAutoResumeMax] = React.useState("3");
  const [autoResumeDelay, setAutoResumeDelay] = React.useState("60");
  const [savingAutoResume, setSavingAutoResume] = React.useState(false);
  // Worker auto-resume: re-queue a run that ended blocked (failure) or stopped by
  // something outside the intent, instead of leaving the intent dead.
  const [workerResume, setWorkerResume] = React.useState(true);
  const [workerResumeMax, setWorkerResumeMax] = React.useState("2");
  const [workerResumeDelay, setWorkerResumeDelay] = React.useState("30");
  const [workerResumeKilled, setWorkerResumeKilled] = React.useState(false);
  const [savingWorkerResume, setSavingWorkerResume] = React.useState(false);
  // LeakRadar (leaked-credential discovery): the key is write-only, the budget is
  // the per-call spending cap for unlocks (0 = unlocking disabled).
  const [leakKeySet, setLeakKeySet] = React.useState(false);
  const [leakKeyInput, setLeakKeyInput] = React.useState("");
  const [leakEnabled, setLeakEnabled] = React.useState(true);
  const [leakMaxPoints, setLeakMaxPoints] = React.useState("0");
  const [savingLeak, setSavingLeak] = React.useState(false);
  // Automatic LeakRadar pipeline: discovery is free, unlock is bounded by a
  // per-task total, and validation hands the accounts to a worker.
  const [leakAuto, setLeakAuto] = React.useState(true);
  const [leakAutoUnlock, setLeakAutoUnlock] = React.useState(true);
  const [leakAutoValidate, setLeakAutoValidate] = React.useState(true);
  const [leakAutoBudget, setLeakAutoBudget] = React.useState("25");
  const [leakAutoInterval, setLeakAutoInterval] = React.useState("300");
  const [leakAutoRescan, setLeakAutoRescan] = React.useState("24");
  const [leakAutoStatus, setLeakAutoStatus] = React.useState<LeakAutoStatus | null>(null);
  const [sweepingLeak, setSweepingLeak] = React.useState(false);
  const [leakCheck, setLeakCheck] = React.useState<{ ok: boolean; text: string } | null>(null);
  // Pure frontend preference: bypasses /api/settings, reads and writes localStorage directly.
  const sendMode = useChatSendMode();

  const apply = React.useCallback((s: Settings) => {
    setTrafficCapture(!!s.traffic_capture);
    setAgentTrafficBinding(!!s.agent_traffic_binding);
    setWebSearch(!!s.web_search_enabled);
    setBackend(s.web_search_backend || "ddgs");
    setBraveKeySet(!!s.brave_key_set);
    setLeakKeySet(!!s.leakradar_key_set);
    setLeakEnabled(s.leakradar_enabled !== false);
    setLeakMaxPoints(String(s.leakradar_unlock_max_points ?? 0));
    setLeakAuto(s.leakradar_auto !== false);
    setLeakAutoUnlock(s.leakradar_auto_unlock !== false);
    setLeakAutoValidate(s.leakradar_auto_validate !== false);
    setLeakAutoBudget(String(s.leakradar_auto_task_budget ?? 25));
    setLeakAutoInterval(String(s.leakradar_auto_interval ?? 300));
    setLeakAutoRescan(String(s.leakradar_auto_rescan_hours ?? 24));
    setTavilyKeySet(!!s.tavily_key_set);
    setProxyInput(s.web_search_proxy ?? "");
    setGlobalProxyInput(s.global_proxy ?? "");
    setPyInterp(s.python_interpreter ?? "");
    setWorkers(String(s.workers ?? 3));
    setInjectPlanner(s.constraints_inject_planner !== false);
    setInjectWorker(s.constraints_inject_worker !== false);
    setNoaCompaction(!!s.noa_compaction);
    setBudgetEur(String(s.task_cost_budget_eur ?? 0));
    setBudgetAction(s.task_cost_budget_action === "pause" ? "pause" : "warn");
    setRoeMode(s.roe_enforcement === "off" || s.roe_enforcement === "deny" || s.roe_enforcement === "strict" ? s.roe_enforcement : "warn");
    setRoeAllow((s.roe_allow_hosts ?? []).join("\n"));
    setOffenseLevel(s.offense_level === "standard" ? "standard" : "aggressive");
    setAutoResume(s.timeout_auto_resume !== false);
    setAutoResumeMax(String(s.timeout_auto_resume_max ?? 3));
    setAutoResumeDelay(String(s.timeout_auto_resume_delay ?? 60));
    setWorkerResume(s.worker_auto_resume !== false);
    setWorkerResumeMax(String(s.worker_auto_resume_max ?? 2));
    setWorkerResumeDelay(String(s.worker_auto_resume_delay ?? 30));
    setWorkerResumeKilled(!!s.worker_auto_resume_killed);
  }, []);

  const saveWorkers = () => {
    const n = Number(workers);
    if (!Number.isInteger(n) || n <= 0) {
      toast.error("Concurrency must be an integer greater than 0");
      return;
    }
    setSavingWorkers(true);
    api
      .setSettings({ workers: n })
      .then((s) => {
        apply(s);
        toast.success("Saved the concurrent worker agent count (applies to tasks started afterwards)");
      })
      .catch((e) => toast.error("Save failed: " + (e as Error).message))
      .finally(() => setSavingWorkers(false));
  };

  const saveBudget = () => {
    const n = Number(budgetEur);
    if (!Number.isFinite(n) || n < 0) {
      toast.error("Cost budget must be a number of EUR, 0 to disable");
      return;
    }
    setSavingBudget(true);
    api
      .setSettings({ task_cost_budget_eur: n, task_cost_budget_action: budgetAction })
      .then((s) => {
        apply(s);
        toast.success(n > 0 ? `Saved the per-task cost budget (€${n} · ${budgetAction})` : "Cost budget disabled");
      })
      .catch((e) => toast.error("Save failed: " + (e as Error).message))
      .finally(() => setSavingBudget(false));
  };

  const saveRoe = () => {
    setSavingRoe(true);
    api
      .setSettings({ roe_enforcement: roeMode, roe_allow_hosts: roeAllow.split(/[\s,]+/).filter(Boolean) })
      .then((s) => {
        apply(s);
        toast.success(`Saved scope enforcement (${roeMode})`);
      })
      .catch((e) => toast.error("Save failed: " + (e as Error).message))
      .finally(() => setSavingRoe(false));
  };

  const saveOffense = () => {
    setSavingOffense(true);
    api
      .setSettings({ offense_level: offenseLevel })
      .then((s) => {
        apply(s);
        toast.success(`Saved engagement posture (${offenseLevel})`);
      })
      .catch((e) => toast.error("Save failed: " + (e as Error).message))
      .finally(() => setSavingOffense(false));
  };

  const saveAutoResume = () => {
    const max = Number(autoResumeMax);
    const delay = Number(autoResumeDelay);
    if (!Number.isInteger(max) || max < 0) {
      toast.error("Automatic restarts must be a whole number (0 = unlimited)");
      return;
    }
    if (!Number.isInteger(delay) || delay < 0 || delay > 3600) {
      toast.error("Restart delay must be 0-3600 seconds");
      return;
    }
    setSavingAutoResume(true);
    api
      .setSettings({
        timeout_auto_resume: autoResume,
        timeout_auto_resume_max: max,
        timeout_auto_resume_delay: delay,
      })
      .then((s) => {
        apply(s);
        toast.success(
          autoResume
            ? `Saved timeout auto-resume (max ${max === 0 ? "unlimited" : max} restarts, ${delay}s cool-down)`
            : "Timeout auto-resume disabled",
        );
      })
      .catch((e) => toast.error("Save failed: " + (e as Error).message))
      .finally(() => setSavingAutoResume(false));
  };

  const saveWorkerResume = () => {
    const max = Number(workerResumeMax);
    const delay = Number(workerResumeDelay);
    if (!Number.isFinite(max) || max < 0 || max > 20) {
      toast.error("Attempts per intent must be between 0 and 20 (0 = off)");
      return;
    }
    if (!Number.isFinite(delay) || delay < 0 || delay > 1800) {
      toast.error("Backoff must be between 0 and 1800 seconds");
      return;
    }
    setSavingWorkerResume(true);
    api
      .setSettings({
        worker_auto_resume: workerResume,
        worker_auto_resume_max: max,
        worker_auto_resume_delay: delay,
        worker_auto_resume_killed: workerResumeKilled,
      })
      .then((s) => {
        apply(s);
        toast.success(
          workerResume && max > 0
            ? `Saved worker auto-resume (up to ${max} attempt(s) per intent, first retry after ${delay}s)`
            : "Worker auto-resume disabled",
        );
      })
      .catch((e) => toast.error("Save failed: " + (e as Error).message))
      .finally(() => setSavingWorkerResume(false));
  };

  const savePython = () => {
    setSaving(true);
    api
      .setSettings({ python_interpreter: pyInterp.trim() })
      .then((s) => {
        apply(s);
        toast.success("Saved Python interpreter config");
      })
      .catch((e) => toast.error("Save failed: " + (e as Error).message))
      .finally(() => setSaving(false));
  };
  const detectPython = () => {
    setSaving(true);
    api
      .detectPython()
      .then((r) => setPyInterp(r.python_interpreter))
      .catch(() => undefined)
      .finally(() => setSaving(false));
  };

  React.useEffect(() => {
    api
      .settings()
      .then(apply)
      .catch(() => undefined)
      .finally(() => setLoaded(true));
    api
      .leakradarAuto()
      .then(setLeakAutoStatus)
      .catch(() => undefined);
  }, [apply]);

  const toggleTraffic = (v: boolean) => {
    setTrafficCapture(v); // optimistic
    setSaving(true);
    api
      .setSettings({ traffic_capture: v })
      .then(apply)
      .catch(() => setTrafficCapture(!v)) // revert on failure
      .finally(() => setSaving(false));
  };

  const toggleInjectPlanner = (v: boolean) => {
    setInjectPlanner(v); // optimistic
    api
      .setSettings({ constraints_inject_planner: v })
      .then(apply)
      .catch(() => setInjectPlanner(!v)); // revert on failure
  };

  const toggleAgentTrafficBinding = (v: boolean) => {
    setAgentTrafficBinding(v);
    setSaving(true);
    api
      .setSettings({ agent_traffic_binding: v })
      .then((s) => {
        apply(s);
        toast.success(v ? "Enabled automatic agent traffic binding" : "Disabled automatic agent traffic binding");
      })
      .catch((e) => {
        setAgentTrafficBinding(!v);
        toast.error(`Save failed: ${(e as Error).message}`);
      })
      .finally(() => setSaving(false));
  };

  const toggleInjectWorker = (v: boolean) => {
    setInjectWorker(v); // optimistic
    api
      .setSettings({ constraints_inject_worker: v })
      .then(apply)
      .catch(() => setInjectWorker(!v)); // revert on failure
  };

  const toggleNoaCompaction = (v: boolean) => {
    setNoaCompaction(v); // optimistic
    api
      .setSettings({ noa_compaction: v })
      .then((s) => {
        apply(s);
        toast.success(v ? "Enabled noa context compaction (applies to runs started afterwards)" : "Disabled noa context compaction (built-in compaction restored)");
      })
      .catch((e) => {
        setNoaCompaction(!v); // revert on failure
        toast.error(`Save failed: ${(e as Error).message}`);
      });
  };

  // Persist a web-search patch (enable and/or backend). Optimistic with refetch.
  const saveWebSearch = (patch: Partial<Settings>) => {
    setSaving(true);
    api
      .setSettings(patch)
      .then((s) => {
        apply(s);
        toast.success("Saved web search config");
      })
      .catch((e) => {
        toast.error("Save failed: " + (e as Error).message);
        api
          .settings()
          .then(apply)
          .catch(() => undefined);
      })
      .finally(() => setSaving(false));
  };

  const runLeakSweep = () => {
    setSweepingLeak(true);
    api
      .runLeakradarAuto()
      .then(() => {
        toast.success("Sweep started: each live task's domains are searched for free and unlocked within its budget");
        window.setTimeout(() => {
          api.leakradarAuto().then(setLeakAutoStatus).catch(() => undefined);
        }, 4000);
      })
      .catch((e) => toast.error("Sweep failed to start: " + (e as Error).message))
      .finally(() => setSweepingLeak(false));
  };

  const saveLeakradar = () => {
    const max = Number(leakMaxPoints);
    if (!Number.isFinite(max) || max < 0 || max > 5000) {
      toast.error("Max points per unlock must be between 0 and 5000 (0 = unlocking disabled)");
      return;
    }
    const budget = Number(leakAutoBudget);
    if (!Number.isFinite(budget) || budget < 0 || budget > 5000) {
      toast.error("The per-task budget must be between 0 and 5000 (0 = never auto-unlock)");
      return;
    }
    const interval = Number(leakAutoInterval);
    if (!Number.isFinite(interval) || interval < 60 || interval > 86400) {
      toast.error("The sweep interval must be between 60 and 86400 seconds");
      return;
    }
    if (leakAuto && leakAutoUnlock && budget > 0 && max === 0) {
      toast.error("Unlocking is disabled by the per-call cap of 0. Set it above 0, or turn off automatic unlocking.");
      return;
    }
    const rescan = Number(leakAutoRescan);
    if (!Number.isFinite(rescan) || rescan < 1 || rescan > 720) {
      toast.error("The rescan window must be between 1 and 720 hours");
      return;
    }
    const patch: Partial<Settings> = {
      leakradar_enabled: leakEnabled,
      leakradar_unlock_max_points: max,
      leakradar_auto: leakAuto,
      leakradar_auto_unlock: leakAutoUnlock,
      leakradar_auto_validate: leakAutoValidate,
      leakradar_auto_task_budget: budget,
      leakradar_auto_interval: interval,
      leakradar_auto_rescan_hours: rescan,
    };
    if (leakKeyInput.trim() !== "") patch.leakradar_api_key = leakKeyInput.trim();
    setSavingLeak(true);
    api
      .setSettings(patch)
      .then((s) => {
        apply(s);
        setLeakKeyInput("");
        toast.success("Saved LeakRadar settings");
        api.leakradarAuto().then(setLeakAutoStatus).catch(() => undefined);
      })
      .catch((e) => toast.error("Save failed: " + (e as Error).message))
      .finally(() => setSavingLeak(false));
  };

  const testLeakradar = () => {
    setLeakCheck(null);
    api
      .leakradarUsage()
      .then((u) => {
        if (!u.key_set) {
          setLeakCheck({ ok: false, text: "No API key stored yet" });
          return;
        }
        if (u.ok) {
          const bal = typeof u.points === "number" ? ` · ${u.points} points` : "";
          setLeakCheck({
            ok: true,
            text: `Connected — plan ${u.plan ?? "?"}${u.is_paid ? "" : " (free)"}${bal}${u.account ? ` · ${u.account}` : ""}`,
          });
        } else {
          setLeakCheck({ ok: false, text: u.error ?? "Key rejected" });
        }
      })
      .catch((e) => setLeakCheck({ ok: false, text: (e as Error).message }));
  };

  const saveBraveKey = () => {
    setSavingKey(true);
    api
      .setSettings({ brave_search_api_key: braveKeyInput })
      .then((s) => {
        apply(s);
        setBraveKeyInput("");
        toast.success("Saved Brave API Key");
      })
      .catch((e) => toast.error("Save failed: " + (e as Error).message))
      .finally(() => setSavingKey(false));
  };

  const saveTavilyKey = () => {
    setSavingTavilyKey(true);
    api
      .setSettings({ tavily_search_api_key: tavilyKeyInput })
      .then((s) => {
        apply(s);
        setTavilyKeyInput("");
        toast.success("Saved Tavily API Key");
      })
      .catch((e) => toast.error("Save failed: " + (e as Error).message))
      .finally(() => setSavingTavilyKey(false));
  };

  const saveProxy = () => {
    setSavingProxy(true);
    api
      .setSettings({ web_search_proxy: proxyInput.trim() })
      .then((s) => {
        apply(s);
        toast.success(proxyInput.trim() ? "Saved egress proxy" : "Cleared egress proxy (direct connection)");
      })
      .catch((e) => toast.error("Save failed: " + (e as Error).message))
      .finally(() => setSavingProxy(false));
  };

  const saveGlobalProxy = () => {
    setSavingGlobalProxy(true);
    api
      .setSettings({ global_proxy: globalProxyInput.trim() })
      .then((s) => {
        apply(s);
        toast.success(globalProxyInput.trim() ? "Saved global proxy" : "Cleared global proxy (direct connection)");
      })
      .catch((e) => toast.error("Save failed: " + (e as Error).message))
      .finally(() => setSavingGlobalProxy(false));
  };

  // Run a real "test" search ("test") against the CURRENT form values (backend +
  // proxy + entered key), falling back to saved values server-side. Toasts result.
  const runTest = () => {
    setTesting(true);
    api
      .testWebSearch({
        web_search_backend: backend,
        web_search_proxy: proxyInput.trim(),
        brave_search_api_key: braveKeyInput,
        tavily_search_api_key: tavilyKeyInput,
      })
      .then((r) => {
        if (r.ok) toast.success(`Search test succeeded · ${r.backend} returned ${r.count} results`);
        else toast.error("Search test failed: " + (r.error || "unknown error"));
      })
      .catch((e) => toast.error("Search test failed: " + (e as Error).message))
      .finally(() => setTesting(false));
  };

  // brave-free selected but no key stored and none being entered → tool stays off.
  const braveNeedsKey = webSearch && backend === "brave-free" && !braveKeySet;

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">System settings</h1>
        <p className="text-muted-foreground text-sm">Global runtime switches</p>
      </div>

      {/* Multi-column instead of grid: the web search card is several times taller than the others and
          its height varies with the selected backend (brave/tavily key inputs are conditional). A grid
          would stretch the row to the tallest card and leave blank space beside the others, while columns
          balance-fill by content height. Card spacing uses mb rather than gap — in a multi-column layout
          column-gap only covers the gaps between columns; row spacing must come from the children. */}
      <div className="columns-1 gap-4 md:gap-6 lg:columns-2">
        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              Traffic capture
            </CardTitle>
            <CardDescription>
              When enabled, every agent's HTTP traffic is stored in full through the recording proxy, and agents are injected with the traffic_search / traffic_get
              tools and proxy configuration (the prompt includes proxy notes).
              <br />
              When off (default) no traffic is recorded: the agent
              does <b>not</b> receive proxy configuration or traffic tools, and the prompt contains <b>no</b> proxy-related content. Agents are rebuilt immediately after switching.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="traffic-capture" className="text-sm font-normal text-muted-foreground">
              {trafficCapture ? "On · recording traffic and injecting proxy" : "Off · no recording, no proxy injection"}
            </Label>
            <Switch
              id="traffic-capture"
              checked={trafficCapture}
              disabled={!loaded || saving}
              onCheckedChange={toggleTraffic}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              Automatic agent traffic binding
            </CardTitle>
            <CardDescription id="agent-traffic-binding-description">
              Off by default. When enabled, the report agent triggered on vulnerability creation reviews existing HTTP requests/responses and links the matching traffic before writing the report.
              <b>Reading packets and the extra tool calls increase token consumption.</b>
              <br />
              Reporting still works for TCP, uncaptured traffic, or when no traffic matches. This switch does not affect traffic capture, manual binding, or viewing saved evidence. It takes effect for the
              next round of agents; once disabled, new automatic bindings are rejected immediately.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="agent-traffic-binding" className="text-sm font-normal text-muted-foreground">
              {agentTrafficBinding ? "On · increases token consumption" : "Off · manual binding still available"}
            </Label>
            <Switch
              id="agent-traffic-binding"
              aria-describedby="agent-traffic-binding-description"
              checked={agentTrafficBinding}
              disabled={!loaded || saving}
              onCheckedChange={toggleAgentTrafficBinding}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              Global proxy
            </CardTitle>
            <CardDescription>
              All agents' <b>target traffic</b> egresses through this proxy (hide the source IP / use a jump host). Supports <b>http / https / socks5</b>, optionally with{" "}
              <code>user:pass</code> authentication. Empty = direct connection.
              <br />
              With <b>traffic capture</b> on, it acts as the recording proxy's <b>upstream</b> (traffic is still stored in full, then egresses through this proxy); with capture off, it is injected directly into
              the agent's bash / WebFetch egress. Independent of the web search proxy and the LLM proxy.
              <br />
              <b>Note</b>: with <b>capture off</b>, socks5 relies on each CLI tool honoring <code>ALL_PROXY</code> (curl
              works; some tools may ignore it). If you mainly use socks5, enable traffic capture — on that path the MITM
              does the dialing itself, invisible to tools and reliably effective.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-2">
            <Label htmlFor="global-proxy" className="text-sm font-normal text-muted-foreground">
              Proxy address
            </Label>
            <div className="flex items-center gap-2">
              <Input
                id="global-proxy"
                autoComplete="off"
                placeholder="socks5://user:pass@host:1080 or http://host:port (empty = direct)"
                value={globalProxyInput}
                disabled={!loaded || savingGlobalProxy}
                onChange={(e) => setGlobalProxyInput(e.target.value)}
              />
              <Button type="button" onClick={saveGlobalProxy} disabled={!loaded || savingGlobalProxy}>
                Save
              </Button>
            </div>
            <p className="text-muted-foreground text-xs">
              {globalProxyInput.trim() ? "Configured · all target traffic egresses through this proxy" : "Not configured · target traffic egresses directly"}
            </p>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" />
              Operation constraint injection
            </CardTitle>
            <CardDescription>
              When enabled, each task's <b>operation constraints</b> (the allow/deny entries maintained under "Operation constraints" in the task overview) are spliced into the corresponding agent's
              system prompt to bound the exploration scope (e.g. "only test the current port", "no brute forcing").
              <br />
              You can control injection into the <b>planner</b> and the <b>worker</b> separately
              ; both are on by default. Switching takes effect immediately (read on the next turn) without rebuilding agents. When off, the agent no longer sees the constraints.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="inject-planner" className="text-sm font-normal text-muted-foreground">
                Inject into planner{injectPlanner ? " · On" : " · Off"}
              </Label>
              <Switch
                id="inject-planner"
                checked={injectPlanner}
                disabled={!loaded}
                onCheckedChange={toggleInjectPlanner}
              />
            </div>
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="inject-worker" className="text-sm font-normal text-muted-foreground">
                Inject into worker{injectWorker ? " · On" : " · Off"}
              </Label>
              <Switch
                id="inject-worker"
                checked={injectWorker}
                disabled={!loaded}
                onCheckedChange={toggleInjectWorker}
              />
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <FlaskConicalIcon className="size-4" />
              Experimental features
            </CardTitle>
            <CardDescription>
              Mechanisms still being validated, off by default. They may change agent behavior or affect stability; enable only after understanding the impact.
              <br />
              <b>noa context compaction</b>: the model actively compacts long conversation history (norma v0.4.0). When enabled, the four agent types integrated into the platform (
              <b>planner / worker / main agent / chat</b>) switch to noa-managed context in place of the built-in compaction,
              and the pre-compaction originals are archived under the task working directory for later review. Switching takes effect immediately (for runs started afterwards) without rebuilding agents;
              when disabled, the built-in compaction is restored immediately.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="noa-compaction" className="text-sm font-normal text-muted-foreground">
              noa context compaction{noaCompaction ? " · On" : " · Off"}
            </Label>
            <Switch
              id="noa-compaction"
              checked={noaCompaction}
              disabled={!loaded}
              onCheckedChange={toggleNoaCompaction}
            />
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <KeyRoundIcon className="size-4" />
              LeakRadar (leaked accounts)
            </CardTitle>
            <CardDescription>
              Leaked-credential discovery for a target domain, used in the recon/OSINT phase: search an authorized domain's exposure for
              free, unlock the accounts worth testing (1 point per record), and record which logins actually work. Results live on the
              task page under <b>Leaked accounts</b>; a working account becomes a verified credential.
              <br />
              The key is stored encrypted with the platform's credential key and is never returned to the browser. Get one from
              LeakRadar → Settings → API key (a paid plan is required for unlocking; searching works on a free account).
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="leakradar-enabled" className="text-sm font-normal text-muted-foreground">
                Enable LeakRadar tools for agents
              </Label>
              <Switch
                id="leakradar-enabled"
                checked={leakEnabled}
                disabled={!loaded || savingLeak}
                onCheckedChange={setLeakEnabled}
              />
            </div>
            <div className="flex flex-col gap-2 border-t pt-3">
              <Label htmlFor="leakradar-key" className="text-sm font-normal text-muted-foreground">
                API key
                {leakKeySet && <span className="ml-2 text-xs text-emerald-500">Configured</span>}
              </Label>
              <div className="flex items-center gap-2">
                <Input
                  id="leakradar-key"
                  type="password"
                  autoComplete="off"
                  placeholder={leakKeySet ? "Configured (leave empty to keep)" : "Paste the LeakRadar API key"}
                  value={leakKeyInput}
                  disabled={!loaded || savingLeak}
                  onChange={(e) => setLeakKeyInput(e.target.value)}
                />
                <Button type="button" variant="outline" onClick={testLeakradar} disabled={!loaded || !leakKeySet}>
                  Test
                </Button>
              </div>
              {leakCheck && (
                <p className={`text-xs ${leakCheck.ok ? "text-emerald-500" : "text-red-500"}`}>{leakCheck.text}</p>
              )}
            </div>
            <div className="flex flex-wrap items-end gap-3 border-t pt-3">
              <div className="flex flex-col gap-1">
                <Label htmlFor="leakradar-max-points" className="text-xs font-normal text-muted-foreground">
                  Max points per unlock (0 = unlocking disabled)
                </Label>
                <Input
                  id="leakradar-max-points"
                  className="w-32"
                  inputMode="numeric"
                  value={leakMaxPoints}
                  disabled={!loaded || savingLeak}
                  onChange={(e) => setLeakMaxPoints(e.target.value)}
                />
              </div>
              <Button onClick={saveLeakradar} disabled={!loaded || savingLeak}>
                Save
              </Button>
              <Button variant="outline" onClick={runLeakSweep} disabled={!loaded || !leakKeySet || sweepingLeak}>
                <RefreshCwIcon className={`size-4 ${sweepingLeak ? "animate-spin" : ""}`} />
                Sweep now
              </Button>
              <span className="text-muted-foreground text-xs">
                A hard cap per unlock call: agents cannot spend more than this on their own. Applies immediately.
              </span>
            </div>

            <div className="flex flex-col gap-3 border-t pt-3">
              <div className="flex items-start justify-between gap-4">
                <div>
                  <Label htmlFor="leakradar-auto" className="text-sm font-normal text-muted-foreground">
                    Automatic discovery
                  </Label>
                  <p className="text-xs text-muted-foreground">
                    Derive each live task's domains from its own assets (goal text only while a task has no domain assets yet), search them for
                    free, unlock within the budget below, and hand the accounts to a worker that logs in and records whether they still work.
                    No domain to type, nothing to press.
                  </p>
                </div>
                <Switch id="leakradar-auto" checked={leakAuto} disabled={!loaded || savingLeak} onCheckedChange={setLeakAuto} />
              </div>
              <div className="flex items-center justify-between gap-4">
                <Label htmlFor="leakradar-auto-unlock" className="text-sm font-normal text-muted-foreground">
                  Unlock automatically, within the budget
                </Label>
                <Switch
                  id="leakradar-auto-unlock"
                  checked={leakAutoUnlock}
                  disabled={!loaded || savingLeak || !leakAuto}
                  onCheckedChange={setLeakAutoUnlock}
                />
              </div>
              <div className="flex items-center justify-between gap-4">
                <Label htmlFor="leakradar-auto-validate" className="text-sm font-normal text-muted-foreground">
                  Test the accounts automatically (a worker tries the login)
                </Label>
                <Switch
                  id="leakradar-auto-validate"
                  checked={leakAutoValidate}
                  disabled={!loaded || savingLeak || !leakAuto}
                  onCheckedChange={setLeakAutoValidate}
                />
              </div>
              <div className="flex flex-wrap items-end gap-3">
                <div className="flex flex-col gap-1">
                  <Label htmlFor="leakradar-auto-budget" className="text-xs font-normal text-muted-foreground">
                    Points per task (total)
                  </Label>
                  <Input
                    id="leakradar-auto-budget"
                    className="w-28"
                    inputMode="numeric"
                    value={leakAutoBudget}
                    disabled={!loaded || savingLeak || !leakAuto}
                    onChange={(e) => setLeakAutoBudget(e.target.value)}
                  />
                </div>
                <div className="flex flex-col gap-1">
                  <Label htmlFor="leakradar-auto-interval" className="text-xs font-normal text-muted-foreground">
                    Sweep every (s)
                  </Label>
                  <Input
                    id="leakradar-auto-interval"
                    className="w-28"
                    inputMode="numeric"
                    value={leakAutoInterval}
                    disabled={!loaded || savingLeak || !leakAuto}
                    onChange={(e) => setLeakAutoInterval(e.target.value)}
                  />
                </div>
                <div className="flex flex-col gap-1">
                  <Label htmlFor="leakradar-auto-rescan" className="text-xs font-normal text-muted-foreground">
                    Rescan every (h)
                  </Label>
                  <Input
                    id="leakradar-auto-rescan"
                    className="w-28"
                    inputMode="numeric"
                    value={leakAutoRescan}
                    disabled={!loaded || savingLeak || !leakAuto}
                    onChange={(e) => setLeakAutoRescan(e.target.value)}
                  />
                </div>
              </div>
              <p className="text-xs text-muted-foreground">
                The per-task total is the real cap — a task cannot drift past it by sweeping repeatedly. Searching is always free.
                {typeof leakAutoStatus?.last_sweep_ago_seconds === "number" &&
                  ` Last sweep: ${agoLabel(leakAutoStatus.last_sweep_ago_seconds)} ago.`}
              </p>
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <SearchIcon className="size-4" />
              Web search
            </CardTitle>
            <CardDescription>
              This is the web search <b>master switch + source config</b>. Only when it is enabled can <b>each agent's config</b> separately choose whether to enable
              <b>web_search</b> (returns only titles/links/snippets without fetching bodies; fetching is handled by WebFetch). Web search does <b>not</b> go through
              the recording proxy and is independent of traffic capture.
              <br />
              Sources: <b>DuckDuckGo (ddgs)</b> (no key needed), <b>Brave (free tier)</b> (requires a Brave API Key),{" "}
              <b>Tavily</b> (requires a Tavily API Key) or <b>DeepSeek</b> (reuses the current LLM config). When the master switch is off, the
              per-agent web search switches are unavailable.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-4">
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="web-search" className="text-sm font-normal text-muted-foreground">
                {webSearch ? "Master switch on · can be enabled per agent config" : "Off · agents cannot enable web search"}
              </Label>
              <Switch
                id="web-search"
                checked={webSearch}
                disabled={!loaded || saving}
                onCheckedChange={(v) => {
                  setWebSearch(v); // optimistic
                  saveWebSearch({ web_search_enabled: v });
                }}
              />
            </div>

            {webSearch && (
              <div className="flex items-center justify-between gap-4">
                <Label className="text-sm font-normal text-muted-foreground">Search source</Label>
                <Select
                  value={backend}
                  disabled={!loaded || saving}
                  onValueChange={(v) => {
                    setBackend(v); // optimistic
                    saveWebSearch({ web_search_backend: v });
                  }}
                >
                  <SelectTrigger className="w-48 shrink-0">
                    <SelectValue placeholder="Choose a source" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="ddgs">DuckDuckGo (ddgs · free, no key)</SelectItem>
                    <SelectItem value="brave-free">Brave (free tier · requires key)</SelectItem>
                    <SelectItem value="tavily">Tavily (requires key)</SelectItem>
                    <SelectItem value="deepseek">DeepSeek (official)</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            )}

            {webSearch && backend === "deepseek" && (
              <div className="border-border/60 bg-muted/30 flex flex-col gap-2 rounded-md border p-3">
                <p className="text-sm font-medium">DeepSeek official web search</p>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  This source directly reuses the <b>currently active LLM config</b>. It therefore
                  supports <b>official DeepSeek models only</b>, and that config <b>must use the anthropic protocol</b>
                  — DeepSeek's OpenAI-protocol endpoint does not support server-side search. This source may stop working after switching LLM configs.
                </p>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  Unlike other sources, the search runs <b>server-side on DeepSeek</b>: each search consumes an extra model call (incurring token
                  costs), search requests <b>do not go through the egress proxy above</b> and are <b>not recorded as traffic</b>; results contain <b>titles and links only</b>
                  (no snippets); use WebFetch when you need the page body.
                </p>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  Verify these conditions yourself; the system does not block on them. Use the "Test search" button below to run a real search and check.
                </p>
              </div>
            )}

            {webSearch && backend === "brave-free" && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="brave-key" className="text-sm font-normal text-muted-foreground">
                  Brave Search API Key
                  {braveKeySet && <span className="ml-2 text-xs text-emerald-500">Configured</span>}
                </Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="brave-key"
                    type="password"
                    autoComplete="off"
                    placeholder={braveKeySet ? "Configured (leave empty to keep)" : "Enter Brave API Key"}
                    value={braveKeyInput}
                    disabled={!loaded || savingKey}
                    onChange={(e) => setBraveKeyInput(e.target.value)}
                  />
                  <Button
                    type="button"
                    onClick={saveBraveKey}
                    disabled={!loaded || savingKey || braveKeyInput.trim() === ""}
                  >
                    Save
                  </Button>
                </div>
                {braveNeedsKey && (
                  <p className="text-xs text-amber-500">
                    Brave is selected but no key is configured — the search tool stays disabled until you save one.
                  </p>
                )}
                <p className="text-muted-foreground text-xs">
                  The free tier allows about 2,000 queries/month. Get a key at https://brave.com/search/api/.
                </p>
              </div>
            )}

            {webSearch && backend === "tavily" && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="tavily-key" className="text-sm font-normal text-muted-foreground">
                  Tavily Search API Key
                  {tavilyKeySet && <span className="ml-2 text-xs text-emerald-500">Configured</span>}
                </Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="tavily-key"
                    type="password"
                    autoComplete="off"
                    placeholder={tavilyKeySet ? "Configured (leave empty to keep)" : "Enter Tavily API Key (tvly-…)"}
                    value={tavilyKeyInput}
                    disabled={!loaded || savingTavilyKey}
                    onChange={(e) => setTavilyKeyInput(e.target.value)}
                  />
                  <Button
                    type="button"
                    onClick={saveTavilyKey}
                    disabled={!loaded || savingTavilyKey || tavilyKeyInput.trim() === ""}
                  >
                    Save
                  </Button>
                </div>
                {webSearch && backend === "tavily" && !tavilyKeySet && (
                  <p className="text-xs text-amber-500">
                    Tavily is selected but no key is configured — the search tool stays disabled until you save one.
                  </p>
                )}
                <p className="text-muted-foreground text-xs">Register and get an API key at https://tavily.com.</p>
              </div>
            )}

            {webSearch && (
              <div className="flex flex-col gap-2">
                <Label htmlFor="ws-proxy" className="text-sm font-normal text-muted-foreground">
                  Egress proxy (optional)
                </Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="ws-proxy"
                    autoComplete="off"
                    placeholder="http://host:port or socks5://host:port (empty = direct)"
                    value={proxyInput}
                    disabled={!loaded || savingProxy}
                    onChange={(e) => setProxyInput(e.target.value)}
                  />
                  <Button type="button" onClick={saveProxy} disabled={!loaded || savingProxy}>
                    Save
                  </Button>
                </div>
                <p className="text-muted-foreground text-xs">
                  A dedicated egress proxy used only to reach search endpoints (VPN/SOCKS etc.). Unrelated to the traffic-recording MITM proxy; use it to reach endpoints when the network is blocked.
                </p>
              </div>
            )}

            {webSearch && (
              <div className="flex items-center justify-between gap-4 border-t pt-4">
                <p className="text-muted-foreground text-xs">
                  Run a real "test" search with the current config (source + proxy + key) to verify it works.
                </p>
                <Button
                  type="button"
                  variant="outline"
                  onClick={runTest}
                  disabled={!loaded || testing}
                  className="shrink-0"
                >
                  {testing ? "Testing…" : "Test search"}
                </Button>
              </div>
            )}
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RadioTowerIcon className="size-4" />
              Custom scripts · Python interpreter
            </CardTitle>
            <CardDescription>
              Custom <b>script</b> tools run Python with it. Auto-detected at startup (python3 first); you can enter an absolute path to a venv /
              specific version here; leave empty to auto-detect at runtime.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex items-center gap-2">
              <Input
                className="font-mono text-sm"
                placeholder="/usr/bin/python3 (empty = auto-detect)"
                value={pyInterp}
                disabled={!loaded || saving}
                onChange={(e) => setPyInterp(e.target.value)}
              />
              <Button variant="outline" onClick={detectPython} disabled={!loaded || saving}>
                Re-detect
              </Button>
              <Button onClick={savePython} disabled={!loaded || saving}>
                Save
              </Button>
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <CpuIcon className="size-4" />
              Work concurrency · worker agent count
            </CardTitle>
            <CardDescription>
              The number of worker agents running concurrently per task (default 3). Higher values mean more parallel probing and higher consumption. Changes
              <b>apply to tasks started afterwards</b>; running tasks are unaffected.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex items-center gap-2">
              <Input
                type="number"
                min={1}
                className="w-32 font-mono text-sm"
                placeholder="3"
                value={workers}
                disabled={!loaded || savingWorkers}
                onChange={(e) => setWorkers(e.target.value)}
              />
              <Button onClick={saveWorkers} disabled={!loaded || savingWorkers}>
                Save
              </Button>
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <CpuIcon className="size-4" />
              Per-task cost budget
            </CardTitle>
            <CardDescription>
              Ceiling on what one task may spend on LLM calls, in EUR. Spend is priced from the per-profile prices on the LLM page and read from the
              always-on usage ledger, so it covers every lane (planner, worker, main agent) rather than a single turn.
              <br />
              <b>0 disables the guard.</b> <b>warn</b> records a notice in the task trace and keeps going; <b>pause</b> stops the task the same way a
              manual pause does — nothing is lost, and resuming continues where it left off. Checked once a minute, and it applies to running tasks.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <Input
                type="number"
                min={0}
                step="0.5"
                className="w-32 font-mono text-sm"
                placeholder="0"
                value={budgetEur}
                disabled={!loaded || savingBudget}
                onChange={(e) => setBudgetEur(e.target.value)}
              />
              <span className="text-sm text-muted-foreground">EUR per task</span>
              <Select value={budgetAction} onValueChange={(v) => setBudgetAction(v as "warn" | "pause")} disabled={!loaded || savingBudget}>
                <SelectTrigger className="w-40">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="warn">warn only</SelectItem>
                  <SelectItem value="pause">pause the task</SelectItem>
                </SelectContent>
              </Select>
              <Button onClick={saveBudget} disabled={!loaded || savingBudget}>
                Save
              </Button>
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <CrosshairIcon className="size-4" />
              Engagement posture
            </CardTitle>
            <CardDescription>
              How hard the planner and worker prompts push inside the RoE. This is a code-owned tail appended to the system prompt, so a
              database prompt edit cannot silently make the platform timid.
              <br />
              <b>standard</b> probes, confirms and moves on. <b>aggressive</b> treats an edge refusal as a routing problem first (rotate the
              exit, then retry), runs 2-3 materially different probes per intent, chains confirmed entry points in the same round, and
              prioritizes the bug classes scanners miss: state-machine abuse, parser differentials, races, and client-trusted values.
              The boundaries do not move — scope, non-destructive defaults and evidence requirements are unchanged.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-wrap items-center gap-2">
            <Select value={offenseLevel} onValueChange={(v) => setOffenseLevel(v as "standard" | "aggressive")} disabled={!loaded || savingOffense}>
              <SelectTrigger className="w-52">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="aggressive">aggressive (default)</SelectItem>
                <SelectItem value="standard">standard</SelectItem>
              </SelectContent>
            </Select>
            <Button onClick={saveOffense} disabled={!loaded || savingOffense}>
              Save
            </Button>
            <span className="text-muted-foreground text-xs">
              Applies from the next planning round of running tasks; no restart needed.
            </span>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <ShieldAlertIcon className="size-4" />
              Scope enforcement (RoE)
            </CardTitle>
            <CardDescription>
              What happens when a tool call targets a host that is not in the task&apos;s registered scope.
              <br />
              <b>warn</b> logs it in the task trace and keeps going (the default, and what lets an agent wander to unrelated services);
              <b> deny</b> blocks the call immediately with the reason — no approval round-trip, so an unattended task cannot wait out a
              timeout; <b>strict</b> routes it through manual approval, which stalls when nobody is watching; <b>off</b> disables the check.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <Select value={roeMode} onValueChange={(v) => setRoeMode(v as "off" | "warn" | "deny" | "strict")} disabled={!loaded || savingRoe}>
                <SelectTrigger className="w-40">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="warn">warn only</SelectItem>
                  <SelectItem value="deny">deny (block)</SelectItem>
                  <SelectItem value="strict">strict (ask)</SelectItem>
                  <SelectItem value="off">off</SelectItem>
                </SelectContent>
              </Select>
              <Button onClick={saveRoe} disabled={!loaded || savingRoe}>
                Save
              </Button>
            </div>
            <div className="flex flex-col gap-2 border-t pt-3">
              <Label htmlFor="roe-allow" className="text-sm font-normal text-muted-foreground">
                Tooling egress allowlist (one host suffix per line)
              </Label>
              <Textarea
                id="roe-allow"
                className="min-h-20 font-mono text-xs"
                placeholder={"github.com\nraw.githubusercontent.com\npypi.org"}
                value={roeAllow}
                disabled={!loaded || savingRoe}
                onChange={(e) => setRoeAllow(e.target.value)}
              />
              <p className="text-muted-foreground text-xs">
                Hosts here are never treated as engagement targets: package mirrors, code hosts, the VPN probe. Use it for the infrastructure you
                deliberately pull tooling from, not for proxies or temp-mail services — those are how a task talks itself out of testing the target.
              </p>
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <TimerResetIcon className="size-4" />
              Timeout auto-resume
            </CardTitle>
            <CardDescription>
              When a task reaches its wall-clock budget, the engine wraps up the running workers, runs one final planning round and stops the task
              as <b>timeout</b>. With this on, the task is started again with a fresh budget instead of waiting for you.
              <br />
              The restart is bounded per task so a target that blocks everything cannot burn budget forever: once the allowance is spent the task
              stays timed out and the task page offers <b>Continue</b>. Continuing manually resets the allowance. Pausing or deleting the task
              during the cool-down cancels the restart.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="auto-resume" className="text-sm font-normal text-muted-foreground">
                Restart a task automatically when it hits its timeout
              </Label>
              <Switch
                id="auto-resume"
                checked={autoResume}
                disabled={!loaded || savingAutoResume}
                onCheckedChange={setAutoResume}
              />
            </div>
            <div className="flex flex-wrap items-end gap-3 border-t pt-3">
              <div className="flex flex-col gap-1">
                <Label htmlFor="auto-resume-max" className="text-xs font-normal text-muted-foreground">
                  Automatic restarts per task (0 = unlimited)
                </Label>
                <Input
                  id="auto-resume-max"
                  className="w-28"
                  inputMode="numeric"
                  value={autoResumeMax}
                  disabled={!loaded || savingAutoResume || !autoResume}
                  onChange={(e) => setAutoResumeMax(e.target.value)}
                />
              </div>
              <div className="flex flex-col gap-1">
                <Label htmlFor="auto-resume-delay" className="text-xs font-normal text-muted-foreground">
                  Cool-down before restarting (seconds)
                </Label>
                <Input
                  id="auto-resume-delay"
                  className="w-28"
                  inputMode="numeric"
                  value={autoResumeDelay}
                  disabled={!loaded || savingAutoResume || !autoResume}
                  onChange={(e) => setAutoResumeDelay(e.target.value)}
                />
              </div>
              <Button onClick={saveAutoResume} disabled={!loaded || savingAutoResume}>
                Save
              </Button>
              <span className="text-muted-foreground text-xs">
                Applies to tasks that time out after saving; no restart needed.
              </span>
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <RefreshCwIcon className="size-4" />
              Worker auto-resume
            </CardTitle>
            <CardDescription>
              A worker run can end <b>blocked</b> (the model or a tool failed, or the process shut down mid-run) or <b>stopped</b> (the planner
              killed the direction, or the task was judged complete). Blocked and shutdown-stopped runs are interruptions, not verdicts: with this
              on, the intent is put back in the frontier after a backoff and a worker <b>continues it from its transcript</b> instead of starting
              over.
              <br />
              The retry is bounded per intent so a deterministically broken direction cannot spin: once the allowance is spent the intent stays
              where it is and the task page offers <b>Resume</b>. Planner kills are decisions and are not resumed unless you enable the last switch.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3">
            <div className="flex items-center justify-between gap-4">
              <Label htmlFor="worker-resume" className="text-sm font-normal text-muted-foreground">
                Resume a failed or interrupted worker run automatically
              </Label>
              <Switch
                id="worker-resume"
                checked={workerResume}
                disabled={!loaded || savingWorkerResume}
                onCheckedChange={setWorkerResume}
              />
            </div>
            <div className="flex flex-wrap items-end gap-3 border-t pt-3">
              <div className="flex flex-col gap-1">
                <Label htmlFor="worker-resume-max" className="text-xs font-normal text-muted-foreground">
                  Attempts per intent (0 = off)
                </Label>
                <Input
                  id="worker-resume-max"
                  className="w-28"
                  inputMode="numeric"
                  value={workerResumeMax}
                  disabled={!loaded || savingWorkerResume || !workerResume}
                  onChange={(e) => setWorkerResumeMax(e.target.value)}
                />
              </div>
              <div className="flex flex-col gap-1">
                <Label htmlFor="worker-resume-delay" className="text-xs font-normal text-muted-foreground">
                  First backoff (seconds, doubles each attempt)
                </Label>
                <Input
                  id="worker-resume-delay"
                  className="w-28"
                  inputMode="numeric"
                  value={workerResumeDelay}
                  disabled={!loaded || savingWorkerResume || !workerResume}
                  onChange={(e) => setWorkerResumeDelay(e.target.value)}
                />
              </div>
              <Button onClick={saveWorkerResume} disabled={!loaded || savingWorkerResume}>
                Save
              </Button>
              <span className="text-muted-foreground text-xs">Applies to runs that end after saving; no restart needed.</span>
            </div>
            <div className="flex items-center justify-between gap-4 border-t pt-3">
              <Label htmlFor="worker-resume-killed" className="text-sm font-normal text-muted-foreground">
                Also resume intents the planner killed
              </Label>
              <Switch
                id="worker-resume-killed"
                checked={workerResumeKilled}
                disabled={!loaded || savingWorkerResume || !workerResume}
                onCheckedChange={setWorkerResumeKilled}
              />
            </div>
          </CardContent>
        </Card>

        <Card className="mb-4 break-inside-avoid md:mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <KeyboardIcon className="size-4" />
              Chat input send key binding
            </CardTitle>
            <CardDescription>
              Shared by the main-agent chat inputs on the chat page and task details; takes effect immediately on selection, no saving needed.
              <br />
              This preference <b>lives only in this browser</b>, does not sync with the account, and must be set again after switching browsers or clearing site data.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex items-center justify-between gap-4">
            <Label htmlFor="chat-send-mode" className="text-sm font-normal text-muted-foreground">
              Send mode
            </Label>
            <Select value={sendMode} onValueChange={(v) => setChatSendMode(v as ChatSendMode)}>
              <SelectTrigger id="chat-send-mode" className="w-72">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {CHAT_SEND_MODE_OPTIONS.map((option) => (
                  <SelectItem key={option.value} value={option.value}>
                    {option.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

// agoLabel renders a sweep age without pulling in a date library.
function agoLabel(seconds: number) {
  if (seconds < 90) return `${seconds}s`;
  const m = Math.round(seconds / 60);
  if (m < 90) return `${m}m`;
  const h = Math.round(m / 60);
  if (h < 48) return `${h}h`;
  return `${Math.round(h / 24)}d`;
}
