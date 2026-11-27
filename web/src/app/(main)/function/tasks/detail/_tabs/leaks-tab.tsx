"use client";

import * as React from "react";

import { CheckIcon, EyeIcon, GlobeIcon, KeyRoundIcon, RefreshCwIcon, SearchIcon, Trash2Icon, XIcon, ZapIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { LeakedAccount, LeakedAccountsPayload } from "@/lib/types";

// Leaked accounts (LeakRadar). Recon/OSINT phase: search a target domain's leaks
// for free, unlock the records worth testing (spends points, explicit budget), try
// the logins, and record which ones actually work. A valid account is promoted to
// a verified credential by the backend.
const STATUS_LABEL: Record<LeakedAccount["status"], string> = {
  untested: "Untested",
  testing: "Testing",
  valid: "Works",
  invalid: "Rejected",
  error: "Error",
};

const STATUS_CLASS: Record<LeakedAccount["status"], string> = {
  untested: "bg-slate-500/15 text-slate-600 dark:text-slate-300",
  testing: "bg-blue-500/15 text-blue-600 dark:text-blue-300",
  valid: "bg-green-500/15 text-green-600 dark:text-green-300",
  invalid: "bg-red-500/15 text-red-600 dark:text-red-300",
  error: "bg-amber-500/15 text-amber-600 dark:text-amber-300",
};

const LEAK_TYPES = [
  { value: "employees", label: "Employees — an address on the domain, used on its own sites" },
  { value: "customers", label: "Customers — any address, used on the domain's sites" },
  { value: "third_parties", label: "Third parties — an address on the domain, used elsewhere" },
  { value: "all", label: "All categories" },
];

export function LeaksTab({ taskId }: { taskId: string }) {
  const [data, setData] = React.useState<LeakedAccountsPayload | null>(null);
  const [error, setError] = React.useState("");
  const [domain, setDomain] = React.useState("");
  const [leakType, setLeakType] = React.useState("employees");
  const [busy, setBusy] = React.useState<"" | "scan" | "unlock" | "reveal" | "verdict" | "delete" | "sweep">("");
  const [maxPoints, setMaxPoints] = React.useState("10");
  const [revealed, setRevealed] = React.useState<Record<number, string>>({});
  const [verdict, setVerdict] = React.useState<{ account: LeakedAccount; status: "valid" | "invalid" | "error" } | null>(
    null,
  );
  const [evidence, setEvidence] = React.useState("");
  // The manual search is an escape hatch, not the workflow: discovery runs on its own.
  const [manualOpen, setManualOpen] = React.useState(false);

  const load = React.useCallback(() => {
    api
      .leakedAccounts(taskId)
      .then((r) => {
        setData(r);
        setError("");
      })
      .catch((e) => setError((e as Error).message));
  }, [taskId]);

  React.useEffect(() => {
    load();
    // Workers can scan and mark accounts mid-task; a light poll keeps the page honest.
    const timer = setInterval(load, 15000);
    return () => clearInterval(timer);
  }, [load]);

  const stats = data?.stats;
  const items = data?.items ?? [];
  const domains = data?.domains ?? [];
  const auto = data?.auto;

  async function sweepNow() {
    setBusy("sweep");
    try {
      await api.runLeakradarAuto();
      toast.success("Sweep started: it derives the task's domains, searches for free, and unlocks within the budget");
      // The sweep runs in the background; give it a moment before reloading.
      window.setTimeout(load, 3000);
    } catch (e) {
      toast.error("Sweep failed to start: " + (e as Error).message);
    } finally {
      setBusy("");
    }
  }

  async function toggleDomain(did: number, enabled: boolean) {
    setBusy("delete");
    try {
      await api.setLeakDomainEnabled(taskId, did, enabled);
      toast.success(enabled ? "Watching this domain again" : "Stopped watching this domain");
      load();
    } catch (e) {
      toast.error("Failed to change the domain: " + (e as Error).message);
    } finally {
      setBusy("");
    }
  }

  async function scan() {
    if (!domain.trim()) {
      toast.error("Enter the target domain first");
      return;
    }
    setBusy("scan");
    try {
      const r = await api.scanLeakedAccounts(taskId, { domain: domain.trim(), leak_type: leakType, limit: 200 });
      toast.success(`Stored ${r.stored} account(s) of ${r.total} reported for ${r.leak_type}`);
      load();
    } catch (e) {
      toast.error("Search failed: " + (e as Error).message);
    } finally {
      setBusy("");
    }
  }

  async function unlock() {
    if (!domain.trim()) {
      toast.error("Enter the target domain first");
      return;
    }
    const max = Number(maxPoints);
    if (!Number.isFinite(max) || max <= 0) {
      toast.error("Set how many records to unlock (each costs 1 point)");
      return;
    }
    if (data && data.max_points > 0 && max > data.max_points) {
      toast.error(`The configured budget is ${data.max_points} points per unlock`);
      return;
    }
    setBusy("unlock");
    try {
      const r = await api.unlockLeakedAccounts(taskId, { domain: domain.trim(), leak_type: leakType, max_points: max });
      toast.success(`Unlocked ${r.unlocked} record(s), ${r.points_spent} point(s) spent`);
      load();
    } catch (e) {
      toast.error("Unlock failed: " + (e as Error).message);
    } finally {
      setBusy("");
    }
  }

  async function reveal(a: LeakedAccount) {
    setBusy("reveal");
    try {
      const r = await api.revealLeakedAccount(taskId, a.id);
      setRevealed((prev) => ({ ...prev, [a.id]: r.password }));
    } catch (e) {
      toast.error("Reveal failed: " + (e as Error).message);
    } finally {
      setBusy("");
    }
  }

  async function saveVerdict() {
    if (!verdict) return;
    if (evidence.trim().length < 12) {
      toast.error("Evidence is required: the endpoint and the response marker that proved it");
      return;
    }
    setBusy("verdict");
    try {
      const r = await api.markLeakedAccount(taskId, verdict.account.id, {
        status: verdict.status,
        evidence: evidence.trim(),
      });
      toast.success(
        r.credential_id
          ? `Recorded as ${verdict.status}; credential #${r.credential_id} registered as verified`
          : `Recorded as ${verdict.status}`,
      );
      if (r.credential_error) toast.warning(r.credential_error);
      setVerdict(null);
      setEvidence("");
      load();
    } catch (e) {
      toast.error("Failed to save the verdict: " + (e as Error).message);
    } finally {
      setBusy("");
    }
  }

  async function remove(a: LeakedAccount) {
    setBusy("delete");
    try {
      await api.deleteLeakedAccount(taskId, a.id);
      load();
    } catch (e) {
      toast.error("Delete failed: " + (e as Error).message);
    } finally {
      setBusy("");
    }
  }

  if (error) {
    return (
      <Card>
        <CardContent className="pt-6 text-sm text-red-600">Failed to load leaked accounts: {error}</CardContent>
      </Card>
    );
  }

  return (
    <div className="flex flex-col gap-4">
      {data && !data.key_set && (
        <Card className="border-amber-500/40">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-sm">
              <KeyRoundIcon className="size-4 text-amber-500" /> No LeakRadar API key
            </CardTitle>
            <CardDescription>
              Add one in <b>System → Settings → LeakRadar</b>. Searching is free; unlocking a record costs 1 point. The key is stored
              encrypted and never returned to the browser.
            </CardDescription>
          </CardHeader>
        </Card>
      )}

      {/* Automatic pipeline. The domain is derived from the task, the search is
          free, and the only thing that spends money is bounded by a per-task
          budget — so there is nothing to type here in the normal case. */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <ZapIcon className="size-4" /> Automatic discovery
          </CardTitle>
          <CardDescription>
            {auto?.enabled
              ? "This task's domains are derived from its own assets (the goal text is used only while a task has no domain assets yet), searched for free, unlocked within the per-task budget, then handed to a worker that logs in and records whether each account still works."
              : "Automatic discovery is off. Turn it on in System → Settings → LeakRadar, or run a single sweep now."}
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-xs">
            <Flag on={!!auto?.enabled} label="Discovery" />
            <Flag on={!!auto?.unlock} label="Auto-unlock" />
            <Flag on={!!auto?.validate} label="Auto login test" />
            <span className="text-muted-foreground">
              every {intervalLabel(auto?.interval_seconds)} · rescan every {auto?.rescan_hours ?? 24}h
            </span>
            <span className="text-muted-foreground">
              budget {auto?.task_budget ?? 0} points/task · spent {data?.points_spent ?? 0}
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button size="sm" variant="outline" onClick={() => void sweepNow()} disabled={!data?.key_set || busy !== ""}>
              <RefreshCwIcon className={`size-3.5 ${busy === "sweep" ? "animate-spin" : ""}`} /> Run a sweep now
            </Button>
            <span className="text-xs text-muted-foreground">
              {data?.key_set
                ? "Searching is free; unlocking only ever spends up to the budget above, for this task."
                : "Add a LeakRadar API key in Settings first."}
            </span>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-sm">
            <GlobeIcon className="size-4" /> Domains watched
          </CardTitle>
          <CardDescription>
            Derived from this task's assets. The goal text is only used while the task has no domain assets yet, so a tool or docs domain
            mentioned in a goal is not mistaken for a target.
          </CardDescription>
        </CardHeader>
        <CardContent>
          {domains.length === 0 ? (
            <p className="text-sm text-muted-foreground">
              No domain derived yet. A sweep runs shortly after the task starts; press <b>Run a sweep now</b> to do it immediately.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b text-left text-xs text-muted-foreground">
                    <th className="py-2 pr-3 font-medium">Domain</th>
                    <th className="py-2 pr-3 font-medium">From</th>
                    <th className="py-2 pr-3 font-medium">Hits</th>
                    <th className="py-2 pr-3 font-medium">Last scan</th>
                    <th className="py-2 pr-3 font-medium">Status</th>
                    <th className="py-2 pr-3 font-medium"></th>
                  </tr>
                </thead>
                <tbody>
                  {domains.map((d) => (
                    <tr key={d.id} className={`border-b last:border-0 ${d.enabled ? "" : "opacity-50"}`}>
                      <td className="py-2 pr-3 font-mono text-xs">{d.domain}</td>
                      <td className="py-2 pr-3 text-xs">{d.source === "asset" ? "asset" : "goal"}</td>
                      <td className="py-2 pr-3 text-xs">{d.hits}</td>
                      <td className="py-2 pr-3 text-xs text-muted-foreground">
                        {d.last_scan_at ? new Date(d.last_scan_at).toLocaleString() : "never"}
                      </td>
                      <td className="py-2 pr-3 text-xs">
                        {!d.enabled ? (
                          <span className="text-muted-foreground">dropped</span>
                        ) : d.last_error ? (
                          <span className="text-amber-600">{d.last_error}</span>
                        ) : (
                          <span className="text-green-600">ok</span>
                        )}
                      </td>
                      <td className="py-2 pr-3">
                        <Button
                          size="sm"
                          variant="ghost"
                          className="h-7 px-2 text-xs text-muted-foreground"
                          title={d.enabled ? "Stop watching this domain (no search, no spend)" : "Watch this domain again"}
                          disabled={busy !== ""}
                          onClick={() => void toggleDomain(d.id, !d.enabled)}
                        >
                          {d.enabled ? <Trash2Icon className="size-3.5" /> : <RefreshCwIcon className="size-3.5" />}
                        </Button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-sm">Manual search</CardTitle>
          <CardDescription>
            An escape hatch for a specific domain or category outside the automatic flow. Unlocking still spends points and is still capped
            by the configured budget.
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          <Button size="sm" variant="outline" className="w-fit" onClick={() => setManualOpen((v) => !v)}>
            {manualOpen ? "Hide manual search" : "Show manual search"}
          </Button>
          {manualOpen && (
            <>
              <div className="flex flex-wrap items-end gap-2">
                <div className="flex min-w-56 flex-1 flex-col gap-1">
                  <span className="text-xs text-muted-foreground">Domain</span>
                  <Input
                    placeholder="example.com"
                    value={domain}
                    disabled={!data?.key_set || busy !== ""}
                    onChange={(e) => setDomain(e.target.value)}
                  />
                </div>
                <div className="flex min-w-64 flex-col gap-1">
                  <span className="text-xs text-muted-foreground">Category</span>
                  <Select value={leakType} onValueChange={setLeakType} disabled={!data?.key_set || busy !== ""}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {LEAK_TYPES.map((t) => (
                        <SelectItem key={t.value} value={t.value}>
                          {t.label}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                <Button onClick={() => void scan()} disabled={!data?.key_set || busy !== ""}>
                  <SearchIcon className={`size-4 ${busy === "scan" ? "animate-spin" : ""}`} />
                  Search (free)
                </Button>
              </div>

              <div className="flex flex-wrap items-end gap-2 border-t pt-3">
                <div className="flex w-32 flex-col gap-1">
                  <span className="text-xs text-muted-foreground">Unlock up to (points)</span>
                  <Input
                    inputMode="numeric"
                    value={maxPoints}
                    disabled={!data?.key_set || busy !== "" || (data?.max_points ?? 0) === 0}
                    onChange={(e) => setMaxPoints(e.target.value)}
                  />
                </div>
                <Button
                  variant="outline"
                  onClick={() => void unlock()}
                  disabled={!data?.key_set || busy !== "" || (data?.max_points ?? 0) === 0}
                >
                  <EyeIcon className={`size-4 ${busy === "unlock" ? "animate-spin" : ""}`} />
                  Unlock passwords
                </Button>
                <span className="text-xs text-muted-foreground">
                  {(data?.max_points ?? 0) === 0
                    ? "Unlocking is disabled: set a per-call point budget in Settings → LeakRadar."
                    : `Budget: up to ${data?.max_points} points per unlock. 1 point per newly unlocked record.`}
                </span>
              </div>
            </>
          )}
        </CardContent>
      </Card>

      {stats && stats.total > 0 && (
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
          <Stat label="Accounts" value={stats.total} />
          <Stat label="Unlocked" value={stats.unlocked} />
          <Stat label="Works" value={stats.valid} tone="text-green-600" />
          <Stat label="Rejected" value={stats.invalid} tone="text-red-600" />
          <Stat label="Untested" value={stats.untested} />
          <Stat label="Points spent" value={stats.points_spent} />
        </div>
      )}

      <Card>
        <CardHeader>
          <CardTitle className="text-sm">Found accounts</CardTitle>
          <CardDescription>
            Passwords stay masked until unlocked. Mark an account <b>Works</b> only after a reproduced login; the evidence is stored with
            it.
          </CardDescription>
        </CardHeader>
        <CardContent>
          {!data && (
            <div className="flex flex-col gap-2">
              <Skeleton className="h-8 w-full" />
              <Skeleton className="h-8 w-full" />
            </div>
          )}
          {data && items.length === 0 && (
            <Empty>
              <EmptyHeader>
                <EmptyTitle>No leaked accounts yet</EmptyTitle>
                <EmptyDescription>
                  Automatic discovery has not found any accounts for this task yet. It searches every derived domain for free as soon as the
                  task starts.
                </EmptyDescription>
              </EmptyHeader>
            </Empty>
          )}
          {items.length > 0 && (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b text-left text-xs text-muted-foreground">
                    <th className="py-2 pr-3 font-medium">Email / user</th>
                    <th className="py-2 pr-3 font-medium">Category</th>
                    <th className="py-2 pr-3 font-medium">Password</th>
                    <th className="py-2 pr-3 font-medium">Status</th>
                    <th className="py-2 pr-3 font-medium">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((a) => (
                    <tr key={a.id} className="border-b last:border-0">
                      <td className="py-2 pr-3">
                        <div className="font-mono text-xs">{a.email}</div>
                        {a.source_url && (
                          <div className="max-w-72 truncate text-[11px] text-muted-foreground" title={a.source_url}>
                            {a.source_url}
                          </div>
                        )}
                      </td>
                      <td className="py-2 pr-3 text-xs">{a.leak_type}</td>
                      <td className="py-2 pr-3">
                        {revealed[a.id] ? (
                          <code className="rounded bg-muted px-1.5 py-0.5 text-xs">{revealed[a.id]}</code>
                        ) : (
                          <span className="font-mono text-xs text-muted-foreground">
                            {a.unlocked ? a.password_masked || "(empty)" : "locked"}
                          </span>
                        )}
                      </td>
                      <td className="py-2 pr-3">
                        <Badge className={STATUS_CLASS[a.status]} title={a.status_detail}>
                          {STATUS_LABEL[a.status]}
                        </Badge>
                        {a.credential_id && (
                          <span className="ml-1 text-[11px] text-muted-foreground">cred #{a.credential_id}</span>
                        )}
                      </td>
                      <td className="py-2 pr-3">
                        <div className="flex items-center gap-1">
                          {a.unlocked && !revealed[a.id] && (
                            <Button
                              size="sm"
                              variant="ghost"
                              className="h-7 px-2 text-xs"
                              disabled={busy !== ""}
                              onClick={() => void reveal(a)}
                            >
                              <EyeIcon className="size-3.5" /> Reveal
                            </Button>
                          )}
                          <Button
                            size="sm"
                            variant="ghost"
                            className="h-7 px-2 text-xs text-green-600"
                            disabled={busy !== ""}
                            onClick={() => {
                              setVerdict({ account: a, status: "valid" });
                              setEvidence("");
                            }}
                          >
                            <CheckIcon className="size-3.5" /> Works
                          </Button>
                          <Button
                            size="sm"
                            variant="ghost"
                            className="h-7 px-2 text-xs text-red-600"
                            disabled={busy !== ""}
                            onClick={() => {
                              setVerdict({ account: a, status: "invalid" });
                              setEvidence("");
                            }}
                          >
                            <XIcon className="size-3.5" /> Rejected
                          </Button>
                          <Button
                            size="sm"
                            variant="ghost"
                            className="h-7 px-2 text-xs text-muted-foreground"
                            disabled={busy !== ""}
                            onClick={() => void remove(a)}
                          >
                            <Trash2Icon className="size-3.5" />
                          </Button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <div className="mt-3 flex justify-end">
            <Button size="sm" variant="ghost" onClick={load} disabled={busy !== ""}>
              <RefreshCwIcon className="size-3.5" /> Refresh
            </Button>
          </div>
        </CardContent>
      </Card>

      <Dialog open={verdict !== null} onOpenChange={(open) => !open && setVerdict(null)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>
              {verdict?.status === "valid" ? "Mark as working" : verdict?.status === "invalid" ? "Mark as rejected" : "Mark as error"}
            </DialogTitle>
            <DialogDescription>
              {verdict?.account.email} — {verdict?.account.leak_type}. Evidence is stored with the verdict and shown on the account.
            </DialogDescription>
          </DialogHeader>
          <Textarea
            placeholder="e.g. POST https://example.com/api/login → 302 Location:/dashboard + Set-Cookie: session=… (200 with the password changed to a wrong value)"
            value={evidence}
            onChange={(e) => setEvidence(e.target.value)}
            rows={4}
          />
          <DialogFooter>
            <Button variant="outline" onClick={() => setVerdict(null)}>
              Cancel
            </Button>
            <Button onClick={() => void saveVerdict()} disabled={busy === "verdict"}>
              Save verdict
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}

// Flag renders one pipeline switch as a compact on/off chip.
function Flag({ on, label }: { on: boolean; label: string }) {
  return (
    <span className="inline-flex items-center gap-1.5">
      <span className={`size-1.5 rounded-full ${on ? "bg-green-500" : "bg-slate-400"}`} />
      <span className={on ? "text-foreground" : "text-muted-foreground"}>
        {label} {on ? "on" : "off"}
      </span>
    </span>
  );
}

// intervalLabel turns the sweep period into something readable.
function intervalLabel(seconds?: number) {
  const s = seconds ?? 300;
  if (s < 90) return `${s}s`;
  const m = Math.round(s / 60);
  if (m < 90) return `${m}m`;
  return `${Math.round(m / 60)}h`;
}

function Stat({ label, value, tone }: { label: string; value: number; tone?: string }) {
  return (
    <Card>
      <CardContent className="pt-4">
        <div className={`text-xl font-semibold ${tone ?? ""}`}>{value}</div>
        <div className="text-xs text-muted-foreground">{label}</div>
      </CardContent>
    </Card>
  );
}
