"use client";

import * as React from "react";
import { toast } from "sonner";
import {
  ChevronDownIcon,
  ChevronRightIcon,
  DownloadIcon,
  RefreshCwIcon,
  ShieldCheckIcon,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { api } from "@/lib/api";
import type { AuditLogEntry, AuditLogQuery } from "@/lib/types";

// The operator audit ledger. Append-only and hash-chained, so this page is what an
// engagement hands to a client's IR team: who touched which host, when, and with
// what result. Nothing here is editable by design — the only actions are filter,
// export and verify.

const CHANNELS = [
  { value: "all", label: "All channels" },
  { value: "tool", label: "Tool calls" },
  { value: "tunnel", label: "Tunnels" },
  { value: "vpn", label: "VPN egress" },
  { value: "finding", label: "Findings" },
  { value: "task", label: "Task control" },
  { value: "auth", label: "Authentication" },
];

const PAGE_SIZE = 200;

function fmtTime(ts: string) {
  const d = new Date(ts);
  if (isNaN(d.getTime())) return ts;
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

function outcomeTone(outcome: string) {
  switch (outcome) {
    case "ok":
      return "border-emerald-500/40 text-emerald-600 dark:text-emerald-400";
    case "error":
      return "border-red-500/40 text-red-600 dark:text-red-400";
    case "denied":
      return "border-amber-500/40 text-amber-600 dark:text-amber-400";
    default:
      return "";
  }
}

export default function AuditPage() {
  const [channel, setChannel] = React.useState("all");
  const [taskID, setTaskID] = React.useState("");
  const [entries, setEntries] = React.useState<AuditLogEntry[]>([]);
  const [total, setTotal] = React.useState(0);
  const [loading, setLoading] = React.useState(false);
  const [verifying, setVerifying] = React.useState(false);
  const [expanded, setExpanded] = React.useState<number | null>(null);
  const [hasMore, setHasMore] = React.useState(false);

  const query = React.useCallback(
    (before?: number): AuditLogQuery => ({
      channel: channel === "all" ? undefined : channel,
      task_id: taskID.trim() || undefined,
      limit: PAGE_SIZE,
      before_id: before,
    }),
    [channel, taskID],
  );

  const load = React.useCallback(
    (append = false) => {
      setLoading(true);
      const before = append && entries.length > 0 ? entries[entries.length - 1].id : undefined;
      api
        .auditLog(query(before))
        .then((page) => {
          const next = append ? [...entries, ...page.entries] : page.entries;
          setEntries(next);
          setTotal(page.total);
          setHasMore(page.entries.length === PAGE_SIZE);
        })
        .catch((e) => toast.error("Failed to load the audit ledger: " + (e as Error).message))
        .finally(() => setLoading(false));
    },
    [entries, query],
  );

  React.useEffect(() => {
    load(false);
    // Only on mount and when the filters change: load() closes over the current
    // page, so depending on it would refetch on every appended page.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [channel, taskID]);

  const verify = () => {
    setVerifying(true);
    api
      .verifyAudit()
      .then((r) => {
        if (r.ok) {
          toast.success("Ledger verified: every entry matches its hash and links to the one before it");
        } else if (r.break) {
          toast.error(`Tampering detected at entry #${r.break.id}: ${r.break.reason}`);
        }
      })
      .catch((e) => toast.error("Verification failed: " + (e as Error).message))
      .finally(() => setVerifying(false));
  };

  const exportHref = React.useMemo(() => {
    const qs = api.auditExportQuery(query());
    return `/api/audit-log/export${qs ? `?${qs}` : ""}`;
  }, [query]);

  return (
    <div className="flex h-full flex-col gap-4 p-4 md:p-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-semibold">
            <ShieldCheckIcon className="size-5" />
            Audit log
          </h1>
          <p className="mt-1 max-w-3xl text-sm text-muted-foreground">
            Append-only record of every action against a target: tool calls, tunnel lifecycle, finding dispositions, task control and
            authentication. Entries are hash-chained, so a deleted or rewritten row breaks the chain and the verify button names the first broken
            link. Arguments are stored redacted, with a SHA-256 of the raw call for integrity.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="outline" onClick={verify} disabled={verifying}>
            <ShieldCheckIcon className="mr-1.5 size-4" />
            {verifying ? "Verifying…" : "Verify chain"}
          </Button>
          <Button variant="outline" asChild>
            <a href={exportHref} download>
              <DownloadIcon className="mr-1.5 size-4" />
              Export CSV
            </a>
          </Button>
          <Button variant="outline" size="icon" onClick={() => load(false)} disabled={loading} title="Refresh">
            <RefreshCwIcon className={loading ? "size-4 animate-spin" : "size-4"} />
          </Button>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <Select value={channel} onValueChange={setChannel}>
          <SelectTrigger className="w-44">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {CHANNELS.map((c) => (
              <SelectItem key={c.value} value={c.value}>
                {c.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Input
          className="w-40 font-mono text-sm"
          placeholder="task id"
          value={taskID}
          onChange={(e) => setTaskID(e.target.value.replace(/[^0-9]/g, ""))}
        />
        <span className="ml-auto text-xs text-muted-foreground">
          {total.toLocaleString()} entr{total === 1 ? "y" : "ies"} match · showing {entries.length}
        </span>
      </div>

      <Card className="min-h-0 flex-1 overflow-hidden">
        <CardHeader className="pb-2">
          <CardTitle className="text-base">Entries</CardTitle>
          <CardDescription>Newest first. Click a row to see the redacted arguments and hashes.</CardDescription>
        </CardHeader>
        <CardContent className="h-full overflow-auto p-0">
          {entries.length === 0 ? (
            <div className="p-6 text-sm text-muted-foreground">
              {loading ? "Loading…" : "Nothing recorded yet. Tool calls, tunnels, finding changes and logins appear here as they happen."}
            </div>
          ) : (
            <table className="w-full border-collapse text-sm">
              <thead className="sticky top-0 z-10 bg-muted/60 backdrop-blur">
                <tr className="text-left text-xs uppercase tracking-wide text-muted-foreground">
                  <th className="w-8 px-2 py-2" />
                  <th className="px-2 py-2 font-medium">Time</th>
                  <th className="px-2 py-2 font-medium">Actor</th>
                  <th className="px-2 py-2 font-medium">Action</th>
                  <th className="px-2 py-2 font-medium">Target</th>
                  <th className="px-2 py-2 font-medium">Task</th>
                  <th className="px-2 py-2 font-medium">Outcome</th>
                </tr>
              </thead>
              <tbody>
                {entries.map((e) => {
                  const open = expanded === e.id;
                  return (
                    <React.Fragment key={e.id}>
                      <tr
                        className="cursor-pointer border-t border-border/60 hover:bg-muted/40"
                        onClick={() => setExpanded(open ? null : e.id)}
                      >
                        <td className="px-2 py-1.5 text-muted-foreground">
                          {open ? <ChevronDownIcon className="size-3.5" /> : <ChevronRightIcon className="size-3.5" />}
                        </td>
                        <td className="whitespace-nowrap px-2 py-1.5 font-mono text-xs">{fmtTime(e.ts)}</td>
                        <td className="whitespace-nowrap px-2 py-1.5 font-mono text-xs">{e.actor}</td>
                        <td className="whitespace-nowrap px-2 py-1.5">
                          <span className="font-mono text-xs">{e.action}</span>
                          <span className="ml-2 text-xs text-muted-foreground">{e.channel}</span>
                        </td>
                        <td className="max-w-[28rem] truncate px-2 py-1.5 font-mono text-xs" title={e.target}>
                          {e.target || "—"}
                        </td>
                        <td className="whitespace-nowrap px-2 py-1.5 font-mono text-xs text-muted-foreground">
                          {e.task_id ? `#${e.task_id}` : "—"}
                        </td>
                        <td className="whitespace-nowrap px-2 py-1.5">
                          <Badge variant="outline" className={outcomeTone(e.outcome)}>
                            {e.outcome || "?"}
                          </Badge>
                        </td>
                      </tr>
                      {open && (
                        <tr className="border-t border-border/40 bg-muted/20">
                          <td />
                          <td colSpan={6} className="px-2 py-2">
                            {e.error && <div className="mb-1 text-xs text-red-600 dark:text-red-400">error: {e.error}</div>}
                            <div className="grid gap-1 font-mono text-[11px] text-muted-foreground">
                              <div>args_sha256: {e.args_sha256 || "—"}</div>
                              <div>entry_hash: {e.entry_hash || "—"}</div>
                              <div>prev_hash: {e.prev_hash || "—"}</div>
                            </div>
                            <pre className="mt-2 max-h-64 overflow-auto rounded bg-background/70 p-2 text-[11px]">
                              {JSON.stringify(e.detail ?? {}, null, 2)}
                            </pre>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })}
              </tbody>
            </table>
          )}
          {hasMore && (
            <div className="flex justify-center p-3">
              <Button variant="outline" onClick={() => load(true)} disabled={loading}>
                {loading ? "Loading…" : "Load older entries"}
              </Button>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
