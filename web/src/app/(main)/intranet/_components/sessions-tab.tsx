"use client";

import * as React from "react";

import { useRouter } from "next/navigation";

import { ActivityIcon, ArrowRightToLineIcon, Loader2Icon, TerminalIcon, Trash2Icon, XIcon } from "lucide-react";
import { toast } from "sonner";

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import { safeHref } from "@/lib/safe-href";
import type { ShellSession } from "@/lib/types";
import { cn } from "@/lib/utils";

import { fmtTime } from "./format";

/** Filter handed down when a host is clicked in Topology: host_asset_id may be a node id or an IP. */
export interface HostFilter {
  id: string;
  ip: string;
}

function matchesHost(s: ShellSession, f: HostFilter | null): boolean {
  if (!f) return true;
  return s.host_asset_id === f.id || s.host_asset_id === f.ip;
}

function StatusBadge({ status }: { status: string }) {
  const alive = status === "alive";
  return (
    <Badge
      variant={alive ? "secondary" : "outline"}
      className={cn("gap-1.5 text-xs", alive ? "text-emerald-600" : "text-muted-foreground")}
    >
      <span className={cn("size-1.5 rounded-full", alive ? "bg-emerald-500" : "bg-neutral-400")} />
      {alive ? "alive" : "lost"}
    </Badge>
  );
}

// Session (webshell) ledger. The page owns the data and the 10 s polling; this
// component only renders it, filters by host, and opens the workbench / deletes.
export function SessionsTab({
  sessions,
  loading,
  hostFilter,
  onClearHostFilter,
  onOpenWorkbench,
  onChanged,
}: {
  sessions: ShellSession[];
  loading: boolean;
  hostFilter: HostFilter | null;
  onClearHostFilter: () => void;
  onOpenWorkbench: (s: ShellSession) => void;
  onChanged: () => void;
}) {
  const [pendingDelete, setPendingDelete] = React.useState<ShellSession | null>(null);
  const [deleting, setDeleting] = React.useState(false);
  const [probingId, setProbingId] = React.useState<string | null>(null);
  // Handoff to intranet: the confirmation target and the in-flight state.
  const [handoffTarget, setHandoffTarget] = React.useState<ShellSession | null>(null);
  const [handingOff, setHandingOff] = React.useState(false);
  const router = useRouter();

  const visible = sessions.filter((s) => matchesHost(s, hostFilter));

  // Manual probe: success refreshes the heartbeat; on failure the backend has
  // already marked the session dead, so toast the reason and refresh the list.
  const probe = (target: ShellSession) => {
    setProbingId(target.id);
    api
      .probeSession(target.id)
      .then((r) => {
        if (r.alive) {
          toast.success(`Session #${target.id} probe succeeded (${r.ms ?? "?"} ms)`);
        } else {
          toast.error(`Session #${target.id} is gone, marked dead: ${r.error ?? "probe failed"}`);
        }
        onChanged();
      })
      .catch((e: unknown) => toast.error(e instanceof Error ? e.message : "Probe failed"))
      .finally(() => setProbingId(null));
  };

  const confirmDelete = () => {
    const target = pendingDelete;
    if (!target) return;
    setDeleting(true);
    api
      .deleteSession(target.id)
      .then(() => {
        toast.success(`Session #${target.id} deleted`);
        setPendingDelete(null);
        onChanged();
      })
      .catch((e: unknown) => toast.error(e instanceof Error ? e.message : "Delete failed"))
      .finally(() => setDeleting(false));
  };

  // Handoff to intranet: the backend creates a new task scoped to the foothold
  // host, then the UI jumps to that task's detail page.
  const confirmHandoff = () => {
    const target = handoffTarget;
    if (!target || handingOff) return;
    setHandingOff(true);
    api
      .handoffSession(target.id)
      .then((r) => {
        toast.success(`Intranet task #${r.task_id} created`);
        setHandoffTarget(null);
        router.push(`/function/tasks/detail?id=${encodeURIComponent(r.task_id)}`);
      })
      .catch((e: unknown) => toast.error(e instanceof Error ? e.message : "Handoff failed"))
      .finally(() => setHandingOff(false));
  };

  return (
    <>
      {hostFilter && (
        <div className="flex items-center gap-2 px-1 pb-2 text-xs">
          <Badge variant="secondary" className="gap-1.5">
            Host: {hostFilter.ip || hostFilter.id}
            <button type="button" onClick={onClearHostFilter} className="hover:text-foreground" title="Clear filter">
              <XIcon className="size-3" />
            </button>
          </Badge>
          <span className="text-muted-foreground">From Topology · showing this host&apos;s sessions only</span>
        </div>
      )}
      <Card className="flex min-h-0 flex-1 flex-col overflow-hidden py-0">
        <div className="min-h-0 flex-1 overflow-auto">
          <Table>
            <TableHeader className="sticky top-0 z-10 bg-card">
              <TableRow>
                <TableHead className="w-[70px]">ID</TableHead>
                <TableHead className="w-[90px]">Task</TableHead>
                <TableHead className="w-[140px]">Kind</TableHead>
                <TableHead>URL</TableHead>
                <TableHead className="w-[130px]">Host</TableHead>
                <TableHead className="w-[90px]">State</TableHead>
                <TableHead className="w-[140px]">Heartbeat</TableHead>
                <TableHead className="w-[300px]">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {loading && visible.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={8} className="py-12 text-center">
                    <Loader2Icon className="mx-auto h-5 w-5 animate-spin text-muted-foreground" />
                  </TableCell>
                </TableRow>
              ) : visible.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={8} className="py-12 text-center text-sm text-muted-foreground">
                    {hostFilter ? "No sessions on this host" : "No sessions yet"}
                  </TableCell>
                </TableRow>
              ) : (
                visible.map((s) => {
                  // s.url comes from the target side: only http(s) may become an href,
                  // anything else degrades to plain text.
                  const href = safeHref(s.url);
                  return (
                    <TableRow key={s.id}>
                      <TableCell className="font-mono text-xs text-muted-foreground">#{s.id}</TableCell>
                      <TableCell className="font-mono text-xs text-muted-foreground">
                        {s.created_by_task ? `#${s.created_by_task}` : "—"}
                      </TableCell>
                      <TableCell>
                        <div className="flex items-center gap-1.5">
                          <Badge variant="secondary" className="font-mono text-xs">
                            {s.kind || "-"}
                          </Badge>
                          {s.lang && (
                            <Badge variant="outline" className="font-mono text-xs">
                              {s.lang}
                            </Badge>
                          )}
                        </div>
                      </TableCell>
                      <TableCell className="max-w-0">
                        {href ? (
                          <a
                            href={href}
                            target="_blank"
                            rel="noreferrer"
                            className="block truncate font-mono text-xs text-blue-600 hover:underline dark:text-blue-400"
                            title={s.url}
                          >
                            {s.url}
                          </a>
                        ) : (
                          <code className="block truncate font-mono text-xs" title={s.url}>
                            {s.url || "—"}
                          </code>
                        )}
                      </TableCell>
                      <TableCell>
                        <div className="flex flex-col">
                          <span className="truncate font-mono text-xs" title={s.host_asset_id}>
                            {s.host_asset_id || "—"}
                          </span>
                          {s.platform && <span className="text-[10px] text-muted-foreground">{s.platform}</span>}
                        </div>
                      </TableCell>
                      <TableCell>
                        <StatusBadge status={s.status} />
                      </TableCell>
                      <TableCell className="text-xs text-muted-foreground tabular-nums">
                        {fmtTime(s.last_beat)}
                      </TableCell>
                      <TableCell>
                        <div className="flex items-center gap-1">
                          <Button
                            variant="outline"
                            size="sm"
                            className="h-7 gap-1"
                            title="Send a harmless probe to the target to verify the session is alive"
                            disabled={probingId === s.id}
                            onClick={() => probe(s)}
                          >
                            {probingId === s.id ? (
                              <Loader2Icon className="size-3.5 animate-spin" />
                            ) : (
                              <ActivityIcon className="size-3.5" />
                            )}
                            Probe
                          </Button>
                          <Button variant="outline" size="sm" className="h-7 gap-1" onClick={() => onOpenWorkbench(s)}>
                            <TerminalIcon className="size-3.5" />
                            Workbench
                          </Button>
                          {s.status === "alive" && (
                            <Button
                              variant="outline"
                              size="sm"
                              className="h-7 gap-1"
                              title="Create an intranet task scoped to this session's foothold host"
                              onClick={() => setHandoffTarget(s)}
                            >
                              <ArrowRightToLineIcon className="size-3.5" />
                              Handoff to intranet
                            </Button>
                          )}
                          <Button
                            variant="ghost"
                            size="icon"
                            className="size-7 text-muted-foreground hover:text-red-600"
                            title="Delete session"
                            onClick={() => setPendingDelete(s)}
                          >
                            <Trash2Icon className="size-3.5" />
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  );
                })
              )}
            </TableBody>
          </Table>
        </div>
      </Card>

      <AlertDialog open={handoffTarget !== null} onOpenChange={(o) => !o && setHandoffTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Hand off session #{handoffTarget?.id} to an intranet task?</AlertDialogTitle>
            <AlertDialogDescription>
              This creates a new intranet exploration task whose initial scope is only this session&apos;s foothold host (
              {handoffTarget?.host_asset_id || "unknown"}). Adjacent segments found later stay blocked until you approve
              them on the task page.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={handingOff}>Cancel</AlertDialogCancel>
            <AlertDialogAction
              disabled={handingOff}
              onClick={(e) => {
                e.preventDefault();
                confirmHandoff();
              }}
            >
              {handingOff ? "Creating…" : "Confirm handoff"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog open={pendingDelete !== null} onOpenChange={(o) => !o && setPendingDelete(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete session #{pendingDelete?.id}?</AlertDialogTitle>
            <AlertDialogDescription>
              This disconnects and removes the webshell session ({pendingDelete?.kind} ·{" "}
              {pendingDelete?.host_asset_id}). The payload file on the target is not removed. This cannot be undone.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={deleting}>Cancel</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={deleting}
              onClick={(e) => {
                e.preventDefault();
                confirmDelete();
              }}
            >
              {deleting ? "Deleting…" : "Confirm delete"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}
