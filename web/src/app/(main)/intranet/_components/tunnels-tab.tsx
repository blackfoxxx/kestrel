"use client";

import * as React from "react";

import { Loader2Icon, RefreshCwIcon, UnplugIcon } from "lucide-react";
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
import type { TunnelInfo } from "@/lib/types";
import { cn } from "@/lib/utils";

import { fmtTime } from "./format";

function StateBadge({ state }: { state: string }) {
  const cls =
    state === "alive"
      ? "text-emerald-600"
      : state === "error"
        ? "text-red-600 dark:text-red-400"
        : "text-muted-foreground";
  const dot = state === "alive" ? "bg-emerald-500" : state === "error" ? "bg-red-500" : "bg-neutral-400";
  const label = state === "alive" ? "alive" : state === "error" ? "failed" : state === "stopped" ? "stopped" : state || "—";
  return (
    <Badge variant={state === "alive" ? "secondary" : "outline"} className={cn("gap-1.5 text-xs", cls)}>
      <span className={cn("size-1.5 rounded-full", dot)} />
      {label}
    </Badge>
  );
}

// Tunnel ledger: state is colour-coded; a live tunnel can be torn down after a
// second confirmation.
export function TunnelsTab({
  tunnels,
  loading,
  onRefresh,
}: {
  tunnels: TunnelInfo[];
  loading: boolean;
  onRefresh: () => void;
}) {
  const [pendingTeardown, setPendingTeardown] = React.useState<TunnelInfo | null>(null);
  const [tearingDown, setTearingDown] = React.useState(false);

  const confirmTeardown = () => {
    const target = pendingTeardown;
    if (!target) return;
    setTearingDown(true);
    api
      .teardownTunnel(target.id)
      .then(() => {
        toast.success(`Tunnel #${target.id} torn down`);
        setPendingTeardown(null);
        onRefresh();
      })
      .catch((e: unknown) => toast.error(e instanceof Error ? e.message : "Teardown failed"))
      .finally(() => setTearingDown(false));
  };

  return (
    <>
      <div className="flex items-center justify-end gap-2 px-1 pb-2">
        <Button variant="outline" size="sm" className="h-7 gap-1" onClick={onRefresh} disabled={loading}>
          <RefreshCwIcon className={cn("size-3.5", loading && "animate-spin")} />
          Refresh
        </Button>
      </div>
      <Card className="flex min-h-0 flex-1 flex-col overflow-hidden py-0">
        <div className="min-h-0 flex-1 overflow-auto">
          <Table>
            <TableHeader className="sticky top-0 z-10 bg-card">
              <TableRow>
                <TableHead className="w-[70px]">ID</TableHead>
                <TableHead className="w-[90px]">Task</TableHead>
                <TableHead className="w-[110px]">Type</TableHead>
                <TableHead className="w-[90px]">State</TableHead>
                <TableHead className="w-[180px]">entry</TableHead>
                <TableHead>Target</TableHead>
                <TableHead className="w-[110px]">via session</TableHead>
                <TableHead className="w-[140px]">Last probe</TableHead>
                <TableHead className="w-[160px]">Error</TableHead>
                <TableHead className="w-[90px]">Actions</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {loading && tunnels.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={10} className="py-12 text-center">
                    <Loader2Icon className="mx-auto h-5 w-5 animate-spin text-muted-foreground" />
                  </TableCell>
                </TableRow>
              ) : tunnels.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={10} className="py-12 text-center text-sm text-muted-foreground">
                    No tunnels yet
                  </TableCell>
                </TableRow>
              ) : (
                tunnels.map((t) => {
                  // The backend fields are listen_host/listen_port/target_host/target_port.
                  const entry = t.listen_host ? `${t.listen_host}:${t.listen_port}` : "—";
                  const target = t.target_host ? `${t.target_host}:${t.target_port}` : "—";
                  return (
                  <TableRow key={t.id}>
                    <TableCell className="font-mono text-xs text-muted-foreground">#{t.id}</TableCell>
                    <TableCell className="font-mono text-xs text-muted-foreground">
                      {t.task_id ? `#${t.task_id}` : "—"}
                    </TableCell>
                    <TableCell>
                      <Badge variant="secondary" className="font-mono text-xs">
                        {t.kind || "-"}
                      </Badge>
                    </TableCell>
                    <TableCell>
                      <StateBadge state={t.state} />
                    </TableCell>
                    <TableCell className="max-w-0">
                      <code className="block truncate font-mono text-xs" title={entry}>
                        {entry}
                      </code>
                    </TableCell>
                    <TableCell className="max-w-0">
                      <code className="block truncate font-mono text-xs" title={target}>
                        {target}
                      </code>
                    </TableCell>
                    <TableCell className="font-mono text-xs text-muted-foreground">
                      {t.via_session_id ? `#${t.via_session_id}` : "—"}
                    </TableCell>
                    <TableCell className="text-xs text-muted-foreground tabular-nums">
                      {fmtTime(t.last_check)}
                    </TableCell>
                    <TableCell className="max-w-0">
                      <span
                        className={cn(
                          "block truncate text-xs",
                          t.error ? "text-red-600 dark:text-red-400" : "text-muted-foreground",
                        )}
                        title={t.error ?? ""}
                      >
                        {t.error || "—"}
                      </span>
                    </TableCell>
                    <TableCell>
                      <Button
                        variant="outline"
                        size="sm"
                        className="h-7 gap-1"
                        disabled={t.state !== "alive"}
                        title={t.state === "alive" ? "Tear down this tunnel" : "Only live tunnels can be torn down"}
                        onClick={() => setPendingTeardown(t)}
                      >
                        <UnplugIcon className="size-3.5" />
                        Tear down
                      </Button>
                    </TableCell>
                  </TableRow>
                  );
                })
              )}
            </TableBody>
          </Table>
        </div>
      </Card>

      <AlertDialog open={pendingTeardown !== null} onOpenChange={(o) => !o && setPendingTeardown(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Tear down tunnel #{pendingTeardown?.id}?</AlertDialogTitle>
            <AlertDialogDescription>
              This tears down the {pendingTeardown?.kind} tunnel (entry{" "}
              {pendingTeardown?.listen_host
                ? `${pendingTeardown.listen_host}:${pendingTeardown.listen_port}`
                : "—"}
              ). Connections currently proxied through it are dropped immediately.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={tearingDown}>Cancel</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={tearingDown}
              onClick={(e) => {
                e.preventDefault();
                confirmTeardown();
              }}
            >
              {tearingDown ? "Tearing down…" : "Confirm teardown"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}
