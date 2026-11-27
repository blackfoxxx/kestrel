"use client";

import * as React from "react";

import { CheckCircle2Icon, Loader2Icon, MinusCircleIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import type { Credential } from "@/lib/types";

import { fmtTime } from "./format";

// Credential ledger: secrets are only ever shown masked. A task filter appears when
// the backend provides the task_id field.
export function CredsTab({ credentials, loading }: { credentials: Credential[]; loading: boolean }) {
  const [taskFilter, setTaskFilter] = React.useState("");

  // The backend's task_id is a JSON number (0 = unlinked), not a string.
  const hasTaskField = credentials.some((c) => typeof c.task_id === "number" && c.task_id > 0);
  const q = taskFilter.trim();
  const visible = q ? credentials.filter((c) => String(c.task_id ?? "").includes(q)) : credentials;

  return (
    <>
      {hasTaskField && (
        <div className="flex items-center gap-2 px-1 pb-2">
          <Input
            placeholder="Filter by task ID..."
            className="h-8 w-56"
            value={taskFilter}
            onChange={(e) => setTaskFilter(e.target.value)}
          />
          {q && (
            <span className="text-xs text-muted-foreground tabular-nums">
              {visible.length} / {credentials.length}
            </span>
          )}
        </div>
      )}
      <Card className="flex min-h-0 flex-1 flex-col overflow-hidden py-0">
        <div className="min-h-0 flex-1 overflow-auto">
          <Table>
            <TableHeader className="sticky top-0 z-10 bg-card">
              <TableRow>
                <TableHead className="w-[70px]">ID</TableHead>
                <TableHead className="w-[110px]">Type</TableHead>
                <TableHead>Username</TableHead>
                <TableHead className="w-[140px]">Domain</TableHead>
                <TableHead>Secret (masked)</TableHead>
                <TableHead className="w-[160px]">Source</TableHead>
                <TableHead className="w-[80px]">verified</TableHead>
                <TableHead className="w-[140px]">Created</TableHead>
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
                    {q ? "No credentials under this task" : "No credentials yet"}
                  </TableCell>
                </TableRow>
              ) : (
                visible.map((c) => (
                  <TableRow key={c.id}>
                    <TableCell className="font-mono text-xs text-muted-foreground">#{c.id}</TableCell>
                    <TableCell>
                      <Badge variant="secondary" className="font-mono text-xs">
                        {c.cred_type || "-"}
                      </Badge>
                    </TableCell>
                    <TableCell className="max-w-0">
                      <span className="block truncate font-mono text-xs" title={c.username}>
                        {c.username || "—"}
                      </span>
                    </TableCell>
                    <TableCell className="max-w-0">
                      <span className="block truncate font-mono text-xs" title={c.domain}>
                        {c.domain || "—"}
                      </span>
                    </TableCell>
                    <TableCell className="max-w-0">
                      <code className="block truncate font-mono text-xs" title={c.secret_masked}>
                        {c.secret_masked || "—"}
                      </code>
                    </TableCell>
                    <TableCell className="max-w-0">
                      <span className="block truncate text-xs text-muted-foreground" title={c.source}>
                        {c.source || "—"}
                      </span>
                    </TableCell>
                    <TableCell>
                      {c.verified ? (
                        <CheckCircle2Icon className="size-4 text-emerald-500" aria-label="verified" />
                      ) : (
                        <MinusCircleIcon className="size-4 text-muted-foreground" aria-label="unverified" />
                      )}
                    </TableCell>
                    <TableCell className="text-xs text-muted-foreground tabular-nums">
                      {fmtTime(c.created_at)}
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
        </div>
      </Card>
    </>
  );
}
