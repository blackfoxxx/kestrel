"use client";

import * as React from "react";

import { FileIcon, FolderIcon, Loader2Icon, PlayIcon, RefreshCwIcon, Trash2Icon } from "lucide-react";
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
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { SessionFsEntry, ShellSession } from "@/lib/types";
import { cn } from "@/lib/utils";

import { fmtBytes } from "./format";

const TIMEOUT_OPTIONS = [10, 30, 60, 120];

// UTF-8-safe base64 encode/decode (btoa/atob only understand Latin-1).
function toBase64(s: string): string {
  return btoa(String.fromCharCode(...new TextEncoder().encode(s)));
}
function fromBase64(b64: string): Uint8Array {
  return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
}

// ---------------------------------------------------------------------------
// Command terminal: history lives in component state (reset by key when the
// session changes); output is rendered in a monospace font.
// ---------------------------------------------------------------------------
interface TermEntry {
  seq: number;
  cmd: string;
  stdout?: string;
  stderr?: string;
  ms?: number;
  timedOut?: boolean;
  /** The HTTP request itself failed (network, auth, ...). */
  error?: string;
  /** Channel-level error: HTTP succeeded but the backend put an error in the
   *  response body (e.g. the session is gone). */
  execError?: string;
}

function Terminal({ session }: { session: ShellSession }) {
  const [history, setHistory] = React.useState<TermEntry[]>([]);
  const [cmd, setCmd] = React.useState("");
  const [timeoutSec, setTimeoutSec] = React.useState(30);
  const [running, setRunning] = React.useState(false);
  const seqRef = React.useRef(0);
  const scrollRef = React.useRef<HTMLDivElement>(null);

  // Scroll to the bottom when new output lands.
  React.useEffect(() => {
    const el = scrollRef.current;
    if (el && history.length > 0) el.scrollTop = el.scrollHeight;
  }, [history]);

  const run = () => {
    const command = cmd.trim();
    if (!command || running) return;
    setRunning(true);
    setCmd("");
    api
      .sessionExec(session.id, command, timeoutSec)
      .then((r) => {
        seqRef.current += 1;
        setHistory((h) => [
          ...h,
          {
            seq: seqRef.current,
            cmd: command,
            stdout: r.stdout,
            stderr: r.stderr,
            ms: r.ms,
            timedOut: r.timed_out,
            execError: r.error,
          },
        ]);
      })
      .catch((e: unknown) => {
        seqRef.current += 1;
        setHistory((h) => [
          ...h,
          { seq: seqRef.current, cmd: command, error: e instanceof Error ? e.message : "Run failed" },
        ]);
      })
      .finally(() => setRunning(false));
  };

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div ref={scrollRef} className="min-h-0 flex-1 overflow-auto bg-neutral-950 p-3 font-mono text-xs">
        {history.length === 0 && (
          <div className="text-neutral-500">Type a command and press Run (it goes through the current webshell channel).</div>
        )}
        {history.map((e) => (
          <div key={e.seq} className="mb-3 last:mb-0">
            <div className="text-emerald-400">$ {e.cmd}</div>
            {e.error ? (
              <pre className="text-red-400 break-all whitespace-pre-wrap">Request failed: {e.error}</pre>
            ) : (
              <>
                {e.execError && (
                  <pre className="text-red-400 break-all whitespace-pre-wrap">Run error: {e.execError}</pre>
                )}
                {e.stdout && <pre className="text-neutral-200 break-all whitespace-pre-wrap">{e.stdout}</pre>}
                {e.stderr && <pre className="text-red-400 break-all whitespace-pre-wrap">{e.stderr}</pre>}
                {!e.execError && !e.stdout && !e.stderr && <div className="text-neutral-600">(no output)</div>}
                <div className={cn("text-[10px]", e.timedOut ? "text-amber-400" : "text-neutral-600")}>
                  {e.timedOut ? `timeout (>${e.ms ?? 0} ms; output may be truncated)` : `${e.ms ?? 0} ms`}
                </div>
              </>
            )}
          </div>
        ))}
      </div>
      <form
        className="flex items-center gap-2 border-t p-2"
        onSubmit={(e) => {
          e.preventDefault();
          run();
        }}
      >
        <span className="pl-1 font-mono text-xs text-emerald-600">$</span>
        <Input
          value={cmd}
          onChange={(e) => setCmd(e.target.value)}
          placeholder="whoami / ipconfig / ls ..."
          className="h-8 flex-1 font-mono text-xs"
          disabled={running}
        />
        <Select value={String(timeoutSec)} onValueChange={(v) => setTimeoutSec(Number(v))}>
          <SelectTrigger size="sm" className="w-24" title="timeout">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {TIMEOUT_OPTIONS.map((n) => (
              <SelectItem key={n} value={String(n)}>
                {n}s timeout
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Button type="submit" size="sm" className="h-8 gap-1" disabled={running || !cmd.trim()}>
          {running ? <Loader2Icon className="size-3.5 animate-spin" /> : <PlayIcon className="size-3.5" />}
          Run
        </Button>
      </form>
    </div>
  );
}

// ---------------------------------------------------------------------------
// File manager: path input + list directory / read / write.
// ---------------------------------------------------------------------------

// joinPath appends a child name using the existing path style (\ or /).
function joinPath(base: string, name: string): string {
  const sep = base.includes("\\") ? "\\" : "/";
  const trimmed = base.endsWith(sep) ? base.slice(0, -1) : base;
  return `${trimmed}${sep}${name}`;
}

function FileManager({ session }: { session: ShellSession }) {
  const [path, setPath] = React.useState("");
  const [entries, setEntries] = React.useState<SessionFsEntry[] | null>(null);
  const [listing, setListing] = React.useState(false);

  // Read/write panel: selecting a file loads it into the editor, which can be
  // edited and written back.
  const [filePath, setFilePath] = React.useState("");
  const [fileContent, setFileContent] = React.useState("");
  const [fileMeta, setFileMeta] = React.useState<{ truncated: boolean; binary: boolean } | null>(null);
  const [fileBusy, setFileBusy] = React.useState(false);
  const [writing, setWriting] = React.useState(false);

  const list = (p: string) => {
    const target = p.trim();
    if (!target || listing) return;
    setListing(true);
    api
      .sessionList(session.id, target)
      .then((es) => {
        setEntries(es);
        setPath(target);
      })
      .catch((e: unknown) => toast.error(e instanceof Error ? e.message : "List directory failed"))
      .finally(() => setListing(false));
  };

  const read = (p: string) => {
    if (fileBusy) return;
    setFileBusy(true);
    api
      .sessionRead(session.id, p)
      .then((r) => {
        setFilePath(p);
        setFileMeta({ truncated: r.truncated, binary: !r.content && !!r.content_base64 });
        if (typeof r.content === "string") {
          setFileContent(r.content);
        } else if (r.content_base64) {
          // Binary: try to decode as UTF-8 for display; on failure show the binary hint.
          try {
            setFileContent(new TextDecoder("utf-8", { fatal: true }).decode(fromBase64(r.content_base64)));
          } catch {
            setFileContent("");
          }
        } else {
          setFileContent("");
        }
      })
      .catch((e: unknown) => toast.error(e instanceof Error ? e.message : "Read failed"))
      .finally(() => setFileBusy(false));
  };

  const write = () => {
    const target = filePath.trim();
    if (!target || writing) return;
    setWriting(true);
    api
      .sessionWrite(session.id, target, toBase64(fileContent))
      .then((r) => toast.success(`Wrote ${r.bytes} bytes → ${target}`))
      .catch((e: unknown) => toast.error(e instanceof Error ? e.message : "Write failed"))
      .finally(() => setWriting(false));
  };

  return (
    <div className="flex min-h-0 flex-1 flex-col divide-y">
      {/* Directory browser */}
      <div className="flex min-h-0 flex-1 flex-col">
        <form
          className="flex items-center gap-2 p-2"
          onSubmit={(e) => {
            e.preventDefault();
            list(path);
          }}
        >
          <Input
            value={path}
            onChange={(e) => setPath(e.target.value)}
            placeholder="path, e.g. C:\inetpub\wwwroot or /var/www/html"
            className="h-8 flex-1 font-mono text-xs"
          />
          <Button type="submit" size="sm" className="h-8 gap-1" disabled={listing || !path.trim()}>
            {listing ? <Loader2Icon className="size-3.5 animate-spin" /> : <RefreshCwIcon className="size-3.5" />}
            List directory
          </Button>
        </form>
        <div className="min-h-0 flex-1 overflow-auto">
          {entries === null ? (
            <div className="py-10 text-center text-xs text-muted-foreground">
              Enter a path and click &quot;List directory&quot;.
            </div>
          ) : entries.length === 0 ? (
            <div className="py-10 text-center text-xs text-muted-foreground">Empty directory</div>
          ) : (
            <Table>
              <TableHeader className="sticky top-0 z-10 bg-card">
                <TableRow>
                  <TableHead>Name</TableHead>
                  <TableHead className="w-[90px] text-right">Size</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {entries.map((en) => (
                  <TableRow
                    key={en.name}
                    className="cursor-pointer"
                    onClick={() => (en.is_dir ? list(joinPath(path, en.name)) : read(joinPath(path, en.name)))}
                  >
                    <TableCell className="max-w-0">
                      <span className="flex items-center gap-2">
                        {en.is_dir ? (
                          <FolderIcon className="size-3.5 shrink-0 text-amber-500" />
                        ) : (
                          <FileIcon className="size-3.5 shrink-0 text-muted-foreground" />
                        )}
                        <span className="truncate font-mono text-xs" title={en.name}>
                          {en.name}
                        </span>
                      </span>
                    </TableCell>
                    <TableCell className="text-right font-mono text-xs text-muted-foreground tabular-nums">
                      {en.is_dir ? "—" : fmtBytes(en.size)}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </div>
      </div>

      {/* Read / write */}
      <div className="flex min-h-0 flex-1 flex-col gap-2 p-2">
        <div className="flex items-center gap-2">
          <Input
            value={filePath}
            onChange={(e) => setFilePath(e.target.value)}
            placeholder="File path (auto-filled when you click a file above; editable)"
            className="h-8 flex-1 font-mono text-xs"
          />
          <Button
            variant="outline"
            size="sm"
            className="h-8"
            disabled={fileBusy || !filePath.trim()}
            onClick={() => read(filePath.trim())}
          >
            {fileBusy ? <Loader2Icon className="size-3.5 animate-spin" /> : "Read"}
          </Button>
          <Button size="sm" className="h-8" disabled={writing || !filePath.trim()} onClick={write}>
            {writing ? <Loader2Icon className="size-3.5 animate-spin" /> : "Write"}
          </Button>
        </div>
        {fileMeta?.binary && (
          <p className="text-[11px] text-amber-600 dark:text-amber-400">
            Binary file: the editor is empty when the content cannot be shown as text. Clicking Write
            overwrites the file on the target — check before you do.
          </p>
        )}
        {fileMeta?.truncated && (
          <p className="text-[11px] text-amber-600 dark:text-amber-400">Content was truncated by the backend; verify integrity before writing.</p>
        )}
        <Textarea
          value={fileContent}
          onChange={(e) => setFileContent(e.target.value)}
          placeholder="File content (Read then edit, click Write to save to the target)"
          className="min-h-0 flex-1 resize-none font-mono text-xs"
        />
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Workbench sheet: terminal / files tabs plus delete. History and other state are
// reset per session via key=session.id.
// ---------------------------------------------------------------------------
export function SessionWorkbench({
  session,
  onOpenChange,
  onDeleted,
}: {
  session: ShellSession | null;
  onOpenChange: (open: boolean) => void;
  onDeleted: () => void;
}) {
  const [confirming, setConfirming] = React.useState(false);
  const [deleting, setDeleting] = React.useState(false);

  const doDelete = () => {
    if (!session) return;
    setDeleting(true);
    api
      .deleteSession(session.id)
      .then(() => {
        toast.success(`Session #${session.id} deleted`);
        setConfirming(false);
        onOpenChange(false);
        onDeleted();
      })
      .catch((e: unknown) => toast.error(e instanceof Error ? e.message : "Delete failed"))
      .finally(() => setDeleting(false));
  };

  return (
    <Sheet open={session !== null} onOpenChange={onOpenChange}>
      <SheetContent className="w-full! max-w-none! gap-0 p-0 sm:w-[52rem]! sm:max-w-[52rem]!">
        {session && (
          <>
            <SheetHeader className="border-b px-5 py-4">
              <SheetTitle className="pr-8">Session workbench #{session.id}</SheetTitle>
              <SheetDescription className="truncate font-mono text-xs">{session.url}</SheetDescription>
              <div className="flex flex-wrap items-center gap-2 pt-1">
                <Badge variant="secondary" className="font-mono text-xs">
                  {session.kind || "-"}
                </Badge>
                {session.lang && (
                  <Badge variant="outline" className="font-mono text-xs">
                    {session.lang}
                  </Badge>
                )}
                {session.platform && (
                  <Badge variant="outline" className="text-xs">
                    {session.platform}
                  </Badge>
                )}
                <Badge variant="outline" className="font-mono text-xs">
                  {session.host_asset_id}
                </Badge>
                <Button
                  variant="ghost"
                  size="sm"
                  className="ml-auto h-7 gap-1 text-muted-foreground hover:text-red-600"
                  onClick={() => setConfirming(true)}
                >
                  <Trash2Icon className="size-3.5" />
                  Delete session
                </Button>
              </div>
            </SheetHeader>
            <Tabs defaultValue="terminal" className="flex min-h-0 flex-1 flex-col gap-0">
              <TabsList className="mx-5 mt-3 w-fit">
                <TabsTrigger value="terminal">Command terminal</TabsTrigger>
                <TabsTrigger value="files">File manager</TabsTrigger>
              </TabsList>
              <TabsContent value="terminal" className="flex min-h-0 flex-1 flex-col px-5 pt-3 pb-5">
                <div className="flex min-h-0 flex-1 flex-col overflow-hidden rounded-lg border">
                  <Terminal key={session.id} session={session} />
                </div>
              </TabsContent>
              <TabsContent value="files" className="flex min-h-0 flex-1 flex-col px-5 pt-3 pb-5">
                <div className="flex min-h-0 flex-1 flex-col overflow-hidden rounded-lg border">
                  <FileManager key={session.id} session={session} />
                </div>
              </TabsContent>
            </Tabs>

            <AlertDialog open={confirming} onOpenChange={setConfirming}>
              <AlertDialogContent>
                <AlertDialogHeader>
                  <AlertDialogTitle>Delete session #{session.id}?</AlertDialogTitle>
                  <AlertDialogDescription>
                    This disconnects and removes the webshell session. The payload file on the target is
                    not removed. This cannot be undone.
                  </AlertDialogDescription>
                </AlertDialogHeader>
                <AlertDialogFooter>
                  <AlertDialogCancel disabled={deleting}>Cancel</AlertDialogCancel>
                  <AlertDialogAction
                    variant="destructive"
                    disabled={deleting}
                    onClick={(e) => {
                      e.preventDefault();
                      doDelete();
                    }}
                  >
                    {deleting ? "Deleting…" : "Confirm delete"}
                  </AlertDialogAction>
                </AlertDialogFooter>
              </AlertDialogContent>
            </AlertDialog>
          </>
        )}
      </SheetContent>
    </Sheet>
  );
}
