"use client";

import * as React from "react";

import { AlertCircleIcon, CheckCircle2Icon, DownloadIcon, PlugZapIcon, RefreshCwIcon, SearchIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { Collection, FofaRow, SSProject, SSTask } from "@/lib/types";

type SSStatus = {
  exists: boolean;
  configured: boolean;
  enabled: boolean;
  reachable: boolean;
  url?: string;
  tools: string[];
};

type FofaStatus = {
  configured: boolean;
  reachable: boolean;
  email: string;
};

type Dimension = "project" | "task";

const ASSET_TYPES: { key: string; label: string }[] = [
  { key: "subdomain", label: "Subdomain" },
  { key: "service", label: "Service" },
  { key: "app", label: "App" },
];

export default function AssetSyncPage() {
  return (
    <div className="p-4 md:p-6">
      <div className="mb-4">
        <h1 className="font-semibold text-xl">Asset sync</h1>
        <p className="text-muted-foreground text-sm">Sync assets into the store from external data sources</p>
      </div>
      <Tabs defaultValue="scopesentry">
        <TabsList>
          <TabsTrigger value="scopesentry">ScopeSentry</TabsTrigger>
          <TabsTrigger value="fofa">FOFA</TabsTrigger>
        </TabsList>
        <TabsContent value="scopesentry" className="mt-4">
          <ScopeSentryPanel />
        </TabsContent>
        <TabsContent value="fofa" className="mt-4">
          <FofaPanel />
        </TabsContent>
      </Tabs>
    </div>
  );
}

function ScopeSentryPanel() {
  const [status, setStatus] = React.useState<SSStatus | null>(null);
  const [loadingStatus, setLoadingStatus] = React.useState(true);

  const loadStatus = React.useCallback(() => {
    setLoadingStatus(true);
    api
      .ssStatus()
      .then(setStatus)
      .catch((e) => toast.error(`Failed to read data source status: ${e.message}`))
      .finally(() => setLoadingStatus(false));
  }, []);

  React.useEffect(() => {
    loadStatus();
  }, [loadStatus]);

  const ready = !!status && status.exists && status.configured && status.enabled;

  return (
    <div className="space-y-4">
      <DataSourceCard status={status} loading={loadingStatus} onChanged={loadStatus} />
      {ready ? (
        <SyncWorkbench />
      ) : (
        <Card>
          <CardContent className="py-8 text-center text-muted-foreground text-sm">
            Once the data source is ready, you can pick projects / tasks to sync.
          </CardContent>
        </Card>
      )}
    </div>
  );
}

// ── Data source status card ─────────────────────────────────────────────────────────────

function DataSourceCard({
  status,
  loading,
  onChanged,
}: {
  status: SSStatus | null;
  loading: boolean;
  onChanged: () => void;
}) {
  const [url, setUrl] = React.useState("");
  const [apiKey, setApiKey] = React.useState("");
  const [busy, setBusy] = React.useState(false);

  React.useEffect(() => {
    if (status?.url) setUrl(status.url);
  }, [status?.url]);

  const create = async () => {
    setBusy(true);
    try {
      await api.ssDatasource({});
      toast.success("ScopeSentry data source created; fill in the URL and key");
      onChanged();
    } catch (e) {
      toast.error(`Create failed: ${(e as Error).message}`);
    } finally {
      setBusy(false);
    }
  };

  const save = async () => {
    if (!url.trim()) return toast.error("Please enter the MCP URL");
    setBusy(true);
    try {
      const r = await api.ssDatasource({ url: url.trim(), api_key: apiKey.trim() });
      toast.success(r.enabled ? "Data source saved and enabled" : "Saved (enable conditions not yet met)");
      setApiKey("");
      onChanged();
    } catch (e) {
      toast.error(`Save failed: ${(e as Error).message}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card>
      <CardHeader className="flex flex-row items-center justify-between">
        <CardTitle className="flex items-center gap-2 text-base">
          <PlugZapIcon className="size-4" /> Data source status
          <StatusBadge status={status} loading={loading} />
        </CardTitle>
        <Button variant="ghost" size="sm" onClick={onChanged} disabled={loading}>
          <RefreshCwIcon className={loading ? "size-4 animate-spin" : "size-4"} /> Refresh
        </Button>
      </CardHeader>
      <CardContent className="space-y-3">
        {!status?.exists ? (
          <div className="flex items-center justify-between gap-4">
            <p className="text-muted-foreground text-sm">
              No ScopeSentry data source yet. Creating one adds a placeholder MCP (empty URL/key, disabled).
            </p>
            <Button onClick={create} disabled={busy}>
              Create data source
            </Button>
          </div>
        ) : (
          <>
            {!status.configured && (
              <p className="text-amber-600 text-sm dark:text-amber-500">
                The data source is created but not configured; fill in the MCP URL and API key, then enable it.
              </p>
            )}
            {status.configured && !status.enabled && (
              <p className="text-amber-600 text-sm dark:text-amber-500">The data source is configured but not enabled; it will be enabled automatically on save.</p>
            )}
            <div className="grid gap-3 md:grid-cols-2">
              <div className="space-y-1.5">
                <Label>MCP URL</Label>
                <Input placeholder="http://<host>:8082/mcp" value={url} onChange={(e) => setUrl(e.target.value)} />
              </div>
              <div className="space-y-1.5">
                <Label>API Key (X-API-Key; leave empty to keep the current value)</Label>
                <Input
                  type="password"
                  placeholder="ssk_..."
                  value={apiKey}
                  onChange={(e) => setApiKey(e.target.value)}
                />
              </div>
            </div>
            <div className="flex items-center gap-2">
              <Button onClick={save} disabled={busy}>
                Save & enable
              </Button>
              {status.enabled && status.tools.length > 0 && (
                <span className="text-muted-foreground text-xs">{status.tools.length} tools discovered</span>
              )}
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
}

function StatusBadge({ status, loading }: { status: SSStatus | null; loading: boolean }) {
  if (loading || !status) return <Badge variant="secondary">Checking…</Badge>;
  if (!status.exists) return <Badge variant="destructive">Not created</Badge>;
  if (!status.configured) return <Badge variant="outline">Not configured</Badge>;
  if (!status.enabled) return <Badge variant="outline">Not enabled</Badge>;
  if (status.reachable)
    return (
      <Badge className="bg-emerald-600 hover:bg-emerald-600">
        <CheckCircle2Icon className="mr-1 size-3" /> Connected
      </Badge>
    );
  return (
    <Badge variant="destructive">
      <AlertCircleIcon className="mr-1 size-3" /> Unreachable
    </Badge>
  );
}

// ── Sync workbench (project / task dimension) ────────────────────────────────────────────────

function SyncWorkbench() {
  const [dimension, setDimension] = React.useState<Dimension>("project");
  const [assetTypes, setAssetTypes] = React.useState<Record<string, boolean>>({
    subdomain: true,
    service: true,
    app: true,
  });
  const [createCompany, setCreateCompany] = React.useState(true);

  const [projects, setProjects] = React.useState<SSProject[]>([]);
  const [tasks, setTasks] = React.useState<SSTask[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [search, setSearch] = React.useState("");
  const [page, setPage] = React.useState(1);
  const [selected, setSelected] = React.useState<Set<string>>(new Set());

  const [syncing, setSyncing] = React.useState(false);
  const [result, setResult] = React.useState<Awaited<ReturnType<typeof api.ssSync>> | null>(null);

  const load = React.useCallback(() => {
    setLoading(true);
    setSelected(new Set());
    const fn =
      dimension === "project"
        ? api.ssProjects(page, 50, search).then((r) => setProjects(r.projects))
        : api.ssTasks(page, 50, search).then(setTasks);
    fn.catch((e) => toast.error(`Failed to load the list: ${e.message}`)).finally(() => setLoading(false));
  }, [dimension, page, search]);

  React.useEffect(() => {
    load();
  }, [load]);

  const rows = dimension === "project" ? projects : tasks;
  const idOf = (row: SSProject | SSTask) => (dimension === "project" ? (row as SSProject).id : (row as SSTask).name);

  const toggle = (id: string) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };
  const toggleAll = () => {
    setSelected((prev) => (prev.size === rows.length ? new Set() : new Set(rows.map(idOf))));
  };

  const chosenTypes = ASSET_TYPES.filter((t) => assetTypes[t.key]).map((t) => t.key);

  const runSync = async () => {
    if (selected.size === 0) return toast.error(`Select at least one ${dimension === "project" ? "project" : "task"}`);
    if (chosenTypes.length === 0) return toast.error("Select at least one asset type");
    setSyncing(true);
    setResult(null);
    try {
      const r = await api.ssSync({
        dimension,
        targets: [...selected],
        asset_types: chosenTypes,
        create_company: dimension === "project" ? createCompany : false,
      });
      setResult(r);
      const total = Object.values(r.synced ?? {}).reduce((a, b) => a + b, 0);
      toast.success(`Sync finished; ${total} assets ingested in total`);
    } catch (e) {
      toast.error(`Sync failed: ${(e as Error).message}`);
    } finally {
      setSyncing(false);
    }
  };

  const renderRows = () => {
    if (loading) {
      return (
        <TableRow>
          <TableCell colSpan={4} className="py-8 text-center text-muted-foreground text-sm">
            Loading…
          </TableCell>
        </TableRow>
      );
    }
    if (rows.length === 0) {
      return (
        <TableRow>
          <TableCell colSpan={4} className="py-8 text-center text-muted-foreground text-sm">
            No data
          </TableCell>
        </TableRow>
      );
    }
    if (dimension === "project") {
      return projects.map((p) => (
        <TableRow key={p.id} className="cursor-pointer" onClick={() => toggle(p.id)}>
          <TableCell onClick={(e) => e.stopPropagation()}>
            <Checkbox checked={selected.has(p.id)} onCheckedChange={() => toggle(p.id)} />
          </TableCell>
          <TableCell className="font-medium">{p.name}</TableCell>
          <TableCell>{p.tag ? <Badge variant="secondary">{p.tag}</Badge> : "—"}</TableCell>
          <TableCell className="text-right">{p.AssetCount ?? 0}</TableCell>
        </TableRow>
      ));
    }
    return tasks.map((t) => (
      <TableRow key={t.id} className="cursor-pointer" onClick={() => toggle(t.name)}>
        <TableCell onClick={(e) => e.stopPropagation()}>
          <Checkbox checked={selected.has(t.name)} onCheckedChange={() => toggle(t.name)} />
        </TableCell>
        <TableCell className="font-medium">{t.name}</TableCell>
        <TableCell>
          <Badge variant={t.progress === 100 ? "secondary" : "outline"}>
            {t.progress != null ? `${t.progress}%` : "—"}
          </Badge>
        </TableCell>
        <TableCell className="text-muted-foreground text-xs">{t.endTime || t.creatTime || "—"}</TableCell>
      </TableRow>
    ));
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">Pick data to sync</CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        {/* Dimension switch */}
        <Tabs
          value={dimension}
          onValueChange={(v) => {
            setDimension(v as Dimension);
            setPage(1);
          }}
        >
          <TabsList>
            <TabsTrigger value="project">By project</TabsTrigger>
            <TabsTrigger value="task">By task</TabsTrigger>
          </TabsList>
        </Tabs>

        {/* Asset types + options */}
        <div className="flex flex-wrap items-center gap-4">
          <span className="font-medium text-sm">Assets to sync:</span>
          {ASSET_TYPES.map((t) => (
            <label key={t.key} htmlFor={`at-${t.key}`} className="flex items-center gap-1.5 text-sm">
              <Checkbox
                id={`at-${t.key}`}
                checked={!!assetTypes[t.key]}
                onCheckedChange={(c) => setAssetTypes((prev) => ({ ...prev, [t.key]: !!c }))}
              />
              {t.label}
            </label>
          ))}
          {dimension === "project" && (
            <label htmlFor="create-company" className="flex items-center gap-1.5 text-sm">
              <Checkbox id="create-company" checked={createCompany} onCheckedChange={(c) => setCreateCompany(!!c)} />
              Create a company per project and write its asset scope
            </label>
          )}
        </div>

        {/* Search + actions */}
        <div className="flex items-center gap-2">
          <div className="relative max-w-xs flex-1">
            <SearchIcon className="absolute top-1/2 left-2 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              className="pl-8"
              placeholder={dimension === "project" ? "Search project names" : "Search task names"}
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  setPage(1);
                  load();
                }
              }}
            />
          </div>
          <Button variant="outline" size="sm" onClick={load} disabled={loading}>
            <RefreshCwIcon className={loading ? "size-4 animate-spin" : "size-4"} />
          </Button>
          <div className="flex-1" />
          <span className="text-muted-foreground text-xs">{selected.size} selected</span>
          <Button onClick={runSync} disabled={syncing || selected.size === 0}>
            <DownloadIcon className={syncing ? "size-4 animate-pulse" : "size-4"} /> Sync selected
          </Button>
        </div>

        {/* List */}
        <div className="rounded-md border">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="w-10">
                  <Checkbox checked={rows.length > 0 && selected.size === rows.length} onCheckedChange={toggleAll} />
                </TableHead>
                <TableHead>{dimension === "project" ? "Project name" : "Task name"}</TableHead>
                {dimension === "project" ? (
                  <>
                    <TableHead>Tag</TableHead>
                    <TableHead className="text-right">Assets</TableHead>
                  </>
                ) : (
                  <>
                    <TableHead>Status</TableHead>
                    <TableHead>Time</TableHead>
                  </>
                )}
              </TableRow>
            </TableHeader>
            <TableBody>{renderRows()}</TableBody>
          </Table>
        </div>

        {/* Pagination */}
        <div className="flex items-center justify-end gap-2">
          <Button variant="outline" size="sm" disabled={page <= 1 || loading} onClick={() => setPage((p) => p - 1)}>
            Previous
          </Button>
          <span className="text-muted-foreground text-xs">Page {page}</span>
          <Button
            variant="outline"
            size="sm"
            disabled={rows.length < 50 || loading}
            onClick={() => setPage((p) => p + 1)}
          >
            Next
          </Button>
        </div>

        {/* Result */}
        {result && <SyncResult result={result} />}
      </CardContent>
    </Card>
  );
}

function SyncResult({ result }: { result: Awaited<ReturnType<typeof api.ssSync>> }) {
  const synced = result.synced ?? {};
  const labels: Record<string, string> = { subdomain: "Subdomain", service: "Service", app: "App", ip: "IP" };
  return (
    <div className="space-y-2 rounded-md border bg-muted/40 p-3 text-sm">
      <div className="flex flex-wrap gap-3">
        {Object.entries(synced).map(([k, v]) => (
          <Badge key={k} variant="secondary">
            {labels[k] ?? k}: {v}
          </Badge>
        ))}
      </div>
      {result.companies && result.companies.length > 0 && (
        <p className="text-muted-foreground">Companies created/updated: {result.companies.join(", ")}</p>
      )}
      {result.warnings && result.warnings.length > 0 && (
        <ul className="list-inside list-disc text-amber-600 dark:text-amber-500">
          {result.warnings.map((wm) => (
            <li key={wm}>{wm}</li>
          ))}
        </ul>
      )}
      {result.errors && result.errors.length > 0 && (
        <ul className="list-inside list-disc text-destructive">
          {result.errors.slice(0, 20).map((em) => (
            <li key={em}>{em}</li>
          ))}
          {result.errors.length > 20 && <li>… {result.errors.length} errors in total</li>}
        </ul>
      )}
    </div>
  );
}

// ── FOFA data source ─────────────────────────────────────────────────────────

function FofaPanel() {
  const [status, setStatus] = React.useState<FofaStatus | null>(null);
  const [loadingStatus, setLoadingStatus] = React.useState(true);
  const [collectionsReload, setCollectionsReload] = React.useState(0);

  const loadStatus = React.useCallback(() => {
    setLoadingStatus(true);
    api
      .fofaStatus()
      .then(setStatus)
      .catch((e) => toast.error(`Failed to read FOFA status: ${e.message}`))
      .finally(() => setLoadingStatus(false));
  }, []);

  React.useEffect(() => {
    loadStatus();
  }, [loadStatus]);

  return (
    <div className="space-y-4">
      <FofaDataSourceCard status={status} loading={loadingStatus} onChanged={loadStatus} />
      {status?.configured ? (
        <FofaWorkbench onImported={() => setCollectionsReload((n) => n + 1)} />
      ) : (
        <Card>
          <CardContent className="py-8 text-center text-muted-foreground text-sm">
            Save a FOFA account (email optional, API key required) to query and import assets.
          </CardContent>
        </Card>
      )}
      <FofaCollections reloadKey={collectionsReload} />
    </div>
  );
}

function FofaStatusBadge({ status, loading }: { status: FofaStatus | null; loading: boolean }) {
  if (loading || !status) return <Badge variant="secondary">Checking…</Badge>;
  if (!status.configured) return <Badge variant="outline">Not configured</Badge>;
  if (status.reachable)
    return (
      <Badge className="bg-emerald-600 hover:bg-emerald-600">
        <CheckCircle2Icon className="mr-1 size-3" /> Connected
      </Badge>
    );
  return (
    <Badge variant="destructive">
      <AlertCircleIcon className="mr-1 size-3" /> Unreachable
    </Badge>
  );
}

function FofaDataSourceCard({
  status,
  loading,
  onChanged,
}: {
  status: FofaStatus | null;
  loading: boolean;
  onChanged: () => void;
}) {
  const [email, setEmail] = React.useState("");
  const [apiKey, setApiKey] = React.useState("");
  const [busy, setBusy] = React.useState(false);

  React.useEffect(() => {
    if (status?.email) setEmail(status.email);
  }, [status?.email]);

  const save = async () => {
    setBusy(true);
    try {
      const r = await api.fofaDatasource({ email: email.trim(), key: apiKey.trim() });
      toast.success(r.configured ? "FOFA account saved" : "Saved (API key still empty)");
      setApiKey("");
      onChanged();
    } catch (e) {
      toast.error(`Save failed: ${(e as Error).message}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card>
      <CardHeader className="flex flex-row items-center justify-between">
        <CardTitle className="flex items-center gap-2 text-base">
          <PlugZapIcon className="size-4" /> FOFA account
          <FofaStatusBadge status={status} loading={loading} />
        </CardTitle>
        <Button variant="ghost" size="sm" onClick={onChanged} disabled={loading}>
          <RefreshCwIcon className={loading ? "size-4 animate-spin" : "size-4"} /> Refresh
        </Button>
      </CardHeader>
      <CardContent className="space-y-3">
        <div className="grid gap-3 md:grid-cols-2">
          <div className="space-y-1.5">
            <Label>Email (account; may be left empty if using a key only)</Label>
            <Input placeholder="you@example.com" value={email} onChange={(e) => setEmail(e.target.value)} />
          </div>
          <div className="space-y-1.5">
            <Label>API key (leave empty to keep the current value)</Label>
            <Input
              type="password"
              placeholder="FOFA API key"
              value={apiKey}
              onChange={(e) => setApiKey(e.target.value)}
            />
          </div>
        </div>
        <div className="flex items-center gap-2">
          <Button onClick={save} disabled={busy}>
            Save
          </Button>
          <span className="text-muted-foreground text-xs">
            Credentials live in the local database and the key is never echoed back. FOFA requests use the global system proxy when one is configured.
          </span>
        </div>
      </CardContent>
    </Card>
  );
}

function FofaWorkbench({ onImported }: { onImported?: () => void }) {
  const [query, setQuery] = React.useState("");
  const [size, setSize] = React.useState("100");
  const [collectionName, setCollectionName] = React.useState("");
  const [previewing, setPreviewing] = React.useState(false);
  const [syncing, setSyncing] = React.useState(false);
  const [rows, setRows] = React.useState<FofaRow[]>([]);
  const [total, setTotal] = React.useState<number | null>(null);
  const [result, setResult] = React.useState<Awaited<ReturnType<typeof api.fofaSync>> | null>(null);

  const sizeNum = Math.max(1, Math.min(5000, Math.floor(Number(size) || 100)));

  const preview = async () => {
    if (!query.trim()) return toast.error("Enter a FOFA query first");
    setPreviewing(true);
    setResult(null);
    try {
      const r = await api.fofaQuery({ query: query.trim(), size: Math.min(sizeNum, 100) });
      setRows(r.rows);
      setTotal(r.total);
      toast.success(`About ${r.total} matches; previewing ${r.rows.length}`);
    } catch (e) {
      toast.error(`Query failed: ${(e as Error).message}`);
    } finally {
      setPreviewing(false);
    }
  };

  const runSync = async () => {
    if (!query.trim()) return toast.error("Enter a FOFA query first");
    setSyncing(true);
    setResult(null);
    try {
      const r = await api.fofaSync({
        query: query.trim(),
        size: sizeNum,
        collection_name: collectionName.trim(),
      });
      setResult(r);
      const cname = r.collection?.name || collectionName.trim() || query.trim();
      toast.success(`Imported ${r.imported ?? 0} assets into collection "${cname}"`);
      onImported?.();
    } catch (e) {
      toast.error(`Import failed: ${(e as Error).message}`);
    } finally {
      setSyncing(false);
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">FOFA query and import</CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="space-y-1.5">
          <Label htmlFor="fofa-query">Query (FOFA syntax)</Label>
          <Textarea
            id="fofa-query"
            className="min-h-20 font-mono text-sm"
            placeholder={'domain="example.com"\nip="1.2.3.4/24"\ntitle="login" && country="US"'}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          <p className="text-muted-foreground text-xs">
            Search with FOFA syntax; previews show up to 100 rows, imports up to {sizeNum} (max 5000). Imported assets are grouped into a
            collection that can be selected as a task target.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-4">
          <div className="flex items-center gap-2">
            <Label htmlFor="fofa-size" className="text-sm">
              Import limit
            </Label>
            <Input id="fofa-size" className="w-24" value={size} onChange={(e) => setSize(e.target.value)} />
          </div>
          <div className="flex min-w-60 flex-1 items-center gap-2">
            <Label htmlFor="fofa-collection" className="whitespace-nowrap text-sm">
              Collection name
            </Label>
            <Input
              id="fofa-collection"
              placeholder="Defaults to the query text"
              value={collectionName}
              onChange={(e) => setCollectionName(e.target.value)}
            />
          </div>
          <Button variant="outline" onClick={preview} disabled={previewing || syncing}>
            <SearchIcon className={previewing ? "size-4 animate-pulse" : "size-4"} /> Preview
          </Button>
          <Button onClick={runSync} disabled={syncing || previewing}>
            <DownloadIcon className={syncing ? "size-4 animate-pulse" : "size-4"} /> Import assets
          </Button>
        </div>

        {rows.length > 0 && (
          <div className="rounded-md border">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Host</TableHead>
                  <TableHead>IP</TableHead>
                  <TableHead>Port</TableHead>
                  <TableHead>Protocol</TableHead>
                  <TableHead>Title</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {rows.map((row, i) => (
                  <TableRow key={`${row.host}-${i}`}>
                    <TableCell className="font-medium">{row.host || "—"}</TableCell>
                    <TableCell>{row.ip || "—"}</TableCell>
                    <TableCell>{row.port || "—"}</TableCell>
                    <TableCell>{row.protocol || "—"}</TableCell>
                    <TableCell className="max-w-xs truncate" title={row.title}>
                      {row.title || "—"}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        )}
        {total != null && (
          <p className="text-muted-foreground text-xs">
            FOFA reports about {total} matches (showing the first {rows.length}).
          </p>
        )}

        {result && <FofaResult result={result} />}
      </CardContent>
    </Card>
  );
}

function FofaResult({ result }: { result: Awaited<ReturnType<typeof api.fofaSync>> }) {
  const synced = result.synced ?? {};
  const labels: Record<string, string> = { service: "services", ip: "IPs", subdomain: "subdomains", domain: "root domains" };
  return (
    <div className="space-y-2 rounded-md border bg-muted/40 p-3 text-sm">
      <div className="flex flex-wrap items-center gap-3">
        <Badge variant="secondary">Imported {result.imported ?? 0}</Badge>
        {Object.entries(synced).map(([k, v]) => (
          <Badge key={k} variant="outline">
            {labels[k] ?? k}: {v}
          </Badge>
        ))}
        {result.truncated && (
          <Badge variant="outline" className="text-amber-600">
            Truncated at the limit
          </Badge>
        )}
      </div>
      {result.collection && (
        <p className="text-muted-foreground">
          Added to collection "{result.collection.name}" ({result.collection.members} assets) · selectable as a target under
          "Linked asset collections" when creating a task
        </p>
      )}
      {result.warnings && result.warnings.length > 0 && (
        <ul className="list-inside list-disc text-amber-600 dark:text-amber-500">
          {result.warnings.map((wm) => (
            <li key={wm}>{wm}</li>
          ))}
        </ul>
      )}
      {result.errors && result.errors.length > 0 && (
        <ul className="list-inside list-disc text-destructive">
          {result.errors.slice(0, 20).map((em) => (
            <li key={em}>{em}</li>
          ))}
          {result.errors.length > 20 && <li>…{result.errors.length} errors total</li>}
        </ul>
      )}
    </div>
  );
}

function FofaCollections({ reloadKey }: { reloadKey: number }) {
  const [cols, setCols] = React.useState<Collection[]>([]);
  const [loading, setLoading] = React.useState(true);

  const load = React.useCallback(() => {
    setLoading(true);
    api
      .collections()
      .then(setCols)
      .catch((e) => toast.error(`Failed to read collections: ${e.message}`))
      .finally(() => setLoading(false));
  }, []);

  React.useEffect(() => {
    load();
  }, [load, reloadKey]);

  const remove = async (c: Collection) => {
    if (!confirm(`Delete collection "${c.name}"? Only the grouping and task targets referencing it are removed; assets themselves are kept.`))
      return;
    try {
      await api.deleteCollection(c.id);
      toast.success("Collection deleted");
      load();
    } catch (e) {
      toast.error(`Delete failed: ${(e as Error).message}`);
    }
  };

  return (
    <Card>
      <CardHeader className="flex flex-row items-center justify-between">
        <CardTitle className="text-base">Asset collections</CardTitle>
        <Button variant="ghost" size="sm" onClick={load} disabled={loading}>
          <RefreshCwIcon className={loading ? "size-4 animate-spin" : "size-4"} /> Refresh
        </Button>
      </CardHeader>
      <CardContent>
        {cols.length === 0 ? (
          <p className="py-4 text-center text-muted-foreground text-sm">
            No collections yet. Import a FOFA query above to create one named after the query; it can then be selected as a task target.
          </p>
        ) : (
          <div className="rounded-md border">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Name</TableHead>
                  <TableHead>Query</TableHead>
                  <TableHead className="text-right">Assets</TableHead>
                  <TableHead className="w-16" />
                </TableRow>
              </TableHeader>
              <TableBody>
                {cols.map((c) => (
                  <TableRow key={c.id}>
                    <TableCell className="font-medium">{c.name}</TableCell>
                    <TableCell className="max-w-xs truncate font-mono text-xs" title={c.query}>
                      {c.query || "—"}
                    </TableCell>
                    <TableCell className="text-right">{c.member_count}</TableCell>
                    <TableCell className="text-right">
                      <Button variant="ghost" size="sm" onClick={() => remove(c)}>
                        Delete
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
