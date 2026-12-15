"use client";

import * as React from "react";

import Link from "next/link";

import {
  BoxesIcon,
  ChevronRightIcon,
  FileCode2Icon,
  NetworkIcon,
  RefreshCwIcon,
  SearchIcon,
  TargetIcon,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { Input } from "@/components/ui/input";
import { Spinner } from "@/components/ui/spinner";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
import type { ICSAnalysisAssets, ICSComponent, ICSEntrypoint, ICSFunction } from "@/lib/types";

// The asset page is the ICS inventory view:
//   analysis target → software component (EXE/DLL/service) → code-level function
//   plus entry points (attack surfaces) and the hypothesis count.
// It replaces the old network-asset (company/domain/IP/subdomain) view.

function componentLabel(c: ICSComponent): string {
  return c.name || c.path.split(/[\\/]/).pop() || `#${c.id}`;
}

function functionLabel(f: ICSFunction): string {
  return f.rva ? `${f.name} @ ${f.rva}` : f.name;
}

function entrypointLabel(e: ICSEntrypoint): string {
  return e.address || e.protocol || e.kind;
}

function filtersMatch(query: string, ...values: (string | number | undefined)[]): boolean {
  const q = query.trim().toLowerCase();
  if (!q) return true;
  return values.some((v) =>
    String(v ?? "")
      .toLowerCase()
      .includes(q),
  );
}

export default function AssetPage() {
  const [summaries, setSummaries] = React.useState<ICSAnalysisAssets[]>([]);
  const [selectedTask, setSelectedTask] = React.useState(0);
  const [query, setQuery] = React.useState("");
  const [activeTab, setActiveTab] = React.useState("components");
  const [loading, setLoading] = React.useState(true);
  const [refreshing, setRefreshing] = React.useState(false);

  const load = React.useCallback(async (manual = false) => {
    if (manual) setRefreshing(true);
    try {
      setSummaries(await api.analysisAssets());
    } catch {
      // Polling is best-effort; the next interval retries.
    } finally {
      setLoading(false);
      if (manual) setRefreshing(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
    return setVisibleInterval(() => void load(), 15_000);
  }, [load]);

  React.useEffect(() => {
    if (selectedTask > 0 && !summaries.some((s) => s.task_id === selectedTask)) setSelectedTask(0);
  }, [selectedTask, summaries]);

  const selected = React.useMemo(
    () => summaries.find((s) => s.task_id === selectedTask) ?? null,
    [summaries, selectedTask],
  );

  const totals = React.useMemo(
    () => ({
      tasks: summaries.length,
      components: summaries.reduce((n, s) => n + s.components.length, 0),
      functions: summaries.reduce((n, s) => n + s.functions.length, 0),
      entrypoints: summaries.reduce((n, s) => n + s.entrypoints.length, 0),
      hypotheses: summaries.reduce((n, s) => n + s.hypotheses, 0),
    }),
    [summaries],
  );

  const components = React.useMemo(
    () =>
      (selected?.components ?? []).filter((c) =>
        filtersMatch(query, c.name, c.path, c.role, c.kind, c.service_name, c.process_name, c.sha256),
      ),
    [selected, query],
  );
  const functions = React.useMemo(
    () =>
      (selected?.functions ?? []).filter((f) =>
        filtersMatch(query, f.name, f.rva, f.purpose, f.signature, f.status, f.origin),
      ),
    [selected, query],
  );
  const entrypoints = React.useMemo(
    () =>
      (selected?.entrypoints ?? []).filter((e) =>
        filtersMatch(query, e.address, e.protocol, e.kind, e.input_format, e.trust_boundary),
      ),
    [selected, query],
  );

  if (loading) {
    return (
      <div className="flex justify-center py-24">
        <Spinner />
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold">{t("Analysis assets")}</h1>
          <p className="text-muted-foreground text-sm">
            {t("Target → component → function inventory produced by the resolver and analysis workers.")}
          </p>
        </div>
        <Button variant="outline" size="sm" onClick={() => void load(true)} disabled={refreshing}>
          <RefreshCwIcon className={refreshing ? "animate-spin" : undefined} />
          {t("Refresh")}
        </Button>
      </div>

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-5">
        <StatCard icon={<TargetIcon />} label={t("Targets")} value={totals.tasks} />
        <StatCard icon={<BoxesIcon />} label={t("Components")} value={totals.components} />
        <StatCard icon={<FileCode2Icon />} label={t("Functions")} value={totals.functions} />
        <StatCard icon={<NetworkIcon />} label={t("Entry points")} value={totals.entrypoints} />
        <StatCard icon={<TargetIcon />} label={t("Hypotheses")} value={totals.hypotheses} />
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <div className="relative w-full sm:max-w-sm">
          <SearchIcon className="text-muted-foreground pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2" />
          <Input
            className="pl-8"
            placeholder={selected ? t("Filter components / functions / entry points") : t("Filter tasks")}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>
        {selected && (
          <Button
            variant="ghost"
            size="sm"
            onClick={() => {
              setSelectedTask(0);
              setQuery("");
            }}
          >
            ← {t("All targets")}
          </Button>
        )}
        <span className="text-muted-foreground text-xs tabular-nums">
          {selected
            ? t("{tasks} target(s) · showing task #{id}", { tasks: summaries.length, id: selected.task_id })
            : t("{count} analyzed targets", { count: summaries.length })}
        </span>
      </div>

      {!selected ? (
        <TargetsTable summaries={summaries} query={query} onSelect={setSelectedTask} />
      ) : (
        <div className="flex flex-col gap-4">
          <Card>
            <CardHeader>
              <CardTitle className="flex flex-wrap items-center gap-2">
                {selected.target?.product || selected.task_name || t("Task #{id}", { id: selected.task_id })}
                {selected.target?.version && <Badge variant="outline">{selected.target.version}</Badge>}
                {selected.target?.arch && <Badge variant="outline">{selected.target.arch}</Badge>}
              </CardTitle>
              <CardDescription className="[overflow-wrap:anywhere]">
                {selected.target?.install_root || selected.task_description || "—"}
              </CardDescription>
            </CardHeader>
            <CardContent className="grid gap-2 text-sm sm:grid-cols-3">
              <div>
                <div className="text-muted-foreground text-xs">{t("Vendor")}</div>
                {selected.target?.vendor || "—"}
              </div>
              <div>
                <div className="text-muted-foreground text-xs">{t("Signature")}</div>
                {selected.target?.signature_status || "—"}
              </div>
              <div>
                <div className="text-muted-foreground text-xs">{t("Task")}</div>
                <Link
                  className="text-primary inline-flex items-center gap-1 hover:underline"
                  href={`/function/tasks/detail?id=${selected.task_id}`}
                >
                  #{selected.task_id} {selected.task_name || selected.task_description}
                  <ChevronRightIcon className="size-3.5" />
                </Link>
              </div>
            </CardContent>
          </Card>

          <Tabs value={activeTab} onValueChange={setActiveTab}>
            <TabsList>
              <TabsTrigger value="components">
                {t("Components")} <span className="text-muted-foreground tabular-nums">({components.length})</span>
              </TabsTrigger>
              <TabsTrigger value="functions">
                {t("Functions")} <span className="text-muted-foreground tabular-nums">({functions.length})</span>
              </TabsTrigger>
              <TabsTrigger value="entrypoints">
                {t("Entry points")} <span className="text-muted-foreground tabular-nums">({entrypoints.length})</span>
              </TabsTrigger>
            </TabsList>

            <TabsContent value="components">
              <ComponentsTable rows={components} />
            </TabsContent>
            <TabsContent value="functions">
              <FunctionsTable rows={functions} />
            </TabsContent>
            <TabsContent value="entrypoints">
              <EntrypointsTable rows={entrypoints} />
            </TabsContent>
          </Tabs>
        </div>
      )}
    </div>
  );
}

function StatCard({ icon, label, value }: { icon: React.ReactNode; label: string; value: number }) {
  return (
    <Card>
      <CardContent className="flex items-center gap-3 pt-6">
        <div className="bg-muted text-muted-foreground rounded-md p-2 [&_svg]:size-4">{icon}</div>
        <div>
          <div className="text-xl font-semibold tabular-nums">{value}</div>
          <div className="text-muted-foreground text-xs">{label}</div>
        </div>
      </CardContent>
    </Card>
  );
}

function TargetsTable({
  summaries,
  query,
  onSelect,
}: {
  summaries: ICSAnalysisAssets[];
  query: string;
  onSelect: (id: number) => void;
}) {
  const rows = summaries.filter((s) =>
    filtersMatch(
      query,
      s.target?.product,
      s.target?.vendor,
      s.target?.install_root,
      s.task_name,
      s.task_description,
      s.task_id,
    ),
  );
  if (rows.length === 0) {
    return (
      <Empty className="border border-dashed">
        <EmptyHeader>
          <EmptyTitle>{t("No analyzed targets yet")}</EmptyTitle>
          <EmptyDescription>
            {t("Create a task with an analysis target; the resolver fills this inventory.")}
          </EmptyDescription>
        </EmptyHeader>
      </Empty>
    );
  }
  return (
    <Card>
      <CardContent className="px-0">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t("Task")}</TableHead>
              <TableHead>{t("Target")}</TableHead>
              <TableHead>{t("Version")}</TableHead>
              <TableHead className="text-right">{t("Components")}</TableHead>
              <TableHead className="text-right">{t("Functions")}</TableHead>
              <TableHead className="text-right">{t("Entry points")}</TableHead>
              <TableHead className="text-right">{t("Hypotheses")}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {rows.map((s) => (
              <TableRow key={s.task_id} className="cursor-pointer" onClick={() => onSelect(s.task_id)}>
                <TableCell className="font-mono text-xs">#{s.task_id}</TableCell>
                <TableCell className="max-w-sm">
                  <div className="truncate font-medium">{s.target?.product || s.task_name || "—"}</div>
                  <div className="text-muted-foreground truncate text-xs">
                    {s.target?.install_root || s.task_description}
                  </div>
                </TableCell>
                <TableCell>{s.target?.version || "—"}</TableCell>
                <TableCell className="text-right tabular-nums">{s.components.length}</TableCell>
                <TableCell className="text-right tabular-nums">{s.functions.length}</TableCell>
                <TableCell className="text-right tabular-nums">{s.entrypoints.length}</TableCell>
                <TableCell className="text-right tabular-nums">{s.hypotheses}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </CardContent>
    </Card>
  );
}

function ComponentsTable({ rows }: { rows: ICSComponent[] }) {
  if (rows.length === 0) return <EmptyRows label={t("No components")} />;
  return (
    <Card>
      <CardContent className="px-0">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t("Name")}</TableHead>
              <TableHead>{t("Kind")}</TableHead>
              <TableHead>{t("Role")}</TableHead>
              <TableHead>{t("Path")}</TableHead>
              <TableHead>{t("Service / process")}</TableHead>
              <TableHead>{t("Ports")}</TableHead>
              <TableHead>{t("Status")}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {rows.map((c) => (
              <TableRow key={c.id}>
                <TableCell className="font-medium">{componentLabel(c)}</TableCell>
                <TableCell>
                  <Badge variant="outline">{c.kind || "other"}</Badge>
                </TableCell>
                <TableCell>{c.role || "—"}</TableCell>
                <TableCell className="text-muted-foreground max-w-md truncate font-mono text-xs" title={c.path}>
                  {c.path || "—"}
                </TableCell>
                <TableCell className="text-xs">
                  {[c.service_name, c.process_name].filter(Boolean).join(" / ") || "—"}
                </TableCell>
                <TableCell className="text-xs tabular-nums">{c.ports?.join(", ") || "—"}</TableCell>
                <TableCell>
                  <Badge variant="secondary">{c.status}</Badge>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </CardContent>
    </Card>
  );
}

function FunctionsTable({ rows }: { rows: ICSFunction[] }) {
  if (rows.length === 0) return <EmptyRows label={t("No functions recorded yet")} />;
  return (
    <Card>
      <CardContent className="px-0">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t("Function")}</TableHead>
              <TableHead>{t("Component")}</TableHead>
              <TableHead>{t("Purpose")}</TableHead>
              <TableHead>{t("Origin")}</TableHead>
              <TableHead>{t("Status")}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {rows.map((f) => (
              <TableRow key={f.id}>
                <TableCell className="font-mono text-xs">{functionLabel(f)}</TableCell>
                <TableCell className="tabular-nums">#{f.component_id}</TableCell>
                <TableCell className="max-w-md truncate" title={f.purpose || f.signature}>
                  {f.purpose || f.signature || "—"}
                </TableCell>
                <TableCell>
                  <Badge variant="outline">{f.origin}</Badge>
                </TableCell>
                <TableCell>
                  <Badge variant="secondary">{f.status}</Badge>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </CardContent>
    </Card>
  );
}

function EntrypointsTable({ rows }: { rows: ICSEntrypoint[] }) {
  if (rows.length === 0) return <EmptyRows label={t("No entry points mapped")} />;
  return (
    <Card>
      <CardContent className="px-0">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t("Address / format")}</TableHead>
              <TableHead>{t("Kind")}</TableHead>
              <TableHead>{t("Protocol")}</TableHead>
              <TableHead>{t("Auth")}</TableHead>
              <TableHead>{t("Trust boundary")}</TableHead>
              <TableHead>{t("Sample")}</TableHead>
              <TableHead>{t("Status")}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {rows.map((e) => (
              <TableRow key={e.id}>
                <TableCell className="max-w-sm truncate font-mono text-xs" title={entrypointLabel(e)}>
                  {entrypointLabel(e)}
                </TableCell>
                <TableCell>
                  <Badge variant="outline">{e.kind}</Badge>
                </TableCell>
                <TableCell>{e.protocol || e.input_format || "—"}</TableCell>
                <TableCell>{e.auth_required === true ? t("Yes") : e.auth_required === false ? t("No") : "?"}</TableCell>
                <TableCell className="max-w-sm truncate text-xs">{e.trust_boundary || "—"}</TableCell>
                <TableCell className="text-muted-foreground max-w-xs truncate font-mono text-xs" title={e.sample_path}>
                  {e.sample_path || "—"}
                </TableCell>
                <TableCell>
                  <Badge variant="secondary">{e.status}</Badge>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </CardContent>
    </Card>
  );
}

function EmptyRows({ label }: { label: string }) {
  return (
    <Empty className="border border-dashed">
      <EmptyHeader>
        <EmptyTitle>{label}</EmptyTitle>
        <EmptyDescription>{t("Run the analysis (or refresh) to populate this inventory.")}</EmptyDescription>
      </EmptyHeader>
    </Empty>
  );
}
