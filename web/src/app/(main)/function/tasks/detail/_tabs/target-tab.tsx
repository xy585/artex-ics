"use client";

import * as React from "react";

import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { Spinner } from "@/components/ui/spinner";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
import type { ICSFuzzCampaign, ICSHypothesis, ICSTaskTarget, ICSWorkflowStatus } from "@/lib/types";

// TargetTab shows the resolved ICS inventory and workflow state for one task:
// target → components → functions, entry points, hypotheses and fuzz campaigns.
// It is the task-scoped counterpart of the global Analysis assets page.

function authLabel(v?: boolean): string {
  if (v === true) return t("Yes");
  if (v === false) return t("No");
  return "?";
}

export function TargetTab({ taskId }: { taskId: string }) {
  const [data, setData] = React.useState<ICSTaskTarget | null>(null);
  const [workflow, setWorkflow] = React.useState<ICSWorkflowStatus | null>(null);
  const [hypotheses, setHypotheses] = React.useState<ICSHypothesis[]>([]);
  const [loading, setLoading] = React.useState(true);

  const load = React.useCallback(async () => {
    try {
      const [target, wf, hyps] = await Promise.all([
        api.taskTarget(taskId),
        api.taskWorkflow(taskId).catch(() => null),
        api.taskHypotheses(taskId).catch(() => []),
      ]);
      setData(target);
      setWorkflow(wf);
      setHypotheses(hyps);
    } catch {
      // Best-effort polling; the next interval retries.
    } finally {
      setLoading(false);
    }
  }, [taskId]);

  React.useEffect(() => {
    void load();
    return setVisibleInterval(() => void load(), 10_000);
  }, [load]);

  if (loading) {
    return (
      <div className="flex justify-center py-20">
        <Spinner />
      </div>
    );
  }
  if (!data || !data.target) {
    return (
      <Empty className="border border-dashed">
        <EmptyHeader>
          <EmptyTitle>{t("Target not resolved yet")}</EmptyTitle>
          <EmptyDescription>
            {data?.task?.last_error ||
              t("The resolver is locating the target on this host; check the Sessions tab for progress.")}
          </EmptyDescription>
        </EmptyHeader>
      </Empty>
    );
  }

  const target = data.target;
  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader>
          <CardTitle className="flex flex-wrap items-center gap-2">
            {target.product}
            {target.version && <Badge variant="outline">{target.version}</Badge>}
            {target.arch && <Badge variant="outline">{target.arch}</Badge>}
            {workflow?.stage && (
              <Badge variant="secondary">
                {t("Stage")}: {workflow.stage}
              </Badge>
            )}
          </CardTitle>
          <CardDescription className="[overflow-wrap:anywhere]">{target.install_root}</CardDescription>
        </CardHeader>
        <CardContent className="grid gap-2 text-sm sm:grid-cols-4">
          <div>
            <div className="text-muted-foreground text-xs">{t("Vendor")}</div>
            {target.vendor || "—"}
          </div>
          <div>
            <div className="text-muted-foreground text-xs">{t("Signature")}</div>
            {target.signature_status || "—"}
          </div>
          <div>
            <div className="text-muted-foreground text-xs">{t("Confidence")}</div>
            {target.confidence.toFixed(2)}
          </div>
          <div>
            <div className="text-muted-foreground text-xs">{t("Inventory")}</div>
            {t("{c} components · {f} functions · {e} entry points", {
              c: data.components.length,
              f: data.functions.length,
              e: data.entrypoints.length,
            })}
          </div>
        </CardContent>
      </Card>

      <Tabs defaultValue="components">
        <TabsList>
          <TabsTrigger value="components">
            {t("Components")} ({data.components.length})
          </TabsTrigger>
          <TabsTrigger value="functions">
            {t("Functions")} ({data.functions.length})
          </TabsTrigger>
          <TabsTrigger value="entrypoints">
            {t("Entry points")} ({data.entrypoints.length})
          </TabsTrigger>
          <TabsTrigger value="hypotheses">
            {t("Hypotheses")} ({hypotheses.length})
          </TabsTrigger>
          <TabsTrigger value="fuzz">
            {t("Fuzz campaigns")} ({data.fuzz_campaigns.length})
          </TabsTrigger>
        </TabsList>

        <TabsContent value="components">
          <SimpleTable
            head={[t("Name"), t("Kind"), t("Role"), t("Path"), t("Status")]}
            rows={data.components.map((c) => [
              <span key="name" className="font-medium">
                {c.name || "—"}
              </span>,
              <Badge key="kind" variant="outline">
                {c.kind}
              </Badge>,
              c.role || "—",
              <span key="path" className="text-muted-foreground max-w-md truncate font-mono text-xs" title={c.path}>
                {c.path}
              </span>,
              <Badge key="status" variant="secondary">
                {c.status}
              </Badge>,
            ])}
            empty={t("No components")}
          />
        </TabsContent>

        <TabsContent value="functions">
          <SimpleTable
            head={[t("Function"), t("Component"), t("Purpose"), t("Origin"), t("Status")]}
            rows={data.functions.map((f) => [
              <span key="fn" className="font-mono text-xs">
                {f.rva ? `${f.name} @ ${f.rva}` : f.name}
              </span>,
              `#${f.component_id}`,
              <span key="purpose" className="max-w-md truncate" title={f.purpose || f.signature}>
                {f.purpose || f.signature || "—"}
              </span>,
              <Badge key="origin" variant="outline">
                {f.origin}
              </Badge>,
              <Badge key="status" variant="secondary">
                {f.status}
              </Badge>,
            ])}
            empty={t("No functions recorded yet")}
          />
        </TabsContent>

        <TabsContent value="entrypoints">
          <SimpleTable
            head={[t("Address / format"), t("Kind"), t("Protocol"), t("Auth"), t("Status")]}
            rows={data.entrypoints.map((e) => [
              <span key="addr" className="font-mono text-xs">
                {e.address || e.input_format || "—"}
              </span>,
              <Badge key="kind" variant="outline">
                {e.kind}
              </Badge>,
              e.protocol || e.input_format || "—",
              authLabel(e.auth_required),
              <Badge key="status" variant="secondary">
                {e.status}
              </Badge>,
            ])}
            empty={t("No entry points mapped")}
          />
        </TabsContent>

        <TabsContent value="hypotheses">
          <SimpleTable
            head={[t("Title"), t("Origin"), t("Function"), t("Status")]}
            rows={hypotheses.map((h) => [
              <div key="title" className="max-w-md">
                <div className="truncate font-medium" title={h.title}>
                  {h.title}
                </div>
                <div className="text-muted-foreground truncate text-xs" title={h.source_path}>
                  {h.source_path || h.sink}
                </div>
              </div>,
              <Badge key="origin" variant="outline">
                {h.origin}
              </Badge>,
              <span key="fn" className="font-mono text-xs">
                {h.function_name || h.function_rva || "—"}
              </span>,
              <Badge key="status" variant="secondary">
                {h.status}
              </Badge>,
            ])}
            empty={t("No hypotheses yet")}
          />
        </TabsContent>

        <TabsContent value="fuzz">
          <SimpleTable
            head={[t("Campaign"), t("Target"), t("Status"), t("Crashes"), t("Detail")]}
            rows={data.fuzz_campaigns.map((c: ICSFuzzCampaign) => [
              <span key="name" className="font-medium">
                {c.name}
              </span>,
              <span
                key="target"
                className="text-muted-foreground max-w-sm truncate font-mono text-xs"
                title={c.target_path}
              >
                {c.target_path || c.harness_path || "—"}
              </span>,
              <Badge key="status" variant="secondary">
                {c.status}
              </Badge>,
              <span key="crashes" className="tabular-nums">
                {c.crashes}
              </span>,
              <span key="detail" className="max-w-md truncate text-xs" title={c.detail}>
                {c.detail || "—"}
              </span>,
            ])}
            empty={t("No fuzz campaigns")}
          />
        </TabsContent>
      </Tabs>
    </div>
  );
}

function SimpleTable({ head, rows, empty }: { head: string[]; rows: React.ReactNode[][]; empty: string }) {
  if (rows.length === 0) {
    return (
      <Empty className="border border-dashed">
        <EmptyHeader>
          <EmptyTitle>{empty}</EmptyTitle>
          <EmptyDescription>{t("Run the analysis (or refresh) to populate this inventory.")}</EmptyDescription>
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
              {head.map((h) => (
                <TableHead key={h}>{h}</TableHead>
              ))}
            </TableRow>
          </TableHeader>
          <TableBody>
            {rows.map((cells, i) => (
              <TableRow key={i}>
                {cells.map((cell, j) => (
                  <TableCell key={j}>{cell}</TableCell>
                ))}
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </CardContent>
    </Card>
  );
}
