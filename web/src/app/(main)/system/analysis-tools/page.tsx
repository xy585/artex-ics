"use client";

import * as React from "react";
import { toast } from "sonner";
import { ExternalLinkIcon, RefreshCwIcon, TerminalIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { AnalysisToolStatus } from "@/lib/types";

const STATUS_STYLE: Record<string, string> = {
  available: "border-emerald-500/30 bg-emerald-500/10 text-emerald-600",
  installed_unconfigured: "border-amber-500/30 bg-amber-500/10 text-amber-600",
  not_installed: "border-muted-foreground/20 bg-muted text-muted-foreground",
  error: "border-destructive/30 bg-destructive/10 text-destructive",
  disabled: "border-muted-foreground/20 bg-muted text-muted-foreground",
};

const STATUS_LABEL: Record<string, string> = {
  available: t("Available"),
  installed_unconfigured: t("Installed, not configured"),
  not_installed: t("Not installed"),
  error: t("Error"),
  disabled: t("Disabled"),
};

export default function AnalysisToolsPage() {
  const [tools, setTools] = React.useState<AnalysisToolStatus[]>([]);
  const [query, setQuery] = React.useState("");
  const [onlyMissing, setOnlyMissing] = React.useState(false);
  const [loading, setLoading] = React.useState(true);
  const [probing, setProbing] = React.useState(false);

  const load = React.useCallback(async () => {
    try {
      const r = await api.analysisTools();
      setTools(r.tools ?? []);
    } catch (e) {
      toast.error(String(e));
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function recheck() {
    setProbing(true);
    try {
      const r = await api.recheckAnalysisTools();
      setTools(r.tools ?? []);
      toast.success(t("Capability probe finished"));
    } catch (e) {
      toast.error(String(e));
    } finally {
      setProbing(false);
    }
  }

  const missingRequired = tools.filter(
    (x) => x.required_for?.includes("dynamic") || x.required_for?.includes("static"),
  ).filter((x) => x.status !== "available");

  const filtered = tools.filter((x) => {
    if (onlyMissing && x.status === "available") return false;
    const q = query.trim().toLowerCase();
    if (!q) return true;
    return `${x.name} ${x.key} ${x.category} ${x.description ?? ""}`.toLowerCase().includes(q);
  });

  return (
    <div className="flex flex-col gap-4 p-4">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold">{t("Analysis Tools")}</h1>
          <p className="text-muted-foreground text-sm">
            {t("Which binary-analysis capabilities are installed and usable on this host. The agents only use available capabilities; missing ones become an operator handoff.")}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={t("Search tools")}
            className="w-56"
          />
          <Button variant={onlyMissing ? "default" : "outline"} onClick={() => setOnlyMissing((v) => !v)}>
            {t("Missing only")}
          </Button>
          <Button onClick={recheck} disabled={probing}>
            <RefreshCwIcon className={probing ? "animate-spin" : ""} />
            {t("Recheck")}
          </Button>
        </div>
      </div>

      {missingRequired.length > 0 && (
        <Card className="border-amber-500/30 bg-amber-500/5">
          <CardHeader className="pb-2">
            <CardTitle className="text-sm">{t("Required capability missing")}</CardTitle>
            <CardDescription>
              {missingRequired.map((x) => `${x.name}: ${STATUS_LABEL[x.status] ?? x.status}`).join(" · ")}
            </CardDescription>
          </CardHeader>
        </Card>
      )}

      <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
        {filtered.map((tool) => (
          <Card key={tool.key} className="flex flex-col">
            <CardHeader className="pb-2">
              <div className="flex items-start justify-between gap-2">
                <div>
                  <CardTitle className="text-base">{tool.name}</CardTitle>
                  <CardDescription className="text-xs">{tool.category} · {tool.key}</CardDescription>
                </div>
                <Badge variant="outline" className={STATUS_STYLE[tool.status] ?? ""}>
                  {STATUS_LABEL[tool.status] ?? tool.status}
                </Badge>
              </div>
            </CardHeader>
            <CardContent className="flex flex-1 flex-col gap-2 text-sm">
              {tool.description && <p className="text-muted-foreground">{tool.description}</p>}
              {(tool.version || tool.path) && (
                <p className="text-muted-foreground break-all text-xs">
                  {tool.version}{tool.version && tool.path ? " · " : ""}{tool.path}
                </p>
              )}
              {tool.detail && <p className="text-xs">{tool.detail}</p>}
              {tool.status !== "available" && (
                <div className="mt-auto flex flex-col gap-1 border-t pt-2 text-xs">
                  {tool.install_hint && (
                    <div className="flex items-start gap-1">
                      <TerminalIcon className="mt-0.5 size-3.5 shrink-0" />
                      <code className="break-all">{tool.install_hint}</code>
                    </div>
                  )}
                  {tool.configure_hint && <p className="text-muted-foreground">{tool.configure_hint}</p>}
                  {tool.install_url && (
                    <a href={tool.install_url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-primary">
                      {t("Download / docs")} <ExternalLinkIcon className="size-3" />
                    </a>
                  )}
                </div>
              )}
            </CardContent>
          </Card>
        ))}
      </div>

      {!loading && filtered.length === 0 && (
        <p className="text-muted-foreground text-sm">{t("No tools match the filter.")}</p>
      )}
    </div>
  );
}
