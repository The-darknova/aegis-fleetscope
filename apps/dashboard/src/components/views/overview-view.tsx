"use client";

import * as React from "react";
import { useForm, Controller } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import {
  Activity,
  AlertTriangle,
  Play,
  Radio,
  Server,
  ShieldCheck,
  TrendingUp,
} from "lucide-react";
import {
  useAgents,
  useComplianceHistory,
  useCreateScanMutation,
  usePolicies,
  useRemediations,
  useScans,
} from "@aegis/api-client";
import { AppShell } from "@/components/layout/app-shell";
import { StatusBadge } from "@/components/shared/status-badge";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  Table,
  TableBody,
  TableCaption,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { formatApiError } from "@/lib/auth";
import { useAppSession } from "@/lib/providers";
import { createScanSchema, type CreateScanFormValues } from "@/lib/schemas";
import { cn } from "@/lib/utils";

const COMPLIANCE_TARGET = 90;

export function OverviewView() {
  const { client, hasRole, liveEvents, isAuthenticated } = useAppSession();
  const [scanModalOpen, setScanModalOpen] = React.useState(false);
  const [feedback, setFeedback] = React.useState<{
    kind: "success" | "error";
    message: string;
  } | null>(null);

  const agentsQuery = useAgents(
    client,
    { limit: 100, offset: 0 },
    { enabled: isAuthenticated },
  );
  const policiesQuery = usePolicies(client, { enabled: isAuthenticated });
  const scansQuery = useScans(
    client,
    { limit: 8, offset: 0 },
    { enabled: isAuthenticated },
  );
  const historyQuery = useComplianceHistory(
    client,
    { limit: 12 },
    { enabled: isAuthenticated },
  );
  const remediationsQuery = useRemediations(
    client,
    { status: "pending_approval", limit: 20, offset: 0 },
    { enabled: isAuthenticated },
  );

  const scanForm = useForm<CreateScanFormValues>({
    resolver: zodResolver(createScanSchema),
    defaultValues: {
      agent_id: "",
      policy_id: "",
    },
  });

  const createScanMutation = useCreateScanMutation(client, {
    onSuccess: (job) => {
      setFeedback({
        kind: "success",
        message: `Scan job ${job.id.slice(0, 8)} queued for dispatch.`,
      });
      setScanModalOpen(false);
      scanForm.reset();
    },
    onError: (err) => {
      setFeedback({ kind: "error", message: formatApiError(err) });
    },
  });

  const agents = React.useMemo(
    () => agentsQuery.data?.items ?? [],
    [agentsQuery.data?.items],
  );
  const totalAgents = agentsQuery.data?.total ?? agents.length;
  const onlineCount = agents.filter((a) => a.status === "online").length;
  const offlineCount = agents.filter((a) => a.status === "offline").length;
  const revokedCount = agents.filter((a) => a.status === "revoked").length;
  const enrollingCount = agents.filter((a) => a.status === "enrolling").length;

  const onlinePct =
    totalAgents > 0 ? Math.round((onlineCount / totalAgents) * 100) : 0;

  const scoredAgents = agents.filter(
    (a) => typeof a.compliance_score === "number",
  );
  const avgScore =
    scoredAgents.length > 0
      ? scoredAgents.reduce((sum, a) => sum + (a.compliance_score ?? 0), 0) /
        scoredAgents.length
      : null;

  const totalCritical = agents.reduce(
    (sum, a) => sum + a.vuln_critical_count,
    0,
  );
  const totalHigh = agents.reduce((sum, a) => sum + a.vuln_high_count, 0);

  const historyItems = React.useMemo(
    () => historyQuery.data?.items ?? [],
    [historyQuery.data?.items],
  );
  const latestHistory = historyItems[0];
  const pendingRemediations = remediationsQuery.data?.total ?? 0;
  const canTriggerScan = hasRole("operator");

  // Real-data-driven compliance series (oldest to newest) for SVG telemetry chart
  const chronologicalHistory = React.useMemo(() => {
    return [...historyItems]
      .filter((pt) => typeof pt.score === "number")
      .reverse();
  }, [historyItems]);

  // Real-data-driven OS / platform distribution for ember horizontal bars
  const osBreakdown = React.useMemo(() => {
    const counts = new Map<string, number>();
    for (const agent of agents) {
      const label = agent.os_name?.trim() || "Unknown OS";
      counts.set(label, (counts.get(label) ?? 0) + 1);
    }
    const sorted = Array.from(counts.entries())
      .sort((a, b) => b[1] - a[1])
      .slice(0, 4);
    const maxCount = sorted[0]?.[1] ?? 1;
    return sorted.map(([label, count]) => ({
      label,
      count,
      widthPct: Math.max(14, Math.round((count / maxCount) * 100)),
    }));
  }, [agents]);

  // Real-data-driven donut geometry for fleet status distribution
  const donutRadius = 42;
  const donutCircumference = 2 * Math.PI * donutRadius;
  const donutSegments = React.useMemo(() => {
    if (agents.length === 0) return [];
    const raw = [
      { key: "online", label: "Online", count: onlineCount, color: "var(--success)" },
      { key: "offline", label: "Offline", count: offlineCount, color: "var(--warning)" },
      { key: "revoked", label: "Revoked", count: revokedCount, color: "var(--destructive)" },
      { key: "enrolling", label: "Enrolling", count: enrollingCount, color: "var(--info)" },
    ].filter((seg) => seg.count > 0);

    let offset = 0;
    return raw.map((seg) => {
      const frac = seg.count / agents.length;
      const dashLen = frac * donutCircumference;
      const currentOffset = offset;
      offset += dashLen;
      return {
        ...seg,
        dashArray: `${Math.max(dashLen - 2, 1)} ${donutCircumference}`,
        dashOffset: -currentOffset,
        pct: Math.round(frac * 100),
      };
    });
  }, [agents.length, onlineCount, offlineCount, revokedCount, enrollingCount, donutCircumference]);

  // Compute SVG chart points from chronologicalHistory
  const chartPoints = React.useMemo(() => {
    const width = 620;
    const height = 160;
    const padX = 24;
    const padY = 18;
    const innerW = width - padX * 2;
    const innerH = height - padY * 2;

    if (chronologicalHistory.length === 0) {
      return { polyline: "", area: "", nodes: [], targetY: padY + innerH * (1 - COMPLIANCE_TARGET / 100) };
    }

    const maxRules = Math.max(
      1,
      ...chronologicalHistory.map((pt) => pt.passed_count + pt.failed_count),
    );

    const nodes = chronologicalHistory.map((pt, idx) => {
      const x =
        chronologicalHistory.length === 1
          ? padX + innerW / 2
          : padX + (idx / (chronologicalHistory.length - 1)) * innerW;
      const score = Math.max(0, Math.min(100, pt.score ?? 0));
      const y = padY + innerH * (1 - score / 100);
      const totalRules = pt.passed_count + pt.failed_count;
      const barH = Math.max(6, Math.round((totalRules / maxRules) * 42));
      return {
        id: pt.scan_result_id,
        x,
        y,
        score,
        barH,
        label: new Date(pt.scanned_at).toLocaleDateString(undefined, {
          month: "short",
          day: "numeric",
        }),
      };
    });

    const polyline = nodes.map((n) => `${n.x.toFixed(1)},${n.y.toFixed(1)}`).join(" ");
    const baseY = padY + innerH;
    const area =
      nodes.length > 1
        ? `M${nodes[0].x.toFixed(1)},${nodes[0].y.toFixed(1)} ${nodes
            .slice(1)
            .map((n) => `L${n.x.toFixed(1)},${n.y.toFixed(1)}`)
            .join(" ")} L${nodes[nodes.length - 1].x.toFixed(1)},${baseY} L${nodes[0].x.toFixed(1)},${baseY} Z`
        : "";

    return {
      polyline,
      area,
      nodes,
      targetY: padY + innerH * (1 - COMPLIANCE_TARGET / 100),
    };
  }, [chronologicalHistory]);

  const complianceFillColor =
    avgScore === null
      ? "var(--muted)"
      : avgScore >= COMPLIANCE_TARGET
        ? "var(--success)"
        : avgScore >= 75
          ? "var(--ember)"
          : "var(--destructive)";

  return (
    <AppShell
      title="Fleet Overview"
      description="Real-time compliance posture, vulnerability exposure, and scan telemetry."
      actions={
        canTriggerScan ? (
          <Dialog open={scanModalOpen} onOpenChange={setScanModalOpen}>
            <DialogTrigger asChild>
              <Button>
                <Play className="h-4 w-4" aria-hidden="true" />
                <span>Trigger Scan</span>
              </Button>
            </DialogTrigger>
            <DialogContent>
              <DialogHeader>
                <DialogTitle>Trigger On-Demand Scan</DialogTitle>
                <DialogDescription>
                  Dispatch an OpenSCAP or Trivy scan command over mTLS ControlStream.
                </DialogDescription>
              </DialogHeader>

              <form
                onSubmit={scanForm.handleSubmit((values) =>
                  createScanMutation.mutate(values),
                )}
                className="space-y-4"
              >
                <div className="space-y-1.5">
                  <Label htmlFor="scan-agent">Agent</Label>
                  <Controller
                    control={scanForm.control}
                    name="agent_id"
                    render={({ field }) => (
                      <Select
                        value={field.value}
                        onValueChange={field.onChange}
                      >
                        <SelectTrigger id="scan-agent">
                          <SelectValue placeholder="Select an enrolled agent" />
                        </SelectTrigger>
                        <SelectContent>
                          {agents.map((agent) => (
                            <SelectItem key={agent.id} value={agent.id}>
                              {agent.hostname} ({agent.status})
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    )}
                  />
                  {scanForm.formState.errors.agent_id ? (
                    <p
                      role="alert"
                      className="text-xs text-[var(--destructive-text)]"
                    >
                      {scanForm.formState.errors.agent_id.message}
                    </p>
                  ) : null}
                </div>

                <div className="space-y-1.5">
                  <Label htmlFor="scan-policy">Policy</Label>
                  <Controller
                    control={scanForm.control}
                    name="policy_id"
                    render={({ field }) => (
                      <Select
                        value={field.value}
                        onValueChange={field.onChange}
                      >
                        <SelectTrigger id="scan-policy">
                          <SelectValue placeholder="Select a scan policy" />
                        </SelectTrigger>
                        <SelectContent>
                          {(policiesQuery.data?.items ?? []).map((policy) => (
                            <SelectItem key={policy.id} value={policy.id}>
                              {policy.name} ({policy.engine})
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    )}
                  />
                  {scanForm.formState.errors.policy_id ? (
                    <p
                      role="alert"
                      className="text-xs text-[var(--destructive-text)]"
                    >
                      {scanForm.formState.errors.policy_id.message}
                    </p>
                  ) : null}
                </div>

                <DialogFooter>
                  <Button
                    type="button"
                    variant="outline"
                    onClick={() => setScanModalOpen(false)}
                  >
                    Cancel
                  </Button>
                  <Button
                    type="submit"
                    disabled={createScanMutation.isPending}
                  >
                    {createScanMutation.isPending ? "Queueing..." : "Queue Scan"}
                  </Button>
                </DialogFooter>
              </form>
            </DialogContent>
          </Dialog>
        ) : null
      }
    >
      {feedback ? (
        <Alert
          variant={feedback.kind === "error" ? "destructive" : "success"}
          className="mb-6"
        >
          <AlertTitle>
            {feedback.kind === "error" ? "Action failed" : "Scan dispatched"}
          </AlertTitle>
          <AlertDescription>{feedback.message}</AlertDescription>
        </Alert>
      ) : null}

      {/* Obsidian Path 4-KPI Executive Top Row */}
      <section
        aria-label="Key metrics"
        className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4"
      >
        <Card className="transition-colors hover:border-[var(--border-strong)]">
          <CardHeader className="pb-2">
            <div className="flex items-center justify-between gap-2">
              <CardDescription className="flex items-center gap-2 font-medium text-[var(--muted)]">
                <span className="grid h-7 w-7 shrink-0 place-items-center rounded-lg border border-[var(--success-border)] bg-[var(--success-soft)] text-[var(--success)]">
                  <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                </span>
                <span>Fleet Compliance</span>
              </CardDescription>
              {latestHistory && typeof latestHistory.score_delta === "number" ? (
                <Badge
                  variant={
                    latestHistory.score_delta >= 0 ? "success" : "destructive"
                  }
                  className="font-mono-tabular text-[11px]"
                >
                  {latestHistory.score_delta >= 0 ? "+" : ""}
                  {latestHistory.score_delta.toFixed(1)} pts
                </Badge>
              ) : (
                <Badge variant="secondary" className="font-mono text-[10px]">
                  SLA {COMPLIANCE_TARGET}%
                </Badge>
              )}
            </div>
            <CardTitle className="mt-1 text-3xl font-bold tracking-tight tabular-nums">
              {avgScore !== null ? `${avgScore.toFixed(1)}%` : "--"}
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-2.5">
            <div className="threshold-track" aria-hidden="true">
              <div
                className="threshold-fill"
                style={{
                  width: `${Math.max(0, Math.min(100, avgScore ?? 0))}%`,
                  backgroundColor: complianceFillColor,
                }}
              />
              <div
                className="threshold-tick"
                style={{ left: `${COMPLIANCE_TARGET}%` }}
                title={`Target ${COMPLIANCE_TARGET}%`}
              />
            </div>
            <div className="flex items-center justify-between text-xs text-[var(--muted)]">
              <span>
                {scoredAgents.length > 0
                  ? `${scoredAgents.length} scored host${scoredAgents.length === 1 ? "" : "s"}`
                  : "Awaiting completed scans"}
              </span>
              <span className="font-mono-tabular">
                Target {COMPLIANCE_TARGET}%
              </span>
            </div>
          </CardContent>
        </Card>

        <Card className="transition-colors hover:border-[var(--border-strong)]">
          <CardHeader className="pb-2">
            <div className="flex items-center justify-between gap-2">
              <CardDescription className="flex items-center gap-2 font-medium text-[var(--muted)]">
                <span className="grid h-7 w-7 shrink-0 place-items-center rounded-lg border border-[var(--info-border)] bg-[var(--info-soft)] text-[var(--info)]">
                  <Server className="h-3.5 w-3.5" aria-hidden="true" />
                </span>
                <span>Enrolled Fleet</span>
              </CardDescription>
              <Badge variant="mono">{onlinePct}% up</Badge>
            </div>
            <CardTitle className="mt-1 text-3xl font-bold tracking-tight tabular-nums">
              {totalAgents}
            </CardTitle>
          </CardHeader>
          <CardContent className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs font-mono-tabular">
            <span className="text-[var(--success-text)]">
              {onlineCount} online
            </span>
            <span className="text-[var(--muted)]">{offlineCount} offline</span>
            <span className="text-[var(--destructive-text)]">
              {revokedCount} revoked
            </span>
          </CardContent>
        </Card>

        <Card className="transition-colors hover:border-[var(--border-strong)]">
          <CardHeader className="pb-2">
            <div className="flex items-center justify-between gap-2">
              <CardDescription className="flex items-center gap-2 font-medium text-[var(--muted)]">
                <span className="grid h-7 w-7 shrink-0 place-items-center rounded-lg border border-[var(--destructive-border)] bg-[var(--destructive-soft)] text-[var(--destructive)]">
                  <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
                </span>
                <span>Critical / High Vulns</span>
              </CardDescription>
              <Badge
                variant={
                  totalCritical > 0
                    ? "destructive"
                    : totalHigh > 0
                      ? "ember"
                      : "success"
                }
              >
                {totalCritical > 0
                  ? "Action Needed"
                  : totalHigh > 0
                    ? "Elevated"
                    : "Clear"}
              </Badge>
            </div>
            <CardTitle className="mt-1 text-3xl font-bold tracking-tight tabular-nums">
              <span
                className={
                  totalCritical > 0 ? "text-[var(--destructive-text)]" : ""
                }
              >
                {totalCritical}
              </span>
              <span className="mx-1.5 text-xl font-normal text-[var(--muted)]">
                /
              </span>
              <span
                className={totalHigh > 0 ? "text-[var(--ember-text)]" : ""}
              >
                {totalHigh}
              </span>
            </CardTitle>
          </CardHeader>
          <CardContent className="flex items-center justify-between text-xs text-[var(--muted)]">
            <span>Aggregated across visible fleet agents</span>
            <span className="font-mono">Trivy</span>
          </CardContent>
        </Card>

        <Card className="transition-colors hover:border-[var(--border-strong)]">
          <CardHeader className="pb-2">
            <div className="flex items-center justify-between gap-2">
              <CardDescription className="flex items-center gap-2 font-medium text-[var(--muted)]">
                <span className="grid h-7 w-7 shrink-0 place-items-center rounded-lg border border-[var(--ember-border)] bg-[var(--ember-soft)] text-[var(--ember)]">
                  <Activity className="h-3.5 w-3.5" aria-hidden="true" />
                </span>
                <span>Pending Approvals</span>
              </CardDescription>
              <Badge variant="ember" className="font-mono text-[10px]">
                Ed25519
              </Badge>
            </div>
            <CardTitle className="mt-1 text-3xl font-bold tracking-tight tabular-nums">
              {pendingRemediations}
            </CardTitle>
          </CardHeader>
          <CardContent className="flex items-center justify-between text-xs text-[var(--muted)]">
            <span>Remediation requests awaiting sign-off</span>
          </CardContent>
        </Card>
      </section>

      {/* Real-Data-Driven Telemetry & Distribution Visualizations */}
      <div className="mt-6 grid gap-6 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader className="flex flex-row items-start justify-between gap-4">
            <div>
              <CardTitle className="flex items-center gap-2">
                <TrendingUp
                  className="h-4 w-4 text-[var(--ember)]"
                  aria-hidden="true"
                />
                <span>Compliance Score Trajectory</span>
              </CardTitle>
              <CardDescription>
                TimescaleDB checkpoint trend with scan rule volume histogram.
              </CardDescription>
            </div>
            <Badge variant="mono">
              {chronologicalHistory.length} checkpoint
              {chronologicalHistory.length === 1 ? "" : "s"}
            </Badge>
          </CardHeader>
          <CardContent>
            {chronologicalHistory.length === 0 ? (
              <div className="flex h-44 flex-col items-center justify-center rounded-lg border border-dashed border-[var(--border)] bg-[var(--surface-elevated)]/40 px-4 text-center">
                <TrendingUp
                  className="mb-2 h-5 w-5 text-[var(--muted)]"
                  aria-hidden="true"
                />
                <p className="text-sm font-medium text-[var(--foreground)]">
                  No compliance checkpoints yet
                </p>
                <p className="mt-1 text-xs text-[var(--muted)]">
                  Trigger an OpenSCAP scan to populate the TimescaleDB posture trend.
                </p>
              </div>
            ) : (
              <div className="w-full overflow-x-auto">
                <svg
                  viewBox="0 0 620 185"
                  className="h-48 w-full min-w-[420px]"
                  role="img"
                  aria-label="Historical compliance score trend"
                >
                  <defs>
                    <linearGradient
                      id="aegisScoreAreaGrad"
                      x1="0"
                      y1="0"
                      x2="0"
                      y2="1"
                    >
                      <stop
                        offset="0%"
                        stopColor="var(--ember)"
                        stopOpacity="0.26"
                      />
                      <stop
                        offset="100%"
                        stopColor="var(--ember)"
                        stopOpacity="0"
                      />
                    </linearGradient>
                  </defs>

                  {/* Horizontal reference grid */}
                  {[18, 59, 100, 142].map((y) => (
                    <line
                      key={y}
                      x1="24"
                      y1={y}
                      x2="596"
                      y2={y}
                      stroke="var(--border-subtle)"
                      strokeWidth="1"
                      strokeDasharray="3 4"
                    />
                  ))}

                  {/* Target 90% line */}
                  <line
                    x1="24"
                    y1={chartPoints.targetY}
                    x2="596"
                    y2={chartPoints.targetY}
                    stroke="var(--ember)"
                    strokeOpacity="0.45"
                    strokeWidth="1"
                    strokeDasharray="5 4"
                  />
                  <text
                    x="592"
                    y={chartPoints.targetY - 5}
                    textAnchor="end"
                    fill="var(--ember-text)"
                    fontSize="9.5"
                    fontFamily="var(--font-mono)"
                  >
                    Target {COMPLIANCE_TARGET}%
                  </text>

                  {/* Rule volume histogram bars */}
                  {chartPoints.nodes.map((node) => (
                    <rect
                      key={`bar-${node.id}`}
                      x={node.x - 5}
                      y={142 - node.barH}
                      width="10"
                      height={node.barH}
                      rx="2"
                      fill="var(--track-bg)"
                      opacity="0.85"
                    />
                  ))}

                  {/* Area + Score Line */}
                  {chartPoints.area ? (
                    <path
                      d={chartPoints.area}
                      fill="url(#aegisScoreAreaGrad)"
                    />
                  ) : null}
                  {chartPoints.nodes.length > 1 ? (
                    <polyline
                      fill="none"
                      stroke="var(--ember)"
                      strokeWidth="2.2"
                      strokeLinejoin="round"
                      strokeLinecap="round"
                      points={chartPoints.polyline}
                    />
                  ) : null}

                  {/* Data nodes & X-axis dates */}
                  {chartPoints.nodes.map((node, idx) => (
                    <g key={node.id}>
                      <circle
                        cx={node.x}
                        cy={node.y}
                        r="4"
                        fill="var(--ember)"
                        stroke="var(--surface)"
                        strokeWidth="2"
                      />
                      {(idx === 0 ||
                        idx === chartPoints.nodes.length - 1 ||
                        idx % Math.max(1, Math.floor(chartPoints.nodes.length / 4)) ===
                          0) && (
                        <text
                          x={node.x}
                          y="170"
                          textAnchor="middle"
                          fill="var(--muted)"
                          fontSize="9.5"
                          fontFamily="var(--font-mono)"
                        >
                          {node.label}
                        </text>
                      )}
                    </g>
                  ))}
                </svg>
              </div>
            )}
          </CardContent>
        </Card>

        {/* Fleet Status Donut + Ember Platform Distribution Bars */}
        <Card className="flex flex-col justify-between">
          <CardHeader className="pb-3">
            <CardTitle>Fleet Distribution</CardTitle>
            <CardDescription>
              Live agent connectivity and OS platform coverage.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-5">
            {agents.length === 0 ? (
              <div className="rounded-lg border border-dashed border-[var(--border)] bg-[var(--surface-elevated)]/40 p-6 text-center text-xs text-[var(--muted)]">
                No enrolled agents reported yet.
              </div>
            ) : (
              <>
                <div className="flex items-center gap-5">
                  <svg
                    width="104"
                    height="104"
                    viewBox="0 0 112 112"
                    className="shrink-0"
                    role="img"
                    aria-label="Fleet status distribution donut"
                  >
                    <circle
                      cx="56"
                      cy="56"
                      r={donutRadius}
                      fill="none"
                      stroke="var(--track-bg)"
                      strokeWidth="12"
                    />
                    {donutSegments.map((seg) => (
                      <circle
                        key={seg.key}
                        cx="56"
                        cy="56"
                        r={donutRadius}
                        fill="none"
                        stroke={seg.color}
                        strokeWidth="12"
                        strokeDasharray={seg.dashArray}
                        strokeDashoffset={seg.dashOffset}
                        transform="rotate(-90 56 56)"
                      />
                    ))}
                    <text
                      x="56"
                      y="54"
                      textAnchor="middle"
                      fill="var(--foreground)"
                      fontSize="18"
                      fontWeight="700"
                      fontFamily="var(--font-sans)"
                    >
                      {agents.length}
                    </text>
                    <text
                      x="56"
                      y="68"
                      textAnchor="middle"
                      fill="var(--muted)"
                      fontSize="9"
                      fontFamily="var(--font-mono)"
                    >
                      HOSTS
                    </text>
                  </svg>

                  <div className="flex-1 space-y-2 text-xs">
                    {donutSegments.map((seg) => (
                      <div
                        key={seg.key}
                        className="flex items-center justify-between gap-2"
                      >
                        <span className="flex items-center gap-2 text-[var(--foreground)]">
                          <span
                            className="inline-block h-2 w-2 rounded-full"
                            style={{ backgroundColor: seg.color }}
                            aria-hidden="true"
                          />
                          {seg.label}
                        </span>
                        <span className="font-mono-tabular text-[var(--muted)]">
                          {seg.count} ({seg.pct}%)
                        </span>
                      </div>
                    ))}
                  </div>
                </div>

                <div className="space-y-2.5 border-t border-[var(--border-subtle)] pt-4">
                  <p className="text-[11px] font-semibold uppercase tracking-wider text-[var(--muted)]">
                    Platforms Enrolled
                  </p>
                  <div className="space-y-2">
                    {osBreakdown.map((item) => (
                      <div
                        key={item.label}
                        className="grid grid-cols-[92px_1fr] items-center gap-2.5 text-xs"
                      >
                        <span
                          className="truncate text-right text-[var(--muted)]"
                          title={item.label}
                        >
                          {item.label}
                        </span>
                        <div className="relative h-6 overflow-hidden rounded-md bg-[var(--track-bg)]">
                          <div
                            className="flex h-full items-center justify-end rounded-md border-r-2 border-[var(--ember)] bg-gradient-to-r from-[var(--ember-soft)] to-[var(--ember)]/40 pr-2 font-mono-tabular text-[11px] font-semibold text-[var(--ember-text)]"
                            style={{ width: `${item.widthPct}%` }}
                          >
                            {item.count}
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              </>
            )}
          </CardContent>
        </Card>
      </div>

      {/* Recent Scans & Live SSE Stream */}
      <div className="mt-6 grid gap-6 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle>Recent Scan Jobs</CardTitle>
            <CardDescription>
              Updated automatically via NATS JetStream and SSE events.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <Table>
              <TableCaption>
                Showing the latest {scansQuery.data?.items.length ?? 0} scan
                jobs.
              </TableCaption>
              <TableHeader>
                <TableRow>
                  <TableHead>Job ID</TableHead>
                  <TableHead>Engine</TableHead>
                  <TableHead>Agent</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead>Created</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {(scansQuery.data?.items ?? []).length === 0 ? (
                  <TableRow>
                    <TableCell
                      colSpan={5}
                      className="text-center text-[var(--muted)]"
                    >
                      No scan jobs recorded yet.
                    </TableCell>
                  </TableRow>
                ) : (
                  (scansQuery.data?.items ?? []).map((scan) => (
                    <TableRow key={scan.id}>
                      <TableCell className="font-mono-tabular text-xs font-medium">
                        {scan.id.slice(0, 8)}
                      </TableCell>
                      <TableCell>
                        <Badge variant="mono" className="capitalize">
                          {scan.engine}
                        </Badge>
                      </TableCell>
                      <TableCell className="font-mono-tabular text-xs text-[var(--muted)]">
                        {scan.agent_id.slice(0, 8)}
                      </TableCell>
                      <TableCell>
                        <StatusBadge status={scan.status} />
                      </TableCell>
                      <TableCell className="font-mono-tabular text-xs text-[var(--muted)]">
                        {new Date(scan.created_at).toLocaleString()}
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <div className="flex items-center justify-between gap-2">
              <CardTitle className="flex items-center gap-2">
                <span
                  className={cn(
                    "inline-block h-2 w-2 rounded-full",
                    liveEvents.connectionState === "connected"
                      ? "bg-[var(--success)] sse-pulse-dot"
                      : "bg-[var(--muted)]",
                  )}
                  aria-hidden="true"
                />
                <span>Live Event Stream</span>
              </CardTitle>
              <Badge variant="mono">{liveEvents.recentEvents.length}</Badge>
            </div>
            <CardDescription>
              Real-time events received from `/api/v1/events/stream`.
            </CardDescription>
          </CardHeader>
          <CardContent>
            {liveEvents.recentEvents.length === 0 ? (
              <div className="flex flex-col items-center justify-center rounded-lg border border-dashed border-[var(--border)] bg-[var(--surface-elevated)]/40 px-4 py-8 text-center">
                <Radio
                  className="mb-2 h-4 w-4 text-[var(--muted)]"
                  aria-hidden="true"
                />
                <p className="text-xs text-[var(--muted)]">
                  Listening for live agent heartbeats, scans, and remediation
                  updates.
                </p>
              </div>
            ) : (
              <ul className="max-h-72 space-y-2 overflow-y-auto pr-1 text-xs">
                {liveEvents.recentEvents.slice(0, 10).map((ev, idx) => (
                  <li
                    key={ev.id ?? `${ev.event}-${idx}`}
                    className="rounded-lg border border-[var(--border-subtle)] bg-[var(--surface-elevated)] p-2.5 transition-colors hover:border-[var(--border-strong)]"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-[11px] font-semibold text-[var(--foreground)]">
                        {ev.event}
                      </span>
                      {ev.data?.status ? (
                        <StatusBadge status={ev.data.status} />
                      ) : null}
                    </div>
                    {ev.data?.occurred_at ? (
                      <p className="mt-1 font-mono-tabular text-[11px] text-[var(--muted)]">
                        {new Date(ev.data.occurred_at).toLocaleTimeString()}
                      </p>
                    ) : null}
                  </li>
                ))}
              </ul>
            )}
          </CardContent>
        </Card>
      </div>

      {/* TimescaleDB Compliance Drift Series */}
      <Card className="mt-6">
        <CardHeader>
          <CardTitle>TimescaleDB Compliance Drift Series</CardTitle>
          <CardDescription>
            Historical scan scores with regressed and resolved rule counts.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <Table>
            <TableCaption>Recent compliance score checkpoints</TableCaption>
            <TableHeader>
              <TableRow>
                <TableHead>Scanned At</TableHead>
                <TableHead>Agent</TableHead>
                <TableHead>Score</TableHead>
                <TableHead>Delta</TableHead>
                <TableHead>Passed / Failed</TableHead>
                <TableHead>Drift (New Fail / Resolved)</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {historyItems.length === 0 ? (
                <TableRow>
                  <TableCell
                    colSpan={6}
                    className="text-center text-[var(--muted)]"
                  >
                    No compliance history points available yet.
                  </TableCell>
                </TableRow>
              ) : (
                historyItems.map((pt) => (
                  <TableRow key={pt.scan_result_id}>
                    <TableCell className="font-mono-tabular text-xs text-[var(--muted)]">
                      {new Date(pt.scanned_at).toLocaleString()}
                    </TableCell>
                    <TableCell className="font-mono-tabular text-xs">
                      {pt.agent_id.slice(0, 8)}
                    </TableCell>
                    <TableCell className="font-mono-tabular font-semibold">
                      {typeof pt.score === "number"
                        ? `${pt.score.toFixed(1)}%`
                        : "--"}
                    </TableCell>
                    <TableCell className="font-mono-tabular">
                      {typeof pt.score_delta === "number" ? (
                        <span
                          className={
                            pt.score_delta >= 0
                              ? "text-[var(--success-text)]"
                              : "text-[var(--destructive-text)]"
                          }
                        >
                          {pt.score_delta >= 0 ? "+" : ""}
                          {pt.score_delta.toFixed(1)}
                        </span>
                      ) : (
                        "--"
                      )}
                    </TableCell>
                    <TableCell className="font-mono-tabular text-xs">
                      {pt.passed_count} / {pt.failed_count}
                    </TableCell>
                    <TableCell className="font-mono-tabular text-xs">
                      <span className="text-[var(--destructive-text)]">
                        +{pt.drift_new_failures}
                      </span>{" "}
                      /{" "}
                      <span className="text-[var(--success-text)]">
                        -{pt.drift_resolved}
                      </span>
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
    </AppShell>
  );
}
