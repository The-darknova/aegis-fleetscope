"use client";

import * as React from "react";
import { useForm, Controller } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { Activity, AlertTriangle, Play, Server, ShieldCheck } from "lucide-react";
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

  const agents = agentsQuery.data?.items ?? [];
  const onlineCount = agents.filter((a) => a.status === "online").length;
  const offlineCount = agents.filter((a) => a.status === "offline").length;
  const revokedCount = agents.filter((a) => a.status === "revoked").length;

  const scoredAgents = agents.filter((a) => typeof a.compliance_score === "number");
  const avgScore =
    scoredAgents.length > 0
      ? scoredAgents.reduce((sum, a) => sum + (a.compliance_score ?? 0), 0) /
        scoredAgents.length
      : null;

  const totalCritical = agents.reduce((sum, a) => sum + a.vuln_critical_count, 0);
  const totalHigh = agents.reduce((sum, a) => sum + a.vuln_high_count, 0);

  const historyItems = historyQuery.data?.items ?? [];
  const latestHistory = historyItems[0];
  const pendingRemediations = remediationsQuery.data?.total ?? 0;
  const canTriggerScan = hasRole("operator");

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
                    <p role="alert" className="text-xs text-[var(--destructive)]">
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
                    <p role="alert" className="text-xs text-[var(--destructive)]">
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

      <section
        aria-label="Key metrics"
        className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4"
      >
        <Card>
          <CardHeader className="pb-2">
            <CardDescription className="flex items-center gap-1.5">
              <ShieldCheck className="h-4 w-4 text-[var(--primary)]" aria-hidden="true" />
              <span>Fleet Compliance</span>
            </CardDescription>
            <CardTitle className="text-3xl font-bold tabular-nums">
              {avgScore !== null ? `${avgScore.toFixed(1)}%` : "--"}
            </CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-[var(--muted)]">
            {latestHistory && typeof latestHistory.score_delta === "number" ? (
              <span className="tabular-nums">
                Latest delta: {latestHistory.score_delta >= 0 ? "+" : ""}
                {latestHistory.score_delta.toFixed(1)} pts
              </span>
            ) : (
              <span>Awaiting completed compliance scans</span>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardDescription className="flex items-center gap-1.5">
              <Server className="h-4 w-4 text-[var(--primary)]" aria-hidden="true" />
              <span>Enrolled Fleet</span>
            </CardDescription>
            <CardTitle className="text-3xl font-bold tabular-nums">
              {agentsQuery.data?.total ?? agents.length}
            </CardTitle>
          </CardHeader>
          <CardContent className="flex flex-wrap gap-2 text-xs tabular-nums">
            <span className="text-[var(--success)]">{onlineCount} online</span>
            <span className="text-[var(--muted)]">{offlineCount} offline</span>
            <span className="text-[var(--destructive)]">{revokedCount} revoked</span>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardDescription className="flex items-center gap-1.5">
              <AlertTriangle className="h-4 w-4 text-[var(--warning)]" aria-hidden="true" />
              <span>Critical / High Vulns</span>
            </CardDescription>
            <CardTitle className="text-3xl font-bold tabular-nums">
              {totalCritical} / {totalHigh}
            </CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-[var(--muted)]">
            Aggregated across visible fleet agents
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardDescription className="flex items-center gap-1.5">
              <Activity className="h-4 w-4 text-[var(--primary)]" aria-hidden="true" />
              <span>Pending Approvals</span>
            </CardDescription>
            <CardTitle className="text-3xl font-bold tabular-nums">
              {pendingRemediations}
            </CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-[var(--muted)]">
            Remediation requests awaiting admin sign-off
          </CardContent>
        </Card>
      </section>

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
                Showing the latest {scansQuery.data?.items.length ?? 0} scan jobs.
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
                    <TableCell colSpan={5} className="text-center text-[var(--muted)]">
                      No scan jobs recorded yet.
                    </TableCell>
                  </TableRow>
                ) : (
                  (scansQuery.data?.items ?? []).map((scan) => (
                    <TableRow key={scan.id}>
                      <TableCell className="font-mono text-xs">
                        {scan.id.slice(0, 8)}
                      </TableCell>
                      <TableCell className="capitalize">{scan.engine}</TableCell>
                      <TableCell className="font-mono text-xs">
                        {scan.agent_id.slice(0, 8)}
                      </TableCell>
                      <TableCell>
                        <StatusBadge status={scan.status} />
                      </TableCell>
                      <TableCell className="text-xs text-[var(--muted)] tabular-nums">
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
            <CardTitle>Live Event Stream</CardTitle>
            <CardDescription>
              Real-time events received from `/api/v1/events/stream`.
            </CardDescription>
          </CardHeader>
          <CardContent>
            {liveEvents.recentEvents.length === 0 ? (
              <p className="text-sm text-[var(--muted)]">
                Listening for live agent heartbeats, scans, and remediation updates.
              </p>
            ) : (
              <ul className="space-y-2.5 text-xs">
                {liveEvents.recentEvents.slice(0, 10).map((ev, idx) => (
                  <li
                    key={ev.id ?? `${ev.event}-${idx}`}
                    className="rounded-md border border-[var(--border-subtle)] bg-[var(--surface-elevated)]/50 p-2.5"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold">{ev.event}</span>
                      {ev.data?.status ? (
                        <StatusBadge status={ev.data.status} />
                      ) : null}
                    </div>
                    {ev.data?.occurred_at ? (
                      <p className="mt-1 text-[var(--muted)] tabular-nums">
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
                  <TableCell colSpan={6} className="text-center text-[var(--muted)]">
                    No compliance history points available yet.
                  </TableCell>
                </TableRow>
              ) : (
                historyItems.map((pt) => (
                  <TableRow key={pt.scan_result_id}>
                    <TableCell className="text-xs tabular-nums">
                      {new Date(pt.scanned_at).toLocaleString()}
                    </TableCell>
                    <TableCell className="font-mono text-xs">
                      {pt.agent_id.slice(0, 8)}
                    </TableCell>
                    <TableCell className="font-semibold tabular-nums">
                      {typeof pt.score === "number" ? `${pt.score.toFixed(1)}%` : "--"}
                    </TableCell>
                    <TableCell className="tabular-nums">
                      {typeof pt.score_delta === "number"
                        ? `${pt.score_delta >= 0 ? "+" : ""}${pt.score_delta.toFixed(1)}`
                        : "--"}
                    </TableCell>
                    <TableCell className="tabular-nums">
                      {pt.passed_count} / {pt.failed_count}
                    </TableCell>
                    <TableCell className="tabular-nums">
                      <span className="text-[var(--destructive)]">
                        +{pt.drift_new_failures}
                      </span>{" "}
                      /{" "}
                      <span className="text-[var(--success)]">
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
