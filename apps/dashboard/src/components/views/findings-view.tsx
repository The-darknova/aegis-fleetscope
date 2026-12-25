"use client";

import * as React from "react";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { FileWarning, Search, ShieldAlert, Wrench } from "lucide-react";
import {
  useAgents,
  useComplianceFindings,
  useCreateRemediationMutation,
  useVulnerabilityFindings,
  type AegisSchemas,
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
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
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
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { formatApiError } from "@/lib/auth";
import { useAppSession } from "@/lib/providers";
import {
  createRemediationSchema,
  type CreateRemediationFormValues,
} from "@/lib/schemas";
import { cn } from "@/lib/utils";

const PASS_TARGET = 90;

export function FindingsView() {
  const { client, hasRole, isAuthenticated } = useAppSession();
  const [agentFilter, setAgentFilter] = React.useState("all");
  const [severityFilter, setSeverityFilter] = React.useState("all");
  const [driftFilter, setDriftFilter] = React.useState("all");
  const [searchQuery, setSearchQuery] = React.useState("");
  const [selectedCompliance, setSelectedCompliance] = React.useState<
    AegisSchemas["ComplianceFindingDto"] | null
  >(null);
  const [selectedVuln, setSelectedVuln] = React.useState<
    AegisSchemas["VulnerabilityFindingDto"] | null
  >(null);
  const [remediateTarget, setRemediateTarget] = React.useState<
    AegisSchemas["ComplianceFindingDto"] | null
  >(null);
  const [feedback, setFeedback] = React.useState<{
    kind: "success" | "error";
    message: string;
  } | null>(null);

  const canRequestRemediation = hasRole("operator");

  const agentsQuery = useAgents(
    client,
    { limit: 100, offset: 0 },
    { enabled: isAuthenticated },
  );

  const complianceQuery = useComplianceFindings(
    client,
    {
      agent_id: agentFilter === "all" ? undefined : agentFilter,
      severity: severityFilter === "all" ? undefined : severityFilter,
      drift_state: driftFilter === "all" ? undefined : driftFilter,
      limit: 50,
      offset: 0,
    },
    { enabled: isAuthenticated },
  );

  const vulnQuery = useVulnerabilityFindings(
    client,
    {
      agent_id: agentFilter === "all" ? undefined : agentFilter,
      severity: severityFilter === "all" ? undefined : severityFilter,
      drift_state: driftFilter === "all" ? undefined : driftFilter,
      limit: 50,
      offset: 0,
    },
    { enabled: isAuthenticated },
  );

  const remediationForm = useForm<CreateRemediationFormValues>({
    resolver: zodResolver(createRemediationSchema),
    defaultValues: {
      agent_id: "",
      kind: "builtin_fixer",
      target_ref: "",
      dry_run: true,
    },
  });

  const createRemediationMutation = useCreateRemediationMutation(client, {
    onSuccess: (req) => {
      setFeedback({
        kind: "success",
        message: `Remediation request ${req.id.slice(0, 8)} created (${req.dry_run ? "dry-run" : "apply"}).`,
      });
      setRemediateTarget(null);
    },
    onError: (err) =>
      setFeedback({ kind: "error", message: formatApiError(err) }),
  });

  const openRemediationForFinding = (
    finding: AegisSchemas["ComplianceFindingDto"],
  ) => {
    setSelectedCompliance(null);
    setRemediateTarget(finding);
    remediationForm.reset({
      agent_id: finding.agent_id,
      kind: finding.fixer_id ? "builtin_fixer" : "oscap_rule",
      target_ref: finding.fixer_id ?? finding.rule_id,
      dry_run: true,
    });
  };

  const term = searchQuery.trim().toLowerCase();
  const complianceItems = (complianceQuery.data?.items ?? []).filter((item) =>
    term
      ? item.rule_id.toLowerCase().includes(term) ||
        item.title.toLowerCase().includes(term)
      : true,
  );
  const vulnItems = (vulnQuery.data?.items ?? []).filter((item) =>
    term
      ? item.vuln_id.toLowerCase().includes(term) ||
        item.package_name.toLowerCase().includes(term) ||
        item.title.toLowerCase().includes(term)
      : true,
  );

  // Real-data-driven severity summary counts across visible compliance + vulnerability findings
  const severityCounts = React.useMemo(() => {
    const counts = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const item of complianceItems) {
      const sev = item.severity.toLowerCase();
      if (sev in counts) counts[sev as keyof typeof counts] += 1;
    }
    for (const item of vulnItems) {
      const sev = item.severity.toLowerCase();
      if (sev in counts) counts[sev as keyof typeof counts] += 1;
    }
    return counts;
  }, [complianceItems, vulnItems]);

  // Real-data-driven compliance gap bars (pass rate + remediable coverage)
  const complianceTotal = complianceItems.length;
  const compliancePassCount = complianceItems.filter(
    (c) => c.result.toLowerCase() === "pass",
  ).length;
  const complianceFailCount = complianceItems.filter(
    (c) => c.result.toLowerCase() === "fail",
  ).length;
  const remediableFailCount = complianceItems.filter(
    (c) => c.result.toLowerCase() === "fail" && Boolean(c.fixer_id),
  ).length;

  const passRatePct =
    complianceTotal > 0
      ? Math.round((compliancePassCount / complianceTotal) * 100)
      : 0;
  const remediablePct =
    complianceFailCount > 0
      ? Math.round((remediableFailCount / complianceFailCount) * 100)
      : 100;

  const severityCards = [
    {
      key: "critical",
      label: "Critical",
      count: severityCounts.critical,
      dotColor: "var(--destructive)",
      textClass: "text-[var(--destructive-text)]",
      borderClass: "border-[var(--destructive-border)]",
      bgClass: "bg-[var(--destructive-soft)]",
    },
    {
      key: "high",
      label: "High",
      count: severityCounts.high,
      dotColor: "var(--ember)",
      textClass: "text-[var(--ember-text)]",
      borderClass: "border-[var(--ember-border)]",
      bgClass: "bg-[var(--ember-soft)]",
    },
    {
      key: "medium",
      label: "Medium",
      count: severityCounts.medium,
      dotColor: "var(--warning)",
      textClass: "text-[var(--warning-text)]",
      borderClass: "border-[var(--warning-border)]",
      bgClass: "bg-[var(--warning-soft)]",
    },
    {
      key: "low",
      label: "Low",
      count: severityCounts.low,
      dotColor: "var(--info)",
      textClass: "text-[var(--info-text)]",
      borderClass: "border-[var(--info-border)]",
      bgClass: "bg-[var(--info-soft)]",
    },
  ];

  return (
    <AppShell
      title="Compliance & Vulnerability Findings"
      description="Inspect OpenSCAP rule compliance, Trivy CVEs/secrets/misconfigs, and drift states."
    >
      {feedback ? (
        <Alert
          variant={feedback.kind === "error" ? "destructive" : "success"}
          className="mb-6"
        >
          <AlertTitle>
            {feedback.kind === "error" ? "Request failed" : "Remediation queued"}
          </AlertTitle>
          <AlertDescription>{feedback.message}</AlertDescription>
        </Alert>
      ) : null}

      {/* Obsidian Path Severity Summary Strip */}
      <section
        aria-label="Severity summary"
        className="mb-6 grid gap-3 sm:grid-cols-2 lg:grid-cols-4"
      >
        {severityCards.map((sev) => {
          const active = severityFilter === sev.key;
          return (
            <button
              key={sev.key}
              type="button"
              onClick={() =>
                setSeverityFilter(active ? "all" : sev.key)
              }
              className={cn(
                "flex items-center justify-between rounded-xl border p-3.5 text-left transition-colors cursor-pointer",
                active
                  ? cn(sev.borderClass, sev.bgClass)
                  : "border-[var(--border)] bg-[var(--surface)] hover:border-[var(--border-strong)]",
              )}
            >
              <div className="flex items-center gap-2.5">
                <span
                  className="inline-block h-2.5 w-2.5 rounded-full"
                  style={{ backgroundColor: sev.dotColor }}
                  aria-hidden="true"
                />
                <div>
                  <p className="text-xs font-medium text-[var(--muted)]">
                    {sev.label} Severity
                  </p>
                  <p
                    className={cn(
                      "mt-0.5 font-mono-tabular text-xl font-bold",
                      sev.count > 0 ? sev.textClass : "text-[var(--foreground)]",
                    )}
                  >
                    {sev.count}
                  </p>
                </div>
              </div>
              <Badge variant="mono">
                {active ? "Filtered" : "Filter"}
              </Badge>
            </button>
          );
        })}
      </section>

      {/* Open Compliance Gap Bars with Target Ticks */}
      {complianceTotal > 0 ? (
        <div className="mb-6 grid gap-4 md:grid-cols-2">
          <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-4">
            <div className="flex items-center justify-between gap-2 text-xs">
              <span className="font-semibold text-[var(--foreground)]">
                OpenSCAP Rule Pass Rate
              </span>
              <span className="font-mono-tabular text-[var(--muted)]">
                <strong className="text-[var(--foreground)]">
                  {passRatePct}%
                </strong>{" "}
                / Target {PASS_TARGET}%
              </span>
            </div>
            <div className="mt-2.5 threshold-track" aria-hidden="true">
              <div
                className="threshold-fill"
                style={{
                  width: `${passRatePct}%`,
                  backgroundColor:
                    passRatePct >= PASS_TARGET
                      ? "var(--success)"
                      : passRatePct >= 70
                        ? "var(--ember)"
                        : "var(--destructive)",
                }}
              />
              <div
                className="threshold-tick"
                style={{ left: `${PASS_TARGET}%` }}
              />
            </div>
            <div className="mt-2 flex items-center justify-between text-[11px] text-[var(--muted)]">
              <span>
                {compliancePassCount} passed / {complianceFailCount} failed
              </span>
              <span className="font-mono">{complianceTotal} visible rules</span>
            </div>
          </div>

          <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-4">
            <div className="flex items-center justify-between gap-2 text-xs">
              <span className="font-semibold text-[var(--foreground)]">
                Allowlisted Fixer Coverage (Failed Rules)
              </span>
              <span className="font-mono-tabular text-[var(--muted)]">
                <strong className="text-[var(--foreground)]">
                  {remediablePct}%
                </strong>{" "}
                auto-fixable
              </span>
            </div>
            <div className="mt-2.5 threshold-track" aria-hidden="true">
              <div
                className="threshold-fill"
                style={{
                  width: `${remediablePct}%`,
                  backgroundColor: "var(--ember)",
                }}
              />
              <div className="threshold-tick" style={{ left: "80%" }} />
            </div>
            <div className="mt-2 flex items-center justify-between text-[11px] text-[var(--muted)]">
              <span>
                {remediableFailCount} of {complianceFailCount} failures have
                built-in fixers
              </span>
              <span className="font-mono text-[var(--ember-text)]">
                Ed25519 Ready
              </span>
            </div>
          </div>
        </div>
      ) : null}

      {/* Filter Bar */}
      <Card className="mb-6">
        <CardContent className="pt-5">
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <div className="relative">
              <Label htmlFor="finding-search" className="visually-hidden">
                Search rule or CVE
              </Label>
              <Search
                className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--muted)]"
                aria-hidden="true"
              />
              <Input
                id="finding-search"
                type="search"
                className="pl-9"
                placeholder="Search rule, CVE, package..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
              />
            </div>

            <div>
              <Label htmlFor="finding-agent" className="visually-hidden">
                Filter by agent
              </Label>
              <Select value={agentFilter} onValueChange={setAgentFilter}>
                <SelectTrigger id="finding-agent">
                  <SelectValue placeholder="All agents" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All agents</SelectItem>
                  {(agentsQuery.data?.items ?? []).map((agent) => (
                    <SelectItem key={agent.id} value={agent.id}>
                      {agent.hostname}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>

            <div>
              <Label htmlFor="finding-severity" className="visually-hidden">
                Filter by severity
              </Label>
              <Select value={severityFilter} onValueChange={setSeverityFilter}>
                <SelectTrigger id="finding-severity">
                  <SelectValue placeholder="All severities" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All severities</SelectItem>
                  <SelectItem value="critical">Critical</SelectItem>
                  <SelectItem value="high">High</SelectItem>
                  <SelectItem value="medium">Medium</SelectItem>
                  <SelectItem value="low">Low</SelectItem>
                </SelectContent>
              </Select>
            </div>

            <div>
              <Label htmlFor="finding-drift" className="visually-hidden">
                Filter by drift state
              </Label>
              <Select value={driftFilter} onValueChange={setDriftFilter}>
                <SelectTrigger id="finding-drift">
                  <SelectValue placeholder="All drift states" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All drift states</SelectItem>
                  <SelectItem value="new">New</SelectItem>
                  <SelectItem value="regressed">Regressed</SelectItem>
                  <SelectItem value="resolved">Resolved</SelectItem>
                  <SelectItem value="unchanged">Unchanged</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
        </CardContent>
      </Card>

      <Tabs defaultValue="compliance">
        <TabsList>
          <TabsTrigger value="compliance">
            Compliance ({complianceItems.length})
          </TabsTrigger>
          <TabsTrigger value="vulnerabilities">
            Vulnerabilities ({vulnItems.length})
          </TabsTrigger>
        </TabsList>

        <TabsContent value="compliance">
          <Card>
            <CardHeader>
              <div className="flex items-center justify-between gap-2">
                <div>
                  <CardTitle className="flex items-center gap-2">
                    <FileWarning
                      className="h-4 w-4 text-[var(--ember)]"
                      aria-hidden="true"
                    />
                    <span>OpenSCAP Compliance Findings</span>
                  </CardTitle>
                  <CardDescription>
                    Click any finding to inspect rule details or request
                    remediation.
                  </CardDescription>
                </div>
                <Badge variant="mono">
                  {complianceQuery.data?.total ?? complianceItems.length} total
                </Badge>
              </div>
            </CardHeader>
            <CardContent>
              <Table>
                <TableCaption>
                  {complianceQuery.data?.total ?? complianceItems.length} total
                  compliance findings
                </TableCaption>
                <TableHeader>
                  <TableRow>
                    <TableHead>Rule</TableHead>
                    <TableHead>Severity</TableHead>
                    <TableHead>Result</TableHead>
                    <TableHead>Drift</TableHead>
                    <TableHead className="text-right">Action</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {complianceItems.length === 0 ? (
                    <TableRow>
                      <TableCell
                        colSpan={5}
                        className="text-center text-[var(--muted)]"
                      >
                        No compliance findings match the active filters.
                      </TableCell>
                    </TableRow>
                  ) : (
                    complianceItems.map((item) => (
                      <TableRow key={item.id}>
                        <TableCell>
                          <button
                            type="button"
                            onClick={() => setSelectedCompliance(item)}
                            className="text-left hover:underline cursor-pointer"
                          >
                            <div className="font-medium text-[var(--foreground)]">
                              {item.title}
                            </div>
                            <div className="mt-0.5 flex flex-wrap items-center gap-2">
                              <span className="font-mono text-xs text-[var(--muted)]">
                                {item.rule_id}
                              </span>
                              {item.fixer_id ? (
                                <Badge
                                  variant="ember"
                                  className="px-1.5 py-0 font-mono text-[10px]"
                                >
                                  fixer
                                </Badge>
                              ) : null}
                            </div>
                          </button>
                        </TableCell>
                        <TableCell>
                          <StatusBadge status={item.severity} />
                        </TableCell>
                        <TableCell>
                          <StatusBadge status={item.result} />
                        </TableCell>
                        <TableCell>
                          <StatusBadge status={item.drift_state} />
                        </TableCell>
                        <TableCell className="text-right">
                          <div className="flex justify-end gap-1.5">
                            <Button
                              size="sm"
                              variant="outline"
                              onClick={() => setSelectedCompliance(item)}
                            >
                              Details
                            </Button>
                            {canRequestRemediation && item.result === "fail" ? (
                              <Button
                                size="sm"
                                onClick={() => openRemediationForFinding(item)}
                              >
                                <Wrench
                                  className="h-3.5 w-3.5"
                                  aria-hidden="true"
                                />
                                <span>Remediate</span>
                              </Button>
                            ) : null}
                          </div>
                        </TableCell>
                      </TableRow>
                    ))
                  )}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="vulnerabilities">
          <Card>
            <CardHeader>
              <div className="flex items-center justify-between gap-2">
                <div>
                  <CardTitle className="flex items-center gap-2">
                    <ShieldAlert
                      className="h-4 w-4 text-[var(--destructive)]"
                      aria-hidden="true"
                    />
                    <span>
                      Trivy Vulnerabilities, Secrets &amp; Misconfigurations
                    </span>
                  </CardTitle>
                  <CardDescription>
                    Normalized container, filesystem, and Kubernetes security
                    findings.
                  </CardDescription>
                </div>
                <Badge variant="mono">
                  {vulnQuery.data?.total ?? vulnItems.length} total
                </Badge>
              </div>
            </CardHeader>
            <CardContent>
              <Table>
                <TableCaption>
                  {vulnQuery.data?.total ?? vulnItems.length} total
                  vulnerability findings
                </TableCaption>
                <TableHeader>
                  <TableRow>
                    <TableHead>ID / Title</TableHead>
                    <TableHead>Kind</TableHead>
                    <TableHead>Package / Version</TableHead>
                    <TableHead>Severity</TableHead>
                    <TableHead>Drift</TableHead>
                    <TableHead className="text-right">Action</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {vulnItems.length === 0 ? (
                    <TableRow>
                      <TableCell
                        colSpan={6}
                        className="text-center text-[var(--muted)]"
                      >
                        No vulnerability findings match the active filters.
                      </TableCell>
                    </TableRow>
                  ) : (
                    vulnItems.map((item) => (
                      <TableRow key={item.id}>
                        <TableCell>
                          <div className="font-mono text-xs font-semibold text-[var(--foreground)]">
                            {item.vuln_id}
                          </div>
                          <div className="max-w-md truncate text-xs text-[var(--muted)]">
                            {item.title}
                          </div>
                        </TableCell>
                        <TableCell>
                          <Badge variant="mono">{item.finding_kind}</Badge>
                        </TableCell>
                        <TableCell className="text-xs">
                          <div className="font-medium text-[var(--foreground)]">
                            {item.package_name || item.target}
                          </div>
                          <div className="font-mono text-[11px] text-[var(--muted)]">
                            {item.installed_version}
                            {item.fixed_version ? (
                              <span className="text-[var(--success-text)]">
                                {" "}
                                -&gt; {item.fixed_version}
                              </span>
                            ) : null}
                          </div>
                        </TableCell>
                        <TableCell>
                          <StatusBadge status={item.severity} />
                        </TableCell>
                        <TableCell>
                          <StatusBadge status={item.drift_state} />
                        </TableCell>
                        <TableCell className="text-right">
                          <Button
                            size="sm"
                            variant="outline"
                            onClick={() => setSelectedVuln(item)}
                          >
                            Details
                          </Button>
                        </TableCell>
                      </TableRow>
                    ))
                  )}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </TabsContent>
      </Tabs>

      <Dialog
        open={Boolean(selectedCompliance)}
        onOpenChange={(open) => !open && setSelectedCompliance(null)}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Compliance Finding Detail</DialogTitle>
            <DialogDescription className="font-mono text-xs">
              {selectedCompliance?.rule_id}
            </DialogDescription>
          </DialogHeader>
          {selectedCompliance ? (
            <div className="space-y-3 text-sm">
              <p className="font-medium text-[var(--foreground)]">
                {selectedCompliance.title}
              </p>
              <div className="flex flex-wrap gap-2">
                <StatusBadge status={selectedCompliance.severity} />
                <StatusBadge status={selectedCompliance.result} />
                <StatusBadge status={selectedCompliance.drift_state} />
              </div>
              <div className="space-y-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--surface-elevated)] p-3 text-xs">
                <div>
                  <span className="text-[var(--muted)]">Agent: </span>
                  <span className="font-mono text-[var(--foreground)]">
                    {selectedCompliance.agent_id}
                  </span>
                </div>
                <div>
                  <span className="text-[var(--muted)]">Fixer ID: </span>
                  <span className="font-mono text-[var(--ember-text)]">
                    {selectedCompliance.fixer_id ?? "None"}
                  </span>
                </div>
                <div>
                  <span className="text-[var(--muted)]">Scanned At: </span>
                  <span className="font-mono-tabular text-[var(--foreground)]">
                    {new Date(selectedCompliance.scanned_at).toLocaleString()}
                  </span>
                </div>
              </div>
              <DialogFooter>
                {canRequestRemediation &&
                selectedCompliance.result === "fail" ? (
                  <Button
                    onClick={() =>
                      openRemediationForFinding(selectedCompliance)
                    }
                  >
                    Request Remediation
                  </Button>
                ) : null}
              </DialogFooter>
            </div>
          ) : null}
        </DialogContent>
      </Dialog>

      <Dialog
        open={Boolean(selectedVuln)}
        onOpenChange={(open) => !open && setSelectedVuln(null)}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle className="font-mono">
              {selectedVuln?.vuln_id}
            </DialogTitle>
            <DialogDescription>
              {selectedVuln?.finding_kind} on {selectedVuln?.target}
            </DialogDescription>
          </DialogHeader>
          {selectedVuln ? (
            <div className="space-y-3 text-sm">
              <p className="text-[var(--foreground)]">{selectedVuln.title}</p>
              <div className="space-y-1.5 rounded-lg border border-[var(--border-subtle)] bg-[var(--surface-elevated)] p-3 text-xs">
                <div>
                  <span className="text-[var(--muted)]">Package: </span>
                  <span className="font-mono text-[var(--foreground)]">
                    {selectedVuln.package_name}
                  </span>
                </div>
                <div>
                  <span className="text-[var(--muted)]">Installed: </span>
                  <span className="font-mono text-[var(--foreground)]">
                    {selectedVuln.installed_version}
                  </span>
                </div>
                <div>
                  <span className="text-[var(--muted)]">Fixed Version: </span>
                  <span className="font-mono text-[var(--success-text)]">
                    {selectedVuln.fixed_version ?? "No upstream fix yet"}
                  </span>
                </div>
              </div>
            </div>
          ) : null}
        </DialogContent>
      </Dialog>

      <Dialog
        open={Boolean(remediateTarget)}
        onOpenChange={(open) => !open && setRemediateTarget(null)}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Request Remediation</DialogTitle>
            <DialogDescription>
              Submit a remediation request for admin approval and Ed25519
              signing.
            </DialogDescription>
          </DialogHeader>
          <form
            onSubmit={remediationForm.handleSubmit((values) =>
              createRemediationMutation.mutate(values),
            )}
            className="space-y-4"
          >
            <div className="space-y-1.5">
              <Label htmlFor="finding-rem-kind">Executor Kind</Label>
              <Input
                id="finding-rem-kind"
                readOnly
                className="font-mono text-xs"
                {...remediationForm.register("kind")}
              />
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="finding-rem-ref">Target Reference</Label>
              <Input
                id="finding-rem-ref"
                className="font-mono text-xs"
                aria-invalid={!!remediationForm.formState.errors.target_ref}
                {...remediationForm.register("target_ref")}
              />
              {remediationForm.formState.errors.target_ref ? (
                <p
                  role="alert"
                  className="text-xs text-[var(--destructive-text)]"
                >
                  {remediationForm.formState.errors.target_ref.message}
                </p>
              ) : null}
            </div>

            <div className="flex items-center gap-2 rounded-lg border border-[var(--border-subtle)] bg-[var(--surface-elevated)] p-2.5">
              <input
                id="finding-rem-dry-run"
                type="checkbox"
                className="h-4 w-4 accent-[var(--ember)]"
                {...remediationForm.register("dry_run")}
              />
              <Label htmlFor="finding-rem-dry-run" className="cursor-pointer">
                Dry-run only (preview changes without mutating host)
              </Label>
            </div>

            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                onClick={() => setRemediateTarget(null)}
              >
                Cancel
              </Button>
              <Button
                type="submit"
                disabled={createRemediationMutation.isPending}
              >
                {createRemediationMutation.isPending
                  ? "Submitting..."
                  : "Submit Request"}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </AppShell>
  );
}
