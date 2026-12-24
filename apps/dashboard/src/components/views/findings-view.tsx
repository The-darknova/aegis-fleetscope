"use client";

import * as React from "react";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { Search, Wrench } from "lucide-react";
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
    onError: (err) => setFeedback({ kind: "error", message: formatApiError(err) }),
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

      <Card className="mb-6">
        <CardContent className="pt-5">
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <div className="relative">
              <Label htmlFor="finding-search" className="visually-hidden">
                Search rule or CVE
              </Label>
              <Search
                className="pointer-events-none absolute left-3 top-3 h-4 w-4 text-[var(--muted)]"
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
              <CardTitle>OpenSCAP Compliance Findings</CardTitle>
              <CardDescription>
                Click any finding to inspect rule details or request remediation.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <Table>
                <TableCaption>
                  {complianceQuery.data?.total ?? complianceItems.length} total compliance findings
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
                      <TableCell colSpan={5} className="text-center text-[var(--muted)]">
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
                            <div className="font-medium">{item.title}</div>
                            <div className="font-mono text-xs text-[var(--muted)]">
                              {item.rule_id}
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
                            {canRequestRemediation &&
                            item.result === "fail" ? (
                              <Button
                                size="sm"
                                onClick={() => openRemediationForFinding(item)}
                              >
                                <Wrench className="h-3.5 w-3.5" aria-hidden="true" />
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
              <CardTitle>Trivy Vulnerabilities, Secrets & Misconfigurations</CardTitle>
              <CardDescription>
                Normalized container, filesystem, and Kubernetes security findings.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <Table>
                <TableCaption>
                  {vulnQuery.data?.total ?? vulnItems.length} total vulnerability findings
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
                      <TableCell colSpan={6} className="text-center text-[var(--muted)]">
                        No vulnerability findings match the active filters.
                      </TableCell>
                    </TableRow>
                  ) : (
                    vulnItems.map((item) => (
                      <TableRow key={item.id}>
                        <TableCell>
                          <div className="font-mono text-xs font-semibold">
                            {item.vuln_id}
                          </div>
                          <div className="max-w-md truncate text-xs text-[var(--muted)]">
                            {item.title}
                          </div>
                        </TableCell>
                        <TableCell>
                          <Badge variant="outline">{item.finding_kind}</Badge>
                        </TableCell>
                        <TableCell className="text-xs">
                          <div>{item.package_name || item.target}</div>
                          <div className="font-mono text-[var(--muted)]">
                            {item.installed_version}
                            {item.fixed_version
                              ? ` -> ${item.fixed_version}`
                              : ""}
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
            <DialogDescription>
              {selectedCompliance?.rule_id}
            </DialogDescription>
          </DialogHeader>
          {selectedCompliance ? (
            <div className="space-y-3 text-sm">
              <p className="font-medium">{selectedCompliance.title}</p>
              <div className="flex flex-wrap gap-2">
                <StatusBadge status={selectedCompliance.severity} />
                <StatusBadge status={selectedCompliance.result} />
                <StatusBadge status={selectedCompliance.drift_state} />
              </div>
              <div className="rounded-md border border-[var(--border-subtle)] p-3 text-xs space-y-1">
                <div>
                  <span className="text-[var(--muted)]">Agent: </span>
                  <span className="font-mono">{selectedCompliance.agent_id}</span>
                </div>
                <div>
                  <span className="text-[var(--muted)]">Fixer ID: </span>
                  <span className="font-mono">
                    {selectedCompliance.fixer_id ?? "None"}
                  </span>
                </div>
                <div>
                  <span className="text-[var(--muted)]">Scanned At: </span>
                  <span className="tabular-nums">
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
            <DialogTitle>{selectedVuln?.vuln_id}</DialogTitle>
            <DialogDescription>
              {selectedVuln?.finding_kind} on {selectedVuln?.target}
            </DialogDescription>
          </DialogHeader>
          {selectedVuln ? (
            <div className="space-y-3 text-sm">
              <p>{selectedVuln.title}</p>
              <div className="rounded-md border border-[var(--border-subtle)] p-3 text-xs space-y-1">
                <div>
                  <span className="text-[var(--muted)]">Package: </span>
                  <span className="font-mono">{selectedVuln.package_name}</span>
                </div>
                <div>
                  <span className="text-[var(--muted)]">Installed: </span>
                  <span className="font-mono">{selectedVuln.installed_version}</span>
                </div>
                <div>
                  <span className="text-[var(--muted)]">Fixed Version: </span>
                  <span className="font-mono">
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
              Submit a remediation request for admin approval and Ed25519 signing.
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
                {...remediationForm.register("kind")}
              />
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="finding-rem-ref">Target Reference</Label>
              <Input
                id="finding-rem-ref"
                aria-invalid={!!remediationForm.formState.errors.target_ref}
                {...remediationForm.register("target_ref")}
              />
              {remediationForm.formState.errors.target_ref ? (
                <p role="alert" className="text-xs text-[var(--destructive)]">
                  {remediationForm.formState.errors.target_ref.message}
                </p>
              ) : null}
            </div>

            <div className="flex items-center gap-2">
              <input
                id="finding-rem-dry-run"
                type="checkbox"
                className="h-4 w-4"
                {...remediationForm.register("dry_run")}
              />
              <Label htmlFor="finding-rem-dry-run">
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
