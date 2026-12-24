"use client";

import * as React from "react";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { Ban, Eye, FolderPlus, Trash2 } from "lucide-react";
import {
  useAgentDetail,
  useAgents,
  useCreateHostGroupMutation,
  useDeleteHostGroupMutation,
  useHostGroups,
  useReassignAgentHostGroupMutation,
  useRevokeAgentMutation,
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
import { formatApiError } from "@/lib/auth";
import { useAppSession } from "@/lib/providers";
import {
  createHostGroupSchema,
  revokeAgentSchema,
  type CreateHostGroupFormValues,
  type RevokeAgentFormValues,
} from "@/lib/schemas";

export function InventoryView() {
  const { client, hasRole, isAuthenticated } = useAppSession();
  const [search, setSearch] = React.useState("");
  const [statusFilter, setStatusFilter] = React.useState("all");
  const [groupFilter, setGroupFilter] = React.useState("all");
  const [selectedAgentId, setSelectedAgentId] = React.useState<string | null>(
    null,
  );
  const [revokeTargetId, setRevokeTargetId] = React.useState<string | null>(
    null,
  );
  const [createGroupOpen, setCreateGroupOpen] = React.useState(false);
  const [feedback, setFeedback] = React.useState<{
    kind: "success" | "error";
    message: string;
  } | null>(null);

  const canManageGroupsAndRevoke = hasRole("admin");
  const canReassignGroup = hasRole("operator");

  const hostGroupsQuery = useHostGroups(client, { enabled: isAuthenticated });
  const agentsQuery = useAgents(
    client,
    {
      search: search.trim() || undefined,
      status: statusFilter === "all" ? undefined : statusFilter,
      host_group_id: groupFilter === "all" ? undefined : groupFilter,
      limit: 50,
      offset: 0,
    },
    { enabled: isAuthenticated },
  );

  const agentDetailQuery = useAgentDetail(client, selectedAgentId ?? "", {
    enabled: isAuthenticated && Boolean(selectedAgentId),
  });

  const groupForm = useForm<CreateHostGroupFormValues>({
    resolver: zodResolver(createHostGroupSchema),
    defaultValues: { name: "", description: "" },
  });

  const revokeForm = useForm<RevokeAgentFormValues>({
    resolver: zodResolver(revokeAgentSchema),
    defaultValues: { reason: "" },
  });

  const createGroupMutation = useCreateHostGroupMutation(client, {
    onSuccess: (hg) => {
      setFeedback({
        kind: "success",
        message: `Host group "${hg.name}" created.`,
      });
      setCreateGroupOpen(false);
      groupForm.reset();
    },
    onError: (err) => setFeedback({ kind: "error", message: formatApiError(err) }),
  });

  const deleteGroupMutation = useDeleteHostGroupMutation(client, {
    onSuccess: () => {
      setFeedback({ kind: "success", message: "Host group deleted." });
    },
    onError: (err) => setFeedback({ kind: "error", message: formatApiError(err) }),
  });

  const reassignMutation = useReassignAgentHostGroupMutation(client, {
    onSuccess: () => {
      setFeedback({ kind: "success", message: "Agent host group updated." });
    },
    onError: (err) => setFeedback({ kind: "error", message: formatApiError(err) }),
  });

  const revokeMutation = useRevokeAgentMutation(client, {
    onSuccess: () => {
      setFeedback({
        kind: "success",
        message: "Agent mTLS certificate revoked and stream terminated.",
      });
      setRevokeTargetId(null);
      revokeForm.reset();
    },
    onError: (err) => setFeedback({ kind: "error", message: formatApiError(err) }),
  });

  const hostGroups = hostGroupsQuery.data?.items ?? [];
  const hostGroupName = (id?: string | null) =>
    hostGroups.find((g) => g.id === id)?.name ?? "Unassigned";

  return (
    <AppShell
      title="Inventory & Host Groups"
      description="Manage enrolled agents, inspect mTLS certificates, and organize host groups."
      actions={
        canManageGroupsAndRevoke ? (
          <Dialog open={createGroupOpen} onOpenChange={setCreateGroupOpen}>
            <DialogTrigger asChild>
              <Button>
                <FolderPlus className="h-4 w-4" aria-hidden="true" />
                <span>New Host Group</span>
              </Button>
            </DialogTrigger>
            <DialogContent>
              <DialogHeader>
                <DialogTitle>Create Host Group</DialogTitle>
                <DialogDescription>
                  Group endpoints for RBAC scoping and policy targeting.
                </DialogDescription>
              </DialogHeader>
              <form
                onSubmit={groupForm.handleSubmit((values) =>
                  createGroupMutation.mutate({
                    name: values.name,
                    description: values.description ?? "",
                  }),
                )}
                className="space-y-4"
              >
                <div className="space-y-1.5">
                  <Label htmlFor="hg-name">
                    Name <span aria-hidden="true">*</span>
                  </Label>
                  <Input
                    id="hg-name"
                    aria-required="true"
                    aria-invalid={!!groupForm.formState.errors.name}
                    aria-describedby={
                      groupForm.formState.errors.name
                        ? "hg-name-error"
                        : undefined
                    }
                    placeholder="production-web"
                    {...groupForm.register("name")}
                  />
                  {groupForm.formState.errors.name ? (
                    <p
                      id="hg-name-error"
                      role="alert"
                      className="text-xs text-[var(--destructive)]"
                    >
                      {groupForm.formState.errors.name.message}
                    </p>
                  ) : null}
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="hg-desc">Description</Label>
                  <Input
                    id="hg-desc"
                    placeholder="Customer-facing Linux web servers"
                    {...groupForm.register("description")}
                  />
                </div>
                <DialogFooter>
                  <Button
                    type="button"
                    variant="outline"
                    onClick={() => setCreateGroupOpen(false)}
                  >
                    Cancel
                  </Button>
                  <Button
                    type="submit"
                    disabled={createGroupMutation.isPending}
                  >
                    {createGroupMutation.isPending ? "Creating..." : "Create Group"}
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
            {feedback.kind === "error" ? "Operation failed" : "Updated"}
          </AlertTitle>
          <AlertDescription>{feedback.message}</AlertDescription>
        </Alert>
      ) : null}

      <div className="grid gap-6 lg:grid-cols-4">
        <Card className="lg:col-span-1">
          <CardHeader>
            <CardTitle>Host Groups</CardTitle>
            <CardDescription>
              {hostGroups.length} configured groups
            </CardDescription>
          </CardHeader>
          <CardContent>
            {hostGroups.length === 0 ? (
              <p className="text-sm text-[var(--muted)]">
                No host groups configured yet.
              </p>
            ) : (
              <ul className="space-y-2">
                {hostGroups.map((hg) => (
                  <li
                    key={hg.id}
                    className="flex items-center justify-between gap-2 rounded-md border border-[var(--border-subtle)] p-2.5 text-sm"
                  >
                    <div className="min-w-0">
                      <p className="truncate font-medium">{hg.name}</p>
                      {hg.description ? (
                        <p className="truncate text-xs text-[var(--muted)]">
                          {hg.description}
                        </p>
                      ) : null}
                    </div>
                    {canManageGroupsAndRevoke ? (
                      <Button
                        variant="ghost"
                        size="icon"
                        aria-label={`Delete host group ${hg.name}`}
                        onClick={() => deleteGroupMutation.mutate(hg.id)}
                      >
                        <Trash2 className="h-4 w-4 text-[var(--destructive)]" aria-hidden="true" />
                      </Button>
                    ) : null}
                  </li>
                ))}
              </ul>
            )}
          </CardContent>
        </Card>

        <Card className="lg:col-span-3">
          <CardHeader>
            <CardTitle>Fleet Agents</CardTitle>
            <CardDescription>
              Search and filter enrolled hosts and Kubernetes targets.
            </CardDescription>
            <div className="mt-3 grid gap-3 sm:grid-cols-3">
              <div>
                <Label htmlFor="agent-search" className="visually-hidden">
                  Search hostname
                </Label>
                <Input
                  id="agent-search"
                  type="search"
                  placeholder="Search hostname..."
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                />
              </div>

              <div>
                <Label htmlFor="agent-status-filter" className="visually-hidden">
                  Filter by status
                </Label>
                <Select value={statusFilter} onValueChange={setStatusFilter}>
                  <SelectTrigger id="agent-status-filter">
                    <SelectValue placeholder="All statuses" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All statuses</SelectItem>
                    <SelectItem value="online">Online</SelectItem>
                    <SelectItem value="offline">Offline</SelectItem>
                    <SelectItem value="revoked">Revoked</SelectItem>
                    <SelectItem value="enrolling">Enrolling</SelectItem>
                  </SelectContent>
                </Select>
              </div>

              <div>
                <Label htmlFor="agent-group-filter" className="visually-hidden">
                  Filter by host group
                </Label>
                <Select value={groupFilter} onValueChange={setGroupFilter}>
                  <SelectTrigger id="agent-group-filter">
                    <SelectValue placeholder="All host groups" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">All host groups</SelectItem>
                    {hostGroups.map((hg) => (
                      <SelectItem key={hg.id} value={hg.id}>
                        {hg.name}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            </div>
          </CardHeader>
          <CardContent>
            <Table>
              <TableCaption>
                Showing {agentsQuery.data?.items.length ?? 0} of{" "}
                {agentsQuery.data?.total ?? 0} agents
              </TableCaption>
              <TableHeader>
                <TableRow>
                  <TableHead>Hostname</TableHead>
                  <TableHead>Platform</TableHead>
                  <TableHead>Host Group</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead>Score</TableHead>
                  <TableHead>Crit / High</TableHead>
                  <TableHead className="text-right">Actions</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {(agentsQuery.data?.items ?? []).length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={7} className="text-center text-[var(--muted)]">
                      No matching agents found.
                    </TableCell>
                  </TableRow>
                ) : (
                  (agentsQuery.data?.items ?? []).map((agent) => (
                    <TableRow key={agent.id}>
                      <TableCell>
                        <div className="font-medium">{agent.hostname}</div>
                        <div className="font-mono text-xs text-[var(--muted)]">
                          {agent.id.slice(0, 8)}
                        </div>
                      </TableCell>
                      <TableCell className="text-xs">
                        <div>
                          {agent.os_name} {agent.os_version}
                        </div>
                        <div className="text-[var(--muted)]">
                          {agent.arch} / v{agent.agent_version}
                        </div>
                      </TableCell>
                      <TableCell className="text-xs">
                        {hostGroupName(agent.host_group_id)}
                      </TableCell>
                      <TableCell>
                        <StatusBadge status={agent.status} />
                      </TableCell>
                      <TableCell className="font-semibold tabular-nums">
                        {typeof agent.compliance_score === "number"
                          ? `${agent.compliance_score.toFixed(1)}%`
                          : "--"}
                      </TableCell>
                      <TableCell className="tabular-nums text-xs">
                        {agent.vuln_critical_count} / {agent.vuln_high_count}
                      </TableCell>
                      <TableCell className="text-right">
                        <div className="flex justify-end gap-1.5">
                          <Button
                            size="sm"
                            variant="outline"
                            onClick={() => setSelectedAgentId(agent.id)}
                          >
                            <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                            <span>Inspect</span>
                          </Button>
                          {canManageGroupsAndRevoke &&
                          agent.status !== "revoked" ? (
                            <Button
                              size="sm"
                              variant="destructive"
                              onClick={() => setRevokeTargetId(agent.id)}
                            >
                              <Ban className="h-3.5 w-3.5" aria-hidden="true" />
                              <span>Revoke</span>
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
      </div>

      <Dialog
        open={Boolean(selectedAgentId)}
        onOpenChange={(open) => !open && setSelectedAgentId(null)}
      >
        <DialogContent className="max-w-2xl max-h-[85vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle>
              Agent Detail:{" "}
              {agentDetailQuery.data?.agent.hostname ?? selectedAgentId}
            </DialogTitle>
            <DialogDescription>
              mTLS certificate lifecycle, capabilities, and host group assignment.
            </DialogDescription>
          </DialogHeader>

          {agentDetailQuery.data ? (
            <div className="space-y-4 text-sm">
              <div className="grid gap-3 rounded-md border border-[var(--border-subtle)] p-3 sm:grid-cols-2">
                <div>
                  <span className="text-xs text-[var(--muted)]">Kernel</span>
                  <p className="font-mono text-xs">
                    {agentDetailQuery.data.agent.kernel_version}
                  </p>
                </div>
                <div>
                  <span className="text-xs text-[var(--muted)]">Capabilities</span>
                  <div className="mt-1 flex flex-wrap gap-1">
                    {agentDetailQuery.data.agent.capabilities.map((cap) => (
                      <Badge key={cap} variant="secondary">
                        {cap}
                      </Badge>
                    ))}
                  </div>
                </div>
              </div>

              {canReassignGroup ? (
                <div className="space-y-1.5">
                  <Label htmlFor="reassign-hg">Reassign Host Group</Label>
                  <Select
                    value={agentDetailQuery.data.agent.host_group_id ?? "none"}
                    onValueChange={(val) => {
                      reassignMutation.mutate({
                        id: agentDetailQuery.data.agent.id,
                        body: { host_group_id: val === "none" ? null : val },
                      });
                    }}
                  >
                    <SelectTrigger id="reassign-hg">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="none">Unassigned</SelectItem>
                      {hostGroups.map((hg) => (
                        <SelectItem key={hg.id} value={hg.id}>
                          {hg.name}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
              ) : null}

              <div>
                <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-[var(--muted)]">
                  Certificates
                </h3>
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Serial</TableHead>
                      <TableHead>Issuer</TableHead>
                      <TableHead>Expires</TableHead>
                      <TableHead>State</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {agentDetailQuery.data.certificates.map((cert) => (
                      <TableRow key={cert.id}>
                        <TableCell className="font-mono text-xs">
                          {cert.serial_hex.slice(0, 14)}
                        </TableCell>
                        <TableCell className="text-xs">{cert.issuer_kind}</TableCell>
                        <TableCell className="text-xs tabular-nums">
                          {new Date(cert.not_after).toLocaleDateString()}
                        </TableCell>
                        <TableCell>
                          <StatusBadge
                            status={cert.revoked_at ? "revoked" : "active"}
                          />
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            </div>
          ) : (
            <p className="text-sm text-[var(--muted)]">Loading agent detail...</p>
          )}
        </DialogContent>
      </Dialog>

      <Dialog
        open={Boolean(revokeTargetId)}
        onOpenChange={(open) => !open && setRevokeTargetId(null)}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Revoke Agent Certificate</DialogTitle>
            <DialogDescription>
              This immediately terminates active mTLS ControlStreams and blocks future renewals.
            </DialogDescription>
          </DialogHeader>
          <form
            onSubmit={revokeForm.handleSubmit((values) => {
              if (!revokeTargetId) return;
              revokeMutation.mutate({
                id: revokeTargetId,
                body: { reason: values.reason },
              });
            })}
            className="space-y-4"
          >
            <div className="space-y-1.5">
              <Label htmlFor="revoke-reason">
                Revocation Reason <span aria-hidden="true">*</span>
              </Label>
              <Input
                id="revoke-reason"
                aria-required="true"
                aria-invalid={!!revokeForm.formState.errors.reason}
                aria-describedby={
                  revokeForm.formState.errors.reason
                    ? "revoke-reason-error"
                    : undefined
                }
                placeholder="Host decommissioned or compromised"
                {...revokeForm.register("reason")}
              />
              {revokeForm.formState.errors.reason ? (
                <p
                  id="revoke-reason-error"
                  role="alert"
                  className="text-xs text-[var(--destructive)]"
                >
                  {revokeForm.formState.errors.reason.message}
                </p>
              ) : null}
            </div>
            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                onClick={() => setRevokeTargetId(null)}
              >
                Cancel
              </Button>
              <Button
                type="submit"
                variant="destructive"
                disabled={revokeMutation.isPending}
              >
                {revokeMutation.isPending ? "Revoking..." : "Confirm Revoke"}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </AppShell>
  );
}
