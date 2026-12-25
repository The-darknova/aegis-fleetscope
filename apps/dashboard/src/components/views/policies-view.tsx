"use client";

import * as React from "react";
import { Controller, useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import {
  CheckCircle2,
  Clock,
  Copy,
  FileCode2,
  KeyRound,
  Plus,
  Shield,
  Trash2,
} from "lucide-react";
import {
  useCreateEnrollmentTokenMutation,
  useCreatePolicyMutation,
  useDeletePolicyMutation,
  useEnrollmentTokens,
  useHostGroups,
  usePolicies,
  useRevokeEnrollmentTokenMutation,
  useUpdatePolicyMutation,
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
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { formatApiError } from "@/lib/auth";
import { useAppSession } from "@/lib/providers";
import {
  createEnrollmentTokenSchema,
  createPolicySchema,
  type CreateEnrollmentTokenFormValues,
  type CreatePolicyFormValues,
} from "@/lib/schemas";

export function PoliciesView() {
  const { client, hasRole, isAuthenticated } = useAppSession();
  const canManage = hasRole("admin");

  const [policyModalOpen, setPolicyModalOpen] = React.useState(false);
  const [tokenModalOpen, setTokenModalOpen] = React.useState(false);
  const [revealedPlaintextToken, setRevealedPlaintextToken] = React.useState<
    string | null
  >(null);
  const [copiedToken, setCopiedToken] = React.useState(false);
  const [feedback, setFeedback] = React.useState<{
    kind: "success" | "error";
    message: string;
  } | null>(null);

  const policiesQuery = usePolicies(client, { enabled: isAuthenticated });
  const hostGroupsQuery = useHostGroups(client, { enabled: isAuthenticated });
  const tokensQuery = useEnrollmentTokens(client, {
    enabled: isAuthenticated && canManage,
  });

  const policyForm = useForm<CreatePolicyFormValues>({
    resolver: zodResolver(createPolicySchema),
    defaultValues: {
      name: "",
      engine: "openscap",
      target_type: "host",
      profile_id: "",
      content_ref: "",
      content_sha256: "",
      schedule_cron: "",
      is_enabled: true,
    },
  });

  const tokenForm = useForm<CreateEnrollmentTokenFormValues>({
    resolver: zodResolver(createEnrollmentTokenSchema),
    defaultValues: {
      label: "",
      host_group_id: "",
      max_uses: 1,
      expires_in_hours: 24,
    },
  });

  const createPolicyMutation = useCreatePolicyMutation(client, {
    onSuccess: (p) => {
      setFeedback({ kind: "success", message: `Policy "${p.name}" created.` });
      setPolicyModalOpen(false);
      policyForm.reset();
    },
    onError: (err) => setFeedback({ kind: "error", message: formatApiError(err) }),
  });

  const updatePolicyMutation = useUpdatePolicyMutation(client, {
    onSuccess: (p) => {
      setFeedback({
        kind: "success",
        message: `Policy "${p.name}" ${p.is_enabled ? "enabled" : "disabled"}.`,
      });
    },
    onError: (err) => setFeedback({ kind: "error", message: formatApiError(err) }),
  });

  const deletePolicyMutation = useDeletePolicyMutation(client, {
    onSuccess: () => {
      setFeedback({ kind: "success", message: "Policy deleted." });
    },
    onError: (err) => setFeedback({ kind: "error", message: formatApiError(err) }),
  });

  const createTokenMutation = useCreateEnrollmentTokenMutation(client, {
    onSuccess: (res) => {
      setRevealedPlaintextToken(res.plaintext_token);
      setCopiedToken(false);
      setTokenModalOpen(false);
      tokenForm.reset({
        label: "",
        host_group_id: "",
        max_uses: 1,
        expires_in_hours: 24,
      });
    },
    onError: (err) => setFeedback({ kind: "error", message: formatApiError(err) }),
  });

  const revokeTokenMutation = useRevokeEnrollmentTokenMutation(client, {
    onSuccess: () => {
      setFeedback({ kind: "success", message: "Enrollment token revoked." });
    },
    onError: (err) => setFeedback({ kind: "error", message: formatApiError(err) }),
  });

  const copyPlaintextToken = async () => {
    if (!revealedPlaintextToken || !navigator.clipboard) {
      return;
    }
    await navigator.clipboard.writeText(revealedPlaintextToken);
    setCopiedToken(true);
  };

  const policies = policiesQuery.data?.items ?? [];
  const tokens = tokensQuery.data?.items ?? [];
  const enabledPoliciesCount = policies.filter((p) => p.is_enabled).length;
  const openscapCount = policies.filter((p) => p.engine === "openscap").length;
  const trivyCount = policies.filter((p) => p.engine === "trivy").length;
  const activeTokens = tokens.filter((t) => !t.revoked_at);
  const totalTokenUses = activeTokens.reduce((acc, t) => acc + t.used_count, 0);
  const totalTokenCapacity = activeTokens.reduce((acc, t) => acc + t.max_uses, 0);

  return (
    <AppShell
      title="Policies & Enrollment Tokens"
      description="Configure OpenSCAP/Trivy scanning policies and mint short-lived mTLS join tokens."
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

      {revealedPlaintextToken ? (
        <Alert variant="ember" className="mb-6">
          <AlertTitle className="flex items-center gap-2">
            <KeyRound className="h-4 w-4" aria-hidden="true" />
            <span>One-Time Enrollment Token Created</span>
          </AlertTitle>
          <AlertDescription className="space-y-3">
            <p>
              Copy this plaintext join token now. It is stored only as a SHA-256 hash on the server and cannot be retrieved again.
            </p>
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[var(--ember-border)] bg-[var(--input-bg)] px-3 py-2.5">
              <code
                data-testid="revealed-enrollment-token"
                className="font-mono text-xs text-[var(--ember-text)] break-all select-all"
              >
                {revealedPlaintextToken}
              </code>
              <div className="flex items-center gap-1.5">
                <Button size="sm" variant="ember" onClick={copyPlaintextToken}>
                  <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{copiedToken ? "Copied" : "Copy"}</span>
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() => setRevealedPlaintextToken(null)}
                >
                  Dismiss
                </Button>
              </div>
            </div>
          </AlertDescription>
        </Alert>
      ) : null}

      {/* Policy & Enrollment Summary Strip */}
      <div className="mb-6 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card className="p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-[var(--muted)]">
              Configured Policies
            </span>
            <Shield className="h-4 w-4 text-[var(--ember)]" aria-hidden="true" />
          </div>
          <div className="mt-2 flex items-baseline justify-between gap-2">
            <span className="font-mono-tabular text-2xl font-bold text-[var(--foreground)]">
              {policies.length}
            </span>
            <Badge variant="success">{enabledPoliciesCount} active</Badge>
          </div>
          <p className="mt-1 text-xs text-[var(--muted)]">
            {policies.length - enabledPoliciesCount} disabled in fleet
          </p>
        </Card>

        <Card className="p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-[var(--muted)]">
              Scanner Engines
            </span>
            <FileCode2
              className="h-4 w-4 text-[var(--info)]"
              aria-hidden="true"
            />
          </div>
          <div className="mt-2 flex items-center gap-2">
            <Badge variant="ember">OpenSCAP: {openscapCount}</Badge>
            <Badge variant="info">Trivy: {trivyCount}</Badge>
          </div>
          <p className="mt-2 text-xs text-[var(--muted)]">
            XCCDF host &amp; container benchmarks
          </p>
        </Card>

        <Card className="p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-[var(--muted)]">
              Active Join Tokens
            </span>
            <KeyRound
              className="h-4 w-4 text-[var(--success)]"
              aria-hidden="true"
            />
          </div>
          <div className="mt-2 flex items-baseline justify-between gap-2">
            <span className="font-mono-tabular text-2xl font-bold text-[var(--foreground)]">
              {canManage ? activeTokens.length : "--"}
            </span>
            <Badge variant="mono">TLS 1.3 mTLS</Badge>
          </div>
          <p className="mt-1 text-xs text-[var(--muted)]">
            {canManage
              ? `${tokens.length - activeTokens.length} revoked tokens`
              : "Restricted to admins"}
          </p>
        </Card>

        <Card className="p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-[var(--muted)]">
              Enrollment Quota
            </span>
            <CheckCircle2
              className="h-4 w-4 text-[var(--muted)]"
              aria-hidden="true"
            />
          </div>
          <div className="mt-2 flex items-baseline justify-between gap-2">
            <span className="font-mono-tabular text-2xl font-bold text-[var(--foreground)]">
              {canManage ? `${totalTokenUses}/${totalTokenCapacity}` : "--"}
            </span>
            <Badge variant="secondary">SHA-256 Hashed</Badge>
          </div>
          <p className="mt-1 text-xs text-[var(--muted)]">
            Bounded-use onboarding capacity
          </p>
        </Card>
      </div>

      <Tabs defaultValue="policies">
        <TabsList>
          <TabsTrigger value="policies" className="gap-2">
            <span>Scan Policies</span>
            <Badge variant="mono">{policies.length}</Badge>
          </TabsTrigger>
          <TabsTrigger value="tokens" className="gap-2">
            <span>Enrollment Tokens</span>
            {canManage ? <Badge variant="mono">{tokens.length}</Badge> : null}
          </TabsTrigger>
        </TabsList>

        <TabsContent value="policies" className="space-y-6">
          {policies.length > 0 ? (
            <div className="grid gap-4 md:grid-cols-3">
              {policies.slice(0, 3).map((pol) => (
                <Card
                  key={`card-${pol.id}`}
                  className="flex flex-col justify-between p-4 transition-colors hover:border-[var(--border-strong)]"
                >
                  <div className="space-y-2.5">
                    <div className="flex items-center justify-between gap-2">
                      <StatusBadge
                        status={pol.is_enabled ? "approved" : "offline"}
                      />
                      <Badge
                        variant={pol.engine === "trivy" ? "info" : "ember"}
                      >
                        {pol.engine}
                      </Badge>
                    </div>
                    <div>
                      <h3 className="text-sm font-semibold text-[var(--foreground)]">
                        {pol.name}
                      </h3>
                      <p
                        className="mt-1 truncate font-mono text-[11px] text-[var(--muted)]"
                        title={pol.profile_id}
                      >
                        {pol.profile_id}
                      </p>
                    </div>
                  </div>
                  <div className="mt-4 flex items-center justify-between border-t border-[var(--border-subtle)] pt-3 text-xs">
                    <Badge variant="mono">{pol.target_type}</Badge>
                    <span className="inline-flex items-center gap-1 font-mono text-[11px] text-[var(--muted)]">
                      <Clock className="h-3 w-3" aria-hidden="true" />
                      {pol.schedule_cron || "on-demand"}
                    </span>
                  </div>
                </Card>
              ))}
            </div>
          ) : null}

          <Card>
            <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
              <div>
                <CardTitle className="flex items-center gap-2">
                  <span>Compliance &amp; Vulnerability Policies</span>
                  <Badge variant="mono">{policies.length}</Badge>
                </CardTitle>
                <CardDescription>
                  Define OpenSCAP XCCDF profiles and Trivy scan targets.
                </CardDescription>
              </div>
              {canManage ? (
                <Dialog open={policyModalOpen} onOpenChange={setPolicyModalOpen}>
                  <DialogTrigger asChild>
                    <Button>
                      <Plus className="h-4 w-4" aria-hidden="true" />
                      <span>New Policy</span>
                    </Button>
                  </DialogTrigger>
                  <DialogContent>
                    <DialogHeader>
                      <DialogTitle>Create Scan Policy</DialogTitle>
                      <DialogDescription>
                        Specify scanner engine, target type, and content source.
                      </DialogDescription>
                    </DialogHeader>
                    <form
                      onSubmit={policyForm.handleSubmit((values) =>
                        createPolicyMutation.mutate({
                          name: values.name,
                          engine: values.engine,
                          target_type: values.target_type,
                          profile_id: values.profile_id,
                          content_ref: values.content_ref,
                          content_sha256: values.content_sha256?.trim()
                            ? values.content_sha256.trim()
                            : null,
                          schedule_cron: values.schedule_cron?.trim()
                            ? values.schedule_cron.trim()
                            : null,
                          is_enabled: values.is_enabled,
                        }),
                      )}
                      className="space-y-3"
                    >
                      <div className="space-y-1">
                        <Label htmlFor="pol-name">
                          Name <span aria-hidden="true">*</span>
                        </Label>
                        <Input
                          id="pol-name"
                          aria-invalid={!!policyForm.formState.errors.name}
                          placeholder="CIS Ubuntu 24.04 Level 1"
                          {...policyForm.register("name")}
                        />
                        {policyForm.formState.errors.name ? (
                          <p
                            role="alert"
                            className="text-xs text-[var(--destructive-text)]"
                          >
                            {policyForm.formState.errors.name.message}
                          </p>
                        ) : null}
                      </div>

                      <div className="grid gap-3 sm:grid-cols-2">
                        <div className="space-y-1">
                          <Label htmlFor="pol-engine">Engine</Label>
                          <Controller
                            control={policyForm.control}
                            name="engine"
                            render={({ field }) => (
                              <Select
                                value={field.value}
                                onValueChange={field.onChange}
                              >
                                <SelectTrigger id="pol-engine">
                                  <SelectValue />
                                </SelectTrigger>
                                <SelectContent>
                                  <SelectItem value="openscap">
                                    openscap
                                  </SelectItem>
                                  <SelectItem value="trivy">trivy</SelectItem>
                                </SelectContent>
                              </Select>
                            )}
                          />
                        </div>

                        <div className="space-y-1">
                          <Label htmlFor="pol-target">Target Type</Label>
                          <Controller
                            control={policyForm.control}
                            name="target_type"
                            render={({ field }) => (
                              <Select
                                value={field.value}
                                onValueChange={field.onChange}
                              >
                                <SelectTrigger id="pol-target">
                                  <SelectValue />
                                </SelectTrigger>
                                <SelectContent>
                                  <SelectItem value="host">host</SelectItem>
                                  <SelectItem value="filesystem">
                                    filesystem
                                  </SelectItem>
                                  <SelectItem value="image">image</SelectItem>
                                  <SelectItem value="kubernetes">
                                    kubernetes
                                  </SelectItem>
                                </SelectContent>
                              </Select>
                            )}
                          />
                        </div>
                      </div>

                      <div className="space-y-1">
                        <Label htmlFor="pol-profile">
                          Profile ID <span aria-hidden="true">*</span>
                        </Label>
                        <Input
                          id="pol-profile"
                          className="font-mono text-xs"
                          placeholder="xccdf_org.ssgproject.content_profile_cis_level1_server"
                          {...policyForm.register("profile_id")}
                        />
                        {policyForm.formState.errors.profile_id ? (
                          <p
                            role="alert"
                            className="text-xs text-[var(--destructive-text)]"
                          >
                            {policyForm.formState.errors.profile_id.message}
                          </p>
                        ) : null}
                      </div>

                      <div className="space-y-1">
                        <Label htmlFor="pol-content">
                          Content Reference <span aria-hidden="true">*</span>
                        </Label>
                        <Input
                          id="pol-content"
                          className="font-mono text-xs"
                          placeholder="/usr/share/xml/scap/ssg/content/ssg-ubuntu2404-ds.xml"
                          {...policyForm.register("content_ref")}
                        />
                        {policyForm.formState.errors.content_ref ? (
                          <p
                            role="alert"
                            className="text-xs text-[var(--destructive-text)]"
                          >
                            {policyForm.formState.errors.content_ref.message}
                          </p>
                        ) : null}
                      </div>

                      <div className="space-y-1">
                        <Label htmlFor="pol-sha">
                          Content SHA-256 (optional)
                        </Label>
                        <Input
                          id="pol-sha"
                          className="font-mono text-xs"
                          placeholder="64-character hex digest"
                          {...policyForm.register("content_sha256")}
                        />
                        {policyForm.formState.errors.content_sha256 ? (
                          <p
                            role="alert"
                            className="text-xs text-[var(--destructive-text)]"
                          >
                            {policyForm.formState.errors.content_sha256.message}
                          </p>
                        ) : null}
                      </div>

                      <DialogFooter>
                        <Button
                          type="button"
                          variant="outline"
                          onClick={() => setPolicyModalOpen(false)}
                        >
                          Cancel
                        </Button>
                        <Button
                          type="submit"
                          disabled={createPolicyMutation.isPending}
                        >
                          Create Policy
                        </Button>
                      </DialogFooter>
                    </form>
                  </DialogContent>
                </Dialog>
              ) : null}
            </CardHeader>
            <CardContent>
              <Table>
                <TableCaption>{policies.length} configured policies</TableCaption>
                <TableHeader>
                  <TableRow>
                    <TableHead>Name</TableHead>
                    <TableHead>Engine / Target</TableHead>
                    <TableHead>Profile &amp; Content</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead className="text-right">Actions</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {policies.length === 0 ? (
                    <TableRow>
                      <TableCell
                        colSpan={5}
                        className="py-8 text-center text-[var(--muted)]"
                      >
                        No scan policies configured yet.
                      </TableCell>
                    </TableRow>
                  ) : (
                    policies.map((pol) => (
                      <TableRow key={pol.id}>
                        <TableCell>
                          <div className="font-medium text-[var(--foreground)]">
                            {pol.name}
                          </div>
                          {pol.schedule_cron ? (
                            <div className="mt-0.5 font-mono text-[11px] text-[var(--muted)]">
                              cron: {pol.schedule_cron}
                            </div>
                          ) : null}
                        </TableCell>
                        <TableCell>
                          <div className="flex items-center gap-1.5">
                            <Badge
                              variant={pol.engine === "trivy" ? "info" : "ember"}
                            >
                              {pol.engine}
                            </Badge>
                            <Badge variant="mono">{pol.target_type}</Badge>
                          </div>
                        </TableCell>
                        <TableCell className="max-w-xs">
                          <div
                            className="truncate font-mono text-xs text-[var(--foreground)]"
                            title={pol.profile_id}
                          >
                            {pol.profile_id}
                          </div>
                          <div
                            className="mt-0.5 truncate font-mono text-[11px] text-[var(--muted)]"
                            title={pol.content_ref}
                          >
                            {pol.content_ref}
                          </div>
                        </TableCell>
                        <TableCell>
                          <StatusBadge
                            status={pol.is_enabled ? "approved" : "offline"}
                          />
                        </TableCell>
                        <TableCell className="text-right">
                          {canManage ? (
                            <div className="flex justify-end gap-1.5">
                              <Button
                                size="sm"
                                variant="outline"
                                onClick={() =>
                                  updatePolicyMutation.mutate({
                                    id: pol.id,
                                    body: { is_enabled: !pol.is_enabled },
                                  })
                                }
                              >
                                {pol.is_enabled ? "Disable" : "Enable"}
                              </Button>
                              <Button
                                size="sm"
                                variant="ghost"
                                aria-label={`Delete policy ${pol.name}`}
                                onClick={() =>
                                  deletePolicyMutation.mutate(pol.id)
                                }
                              >
                                <Trash2
                                  className="h-4 w-4 text-[var(--destructive)]"
                                  aria-hidden="true"
                                />
                              </Button>
                            </div>
                          ) : null}
                        </TableCell>
                      </TableRow>
                    ))
                  )}
                </TableBody>
              </Table>
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="tokens">
          {!canManage ? (
            <Alert variant="ember">
              <AlertTitle>Admin Role Required</AlertTitle>
              <AlertDescription>
                Viewing and minting mTLS enrollment tokens requires the admin or owner role.
              </AlertDescription>
            </Alert>
          ) : (
            <Card>
              <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                <div>
                  <CardTitle className="flex items-center gap-2">
                    <span>Agent Enrollment Tokens</span>
                    <Badge variant="mono">{tokens.length}</Badge>
                  </CardTitle>
                  <CardDescription>
                    Short-lived, SHA-256 hashed join tokens used by{" "}
                    <code className="rounded bg-[var(--surface-elevated)] px-1.5 py-0.5 font-mono text-[11px] text-[var(--foreground)]">
                      AgentService.Enroll
                    </code>
                    .
                  </CardDescription>
                </div>
                <Dialog open={tokenModalOpen} onOpenChange={setTokenModalOpen}>
                  <DialogTrigger asChild>
                    <Button>
                      <KeyRound className="h-4 w-4" aria-hidden="true" />
                      <span>Mint Enrollment Token</span>
                    </Button>
                  </DialogTrigger>
                  <DialogContent>
                    <DialogHeader>
                      <DialogTitle>Mint Enrollment Token</DialogTitle>
                      <DialogDescription>
                        Generate a bounded-use join token for new agent onboarding.
                      </DialogDescription>
                    </DialogHeader>
                    <form
                      onSubmit={tokenForm.handleSubmit((values) =>
                        createTokenMutation.mutate({
                          label: values.label,
                          host_group_id: values.host_group_id?.trim()
                            ? values.host_group_id.trim()
                            : null,
                          max_uses: values.max_uses,
                          expires_in_hours: values.expires_in_hours,
                        }),
                      )}
                      className="space-y-4"
                    >
                      <div className="space-y-1.5">
                        <Label htmlFor="tok-label">
                          Label <span aria-hidden="true">*</span>
                        </Label>
                        <Input
                          id="tok-label"
                          aria-invalid={!!tokenForm.formState.errors.label}
                          placeholder="prod-web-onboarding"
                          {...tokenForm.register("label")}
                        />
                        {tokenForm.formState.errors.label ? (
                          <p
                            role="alert"
                            className="text-xs text-[var(--destructive-text)]"
                          >
                            {tokenForm.formState.errors.label.message}
                          </p>
                        ) : null}
                      </div>

                      <div className="space-y-1.5">
                        <Label htmlFor="tok-hg">Host Group (optional)</Label>
                        <Controller
                          control={tokenForm.control}
                          name="host_group_id"
                          render={({ field }) => (
                            <Select
                              value={field.value || "none"}
                              onValueChange={(v) =>
                                field.onChange(v === "none" ? "" : v)
                              }
                            >
                              <SelectTrigger id="tok-hg">
                                <SelectValue placeholder="Unassigned" />
                              </SelectTrigger>
                              <SelectContent>
                                <SelectItem value="none">Unassigned</SelectItem>
                                {(hostGroupsQuery.data?.items ?? []).map(
                                  (hg) => (
                                    <SelectItem key={hg.id} value={hg.id}>
                                      {hg.name}
                                    </SelectItem>
                                  ),
                                )}
                              </SelectContent>
                            </Select>
                          )}
                        />
                      </div>

                      <div className="grid gap-3 sm:grid-cols-2">
                        <div className="space-y-1.5">
                          <Label htmlFor="tok-uses">Max Uses</Label>
                          <Input
                            id="tok-uses"
                            type="number"
                            min={1}
                            max={10000}
                            className="font-mono-tabular"
                            {...tokenForm.register("max_uses", {
                              valueAsNumber: true,
                            })}
                          />
                          {tokenForm.formState.errors.max_uses ? (
                            <p
                              role="alert"
                              className="text-xs text-[var(--destructive-text)]"
                            >
                              {tokenForm.formState.errors.max_uses.message}
                            </p>
                          ) : null}
                        </div>

                        <div className="space-y-1.5">
                          <Label htmlFor="tok-ttl">Expires In (hours)</Label>
                          <Input
                            id="tok-ttl"
                            type="number"
                            min={1}
                            max={8760}
                            className="font-mono-tabular"
                            {...tokenForm.register("expires_in_hours", {
                              valueAsNumber: true,
                            })}
                          />
                          {tokenForm.formState.errors.expires_in_hours ? (
                            <p
                              role="alert"
                              className="text-xs text-[var(--destructive-text)]"
                            >
                              {
                                tokenForm.formState.errors.expires_in_hours
                                  .message
                              }
                            </p>
                          ) : null}
                        </div>
                      </div>

                      <DialogFooter>
                        <Button
                          type="button"
                          variant="outline"
                          onClick={() => setTokenModalOpen(false)}
                        >
                          Cancel
                        </Button>
                        <Button
                          type="submit"
                          disabled={createTokenMutation.isPending}
                        >
                          {createTokenMutation.isPending
                            ? "Minting..."
                            : "Mint Token"}
                        </Button>
                      </DialogFooter>
                    </form>
                  </DialogContent>
                </Dialog>
              </CardHeader>
              <CardContent>
                <Table>
                  <TableCaption>
                    Token metadata only (plaintext secrets are never stored).
                  </TableCaption>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Label &amp; ID</TableHead>
                      <TableHead>Usage</TableHead>
                      <TableHead>Expires</TableHead>
                      <TableHead>State</TableHead>
                      <TableHead className="text-right">Action</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {tokens.length === 0 ? (
                      <TableRow>
                        <TableCell
                          colSpan={5}
                          className="py-8 text-center text-[var(--muted)]"
                        >
                          No enrollment tokens minted yet.
                        </TableCell>
                      </TableRow>
                    ) : (
                      tokens.map((tok) => {
                        const usagePct =
                          tok.max_uses > 0
                            ? Math.min(
                                100,
                                Math.round((tok.used_count / tok.max_uses) * 100),
                              )
                            : 0;
                        return (
                          <TableRow key={tok.id}>
                            <TableCell>
                              <div className="font-medium text-[var(--foreground)]">
                                {tok.label}
                              </div>
                              <div className="mt-0.5 font-mono text-[11px] text-[var(--muted)]">
                                id: {tok.id.slice(0, 8)}
                              </div>
                            </TableCell>
                            <TableCell className="min-w-[140px]">
                              <div className="flex items-center gap-2.5">
                                <div className="threshold-track max-w-[84px]">
                                  <div
                                    className="threshold-fill"
                                    style={{
                                      width: `${usagePct}%`,
                                      backgroundColor:
                                        usagePct >= 100
                                          ? "var(--warning)"
                                          : "var(--ember)",
                                    }}
                                  />
                                </div>
                                <span className="font-mono-tabular text-xs text-[var(--foreground)]">
                                  {tok.used_count} / {tok.max_uses}
                                </span>
                              </div>
                            </TableCell>
                            <TableCell className="font-mono-tabular text-xs text-[var(--muted)]">
                              {new Date(tok.expires_at).toLocaleString()}
                            </TableCell>
                            <TableCell>
                              <StatusBadge
                                status={tok.revoked_at ? "revoked" : "approved"}
                              />
                            </TableCell>
                            <TableCell className="text-right">
                              {!tok.revoked_at ? (
                                <Button
                                  size="sm"
                                  variant="destructive"
                                  onClick={() =>
                                    revokeTokenMutation.mutate(tok.id)
                                  }
                                >
                                  Revoke
                                </Button>
                              ) : null}
                            </TableCell>
                          </TableRow>
                        );
                      })
                    )}
                  </TableBody>
                </Table>
              </CardContent>
            </Card>
          )}
        </TabsContent>
      </Tabs>
    </AppShell>
  );
}
