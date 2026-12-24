"use client";

import * as React from "react";
import { Controller, useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { Copy, KeyRound, Plus, Trash2 } from "lucide-react";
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
        <Alert variant="warning" className="mb-6">
          <AlertTitle>One-Time Enrollment Token Created</AlertTitle>
          <AlertDescription className="space-y-3">
            <p>
              Copy this plaintext join token now. It is stored only as a SHA-256 hash on the server and cannot be retrieved again.
            </p>
            <div className="flex flex-wrap items-center gap-2 rounded-md border border-[var(--border)] bg-[var(--surface)] p-2.5">
              <code
                data-testid="revealed-enrollment-token"
                className="font-mono text-xs break-all select-all"
              >
                {revealedPlaintextToken}
              </code>
              <Button size="sm" variant="outline" onClick={copyPlaintextToken}>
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
          </AlertDescription>
        </Alert>
      ) : null}

      <Tabs defaultValue="policies">
        <TabsList>
          <TabsTrigger value="policies">Scan Policies</TabsTrigger>
          <TabsTrigger value="tokens">Enrollment Tokens</TabsTrigger>
        </TabsList>

        <TabsContent value="policies">
          <Card>
            <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
              <div>
                <CardTitle>Compliance & Vulnerability Policies</CardTitle>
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
                          <p role="alert" className="text-xs text-[var(--destructive)]">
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
                                  <SelectItem value="openscap">openscap</SelectItem>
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
                          placeholder="xccdf_org.ssgproject.content_profile_cis_level1_server"
                          {...policyForm.register("profile_id")}
                        />
                        {policyForm.formState.errors.profile_id ? (
                          <p role="alert" className="text-xs text-[var(--destructive)]">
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
                          placeholder="/usr/share/xml/scap/ssg/content/ssg-ubuntu2404-ds.xml"
                          {...policyForm.register("content_ref")}
                        />
                        {policyForm.formState.errors.content_ref ? (
                          <p role="alert" className="text-xs text-[var(--destructive)]">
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
                          placeholder="64-character hex digest"
                          {...policyForm.register("content_sha256")}
                        />
                        {policyForm.formState.errors.content_sha256 ? (
                          <p role="alert" className="text-xs text-[var(--destructive)]">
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
                <TableCaption>
                  {(policiesQuery.data?.items ?? []).length} configured policies
                </TableCaption>
                <TableHeader>
                  <TableRow>
                    <TableHead>Name</TableHead>
                    <TableHead>Engine / Target</TableHead>
                    <TableHead>Profile</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead className="text-right">Actions</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {(policiesQuery.data?.items ?? []).length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={5} className="text-center text-[var(--muted)]">
                        No scan policies configured yet.
                      </TableCell>
                    </TableRow>
                  ) : (
                    (policiesQuery.data?.items ?? []).map((pol) => (
                      <TableRow key={pol.id}>
                        <TableCell className="font-medium">{pol.name}</TableCell>
                        <TableCell className="text-xs">
                          <Badge variant="outline">{pol.engine}</Badge>{" "}
                          <span className="text-[var(--muted)]">
                            {pol.target_type}
                          </span>
                        </TableCell>
                        <TableCell className="max-w-xs truncate font-mono text-xs">
                          {pol.profile_id}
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
            <Alert>
              <AlertTitle>Admin Role Required</AlertTitle>
              <AlertDescription>
                Viewing and minting mTLS enrollment tokens requires the admin or owner role.
              </AlertDescription>
            </Alert>
          ) : (
            <Card>
              <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                <div>
                  <CardTitle>Agent Enrollment Tokens</CardTitle>
                  <CardDescription>
                    Short-lived, SHA-256 hashed join tokens used by `AgentService.Enroll`.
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
                          <p role="alert" className="text-xs text-[var(--destructive)]">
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
                            {...tokenForm.register("max_uses", {
                              valueAsNumber: true,
                            })}
                          />
                          {tokenForm.formState.errors.max_uses ? (
                            <p role="alert" className="text-xs text-[var(--destructive)]">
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
                            {...tokenForm.register("expires_in_hours", {
                              valueAsNumber: true,
                            })}
                          />
                          {tokenForm.formState.errors.expires_in_hours ? (
                            <p role="alert" className="text-xs text-[var(--destructive)]">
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
                      <TableHead>Label</TableHead>
                      <TableHead>Usage</TableHead>
                      <TableHead>Expires</TableHead>
                      <TableHead>State</TableHead>
                      <TableHead className="text-right">Action</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {(tokensQuery.data?.items ?? []).length === 0 ? (
                      <TableRow>
                        <TableCell colSpan={5} className="text-center text-[var(--muted)]">
                          No enrollment tokens minted yet.
                        </TableCell>
                      </TableRow>
                    ) : (
                      (tokensQuery.data?.items ?? []).map((tok) => (
                        <TableRow key={tok.id}>
                          <TableCell className="font-medium">
                            {tok.label}
                          </TableCell>
                          <TableCell className="tabular-nums text-xs">
                            {tok.used_count} / {tok.max_uses}
                          </TableCell>
                          <TableCell className="tabular-nums text-xs">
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
                      ))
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
