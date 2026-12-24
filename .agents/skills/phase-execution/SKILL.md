---
name: phase-execution
description: Execute a single Aegis FleetScope v3.0 roadmap phase strictly in order with anti-drift verification and exit-gate checks.
user-invocable: true
---

# Phase Execution Workflow

Use this procedure every time you implement a phase from [docs/ROADMAP.md](../../../docs/ROADMAP.md).

## 1. Pre-Flight Context Check

1. Read [AGENTS.md](../../../AGENTS.md) and all files in `.agents/rules/`.
2. Read the exact phase section in [docs/ROADMAP.md](../../../docs/ROADMAP.md).
3. Verify the **previous phase** is marked complete and its exit gate passes on the current branch.
4. Read the referenced sections of:
   - `docs/SPEC.md`
   - `docs/ARCHITECTURE.md`
   - `docs/DATA_MODEL.md`
   - `docs/CONTRACTS.md`
   - `docs/SECURITY.md`
   - Relevant ADRs in `docs/adr/`

## 2. Scope Lock

1. List the exact deliverables and files required for the target phase.
2. Do **not** pull work forward from later phases or refactor unrelated modules.
3. If an architectural tradeoff or gap is discovered, stop and add/update an ADR in `docs/adr/` before implementing.

## 3. Implementation

1. Build production-grade code with no mock data, placeholder stubs pretending to work, or dead paths.
2. Enforce Rust `clippy`, `sqlx::query!`, `validator`, `TenantContext` RLS, and `utoipa` annotations as you write each file.
3. Never use `sh -c`/`bash -c` in `apps/agent`.
4. Never hand-write API types in `apps/dashboard`.
5. Keep comments concise and focused on non-obvious invariants.

## 4. Contract & Doc Sync

1. If Protobuf changed: verify `packages/shared-proto` compiles cleanly and update `docs/CONTRACTS.md`.
2. If migrations changed: run `make migrate`, update `.sqlx/` offline cache, and update `docs/DATA_MODEL.md`.
3. If REST/SSE routes changed (Phase 5+): run `make codegen` and verify zero drift.
4. Update `docs/ROADMAP.md` checkboxes only after Step 5 passes.

## 5. Exit Gate Verification

1. Run `make check`.
2. Run every command listed in the phase's **Exit Gate** in `docs/ROADMAP.md`.
3. Fix all failures and re-run until green.

## 6. Commit

1. Ensure `git status` shows only scoped changes and no secrets/generated certs.
2. Commit using Conventional Commits (e.g., `feat(backend): ...`, `chore(infra): ...`) with no em-dashes.
3. Report concisely: what was built, exact verification commands run and results, and the next phase.
