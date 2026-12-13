# Security hardening status — 2026-12-13

## Executive status

This branch is an initial hardening pass, not a production security approval. The project has useful privacy handling, per-session state, workflow tests and CI coverage, but the default deployment still grants the application a broad host trust boundary. Do not run it against sensitive production hosts or Kubernetes clusters until the blockers below are addressed.

The audit is source-based. No full project build, integration test run, Docker image execution, or live penetration test was completed during this pass.

## Changes implemented in this branch

| Area | Change | Validation status |
|---|---|---|
| Workflow dispatch | Only methods present in the workflow's discovered public metadata can be invoked. Inherited BaseWorkflow helpers are rejected. | Regression test added; not run here |
| Installer | Saved provider settings are parsed as data instead of being evaluated as shell code. | Parser syntax and inert command-substitution check passed locally; full installer test not run |
| Workflow filesystem paths | Target-derived workspace names now use a stable SHA-256 digest rather than raw target text. | Unit tests added; not run here |
| Workflow shell arguments | Target lists, URLs, credentials, paths and selected options are validated or shell-quoted in port scan, subdomain discovery, vulnerability scan, web crawler and Active Directory workflows. | Regression tests added; not run here |
| Build context | Local provider credentials and runtime state directories are excluded from Docker build contexts. | File review only |
| Rust exploration | Added a pure Rust target-scope policy proof of concept, unit tests and a staged migration plan. | Not compiled; Rust/Cargo unavailable in this environment |

## High-priority blockers still present

### Critical — Docker API socket is mounted into application containers

The default Compose configuration mounts the host Docker socket into both the toolbox and OpenCode containers. Access to a privileged host Docker daemon is effectively host-administrator capability. Container-level user, filesystem and network isolation do not contain a process that can ask the host daemon to create or control containers.

**Required direction:** remove the host socket from the application containers. Move execution behind a narrowly scoped worker broker connected to a dedicated rootless Docker/Podman daemon or another isolated runtime. Do not treat a category-only Docker socket proxy as sufficient if it still permits arbitrary container creation.

### Critical — campaign target scope is not enforced by the server

The threat model states that execute_command does not compare destinations with the campaign scope. TARGET/TARGETS/OUT and exclusions are prompt instructions, not an enforcement boundary. Direct command execution has broad network access by default.

**Required direction:** load scope from trusted operator-controlled campaign configuration; validate every workflow argument; resolve names through a controlled resolver; enforce the resolved destination IP at connection/egress time; re-check redirects and proxy routes. Deny network activity when scope is absent or unresolved.

The Rust policy-gateway crate is only a policy primitive. It is not currently connected to the MCP server, workflow dispatch, process launcher or network stack and must not be represented as active enforcement.

### High — command execution is still shell-string based

GenericExecutor validates the first token from shlex.split(), then DarkmoonDockerClient executes string commands through bash -c. The allowlist includes bash. Existing first-party agents intentionally use bash -c/bash -lc, pipelines and redirects, so removing bash without migrating those agents would break core functionality.

A model-generated shell string can therefore contain additional commands and shell constructs beyond the first validated executable. The current blocklist is not a shell parser and should not be treated as a command sandbox.

**Required direction:** add a structured argv tool interface with explicit environment, working directory, timeout, output cap and cancellation. Migrate bundled agents and workflows to it. Keep the old shell interface as an explicitly labelled compatibility mode during migration, then disable it by default. If temporary shell support remains, parse and validate every command in the shell AST and reject command/process substitution, dynamic evaluation and unapproved redirections.

### High — host networking, capabilities, root and kubeconfig

The default toolbox uses host networking, runs as root, adds NET_RAW and NET_ADMIN, and mounts the host kubeconfig. Host networking makes the container share the host network namespace; Compose port publishing does not provide the expected isolation in host-network mode. NET_ADMIN increases the impact of a compromised process. A read-only kubeconfig mount is still a usable credential.

**Required direction:** use a dedicated worker network by default, drop all capabilities and add only what an approved scan requires, remove NET_ADMIN unless a documented tool requires it, and mount Kubernetes credentials only for an explicitly selected Kubernetes assessment. Prefer short-lived, least-privilege credentials.

### High — Python workflow modules are trusted executable plugins

The workflow registry dynamically imports Python files from its workflows directory. That directory is bind-mounted read/write. Adding or changing a Python module is code execution in the MCP process; this is a plugin trust boundary, not a data-only workflow configuration.

The shipped TEMPLATE.py is already explicitly excluded from workflow discovery; it is not a runnable workflow in the current registry.

**Required direction:** make custom Python workflow loading opt-in, keep shipped modules immutable, and use a signed/hash-verified manifest or a separate low-privilege worker for custom workflows. Do not import unsigned user-writable Python files in a process that has Docker API access.

### High — build and dependency supply chain

The Docker build uses mutable base image tags and downloads or clones some dependencies without immutable revisions or checksums. Python requirements are lower-bound ranges without a committed lock file. The build workflow uses a persistent self-hosted runner and contains a global Docker purge of containers, images, volumes, networks and builder cache. That purge is destructive if the runner is shared or hosts persistent resources. The workflow is gated to the production mirror, but its runner design still needs review.

**Required direction:** pin images by digest, pin source downloads by release and SHA-256, commit reproducible dependency lockfiles, pin GitHub Actions by full commit SHA, and use disposable isolated CI runners. Remove global cleanup; scope cleanup to the build's own resources.

### Medium — privacy detector coverage and fail-open paths

The privacy gateway has meaningful protections and regression tests. However, only detector-recognized values can be tokenized, so it is not a guarantee that every secret or identifier is removed. The run-context/plugin detection path also has error cases that deliberately fall back to existing behavior when the state cannot be established. These paths need fault-injection tests and an explicit documented fail-open/fail-closed decision.

## Test and validation status

- Added tests for workflow dispatch, hashed workspace paths, shell-safe workflow input handling and installer command-substitution handling.
- The installer parser syntax and inert-data behavior were checked locally with Bash.
- Full Python pytest suite: not run.
- Rust cargo test: not run.
- Docker build/runtime tests: not run.
- GitHub Actions: the GitHub API returned no workflow runs or commit status checks for the draft PR during this review.
- Local git clone was unavailable because this execution environment could not resolve GitHub; Rust/Cargo were not installed.

The draft PR is therefore intentionally unverified. Do not merge or deploy it until CI and local test suites pass and the remaining critical blockers are resolved.

## Rust migration recommendation

A full rewrite is not recommended as the first step. Keep the existing Python integrations while moving the security-critical boundary into Rust:

1. Target policy and URL/CIDR normalization (initial proof of concept added).
2. Structured argv execution broker, timeouts, process-tree cancellation, bounded output and per-session policy.
3. MCP server/tool schemas using the official Rust RMCP SDK.
4. Docker/Podman worker broker using a separate runtime; never mount the host Docker socket into the MCP process.
5. Cross-language test vectors for privacy tokenization and report rehydration.
6. Gradual workflow migration after Python/Rust differential tests show compatible results.

This approach preserves the existing pentest-tool ecosystem while moving the highest-risk decision and execution paths behind a typed, testable boundary.
