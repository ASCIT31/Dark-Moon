# Rust migration

DarkMoon should be migrated incrementally, not rewritten in one pass. The existing Python workflows and security-tool ecosystem are functional breadth that should remain in place until equivalent Rust adapters pass regression tests.

## Recommended split

| Component | Direction | Reason |
|---|---|---|
| Target-scope policy | Rust first | Small, pure, testable security-critical logic |
| Command execution gateway | Rust next | Typed argv, explicit environment, timeout, cancellation, process-tree control, output limits and policy enforcement |
| MCP transport / tool schemas | Rust after compatibility mapping | Official rmcp SDK supports MCP servers and async Tokio integration |
| Docker/Podman worker broker | Rust candidate | bollard offers async Docker/Podman API support |
| Privacy token vault | Keep Python initially; port with cross-language test vectors | Must preserve placeholder format, session isolation and rehydration semantics |
| Workflows and pentest tool adapters | Keep Python initially | Existing tools are mostly external binaries with substantial mature logic |
| Reports and dashboard/TUI | Keep current implementation initially | Low benefit from rewriting before the core security boundary is fixed |

## Phase gates

1. **Policy library:** implement unit-tested domain/CIDR scope primitives and publish shared test vectors.
2. **Execution broker:** accept structured argv, explicit environment, working directory, timeout and approved target set; do not accept shell text as the primary interface.
3. **MCP adapter:** expose the existing tool schemas through Rust while maintaining compatibility with the current OpenCode caller.
4. **Shadow mode:** compare Python and Rust decisions/results without allowing the Rust service to execute production commands.
5. **Enforced mode:** switch one execution class at a time after differential tests, egress tests and rollback procedures pass.
6. **Python retirement:** only after workflows, privacy gateway, reporting, session behavior and integrations have feature parity.

## Current implementation status

- policy-gateway/ is a Rust proof of concept with explicit fail-closed behavior and unit tests.
- It is **not compiled or integrated in this repository runtime yet**. The current review runtime does not have Rust/Cargo installed, so CI or a machine with the Rust toolchain must run the tests.
- No Python component is removed or bypassed by this crate.

## Candidate Rust ecosystem

- rmcp: official Rust MCP SDK; currently 3.13.0 in the docs.rs release listing.
- bollard: async Docker/Podman client; currently 0.22.0 in docs.rs.
- url: standards-based URL parser; currently 2.5.9.
- ipnet: IPv4/IPv6 CIDR types; currently 2.12.2.

Pin exact versions and commit Cargo.lock when promoting this proof of concept beyond exploratory status.
