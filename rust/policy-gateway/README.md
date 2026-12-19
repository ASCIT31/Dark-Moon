# DarkMoon target-scope policy proof of concept

This Rust crate is the first migration slice: a small, independently testable policy primitive for parsing target URLs/hosts and checking them against explicit domain and CIDR allowlists.

## Configuration

The library accepts comma-separated values equivalent to:

- DARKMOON_SCOPE_DOMAINS=example.com,corp.example
- DARKMOON_SCOPE_CIDRS=192.0.2.0/24,2001:db8:abcd::/48

An empty policy fails closed. Domain rules match the exact domain and its subdomains; IP literals must match a configured CIDR. URL userinfo and control characters are rejected.

## Critical integration requirement

**This crate is not yet wired into DarkMoon's Python MCP server, GenericExecutor, workflow engine, Docker process launch, or outbound sockets. It is not an active security boundary today.**

Before calling this feature enforced, the integration must:

1. Load immutable scope configuration from trusted operator-controlled campaign configuration, not from the model's prompt.
2. Apply the scope check to every target argument in MCP tools and workflows.
3. Resolve DNS through a controlled resolver and check every returned address.
4. Enforce the resolved-IP decision again at connection/egress time to address DNS rebinding and alternate resolution paths.
5. Reject direct shell commands whose destination cannot be parsed and validated; preferably migrate the executor to structured argv tool invocations.
6. Add tests covering redirects, proxy environment variables, IPv4-mapped IPv6, DNS rebinding, CNAMEs, alternate IP notations, and every network-capable tool.

This library is a policy building block, not a network firewall. Pair it with a default-deny egress policy.

## Test

Run: cargo test --manifest-path rust/policy-gateway/Cargo.toml
