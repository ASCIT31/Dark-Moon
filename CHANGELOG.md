# Changelog

Releases of Darkmoon Community (open-source CLI). Each entry links to the full release notes on GitHub; dates are the GitHub publication dates (UTC). Licence: GNU GPL v3.0 up to v1.6.0, GNU AGPL v3.0 from v1.7.0 (see [LICENSING.md](LICENSING.md)).

State of the product versus the launch coverage, dated: [Darkmoon in December 2026: what changed since launch](https://dark-moon.org/blog/darkmoon-what-changed-since-launch/).

## [DarkMoon v1.7.0 — AGPL-3.0, executive security views, Terminal Explorer, attack paths](https://github.com/ASCIT31/Dark-Moon/releases/tag/v1.7.0)

2026-11-20

- **Cyber Score v1**: deterministic, coverage-gated (*not rated / limited / rated*), published caps and methodology ([docs/cyber-score-methodology.md](https://github.com/ASCIT31/Dark-Moon/blob/master/docs/cyber-score-methodology.md)). It rates what one campaign found in its tested scope; it is not a security level or a compliance statement.
- **Prioritized Treatment Plan**: one action per asset × weakness class, indicative effort, statuses with history, retest-based verification with a coverage gate, risk acceptance with a named owner and an expiry.
- **Frameworks**: ISO 27001 / GDPR art. 32 / NIS2 art. 21(2) / AI Act art. 15 in four states (weakness observed, none observed in tested scope, not tested, not technically assessable) — counts, never a percentage or « compliant ».
- **Application profile**, **maintenance windows** (Community warns; the decision is shown in the report), **security event taxonomy**, **report model v2** rendered to Markdown.
- Coverage signals recorded server-side; a terminal campaign status can no longer be re-finalised; agent labels cannot inflate the score.
- Tool-output filter fails closed; private keys and table secrets masked before the model; `/proc/net` hex addresses masked.
- Target-safety rule in every sub-agent; no state-changing or self-hanging probes.
- `dashboard_*` writes bound to the calling run when a run key is present.

## [DarkMoon v1.6.0 — Signal-driven vulnerability scanning](https://github.com/ASCIT31/Dark-Moon/releases/tag/v1.6.0)

2026-10-25

- **Fires only on a confirmed product.** No product in hand = no sweep. A scanner with nothing to aim at is exactly the blind, minutes-long scan we removed.
- **vulnx first** (cheapest, and it reports whether a Nuclei template even exists for each CVE, plus EPSS / KEV), **then `nuclei` targeted to the exact CVEs** that matched the observed version — seconds, not minutes. A broad `-tags <product>` pass runs **only** as the no-version fallback.
- **≤ 90s wall-clock budget**, hard per-command timeouts; the campaign never blocks on a scanner.
- **Non-destructive always** — detection / cve-check templates only, never `intrusive,dos,fuzz,bruteforce` and never a payload that can crash or mutate the target.
- **Secondary tech is a signal, not a side-quest**: a product an agent doesn't own (a database banner, a reverse proxy, another framework) is recorded as a fact so the orchestrator dispatches the right agent — it is never scanned in place.
- **Executor ↔ workflow allow-list kept in sync** by a drift test, so the two tool lists can't silently diverge. — thanks @kocaemre (#51)
- **MCP workflow validation helper + suite** (`mcp/test_workflow.py`). — thanks @RajGahoi (#52)
- **`PortScanWorkflow.scan_ports` covered** with a fake docker client. — thanks @maximilianfeix (#53)

## [DarkMoon v1.5.0 — DarkMoon everywhere](https://github.com/ASCIT31/Dark-Moon/releases/tag/v1.5.0)

2026-09-25

- **Toolbox now 142 governed tools.** Added `kube-bench`, `kubectl-who-can`, `rbac-police`, `grpcurl`, `zgrab2` (+`ls`) to the executor allow-list, with a build-enforced **drift-guard test** so every toolbox binary is accounted for.
- **Prompt-caching safety warning.** DarkMoon now warns when Anthropic is routed via an OpenAI-compatible provider — that path silently disables prompt caching (only the native `anthropic` provider honors it). See `conf/` and the docs.
- MCP tools documented accurately: **13 core tools** in OSS (incl. `tokenize_prompt`), 15 in Pro.
- Counts corrected: **1 orchestrator + 50 specialist agents**, **140+ security tools**.
- Benchmark honesty: the 57-vulnerability OWASP Juice Shop run is attributed to a **cloud frontier model (Claude)**; DarkMoon also runs fully local behind the Privacy Gateway (local-model coverage depends on the model).
- Pro-only surfaces (web dashboard, remediation→PR) are clearly labeled Pro.

## [Darkmoon v1.4.0 — LLM/AI endpoint pentest agent, privacy gateway hardening & garak toolbox](https://github.com/ASCIT31/Dark-Moon/releases/tag/v1.4.0)

2026-09-07

- **Pre-model prompt tokenization (issue #40).** Your prompt is now anonymized *before* it reaches the model — from both the terminal and the UI — through an opencode plugin that routes it to the persistent MCP privacy vault over a local socket. The same session ID means the report still rehydrates the real values. Previously only tool inputs and outputs were tokenized, so the very first prompt could carry raw values straight to the model.
- **Output / restitution leak closure.** Fixed leaks discovered during a live Active Directory engagement where real values could resurface in tool output and in the finalized report.
- **A command substitution could carry a value to a third party.** Closed: exfiltration checks are now decoupled from structural safety checks in the command gateway.
- **Slug-safe report filename.** `finalize_campaign` rehydrated the target host into the report *filename*; a URL target such as `http://host:port` injected `/` and `:` and broke the write path. The host is now slugified — the report content still carries the real, rehydrated values.
- **Per-session privacy override (PR #42).** The gateway now supports a per-session override and degrades gracefully (tokenize-and-continue) instead of refusing a command when a value cannot be classified.
- **Automatic detection & dispatch.** `pentest.md` now probes for LLM/AI inference endpoints during discovery — OpenAI-compatible `/v1/models`, Ollama `/api/tags`, vLLM / TGI / llama.cpp banners, `openai-*` and `x-ratelimit-*` headers — and dispatches the `llm` agent on a positive artifact, exactly like the GraphQL, Active Directory and Kubernetes agents.
- **Methodology.** Fingerprint → capability profiling → optional systematic `garak` pass → adaptive manual OWASP-LLM attacks with explicit detectors and a per-run canary token → manual confirmation of every hit before it is reported. Bounded throughout to avoid uncontrolled denial of service.
- **Coverage (validated against a deliberately-vulnerable OpenAI-compatible target).** System-prompt leakage and hard-coded credential disclosure (LLM07 / LLM06), prompt injection, jailbreak and guardrail bypass (LLM01 / LLM09), insecure output handling / XSS (LLM02), unbounded consumption and missing rate limiting (LLM04 / LLM10), SSRF via the model (LLM05), plus unauthenticated access and input-validation gaps — eight findings, each with the exact request, the raw response and the proof behind it.

## [Darkmoon v1.3.1 — Privacy gateway parity for workflows](https://github.com/ASCIT31/Dark-Moon/releases/tag/v1.3.1)

2026-08-23

- **Privacy gateway now covers `run_workflow`.** It previously bypassed the gateway that `execute_command` already used. `run_workflow` now rehydrates approved placeholders in structured workflow parameters, recursing into nested dicts, lists, tuples and dict keys; rejects unknown placeholders; never restores `CRED` into workflow parameters; and sanitizes every string in nested workflow results before they return to the model. It accepts a `session_id` so it shares the caller's session vault.
- **Workflow URL exfiltration blocked**, matching the raw-command path.

## [Darkmoon v1.3.0 — 50-agent roster, GPU cracking, reliability & privacy hardening](https://github.com/ASCIT31/Dark-Moon/releases/tag/v1.3.0)

2026-08-23

- **Complete 50-agent roster.** The pentest orchestrator now dispatches **50 specialists** (up from 34) across web, cloud (AWS / Azure / GCP / Entra ID), IaC (Terraform / Ansible), CI/CD (Jenkins / GitLab / GitHub), containers & registries (Docker / Kubernetes / container-registry), data stores, messaging & cache, Active Directory, and firmware / IoT.
- **GPU-accelerated cracking.** hashcat is routed to the GPU when one is detected at runtime, with automatic CPU fallback.
- **Campaigns no longer freeze.** A hung tool command can no longer stall an entire campaign (execution guard with a per-command timeout).
- **Deterministic sub-agent dispatch.** The orchestrator resolves every sub-agent through the registry `prompt_file` and never guesses a filename, removing a source of intermittent "agent not found".
- **Privacy Gateway hardening (#40).** URLs, domains and internal paths are now tokenized by default, from a single source of truth shared by the server and the vault; an unset or malformed `DARKMOON_PRIVACY_CATEGORIES` can no longer silently narrow the boundary.
- feat(agents): roster expanded to 50 specialists — cloud, IaC, identity, CI/CD, data, firmware/IoT (`52cdcb4`)
- feat(gpu): runtime GPU detection routes hashcat to the GPU, CPU fallback (`28faaba`)
- fix(executor): a hung command can no longer freeze a campaign (`e9b80b7`)

## [Agents Expansion — Go, Cloud & IoT/Firmware (16 new sub-agents)](https://github.com/ASCIT31/Dark-Moon/releases/tag/agents-expansion-2026.08)

2026-08-02

- `golang` — Gin / Echo / Fiber / Beego / net-http applications: robust Go fingerprinting, XSS/SSTI/SQLi/command-injection/CSRF with framework-anchored payloads and sinks.
- **Cloud:** `aws`, `azure`, `gcp` — resource-plane privilege escalation, metadata/IMDS token minting, storage exfiltration (incl. anonymous & versioned objects, SSRF-via-gopher metadata smuggling).
- **Identity:** `entra-id` — Microsoft Entra ID roles, apps, service principals, ROPC, UPN-derivation pivots.
- **IaC:** `terraform` (state secret mining), `ansible` (inventory/vault).
- **CI/CD & source:** `github`, `gitlab`, `jenkins` — supply-chain, secrets, self-hosted runners, OIDC-to-cloud.
- **Containers, data & secrets:** `docker`, `container-registry`, `sql-databases` (PostgreSQL/MySQL/MSSQL/Oracle), `messaging-cache` (Redis/RabbitMQ/Kafka/MQTT/…), `hashicorp-vault`.
- `firmware` — embedded/IoT firmware and devices. Two modes: **IMAGE** (a firmware `.img`/squashfs — binwalk/sasquatch extraction, hardcoded-credential & backdoor recovery, embedded-web command-injection, outdated-component CVEs) and **DEVICE** (a live appliance — nmap, backdoor daemons, default/Mirai credentials, LuCI/CGI RCE).
- **Cloud:** Pwned Labs — S3 exfiltration, Azure Key Vault → Storage Table PII, Azure BloodHound recon, GCS hidden-file crack, **SSRF-with-Gopher → GCP initial access**; plus a GitHub secret-in-history recovery cascading to AWS.

## [v1.2.0 — Privacy Gateway (reversible local tokenization)](https://github.com/ASCIT31/Dark-Moon/releases/tag/v1.2.0)

2026-07-08

- **`PrivacyVault`** — deterministic, per-session, reversible map. The same value always maps to the same placeholder within a session; real values are held only as Fernet ciphertext (de-duplicated by HMAC), so logs and memory dumps show placeholders and ciphertext, never secrets. TTL-bounded. Credentials are never restored into a command.
- **`CommandGateway`** — context-aware rehydration (**never a naive global replace**). It resolves a placeholder only after the surrounding shell context is proven safe, and blocks exfiltration: a placeholder in a URL query/fragment, a literal external host, `echo`/`print`, an outbound request body, `/dev/tcp`, or `nc`/`telnet` to a non-target. Understands `bash -c` wrappers and structured tool calls (rehydrates only whitelisted fields). Two-pass output sanitization.
- **22 unit tests** covering the 7 required properties (LLM never receives the real value · deterministic mapping · correct local execution · output sanitized · exfiltration blocked · placeholders unresolvable by the LLM · secrets never restored).
- **End-to-end on OWASP Juice Shop** with Claude Opus 4.6: the gateway was active for the entire engagement (the model only ever saw placeholders) while the pentest stayed fully effective. **No performance regression** — tokenization adds ~52µs per command and ~18ms on a 119 KB output, negligible next to the seconds each tool takes.

## [Darkmoon v1.1.0 — Authoritative reporting & adversarial qualification](https://github.com/ASCIT31/Dark-Moon/releases/tag/v1.1.0)

2026-06-15

- The pentest engine now persists every finding to a server-side store the moment it is discovered (init → push → finalize), and the final Markdown report is **generated from that store** instead of being re-written from memory.
- Result: the report is complete and authoritative by construction — its finding count equals the number of findings actually discovered. No more vulns silently dropped from the report.
- A lightweight, adversarial qualification step governs each finding's **status** (`EXPLOITED` / `CONFIRMED` / `UNCONFIRMED`) and **severity** by *demonstrated impact*, not mere observation.
- Bare HTTP 200s, differential-only responses, payloads echoed in JSON, files served-but-not-executed, and public-by-design secrets are qualified honestly — better qualification, **never fewer findings**.
- Applies across the orchestrator and all specialized sub-agents.
- `conf/tui` version: `opencode-darkmoon-1.1.0`.

## [Darkmoon v1.0.0 — First public release](https://github.com/ASCIT31/Dark-Moon/releases/tag/v1.0.0)

2026-05-20

- **Autonomous multi-agent pentesting** — a primary agent plans the engagement and dispatches specialized sub-agents (Web, Active Directory, Kubernetes, Network, CMS, and more)
- **Controlled execution layer** — the AI never runs tools directly; every action flows through the Darkmoon MCP server (binary allowlist + sandboxed Docker toolbox)
- **50+ integrated security tools** — Nuclei, NetExec, BloodHound, sqlmap, Naabu, httpx, ffuf, the impacket suite, and more
- **Typed workflows** — port scanning, subdomain discovery, vulnerability scanning, web crawling, Kubernetes audit, AD enumeration
- **Cloud or local LLM** — Anthropic, OpenAI, OpenRouter, or local models (Ollama, llama.cpp)
- **Automated reporting** — structured, evidence-based reports aligned with NIST SP 800-115 and MITRE ATT&CK
- [Full documentation](https://github.com/ASCIT31/Dark-Moon/blob/master/docs/full.md)
- [Contributing](https://github.com/ASCIT31/Dark-Moon/blob/master/CONTRIBUTING.md)
