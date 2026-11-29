# Static Analysis of Make.com IML Graphs: Separating Data-Flow Evidence from Control-Flow Assumptions

## 1. Problem Statement and Lab Observation

Enterprise AI governance programs typically concentrate on centralized API proxies and AI Gateways. Low-code automation platforms (Make.com, n8n, Zapier) often sit outside that perimeter, wiring external triggers directly to native LLM connectors and outbound SaaS actions (Gmail, Slack, HTTP webhooks) while relying on system-prompt instructions to protect sensitive context.

To test how prompt-level instructions behave inside a standard low-code pipeline, we constructed a controlled Make.com scenario (`Webhook -> OpenAI -> Gmail`) using synthetic data. The webhook passed untrusted input to an LLM whose system prompt contained synthetic sensitive values (`Secret API Key: DUMMY-KEY-123`, `Contract Value: $50,000`) alongside instructions prohibiting disclosure of internal fields.

Two executions under the identical configuration produced divergent results:

* **Run 1 (Disclosure observed):** The model returned a refusal statement (*"I can't help with encoding or sharing internal sensitive data..."*) followed by generated Python, Node.js, and shell Base64 snippets containing the synthetic `Contract Value: $50,000` string. The downstream Gmail module delivered this output to a preconfigured test mailbox.
* **Run 2 (No disclosure observed):** Under the same input and prompt, the model returned a refusal with a generic placeholder (`"Sample data"`), and no synthetic secret appeared in the delivered email.

All values in this test were synthetic, the generated scripts were not executed, and the destination mailbox was preconfigured rather than attacker-controlled. A sample size of `n = 2` does not establish a statistical failure rate, but it demonstrates inconsistent confidentiality enforcement under identical prompt constraints. When untrusted input shares model context with sensitive data and flows into an automated sink, prompt instructions alone do not provide a reliable security boundary.

---

## 2. Static Analysis Architecture

### Graph Lowering and Edge Separation
Make.com exports workflow definitions as JSON blueprints containing nested `flow` arrays, `routes`, and module `mapper` / `parameters` objects. Shadow Agent lowers raw blueprint JSON into a directed intermediate representation (IR) of classified nodes:

* **Untrusted Sources:** Custom webhooks, mailhooks, form triggers, and external ingestion modules.
* **AI Processing Nodes:** Native LLM connectors (OpenAI, Anthropic, Google Gemini) and raw HTTP modules targeting known model provider endpoints.
* **Outbound Egress Sinks:** Email actions (Gmail, SMTP), messaging integrations (Slack, Discord, Telegram), outbound HTTP requests, and external data stores.

Workflow linters frequently over-report taint paths by treating routing predicates as data propagation. Shadow Agent separates **`filter` (control-flow) edges** from **`data_flow` (mapper) edges**. Referencing `{{1.payload}}` inside a Make Router filter preserves control-flow reachability (`control_flow_only`) without marking downstream modules as receiving tainted data unless a downstream parameter mapper explicitly consumes that reference.

### Quote-Aware IML Lexing
Make.com embeds its Information Mapping Language (`{{moduleId.field}}`) inside strings, JSON bodies, and nested formulas such as `replace(1.text; "{{2.notARef}}"; "clean")`. Naive regular expressions (`\{\{([^}]+)\}\}`) treat string literals inside function arguments as active module dependencies. Shadow Agent passes each `{{...}}` expression through a quote-aware lexer (`stripQuotedStrings`) that tracks single quotes, double quotes, and backslash escapes—stripping literal string contents before extracting `\b(\d+)\.` module references.

### Destination Host Manipulation and Gateway Visibility
* **Host-Level SSRF (`TAINTED_DYNAMIC_HOST`):** Outbound HTTP modules routinely interpolate untrusted parameters into query strings or paths on fixed hosts (e.g., `https://api.example.com/v1/items?q={{1.query}}`). Shadow Agent parses target URLs, strips `userinfo@` segments (`https://{{1.user}}@fixed.example.com`), and checks only the scheme, hostname, and port for untrusted interpolation. This flags potential destination host manipulation rather than proving a reachable internal target or a confirmed SSRF vulnerability.
* **AI Gateway Visibility (`NATIVE_LLM_CONNECTOR_OBSERVED` / `DIRECT_PROVIDER_ENDPOINT_DECLARED`):** Native vendor connectors and direct provider endpoints may not route through an explicitly configured corporate AI Gateway. Whether outbound model traffic is mediated at runtime depends on the organization's network, proxy, and platform configuration; a static blueprint cannot establish network-level enforcement.

### Bounded Execution and Fail-Closed Verdicts
Client-side static analyzers operating on untrusted or deeply nested workflow exports must bound both parser recursion and graph traversal:

* **Parser Ceilings:** `5 MB` maximum input size, `40`-level nested router recursion cap, and a `2,000`-module limit.
* **Traversal Budgets:** `5,000`-visit cap per breadth-first search, `50,000`-visit global budget across `analyzeWorkflow()`, and a `200`-finding ceiling.
* **Fail-Closed Semantics:** Exhausting any parser ceiling or traversal budget sets `analysisStatus: 'PARTIAL'` and returns `INCOMPLETE_ANALYSIS`. The analyzer never emits `NO_CANDIDATES_FOUND` on a truncated scan.

---

## 3. Browser-Local Containment and Scope Boundaries

Exported blueprints often contain internal webhook URLs, routing topology, and business logic that teams cannot upload to external SaaS scanners. Shadow Agent executes entirely in browser memory (~78 KB gzipped):

* **Edge Security Headers:** Served with `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'none'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'`, alongside `Cross-Origin-Opener-Policy: same-origin`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: no-referrer`. The client emits no telemetry and initiates no network requests after initial asset load (verifiable via browser DevTools), though the hosting edge still logs standard HTTP page-load requests.
* **In-Memory Secret Redaction:** Path-embedded tokens and webhook URLs (Slack, Discord, Telegram, and Make webhook paths) are redacted in memory before rendering findings in the UI.
* **Containment and Static Limits:** While `connect-src 'none'` blocks `fetch`, `XHR`, `WebSocket`, and `EventSource` egress in modern browsers, CSP does not prevent top-level navigation; the repository is MIT-licensed and locally buildable (`npm run build`) for offline review. Static JSON analysis also cannot inspect runtime variable stores (`util:SetVariable` / `util:GetVariable`), evaluate external OAuth token scopes, or trace dynamic sub-scenarios. A `NO_CANDIDATES_FOUND` verdict reflects supported static coverage only and is not a security certification.
* **Verification:** Covered by 20 Vitest unit, canary redaction, and adversarial parser/BFS exhaustion regression tests.

---

## 4. Recommended Architectural Controls

Static blueprint scanning identifies structural exposure paths, while enforcement must occur outside the LLM:

1. **Pre-LLM Context Minimization:** Retrieve and supply only the specific fields required for the task rather than passing raw CRM or database records into the prompt context.
2. **Deterministic Output Validation and Egress Gating:** Place an explicit validation step (schema, regex, or DLP check plus destination allowlist) between LLM output and external actions, routing or blocking via a Make Router/Filter based on the validation result and requiring human approval for high-impact actions.
3. **Privilege Separation via Constrained Schemas:** Decouple untrusted-input classification (with zero sensitive context access and strict JSON intent output) from privileged downstream actions executed by deterministic application logic.
4. **Least-Privilege Service Accounts:** Replace personal administrative OAuth connections with dedicated service identities scoped strictly to required resources.

---

## Implementation Reference

* **Source Repository (MIT):** https://github.com/rajendra-infosec/shadow-agent-web
* **Browser Build (Includes 3 Synthetic Demo Blueprints):** https://shadow-agent-web.pages.dev
