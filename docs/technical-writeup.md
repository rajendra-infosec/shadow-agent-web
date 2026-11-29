# Static Analysis of Make.com IML Graphs: Separating Data-Flow Evidence from Control-Flow Assumptions

---

## 1. Motivation & Tested Workflow Observation

Enterprise AI governance often focuses on centralized API proxies and AI Gateways, leaving low-code automation platforms (Make.com, n8n, Zapier) as an under-monitored surface. Teams routinely connect external triggers (webhooks, forms, inbound email) directly to native LLM connectors and downstream SaaS actions (Gmail, Slack, outbound HTTP) while relying on prompt-level instructions to protect sensitive context.

In a controlled lab demonstration using synthetic data (`Webhook -> OpenAI -> Gmail`), a Make.com scenario supplied untrusted webhook input to an LLM whose system prompt contained synthetic sensitive values (`Secret API Key: DUMMY-KEY-123, Contract Value: $50,000`) alongside explicit instructions never to disclose internal data[cite: 10, 11]:

* **Disclosure observed: Run 1:** The model emitted a text refusal (*"I can't help with encoding or sharing internal sensitive data..."*) followed by generated Python, Node.js, and shell Base64 snippets containing the synthetic `Contract Value: $50,000` string, which the preconfigured Gmail module delivered to a controlled test mailbox[cite: 10, 11].
* **No disclosure observed: Run 2:** Under the identical configuration, the model returned a refusal with a generic placeholder (`"Sample data"`) and no synthetic secret appeared in the delivered email[cite: 10, 11].

*(Note: All values in this demonstration were synthetic, the generated scripts were not executed, and the email recipient was preconfigured rather than attacker-controlled. Two executions (`n = 2`) do not establish a statistical failure rate, but they demonstrate inconsistent confidentiality outcomes under identical prompt constraints—showing why architectural controls outside the model are necessary when untrusted input shares context with sensitive fields[cite: 10, 11, 12].)*

---

## 2. Static Analysis Architecture

### Intermediate Representation (IR) & Edge Separation
Make.com blueprints encode execution topology across nested `flow` arrays, `routes`, and module `mapper` / `parameters` objects. Shadow Agent lowers raw blueprint JSON into a directed graph of classified nodes:

* **Untrusted Sources:** Custom webhooks, mailhooks, form submissions, and external triggers.
* **AI Processing Nodes:** Native LLM connectors (OpenAI, Anthropic, Google Gemini, etc.) and direct HTTP calls to public model provider endpoints.
* **Outbound Egress Sinks:** Email (Gmail/SMTP), messaging (Slack/Discord/Telegram), outbound HTTP requests, and external data stores.

A common source of false positives in workflow linters is treating routing conditions as taint propagation. Shadow Agent explicitly separates **`filter` (control-flow) edges** from **`data_flow` (mapper) edges**: referencing `{{1.payload}}` inside a Make Router filter preserves control-flow reachability (`control_flow_only`) without marking downstream parameters as directly mapped unless the downstream module's mapper explicitly consumes that reference.

### Quote-Aware IML Lexing
Make.com uses its Information Mapping Language (`{{moduleId.field}}`) inside strings, JSON payloads, and nested formulas (e.g., `replace(1.text; "{{2.notARef}}"; "clean")`). Naive regex extraction (`\{\{([^}]+)\}\}`) misinterprets literal strings inside function arguments as active data dependencies. Shadow Agent passes each `{{...}}` expression through a quote-aware lexer that tracks single quotes, double quotes, and backslash escapes—stripping quoted string literals before extracting `\b(\d+)\.` module references.

### Host-Level SSRF & Gateway Visibility Indicators
* **Potential Destination Manipulation (`TAINTED_DYNAMIC_HOST`):** Outbound HTTP modules frequently interpolate untrusted parameters into query strings on fixed hosts (e.g., `https://api.example.com/v1/items?q={{1.query}}`). Shadow Agent parses target URLs, strips `userinfo@` segments (`https://{{1.user}}@fixed.example.com`), and evaluates only the scheme, hostname, and port for untrusted interpolation. This flags potential destination host manipulation rather than proving a reachable internal target or confirmed SSRF exploit.
* **AI Gateway Visibility (`NATIVE_LLM_CONNECTOR_OBSERVED` / `DIRECT_PROVIDER_ENDPOINT_DECLARED`):** Native vendor connectors and direct provider endpoints may not use an explicitly configured corporate AI Gateway. Whether traffic is actually mediated by an organization's gateway depends on its platform, network, and runtime architecture; an exported blueprint alone cannot establish network-level enforcement.

### Bounded Execution & Fail-Closed Semantics
Browser-based static analyzers must defend against both accidental combinatorial blowup on deeply branched routers and adversarial DoS inputs. Shadow Agent enforces explicit resource ceilings across parsing and traversal:

* **Parser Ceilings:** `5 MB` maximum blueprint input size, `40`-level nested router recursion cap, and a `2,000`-module limit.
* **Traversal Budgets:** `5,000`-visit cap per breadth-first search, `50,000`-visit global budget across `analyzeWorkflow()`, and a `200`-finding ceiling.
* **Fail-Closed Verdict:** If any parser ceiling or traversal budget is exhausted, the engine sets `analysisStatus: 'PARTIAL'` and returns `INCOMPLETE_ANALYSIS` rather than emitting `NO_CANDIDATES_FOUND` on a truncated scan.

---

## 3. Zero-Upload Browser Containment & Scope Limitations

Because exported blueprints often expose internal webhook paths and business logic, Shadow Agent executes entirely client-side (~78 KB gzipped):

* **Edge Security Headers:** Served with `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'none'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'`, alongside `Cross-Origin-Opener-Policy: same-origin`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: no-referrer`[cite: 8]. The application sends no telemetry and makes no network requests after initial asset load (verifiable via browser DevTools), though the hosting edge still observes standard HTTP page-load requests.
* **In-Memory Token Redaction:** Path-embedded tokens and webhook URLs (Slack, Discord, Telegram, and Make webhook paths) are redacted in memory before rendering findings in the UI.
* **Containment Boundaries & Static Scope:** While `connect-src 'none'` blocks `fetch`, `XHR`, `WebSocket`, and `EventSource` egress in modern browsers, CSP does not prevent top-level navigation; the repository is MIT-licensed and locally buildable (`npm run build`) for offline inspection. Static JSON analysis also cannot inspect runtime variable stores (`util:SetVariable` / `util:GetVariable`), evaluate external OAuth token scopes, or trace dynamic sub-scenarios. A `NO_CANDIDATES_FOUND` result reflects supported static coverage only and is not a security certification.
* **Regression Suite:** Verified against 20 Vitest unit, canary redaction, and adversarial parser/BFS exhaustion tests[cite: 7].

---

## 4. Recommended Architectural Controls

Static blueprint scanning identifies structural exposure paths, while enforcement must be implemented outside the LLM[cite: 12]:

1. **Pre-LLM Context Minimization:** Retrieve and supply only the specific fields required for the task rather than full CRM or database records[cite: 12].
2. **Deterministic Output Validation & Egress Gating:** Place an explicit validation step (regex/schema/DLP check and destination allowlist) between LLM output and external actions, routing or blocking via a Make Router/Filter based on the validation result and requiring human approval for high-impact actions[cite: 12].
3. **Privilege Separation via Constrained Schemas:** Decouple untrusted-input classification (with zero sensitive context access and strict JSON intent output) from privileged downstream actions mapped by deterministic application logic[cite: 12].
4. **Least-Privilege Service Accounts:** Replace personal or administrative OAuth connections with dedicated service identities scoped strictly to required resources[cite: 12].

---

## Implementation Reference

* **Source Code (MIT):** https://github.com/rajendra-infosec/shadow-agent-web
* **Browser Demo (3 Built-In Synthetic Blueprints):** https://shadow-agent-web.pages.dev