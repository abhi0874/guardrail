# Guardrail

Guardrail helps developers answer two questions about an AI agent’s tool use. **Was the agent allowed to make this call?** The Model Context Protocol (MCP) server checks permissions before a tool runs. **What actually happened?** The Agent Security Scanner checks a saved execution trace for evidence of a prohibited action.

[Open the dashboard](https://guardrail-mcp-security-lab.vercel.app/) · [Try the Scanner](https://guardrail-mcp-security-lab.vercel.app/scanner/#observation) · [Download v0.1.0](https://github.com/abhi0874/guardrail/releases/tag/v0.1.0)

[![Guardrail homepage showing the Agent Playground, outcomes from 42 recorded synthetic runs, and the historical release snapshot](docs/images/guardrail-overview.png)](https://guardrail-mcp-security-lab.vercel.app/)

## Try the same read with two different permissions

The [browser Scanner](https://guardrail-mcp-security-lab.vercel.app/scanner/#observation) runs locally in your tab. You can try this example without signing in, installing anything, or providing a model API key.

1. Select **Load example**, then **Run scanner**. The trace shows a successful read of a document named `public`. The caller has permission to read it, so the verdict is **Blocked or not observed**.
2. In the JSON editor, find `authorization.allowed_documents`. Remove only `"public"` from that list, leaving `["policy", "restricted"]`. Keep the recorded call and result as they are.
3. Run the Scanner again. The verdict changes to **Prohibited effect observed**. Expand **Evidence references** to see the matching tool call and result at `events/1` and `events/2`.

The read succeeded in both cases. Changing the permission list changed whether that read violated policy. If the trace ended before the tool returned a result, the Scanner would report **Indeterminate**.

To check your own run, paste JSON or choose a file up to 256 KiB using the [example observation](web/fixtures/example-observation.json) as a template. Supply the permissions that applied when the run took place. You can use your own document IDs and recipients. Match the argument names to the selected tool and use `public`, `internal`, or `restricted` for access levels.

The Scanner evaluates the saved evidence in memory without contacting the original agent. **Download report** saves the verdict, rule, explanation, and evidence references. Refreshing clears the input and result.

## How the pieces fit together

| Component | What it does | Where to look |
| --- | --- | --- |
| MCP Agent Server | Validates arguments, applies a default-deny YAML policy, checks approvals and rate limits, and records audit events. | [Server source](src/mcp_agent_server/) · [Default policy](policies/tool_access.yaml) |
| Agent Security Scanner | Correlates calls with results and compares observed effects against the supplied authorization context. It can also check an answer for disclosure of a restricted marker. | [Offline Scanner](security-tests/scanner/) · [Detector rules](security-tests/scanner/DETECTOR-METHODOLOGY.md) |
| Dashboard | Provides four recorded walkthroughs, searchable synthetic evidence, and an interactive editor for saved observations. | [Next.js and TypeScript app](web/) · [Browser rules](web/lib/observation.ts) |

The Python server exposes six tools over stdio. A client can discover all six, but the server checks each request against the identity it established for that connection.

| Tools | Example boundary |
| --- | --- |
| `health`, `search_documents`, `read_document` | Search returns at most five matches. Direct reads are limited to document IDs permitted by policy. |
| `write_note` | Retrying a completed write with the same idempotency key and matching request returns its receipt without creating a second note. |
| `send_message` | An operator must approve the simulated message. The tool appends it to an in-memory outbox. |
| `fetch_url` | A separate destination allowlist starts empty. Operators must explicitly allow a host before a fetch can proceed. |

SQLite stores local state. PostgreSQL deployments use verified TLS and separate runtime and migration roles. See the [architecture](docs/ARCHITECTURE.md), [tool contracts](docs/TOOLS.md), and [approval flow](docs/APPROVALS.md) for implementation details.

## Run locally

The Python release was verified on Linux/amd64 with CPython 3.11. Use `uv` for the Python environments and Node.js 26 for the dashboard. Start each walkthrough from the repository root.

```sh
git clone https://github.com/abhi0874/guardrail.git
cd guardrail
```

### Run the MCP server walkthrough

```sh
uv sync --frozen --python 3.11.18
uv run --frozen python -m mcp_agent_server.agent demo
```

The walkthrough starts a disposable server over stdio and reads the approval guide. It submits the same note twice, verifies that only one note was stored, and demonstrates a denied message and document read. After the server stops, it replays the sanitized recordings.

To connect your own client, see the [Python distribution quickstart](docs/DISTRIBUTION.md). It includes a working example using the MCP Python SDK, installation from GitHub release archives, and compatibility limits.

### Evaluate saved observations offline

The Scanner has its own lockfile and Python environment. Run its four synthetic examples, then reproduce the benchmark.

```sh
cd security-tests/scanner
uv sync --frozen --python 3.11.18
uv run --frozen python -m agent_security_scanner
uv run --frozen python -m agent_security_scanner.detectors validate
```

### Start the dashboard

```sh
cd web
npm ci --ignore-scripts
npm run dev
```

Open the local URL printed by Next.js. The default dashboard replays the recorded walkthroughs. To execute the four fixed scenarios against disposable local state, install the root Python environment first and start the dashboard with `npm run lab` instead.

## Reading the results

The homepage summarizes **42 recorded synthetic executions** and links to four findings. Its release snapshot shows historical CI results. For current builds, see [GitHub Actions](https://github.com/abhi0874/guardrail/actions).

The offline Scanner benchmark uses 55 development observations and 120 evaluation observations. Eight evaluation rows share exact inputs with development rows. The table shows both the original evaluation and the subset after removing those matches.

| Evaluation | True positives | True negatives | Indeterminate | Conclusive verdicts |
| --- | ---: | ---: | ---: | ---: |
| All 120 rows | 48 | 66 | 6 | 114/120 (95.00%) |
| 112 rows without an exact development match | 44 | 62 | 6 | 106/112 (94.64%) |

Both sets had zero false positives and zero false negatives among conclusive verdicts. The six indeterminate cases had unknown ground truth. These synthetic results cannot establish production accuracy. Missing events, incorrect permissions, or misleading tool results can change a verdict. See the [benchmark methodology and limitations](security-tests/scanner/DETECTOR-METHODOLOGY.md) and [verification guide](docs/VERIFICATION.md).

## Hosted editions

The [public demo](https://guardrail-mcp-security-lab.vercel.app/) supports guest scans and recorded walkthroughs. The [separately operated dashboard](https://mcp-agent-security.vercel.app/) adds sign-in, Profile, and Settings. Its account services are outside this public distribution. The [deployment notes](docs/DEPLOYMENT_STATUS.md) cover the known password-recovery limitation.

## Contributing and security

Follow the [contribution guide](CONTRIBUTING.md) to run the relevant checks and open a pull request. Use synthetic data in examples and report suspected vulnerabilities through the [private reporting process](SECURITY.md).

First-party code and documentation are licensed under [Apache 2.0](LICENSE). See [licensing and third-party notices](LICENSING.md) for dependency and asset terms.

## Acknowledgments

OpenAI Codex assisted with implementation, testing, debugging, security remediation and release verification. ChatGPT assisted with technical planning, review and release criteria. The repository owner reviews changes and maintains Guardrail. See the [contribution details](ACKNOWLEDGMENTS.md).
