# Architecture and scope

- The React and TypeScript workspace calls FastAPI through a same-origin interface. Vite proxies HTTP and WebSocket calls during development. The production build is served by FastAPI. Hash-based navigation supports direct links. Monaco loads when the HTTP workbench opens.
- The assessment manager runs one active task per process, pauses at checkpoints, and persists events and job snapshots through SQLAlchemy. SQLite is the default and PostgreSQL is configurable. A restart marks interrupted assessments as stopped. Completed records retain evidence, review history, saved conversation turns, and disclosure drafts.
- Public mode resolves the target before connecting and uses the checked numeric address for TCP with the original hostname for HTTP and TLS. It permits only standard public HTTP(S) ports, applies exclusion prefixes and same-host redirect rules, and passes bounded response samples into the analyzer. A secure-to-insecure redirect is blocked. DNS inventory counts are for the queried hostname. DNS timeout produces an unavailable result. [OWASP request forgery guidance](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html).
- Findings are configuration observations. Technology detection records self-reported response header values. Confidence describes the observed evidence. CVSS and CVE fields remain empty when a scoring vector or verified advisory cannot be justified. Partial coverage is recorded in assessment limitations.
- The local analyst retrieves curated articles by category and streams a structured prompt with analyst-selected remediation guidance. It sends no retrieved website responses, raw imported HTTP, or user text to the model. The model has no tool access. Rules supply evidence-based guidance when no model is selected or available.
- The offline HTTP workbench inspects pasted, imported, or captured HTTP evidence in the browser. It offers Base64, URL encoding, JSON formatting, SHA-256, and unsigned JWT decoding. Tools do not transmit editor content.
- The experimental ML module evaluates random forests, logistic regression, and gradient boosting with a deterministic group-isolated split. It reports metrics for researcher-supplied labels and keeps predictions out of the assessment and review workflow.
- The disclosure workspace drafts editable text and exports it locally. Reports distinguish offline fixtures from public reviews. Report files are rendered on demand.

## Profiles

| Profile | HTTP attempts | Coverage |
| --- | ---: | --- |
| Quick Public Assessment | 3 | Entered resource, same-host redirects, TLS validation, headers, cookie attributes, and visible mixed content |
| Comprehensive Configuration Audit | 4 | Quick-profile response checks, HTTP upgrade checks, and A, AAAA, MX, SPF and DMARC record counts |
| Private Configuration Review | 1 | Exact administrator-registered private URL with a pinned RFC 1918 or IPv6 ULA address, using the standard HTTP(S) port and skipping redirects |
| Offline Demonstration | 0 | Local recorded-configuration fixture and downstream report and evidence workflows |

## Current limitations

- Loopback, single-user deployment and a single backend worker are the supported runtime. Shared deployment needs authentication, access controls, stronger network isolation, and a shared job queue.
- The dashboard uses the supplied HTML as its visual reference. The threat map retains the reference’s static artwork and is labeled as a simulation. Assessment tiles and event logs display recorded backend data. A separate reference image was unavailable for visual comparison.
- Scope covers the selected public resource and permitted redirects. It does not crawl endpoints, perform active laboratory testing, replay network requests from the workbench, or attach an exploitation scanner. Use local or imported fixtures for classroom exercises.
- Advisory correlation, OWASP-category mapping, external AI providers, and model-trained predictions in the UI are outside this implementation. The current ML pipeline requires a labeled dataset.
- Live Ollama, PostgreSQL, and Docker require their corresponding services. The supplied tests can exercise the Ollama transport with a mocked provider.

