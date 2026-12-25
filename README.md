# CyberGuard AI

## Final engineering report

[Read the final engineering report](docs/final-engineering-report.md). The Vercel preview includes the bundled synthetic assessment, mobile layout fixes and updated report downloads.

## Complete project report

The report covers system architecture, delivered workflows, the trained offline model, test evidence, the public submission, and the original 72-feature checklist.

- [Read the complete project report](docs/complete-project-report.md)
- [Download the complete project report PDF](docs/complete-project-report.pdf)

## Phase 8 security verification

[Offline verification, laboratory results and demo command](docs/phase8-verification.md) · [Reconciled feature checklist](docs/phase8-feature-checklist.csv)

## Phase 7 verification

[Phase 7 results and the one-command Windows demo](docs/phase7-verification.md) · [Independent evaluation guide](docs/phase7-independent-review.md)

## Windows desktop

1. Double-click **CyberGuard AI** on your Windows Desktop. The shortcut starts the local app and opens [Dashboard](http://127.0.0.1:8770/) in your default browser when it is ready. No terminal or Gemini prompt appears. This machine's shortcut was installed and its metadata verified at `<Windows user folder>\CyberGuard AI.lnk`.
2. To set up Gemini, double-click **Configure Gemini** inside the project folder. Enter the key in the masked Windows prompt and choose **Save**. Use the same action to replace a key. **Cancel** preserves the previous key. Run **Stop CyberGuard** and reopen the desktop shortcut if CyberGuard is already running.
3. Use **Stop CyberGuard** in the project folder for a graceful shutdown. Closing the browser leaves the server running. **Repair CyberGuard.vbs** recreates or refreshes the desktop shortcut and project actions after a move. If the virtual environment needs to be restored after moving, restore it before repair. The launcher opens an app-specific error only if an action fails.

The shortcut uses [windows/CyberGuard.ico](windows/CyberGuard.ico), built from the original shield in [frontend/public/favicon.ico](frontend/public/favicon.ico). The icon keeps the original shield and uses a transparent background in seven Windows sizes.

Only trusted local Windows launches check Windows Credential Manager. The key is saved under `CyberGuardAI/GeminiAPIKey` for this Windows account on this PC. Nothing is saved to the project or browser. The launch order is **LocalOnly**, then the saved key, then an explicitly supplied process-level `GEMINI_API_KEY` if the vault is available and empty. An unavailable vault leaves the app local. Explicit setup with empty input uses local mode for that launch. An environment key is never saved implicitly. Direct development or deployment of the backend does not read the Windows vault and may still use an explicitly configured backend environment key. The Gemini model can be configured as before with `GEMINI_MODEL`.

CyberGuard displays the configured provider for eligible completed offline-demo chat when you have no manual selection in the browser tab. Guided Review keeps its own provider behavior. Startup, refresh and provider selection do not call Gemini. An eligible question can contact Gemini only after you submit it. Keep private evidence and secrets out of chat. A configured key indicates availability for a request. An actual successful response verifies inference.

### Optional PowerShell commands

Run these from the checkout in an interactive PowerShell window.

```powershell
.\Start-CyberGuard.ps1 -Port 8770 -Gemini
.\Start-CyberGuard.ps1 -Port 8770
.\Start-CyberGuard.ps1 -Port 8770 -LocalOnly
.\Start-CyberGuard.ps1 -UpdateGeminiKey
.\Start-CyberGuard.ps1 -ForgetGeminiKey
```

The first command privately prompts only when no saved key exists. The last two commands exit after the credential action. Restart already-running servers after changing or forgetting a key. Forget removes only CyberGuard's local Credential Manager entry. Revoke the key at Google separately if needed.

The CLI prints the actual loopback URL. To set a different desktop port, run `.\windows\Install-CyberGuardShortcut.ps1 -Port 8771` once. The desktop and Stop actions then use that port. Repair retains the port from the existing owned shortcut. Occupied ports produce a clear error and the launcher leaves the other service alone. Launcher diagnostics use a small rotating log at `%LOCALAPPDATA%\CyberGuardAI\<checkout-id>\launcher.log`.

Verification details are in the [Windows launch verification report](docs/windows-launch-verification.md).

### Developer installation and hot reload

CyberGuard AI is a local defensive web configuration review and evidence workbench. The dashboard adapts the supplied CyberGuard AI HTML’s full-width frame, top navigation, and three-row tactical HUD layout. The four primary tabs provide quick access to the dashboard, findings, analyst, and reports. The Workspace menu opens the remaining views.

From the project root, with Python 3.11 and Node 24 available:

```powershell
py -3.11 -m venv .venv
& .\.venv\Scripts\python.exe -m pip install -r backend\requirements-dev.txt -c backend\constraints-windows.txt
npm.cmd --prefix frontend ci --no-audit --no-fund
npm.cmd --prefix frontend run build
```

Once the environment and build are in place, double-click **Repair CyberGuard.vbs** to install or refresh the shortcuts. The desktop launcher uses the existing production build on every launch.

For Vite hot reload, keep FastAPI running and launch `npm.cmd --prefix frontend run dev` separately. Open [the Vite workspace](http://127.0.0.1:5173). Set the same `DATABASE_URL` and `CYBERGUARD_EVIDENCE_DB` before startup to use an alternate preview database. This checkout also has a portable Node installation under `.tools\node-v24.24.0-win-x64`.

### Google Gemini for the offline demo

Run the bundled offline demo. Open **AI Analyst**, select **Google Gemini** if needed, and select **Whole assessment** for all findings.

The backend forwards a short allowlisted demo question and an approved summary.
It validates Gemini's structured selections and renders the saved evidence locally.
For general web-security lessons, you can ask in English, Urdu or Roman Urdu.
For example, ask “Mujhe HSTS simple alfaaz mein kisi daily life example ke sath
samjhao.” Then ask “Iski doosri misaal do”, “Sirf 3 short points mein batao”, or
“Urdu mein translate karo”. Short and detailed replies are writing preferences.
CyberGuard checks a numeric word count only when you ask for one, such as
“CSP ko 50 words mein samjhao” or “Explain CSP in under 100 words”. It also
validates requested lists and plain-text tables before displaying them.

HSTS lessons and comparisons with HTTPS or TLS use locally reviewed explanations
with no Gemini request. The explanations cover HTTPS delivery, `max-age`, the first
visit, subdomains and browser preloading. [RFC 6797](https://www.rfc-editor.org/rfc/rfc6797.html) · [HSTS preload program](https://hstspreload.org/)
An explicit HSTS word count or table request uses a Gemini-generated explanation
grounded in the same reviewed facts.

For a Gemini-generated lesson, CyberGuard sends only public topics, the requested
language and format, and relevant lesson cues. The original educational question,
previous answer and assessment record stay local. Educational replies carry no
assessment evidence references. Both modes use the bundled offline demo workspace.

To try live inference, first confirm that the project has free quota for
`gemini-3.5-flash-lite` in [Google AI Studio](https://aistudio.google.com/docs/rate-limits).
`GEMINI_MODEL` can specify a different exact model ID if the project already has
free access to it. Check the [model pricing](https://aistudio.google.com/docs/pricing#gemini-3.5-flash-lite)
before sending a live request. Ask these two questions in the same demo conversation:

1. Meri offline demo ki saari observations simple Roman Urdu mein samjhao. Har observation ka saved evidence aur limitation batao.
2. Is sample se kya confirm nahi hota?

Check for four local evidence references in the first reply and an explanation of
the offline sample's limits in the follow-up. Switch **Provider** to **Rule-based
guidance** to continue locally.

To compare Gemini's JSON and streaming endpoints, run the diagnostic after
confirming free quota. The command sends the same bundled demo question once per
endpoint and prompts privately when the key is absent from the process environment.

```powershell
& .\.venv\Scripts\python.exe -m backend.app.gemini_probe --live --mode both
```

Add `--follow-up` to check Roman Urdu conversation context with one additional
turn per successful endpoint. CyberGuard may make one corrective request after an
invalid completed structured response, so the two-transport check with a
follow-up uses at most eight requests. It does not retry quota or safety errors.
The diagnostic shows each attempt's finish reason, counts, and missing, duplicate
or unexpected demo reference IDs when available. It uses an in-memory synthetic
demo and leaves assessment history untouched.

Educational generation retains technical output token, buffer and timeout limits.
When an otherwise valid answer misses an explicit format or word requirement,
CyberGuard can make one corrective request. It sends the constraint mismatch,
without sending the rejected answer. Incomplete output and provider quota errors
stop without a corrective request.

For request-configuration errors such as HTTP 400, use the staged diagnostic:

```powershell
& .\.venv\Scripts\python.exe -m backend.app.gemini_probe --live --schema-check
```

It checks plain text, JSON, minimal structured output and the full CyberGuard
schema. It verifies the full schema on both transports and compares it with the
previous union using the same demo payload. If Google rejects the union, it also
checks whether removing its zero-length array bound changes acceptance. The
diagnostic makes up to seven requests and prints only sanitized provider status,
recognized reason codes and parameter paths.

## Live website configuration review

Public reviews require an exact origin and path approval for the selected workspace, an expiry and a matching DNS TXT ownership record. See the [local setup and walkthrough](docs/live-configuration-review.md).

## Private Configuration Review

An administrator can register one or more exact URLs for systems they own or are authorized to assess. Set the private IP pin and the expiring project grant before starting Uvicorn. The URL maps to its approved private IP. For example:

```powershell
$env:PRIVATE_ASSESSMENT_SCOPES = '{"https://intranet.example/":"10.10.0.20"}'
$env:CYBERGUARD_LIVE_APPROVALS = ConvertTo-Json -Compress -InputObject @(
    @{ project = 'Default workspace'; origin = 'https://intranet.example'; paths = @('/');
       mode = 'private'; expires = (Get-Date).ToUniversalTime().AddDays(1).ToString('o') }
)
& .\.venv\Scripts\python.exe -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8765
```

On the dashboard select **Private Configuration Review**, enter the exact registered URL, and click **Run Audit**. The review sends one ordinary GET to the registered IP, verifies HTTPS for the registered hostname, and saves configuration observations. Redirects, credentials, and query parameters are outside the profile. The machine running CyberGuard must be able to reach the registered network.

### Local Juice Shop on port 3000

Register the origin separately from the private-network URL list. This lets **Private Configuration Review** send one request to the exact loopback origin and its registered port. A loopback lab registration requires a numeric loopback pin. Only the root resource is in scope. A URL copied from Juice Shop with a hash route such as /#/search is treated as the same registered root. The lab review skips DNS resolution and follows no redirects.

For the Windows preview, use the local configuration below in the PowerShell session that starts CyberGuard, or supply the same values through a Uvicorn environment file.

~~~powershell
$env:LOCAL_LAB_SCOPES = '{"http://localhost:3000":"127.0.0.1"}'
~~~

With Juice Shop running, select **Private Configuration Review**, enter **http://localhost:3000**, then click **Run Audit**. The hostname and port stay in the HTTP Host header. HTTPS labs still use certificate verification. Public profiles use standard ports and the existing public DNS/address checks. Private-network registrations continue to use exact URLs and private address pins.

The V4 offline engines are linked from **Workspace → New Assessment** and **Workspace → Offline review**. The URL audit selector continues to list the network and demo profiles. See **Engine Manager** for the five implemented offline analyzers.

The configured port-8767 preview stores its database path, allowed browser origins and local lab registration in the ignored file `runtime/preview-lab.env`. To restart it from the project root after its current process has stopped:

~~~powershell
& .\.venv\Scripts\python.exe -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8767 --env-file runtime/preview-lab.env
~~~

To verify the actual Juice Shop instance from the running port-8767 preview:

~~~powershell
& .\.venv\Scripts\python.exe backend/tests/lab_browser_check.py --channel msedge
~~~

## Multi-page HAR Review

Use **Workspace → HTTP Workbench → Multi-page HAR Review** with a browser Network panel HAR from an authorized session. Choose the origin and select **Review captured responses**. The browser submits response protection metadata for up to 20 successful responses with distinct method and path pairs. Review the listed paths before submitting. Request headers, query strings, cookie values, and response bodies stay out of the submitted data. Cookie findings require `Set-Cookie` headers in the capture.

The review sends zero requests to the captured site and supports saved responses from public and private origins. Results open in the findings view and use the normal report exports. Authentication, access controls, and application behavior are outside this evidence review.

## Docker

```powershell
docker compose up --build
```

Compose publishes port 8765 on loopback and stores SQLite data in a named volume. Set `DATABASE_URL` in the shell or Compose environment file to use PostgreSQL. Start the backend with one worker. For local Ollama with Docker Desktop, set `OLLAMA_URL=http://host.docker.internal:11434` if your Ollama configuration permits connections from Docker.

## Local AI

With Ollama running, start a model you have installed and select it from the analyst view. `OLLAMA_URL` controls the server address. The default is `http://127.0.0.1:11434`. The analyst uses curated local retrieval with contextual source links, a streaming Ollama option, and a labeled rule-based fallback. Its three question types cover explanation, remediation, and safe validation. Conversation history is stored per assessment.

## Verification

The offline saved-evidence review guide covers the Windows workflow, the four environments, the review database and reproducible PDF and JSON exports. See [saved-evidence review](docs/saved-evidence-upgrade.md) and [evaluation protocol](docs/evidence-evaluation.md).

```powershell
npm.cmd --prefix frontend run build
& .\.venv\Scripts\python.exe -m pytest backend/tests -q
& .\.venv\Scripts\python.exe backend/tests/browser_check.py --channel msedge
& .\.venv\Scripts\python.exe -m backend.app.ml.train datasets/reviewed.csv
```

Run the browser check with the built application already serving on port 8765. The ML command requires a reviewed dataset using the [dataset schema](datasets/README.md).

## API and architecture

Open [interactive API docs](http://127.0.0.1:8765/api/docs) or [download the OpenAPI schema](http://127.0.0.1:8765/api/openapi.json) while the service runs. WebSocket clients subscribe at `/ws/jobs/{id}` with the dashboard’s Origin and receive assessment snapshots on state changes. Analyst chat streams newline-delimited JSON with `source` and `content` fields. Reports are available in PDF, JSON, CSV, and HTML.

See [architecture and scope](docs/architecture.md), [verification results](docs/verification.md), [the offline laboratory fixture](lab/README.md), and [preview screenshots](screenshots/).



## V4 checkpoint

The tactical HUD includes five local-only offline engines in **Workspace → Offline review**, alongside ASVS sample coverage and regression comparison. Supply one authorized UTF-8 artifact such as OpenAPI 3.0/3.1 JSON, an npm v2/v3 lockfile, Python source, a Dockerfile, Compose JSON, or SARIF 2.1.0 JSON. Normalized results and their artifact digests are recorded in assessment history. Exports include SARIF observations and CycloneDX component inventories for npm lockfiles.

For an isolated Windows preview of this checkpoint, build the frontend with the commands above, then run:

~~~powershell
New-Item -ItemType Directory -Path runtime -Force | Out-Null
$env:DATABASE_URL = "sqlite:///$((Join-Path $PWD 'runtime/v4-preview.sqlite3').Replace('\', '/'))"
$env:ALLOWED_ORIGINS = 'http://127.0.0.1:8767,http://localhost:8767'
& .\.venv\Scripts\python.exe -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8767
~~~

Open http://127.0.0.1:8767. Run the original browser check and V4 browser check against a dedicated local database:

~~~powershell
& .\.venv\Scripts\python.exe backend/tests/browser_check.py --url http://127.0.0.1:8767
& .\.venv\Scripts\python.exe backend/tests/v4_browser_check.py --url http://127.0.0.1:8767
~~~

See the [current checkpoint](docs/development-progress.md), [industry comparison](docs/industry-comparison.md), [security architecture](docs/security-architecture.md), and [fixture benchmark](docs/benchmark-results.md) for scope, verification and remaining release gates. Start the paired [offline classroom exercise](lab/v4/README.md) with the files in the lab folder.

## Experimental local ML

CyberGuard includes an opt-in CWE impact classifier. See [offline inference, measured results and training commands](docs/ml-impact.md).

## Public submission demo

The Vercel build uses the existing frontend with a read-only synthetic assessment. Select **Run Offline Demo** on Dashboard, inspect **Findings**, or download the saved sample reports. Uploads, live assessment, writing review decisions and AI providers are available only through local startup.

Run the following from the project root to regenerate the sample before publishing:

\`\`\`powershell
& .\.venv\Scripts\python.exe -m submission.generate_demo
npm.cmd --prefix frontend run build:submission
\`\`\`

The public deployment is [CyberGuard AI on Vercel](https://cyberguard-ai-henna.vercel.app/). Source and release tags are in [the submission repository](https://github.com/winningzain25-wq/CyberGuard-AI).

On Windows, open **Publish CyberGuard.cmd** from the working project. It exports the approved source paths into an isolated checkout, shows the intended changes, and asks for approval. The action runs the public build, browser check, and backend smoke tests before a regular push to main. The Desktop startup shortcut only opens the app.

The first verified submission is tagged **submission-v1**. To inspect an earlier release, download its GitHub tag archive or create a fresh checkout at that tag. To restore the production site, use the Vercel deployment history to promote the known-good release, or revert the later changes through a regular reviewed commit. Preserve the original working checkout and local data.
