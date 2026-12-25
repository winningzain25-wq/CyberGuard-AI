# Run a live configuration review

Start the local CyberGuard app from PowerShell. The hosted submission remains a synthetic demonstration.

## Public website

Use the exact public hostname you control. This example uses a reserved placeholder. Replace example.org with your hostname, and enter only the paths you approve CyberGuard to GET. Grants are project-specific and expire. The project name must match the selected workspace.

```powershell
Set-Location .
$proof = & .\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_hex(16))"
$env:CYBERGUARD_LIVE_APPROVALS = ConvertTo-Json -Compress -InputObject @(
    @{
        project = 'Default workspace'
        origin = 'https://example.org'
        paths = @('/')
        expires = (Get-Date).ToUniversalTime().AddDays(1).ToString('o')
        token = $proof
    }
)
"cyberguard-verification=$proof"
```

Publish the printed TXT value at _cyberguard-verification.example.org. Use the exact hostname in the approval, including www where applicable. Keep the same PowerShell window. Once DNS has propagated, start CyberGuard with local ML enabled.

```powershell
.\Start-CyberGuard.ps1 -Port 8770 -LocalOnly -ImpactML
```

If an existing app instance is already running, use the project's existing Stop action before starting a new instance with the changed environment. Open the Dashboard, select Quick Public Assessment or Comprehensive Configuration Audit, and enter the approved URL. **Check website approval** verifies the DNS TXT value and displays scope status. **Start Assessment** starts the unified review. **Cancel Assessment** stops it.

Quick and Comprehensive start with the exact URL entered. They make up to three or four bounded GETs respectively, including eligible redirects. A redirect must stay on the approved origin and land on an explicitly approved path. HTTP and HTTPS are separate origins. Use the intended HTTPS origin if the HTTP URL redirects there. CyberGuard pins the validated socket address, blocks non-public DNS answers for public mode, and does not forward credentials, cookies or custom request headers.

## Private and localhost

A private endpoint requires both the existing exact URL-to-IP entry in PRIVATE_ASSESSMENT_SCOPES and an entry with mode private, matching project, exact origin, approved paths and expiry in CYBERGUARD_LIVE_APPROVALS. The private grant represents administrator authorization. Private review sends one pinned request and does not follow redirects.

For a controlled service already listening at http://localhost:8089/:

```powershell
$env:LOCAL_LAB_SCOPES = '{"http://localhost:8089":"127.0.0.1"}'
.\Start-CyberGuard.ps1 -Port 8770 -LocalOnly -ImpactML
```

Select **Private Configuration Review** and enter the registered root URL. Localhost authorization comes from the process's loopback allowlist. HTTPS still requires a certificate trusted by this machine and valid for the entered hostname.

## One-click demonstration

In PowerShell, start CyberGuard with the local model enabled.

```powershell
Set-Location .
.\Start-CyberGuard.ps1 -Port 8770 -LocalOnly -ImpactML
```

Open the dashboard at `http://127.0.0.1:8770/#dashboard` and click **Run offline demo**. The demo uses predefined HTTP and ZAP-format fixtures with zero site requests. It completes the real evidence processing, offline impact inference and PDF preparation paths. Click **View Results** to see source evidence, or **Download PDF** to retrieve the automatically saved report. The same job and report are available from **Assessment History**.

For an approved URL, use **Start Assessment**. The native review always runs first. Managed Windows ZAP can process an eligible current response as an exact inert exchange or a sanitized metadata projection. The projection supports several common content types and known charset labels. It omits response body bytes, unrecognized headers, the requested path and original cookie identifiers or values. For supported cookies it passes only recognized Secure, HttpOnly and SameSite attributes under temporary names. Native evidence records the status and a safe redirect classification. ZAP checks the eligible final response and does not replay navigation.

Open **View Results** to see the **Assessment Verification** panel. It records response availability, compatibility, whether real ZAP processed the current response, raw source alert count for the supported import, retained observations, provenance and PDF status. The default HTTP capture budget still applies. Body disclosure analysis, malformed cookies, arbitrary header values and unsupported response types remain outside the ZAP projection.

For a qualifying response, CyberGuard sends the recorded exchange or safe metadata projection to a fresh temporary loopback ZAP instance with request replay disabled. Only observations from the current response and eligible header or cookie-attribute rules are retained. The result stores source alert references and an exchange digest for traceability. The original HTTP summaries remain available for native checks. Existing saved summaries cannot supply the captured exchange required by ZAP. [ZAP offline import documentation](https://www.zaproxy.org/docs/desktop/addons/import-export/)

The dashboard and PDF distinguish a connected service from an analyzed current response. A worker can take time to start. A blocked or failed ZAP stage leaves the native evidence and automatic PDF available. Related saved assessments are historical references only. The standalone **Start Passive Assessment** reads alerts already present in the approved ZAP session as a separate assessment.

## Review and retest

Open **Findings** to see saved evidence and automatically computed impact suggestions when ImpactML is enabled. **Reports** exports PDF, HTML or JSON. Use the optional verification and impact export checkboxes for machine-readable evidence and advisory classifications. Run the same approved URL again after corrective changes, reopen the newer result, and compare it with the earlier record in **Assessment History**. A positive comparable rule can verify a retest. A disappearing finding alone does not close it.

## Local ZAP passive synchronization

The project-local managed installation starts automatically with the CyberGuard Windows launcher when enabled. **Engine Manager** shows the ZAP and Java versions, connection status, and managed integration controls. The managed service uses loopback port 8091. Its settings and credential persist between runs.

The following manual setup applies to a separately installed local ZAP service.

Install [OWASP ZAP](https://www.zaproxy.org/download/) and run an instance with its API bound to loopback. Enable the Passive Scanner and keep its API key enabled. Your approved application test process must already supply traffic to that ZAP session. CyberGuard reads the session using documented [ZAP views](https://www.zaproxy.org/docs/api/) and the [Passive Scanner API](https://www.zaproxy.org/docs/desktop/addons/passive-scanner/api/).

1. Configure the website approval above and keep the approved paths specific to one workspace. A public site requires the DNS TXT proof. A private site requires an operator-approved scope and exact URL-to-IP pin. Each passive assessment checks the approval and expiry again.
2. In an interactive PowerShell window, set the ZAP API port and save the key once in Windows Credential Manager. Enter the key at the hidden prompt.

```powershell
Set-Location .
$env:CYBERGUARD_ZAP_PORT = '8080'
& .\.venv\Scripts\python.exe -m backend.app.passive_zap --configure
.\Start-CyberGuard.ps1 -Port 8770 -LocalOnly -ImpactML
```

3. Open [the local dashboard](http://127.0.0.1:8770/#dashboard), choose the project, select the registered URL and click **Start Passive Assessment**. For a registered private URL, select **Private Configuration Review** first. **Engine Manager** shows the service state and version. **Stop Synchronization** cancels the assessment and retains evidence already saved.
4. **View Evidence** opens the normalized findings, including source references and source-reported confidence. **Download Report** opens the PDF. The **Reports** workspace also supports HTML, JSON, CSV and SARIF. The local SVM can suggest impact or abstain. Open **Assessment History** to compare completed assessments.

For the existing desktop shortcut to inherit the setup on later sign-ins, save the port and approval settings as Windows user environment variables. The ZAP key stays in Windows Credential Manager. To launch one synchronization at app startup, set the following with the other settings before launching. Use the exact approved URL. The default project is Default workspace and the default mode is public.

```powershell
$env:CYBERGUARD_ZAP_AUTO_TARGET = 'https://example.org/'
$env:CYBERGUARD_ZAP_AUTO_PROJECT = 'Default workspace'
$env:CYBERGUARD_ZAP_AUTO_MODE = 'public'
```

A standalone assessment reads up to four snapshots of the first 100 alerts, deduplicates observations within the run and retains only passive alerts for the exact approved URL path. The message count describes the ZAP URL subtree, and the pending count is ZAP-wide. These counts cannot establish path coverage. Source records are historical observations in the trusted ZAP session. CyberGuard records when it synchronized them. It omits raw source strings, cookies, response bodies and query strings from evidence and retains a source reference with a sanitized technical summary. A disappeared alert requires follow-up verification before remediation can be confirmed.

With no messages and no retained alerts, CyberGuard displays **Insufficient traffic for passive assessment.** Ordinary direct configuration reviews remain available. The unified assessment keeps the standalone ZAP session history separate from its current response evidence.

Run the isolated regression using the project virtual environment. The fixture uses a local mock ZAP API and synthetic alerts. The client sends zero target website requests during passive synchronization.

```powershell
& .\.venv\Scripts\python.exe -m pytest backend/tests/test_passive_sync.py -q
```
