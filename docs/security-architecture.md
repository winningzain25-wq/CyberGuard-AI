# V4 security architecture

## Runtime

The production frontend remains the React tactical HUD served by FastAPI. The Windows preview uses a dedicated SQLite database and binds to loopback. The default application remains single-user. Hosting a listener on a routable interface does not add authentication or tenant isolation.

The JSON API enforces a 1 MiB body ceiling even without Content-Length, a 10-second body-receive deadline, uncompressed inputs and generic schema validation errors. Cross-site mutations are rejected using configured Origin checks and Fetch Metadata when supplied. The workspace sets a self-hosted CSP. The Swagger documentation page uses a separate policy for its CDN assets. Vite development remains separate from the production CSP.

Public HTTP jobs retain the pre-V4 budgets and network-address validation. Private endpoints require exact administrator registration with a pinned address. Offline engines never make target requests. They accept one explicitly authorized text artifact, apply a byte and structure limit, keep raw content transient and persist normalized records, version and SHA-256 provenance. Authorization here records the local operator's attestation.

## Evidence model

Assessment snapshots remain backward-compatible with the SQLite schema. An offline observation records its source engine, engine version, observation time and evidence identifier. The snapshot stores artifact digest and normalized inventory, but not the supplied file. SARIF messages, snippets and absolute paths are excluded from the normal report. Redacted metadata can still be sensitive and should be handled accordingly.

The ASVS sample view maps nine selected v5.0.0 controls to tested evidence. Untested controls stay untested. An absent observation in a regression comparison remains an evidence result and requires appropriate validation before closing remediation.

## Verified deployment boundary

Use Windows loopback for the current preview. Docker, PostgreSQL, shared authentication, RBAC, row-level project isolation, persistence migrations and verified multi-worker scheduling are outstanding. Engine time and cancellation for external subprocesses remain out of scope because this checkpoint has no external execution workers.
