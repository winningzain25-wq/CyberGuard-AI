# Offline V4 classroom exercise

All files here are synthetic. Use them in the loopback V4 workspace. The exercise requires no live target, credentials, container build, or application runtime.

1. Open **Workspace → API Security**. Upload `baseline.openapi.json` and use the asset label `Training contract`. The result identifies an operation that does not declare authentication in the contract.
2. Open Findings to review that observation and its evidence. The optional analyst can reference the API security article. Contract declarations alone do not establish runtime enforcement.
3. Inspect the proposed contract change in `remediated.openapi.json`. For the exercise, the operator reviews the change manually.
4. Upload the remediated artifact with the same project and asset label. Under **Regression Testing**, choose the baseline and compare the evidence.
5. The documentation observation is absent in the later record. Export both reports if needed and note that runtime authorization remains untested.

The two Dockerfiles provide a corresponding offline configuration exercise in **Container Security**. Both are static review inputs. Upload them under the same asset label and compare the final-stage user observations.

This module is a paired fixture lab. A live isolated staging service, digital-twin registration, execution sandbox, CI deployment, and independent control benchmark are separate V4 release gates.
