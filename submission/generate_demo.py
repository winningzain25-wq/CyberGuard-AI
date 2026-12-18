
"""Export the bundled demonstration without reading any local assessment or credential."""
import json
from pathlib import Path

from reportlab import rl_config

from backend.app import jobs, reports
from backend.app.coverage import coverage

OUTPUT = Path(__file__).resolve().parents[1] / "frontend/public/submission"


def main():
    rl_config.invariant = 1
    item = jobs.create("https://training.example/", "demo", "Submission demonstration", [])
    timestamp = "2026-12-18T00:00:00+00:00"
    item.update(id="601c6634-9907-4e1b-ac24-f1e8960f937d", created=timestamp, finished=timestamp,
                status="Complete", stage="Offline demonstration complete", progress=100)
    findings, response = jobs.demo(jobs.ActiveJob(item))
    item.update(findings=findings, responses=[response],
                errors=["Public submission demo. Evidence comes from the bundled synthetic response.",
                        "Live assessment, uploads, saved review changes and AI providers require the local application."])
    assert len(findings) == 4 and {finding["severity"] for finding in findings} == {"Low"}
    assert len(item["responses"]) == 1 and item["requests"] == 0
    OUTPUT.mkdir(parents=True, exist_ok=True)
    (OUTPUT / "demo.json").write_text(json.dumps(item, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    (OUTPUT / "coverage.json").write_text(json.dumps(coverage(item), ensure_ascii=True) + "\n", encoding="utf-8")
    for format in ("json", "html", "pdf", "csv", "sarif"):
        content, _ = reports.render(item, format)
        (OUTPUT / f"report.{format}").write_bytes(content)
    executive, _ = reports.render(item, "pdf", executive=True)
    (OUTPUT / "executive.pdf").write_bytes(executive)


if __name__ == "__main__":
    main()
