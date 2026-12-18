"""Opt-in verification of the authorized local Juice Shop review through the HUD."""

import argparse
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

TARGET = "http://localhost:3000"
PREVIEW = "http://127.0.0.1:8767"


def verify(channel, baseline=None, screenshots=None):
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel=channel)
        page = browser.new_page(viewport={"width": 1440, "height": 1280}, reduced_motion="reduce")
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        with page.expect_response(lambda response: response.url == PREVIEW + "/api/status") as _:
            page.goto(PREVIEW)
        page.get_by_role("navigation", name="Workspace").get_by_text("Workspace", exact=True).click()
        page.get_by_role("link", name="New Assessment", exact=True).click()
        expect(page.get_by_role("heading", name="Offline Engines and Review Workspaces")).to_be_visible()
        page.get_by_role("link", name="Engine Manager", exact=True).first.click()
        for name in (
            "API Contract Security", "Dependency Inventory", "Python Source Review",
            "Container Configuration", "Imported Security Evidence",
        ):
            expect(page.locator("#main").get_by_text(name, exact=True)).to_be_visible()

        page.get_by_label("Assessment profile").select_option("private")
        page.get_by_label("Website URL").fill(TARGET + "/#/search?q=apple")
        with page.expect_response(
            lambda response: response.url == PREVIEW + "/api/jobs" and response.request.method == "POST",
        ) as assessment:
            page.get_by_role("button", name="Run Audit").click()
        assert assessment.value.status == 201, assessment.value.text()
        job_id = assessment.value.json()["id"]
        expect(page.get_by_text("Assessment complete", exact=True).first).to_be_visible(timeout=15_000)
        result = page.request.get(PREVIEW + "/api/jobs/" + job_id)
        assert result.ok, result.text()
        job = result.json()
        assert job["target"] == TARGET + "/" and job["local_lab"] is True
        assert job["status"] == "Complete" and job["requests"] == job["attempts"] == 1
        assert len(job["responses"]) == 1 and job["responses"][0]["status"] == 200
        if screenshots:
            screenshots.mkdir(parents=True, exist_ok=True)
            page.screenshot(path=screenshots / "juice-shop-audit.png", full_page=True)
        if job["findings"] and (screenshots or baseline):
            page.get_by_role("link", name="AI Analyst", exact=True).click()
            page.get_by_label("Review role").select_option("evidence-verifier")
            page.get_by_role("button", name="Review finding", exact=True).click()
            checklist = page.get_by_role("region", name="Guided checklist")
            expect(checklist.get_by_text("Rule-based guidance", exact=True)).to_be_visible()
            if screenshots:
                page.screenshot(path=screenshots / "guided-evidence-review.png", full_page=True)
        if baseline:
            page.evaluate("window.location.hash = 'regression-testing'")
            page.get_by_label("Baseline assessment").select_option(baseline)
            page.get_by_role("button", name="Compare evidence").click()
            page.get_by_label("Review note").fill("Verification run: compared the two recorded root-page samples.")
            with page.expect_response(lambda response: response.url.endswith("/lab-reviews")) as review:
                page.get_by_role("button", name="Save operator review").click()
            assert review.value.status == 201, review.value.text()
            expect(page.get_by_role("region", name="Saved operator reviews")).to_be_visible()
            saved = page.request.get(PREVIEW + "/api/jobs/" + job_id).json()["lab_reviews"]
            assert saved[-1]["baseline"] == baseline
            print("Saved lab review:", saved[-1]["counts"])
            if screenshots:
                page.screenshot(path=screenshots / "juice-shop-regression-review.png", full_page=True)
        assert not errors, errors
        print("Assessment ID:", job_id)
        print("Status:", job["status"], "| HTTP:", job["responses"][0]["status"], "| Requests:", job["requests"])
        print("Observations:", ", ".join(item["title"] for item in job["findings"]) or "None")
        browser.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--channel", default="msedge")
    parser.add_argument("--baseline")
    parser.add_argument("--screenshots", type=Path)
    args = parser.parse_args()
    verify(args.channel, args.baseline, args.screenshots)
