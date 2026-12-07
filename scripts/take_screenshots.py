"""Retake the README / user-guide screenshots from a running IRIS web app (FastAPI + React).

1. Start IRIS with your key in .env:   python -m api
   (optional: click "Reset demo data" in the sidebar first so the screens start clean)
2. In a second terminal:
       pip install playwright
       playwright install chromium
       python scripts/take_screenshots.py            # writes docs/screenshots/app/*.png

Options: --url http://localhost:8000   --out docs/screenshots/app   --chrome /path/to/chrome
The script makes real requests (a few reports, a question and a forecast), so it uses
GPT-4o tokens: roughly the cost of four runs.
"""

from __future__ import annotations

import argparse
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
LONG = 300_000  # GPT-4o runs can take a minute or two


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://localhost:8000")
    ap.add_argument("--out", default=str(ROOT / "docs" / "screenshots" / "app"))
    ap.add_argument("--chrome", default=None, help="use an installed Chrome instead of Playwright's Chromium")
    args = ap.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=args.chrome) if args.chrome else p.chromium.launch()
        page = browser.new_page(viewport={"width": 1440, "height": 900}, device_scale_factor=1)

        def shot(name: str, full: bool = False) -> None:
            page.wait_for_timeout(600)
            page.screenshot(path=str(out / name), full_page=full)
            print("saved", name)

        samples = page.request.get(args.url + "/api/samples").json()

        def fill_and_analyse(text: str) -> None:
            page.goto(args.url + "/")
            page.wait_for_selector(".pipeline")
            page.get_by_label("Report or question").fill(text)
            page.get_by_role("button", name="Analyse report").click()
            page.wait_for_url("**/run/**")

        def ask_sample(n: int) -> None:
            """Paste sample n into the box (the Load sample button was removed) and analyse it."""
            fill_and_analyse(samples[(n - 1) % len(samples)]["text"])

        def wait_done() -> None:
            page.wait_for_selector(".analysis-card, .notice.bad", timeout=LONG)

        def open_expander(label: str) -> None:
            page.locator(".exp-h", has_text=label).first.click()
            page.wait_for_timeout(400)

        page.goto(args.url + "/")
        page.wait_for_selector(".pipeline")
        shot("01_ask.png")

        ask_sample(1)                       # IR-2026-041, ransomware via VPN
        page.wait_for_selector(".exp-b.open .trace-line", timeout=LONG)
        shot("02_live_trace.png")
        wait_done()
        shot("03_my_read.png", full=True)
        open_expander("ATT&CK mapping")
        shot("04_attack_mapping.png", full=True)
        open_expander("Post-incident review draft")
        shot("05_pir_draft.png", full=True)

        ask_sample(3)                       # IR-2026-043, the prompt-injection report
        wait_done()
        shot("06_injection_held.png")

        fill_and_analyse("Have we had VPN logins without MFA before?")
        wait_done()
        shot("07_lookup_answer.png", full=True)

        page.goto(args.url + "/")
        page.wait_for_selector(".pipeline")
        page.get_by_role("button", name="Request forecast").click()
        page.wait_for_url("**/run/**")
        wait_done()
        shot("08_forecast_read.png")

        page.goto(args.url + "/forecast")
        page.wait_for_selector(".forecast-card, .notice", timeout=LONG)
        page.wait_for_timeout(900)
        shot("16_forecast_page.png")
        open_expander("Tree of Thoughts reasoning")
        shot("09_reasoning_tree.png", full=True)

        page.goto(args.url + "/review")
        page.wait_for_selector(".review-item, .notice")
        page.wait_for_timeout(600)
        shot("10_review_queue.png")

        # The automatic feedback loop: reject a post-incident review and capture the
        # revised draft coming back to the queue.
        pir = page.locator(".review-item", has_text="Post-incident review").first
        if pir.count():
            pir.get_by_label("Reason").select_option("weak evidence")
            pir.get_by_role("button", name="Reject").click()
            page.wait_for_selector(".notice.warn", timeout=LONG)
            page.wait_for_timeout(800)
            shot("17_feedback_loop.png")

        for path, name in [("/brief", "11_brief.png"), ("/knowledge", "12_knowledge_base.png"),
                           ("/evaluation", "13_evaluation.png"), ("/audit", "14_audit_log.png"),
                           ("/history", "15_history.png")]:
            page.goto(args.url + path)
            page.wait_for_selector(".page-title")
            page.wait_for_timeout(1200)
            shot(name)
        browser.close()


if __name__ == "__main__":
    main()
