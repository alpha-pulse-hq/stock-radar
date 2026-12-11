# -*- coding: utf-8 -*-
"""
Build AES-256-GCM Encrypted Private Static Site (`public_site/index.html` + `radar-payload.enc.json`)
for GitHub Pages / Cloudflare Pages.
Zero plaintext stock codes, target prices, strike zones, or alert contents exist anywhere in `public_site/`.
"""
from __future__ import annotations

import json
import os
import pathlib
import sys

SERVER_DIR = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = SERVER_DIR.parent
sys.path.insert(0, str(SERVER_DIR))

from cloud_engine import collect_cloud_state  # noqa: E402
from crypto_vault import encrypt_json, get_passcode  # noqa: E402
from patrol_daemon import restore_prev_state_from_live_branch  # noqa: E402

# Matched Chrome bookmark bar SVG favicon (dark indigo/emerald rounded badge with radar pulse + gold alert dot)
FAVICON_DATA_URI = (
    "data:image/svg+xml,"
    "%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E"
    "%3Cdefs%3E%3ClinearGradient id='g' x1='0' y1='0' x2='1' y2='1'%3E"
    "%3Cstop offset='0%25' stop-color='%231e3a8a'/%3E%3Cstop offset='100%25' stop-color='%23065f46'/%3E"
    "%3C/linearGradient%3E%3C/defs%3E"
    "%3Crect width='64' height='64' rx='15' fill='url(%23g)'/%3E"
    "%3Ccircle cx='32' cy='32' r='19' fill='none' stroke='%2338bdf8' stroke-opacity='0.38' stroke-width='3'/%3E"
    "%3Cpolyline points='13,41 25,29 34,36 49,19' fill='none' stroke='%2334d399' stroke-width='5' stroke-linecap='round' stroke-linejoin='round'/%3E"
    "%3Ccircle cx='49' cy='19' r='5.5' fill='%23f59e0b'/%3E"
    "%3C/svg%3E"
)


def build_site(out_dir: pathlib.Path | None = None, passcode: str | None = None) -> pathlib.Path:
    pw = get_passcode(passcode)
    prev_state = restore_prev_state_from_live_branch(pw)
    # If running in deploy-pages workflow, skip Gemini ONLY if live-data patrol updated within the last 12 minutes;
    # otherwise automatically activate Gemini as a self-healing backup attribution engine!
    if os.environ.get("AUTO_GEMINI_FALLBACK_ONLY") == "1" and prev_state and isinstance(prev_state, dict):
        try:
            import datetime as dt
            from cloud_engine import now_cn
            pf_dt = dt.datetime.fromisoformat(str(prev_state.get("fetchedAt", "")))
            if abs((now_cn() - pf_dt).total_seconds()) <= 720:
                os.environ["SKIP_GEMINI_LIVE"] = "1"
        except Exception:
            pass
    state = collect_cloud_state(passcode=pw, prev_state=prev_state)
    os.environ.pop("SKIP_GEMINI_LIVE", None)
    enc_envelope = encrypt_json(state, pw)
    enc_json_str = json.dumps(enc_envelope, ensure_ascii=False)

    target_dir = out_dir or (PROJECT_ROOT / "public_site")
    target_dir.mkdir(parents=True, exist_ok=True)

    (target_dir / "radar-payload.enc.json").write_text(enc_json_str, encoding="utf-8")

    css = (PROJECT_ROOT / "ui" / "styles.css").read_text(encoding="utf-8")
    app_js = (PROJECT_ROOT / "ui" / "app.js").read_text(encoding="utf-8")
    gh_repo = os.environ.get("GITHUB_REPOSITORY", "").strip()

    html_doc = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, viewport-fit=cover" />
  <title>核心股票池雷达</title>
  <link rel="icon" type="image/svg+xml" href="{FAVICON_DATA_URI}" />
  <meta name="theme-color" content="#0b101b" />
  <meta name="robots" content="noindex, nofollow" />
  <style>{css}</style>
</head>
<body>
  <div id="app"></div>
  <script>
    window.__GITHUB_REPO__ = {json.dumps(gh_repo)};
    window.__INITIAL_ENCRYPTED_PAYLOAD__ = {enc_json_str};
  </script>
  <script>{app_js}</script>
</body>
</html>"""

    (target_dir / "index.html").write_text(html_doc, encoding="utf-8")
    (target_dir / "404.html").write_text(html_doc, encoding="utf-8")
    (target_dir / ".nojekyll").write_text("", encoding="utf-8")
    (target_dir / "_headers").write_text(
        "/radar-payload.enc.json\n  Cache-Control: no-cache, no-store, must-revalidate\n  Access-Control-Allow-Origin: *\n"
        "/index.html\n  Cache-Control: public, max-age=60, must-revalidate\n",
        encoding="utf-8",
    )
    return target_dir


if __name__ == "__main__":
    out = build_site()
    print(
        f"[OK] Built AES-256 encrypted public_site at {out}: "
        f"index.html={(out / 'index.html').stat().st_size:,}B, "
        f"radar-payload.enc.json={(out / 'radar-payload.enc.json').stat().st_size:,}B"
    )
