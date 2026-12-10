# -*- coding: utf-8 -*-
"""
5-Minute Cloud Continuous Stock Pool Patrol Daemon (AES-256-GCM End-to-End Encrypted).
- Restores previous encrypted `radar-payload.enc.json` from `origin/live-data` so 5-minute rapid deltas
  and multi-month `alertHistory` persist across GitHub Actions runs with 0s CDN lag.
- Publishes ONLY AES-256-GCM encrypted `radar-payload.enc.json` to orphan `live-data` branch.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time
import urllib.request
from typing import Any

SERVER_DIR = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = SERVER_DIR.parent
sys.path.insert(0, str(SERVER_DIR))

from cloud_engine import collect_cloud_state  # noqa: E402
from crypto_vault import decrypt_json, encrypt_json, get_passcode  # noqa: E402

TZ_CN = dt.timezone(dt.timedelta(hours=8))


def now_cn() -> dt.datetime:
    return dt.datetime.now(TZ_CN)


def is_trading_window(d: dt.datetime) -> bool:
    if d.weekday() >= 5:
        return False
    hm = d.hour * 100 + d.minute
    return 830 <= hm <= 1625


def is_preopen_warmup_window(d: dt.datetime) -> bool:
    if d.weekday() >= 5:
        return False
    hm = d.hour * 100 + d.minute
    return 655 <= hm < 830


def purge_jsdelivr_live_cache() -> bool:
    repo = (os.environ.get("GITHUB_REPOSITORY") or "alpha-pulse-hq/stock-radar").strip()
    if "/" not in repo:
        return False
    url = f"https://purge.jsdelivr.net/gh/{repo}@live-data/radar-payload.enc.json"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "stock-radar-patrol/1.0"})
        urllib.request.urlopen(req, timeout=6).read()
        return True
    except Exception:
        return False


def restore_prev_state_from_live_branch(passcode: str) -> dict[str, Any] | None:
    try:
        subprocess.check_call(
            ["git", "fetch", "--depth=1", "origin", "live-data"],
            cwd=str(PROJECT_ROOT),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=15,
        )
        raw = subprocess.check_output(
            ["git", "show", "FETCH_HEAD:radar-payload.enc.json"],
            cwd=str(PROJECT_ROOT),
            stderr=subprocess.DEVNULL,
            timeout=10,
        ).decode("utf-8", errors="replace")
        env_obj = json.loads(raw)
        return decrypt_json(env_obj, passcode)
    except Exception:
        return None


def _git_hash_str(content: str) -> str:
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", suffix=".json", delete=False) as tf:
        tf.write(content)
        tmp_path = tf.name
    try:
        return subprocess.check_output(
            ["git", "hash-object", "-w", tmp_path],
            cwd=str(PROJECT_ROOT),
            text=True,
        ).strip()
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass


def publish_encrypted_live_branch(enc_json_str: str) -> bool:
    if os.environ.get("PUBLISH_LIVE_DATA_BRANCH") != "1":
        return False
    try:
        blob_sha = _git_hash_str(enc_json_str)
        tree_lines = f"100644 blob {blob_sha}\tradar-payload.enc.json\n".encode("utf-8")
        tree_sha = subprocess.check_output(
            ["git", "mktree"],
            input=tree_lines,
            cwd=str(PROJECT_ROOT),
        ).decode("utf-8").strip()

        env = dict(os.environ)
        env["GIT_AUTHOR_NAME"] = "stock-radar-bot"
        env["GIT_AUTHOR_EMAIL"] = "noreply@github.com"
        env["GIT_COMMITTER_NAME"] = "stock-radar-bot"
        env["GIT_COMMITTER_EMAIL"] = "noreply@github.com"

        commit_sha = subprocess.check_output(
            ["git", "commit-tree", tree_sha, "-m", f"data: encrypted live snapshot {now_cn().strftime('%Y-%m-%d %H:%M:%S CST')}"],
            cwd=str(PROJECT_ROOT),
            env=env,
            text=True,
        ).strip()

        subprocess.check_call(
            ["git", "push", "-f", "origin", f"{commit_sha}:refs/heads/live-data"],
            cwd=str(PROJECT_ROOT),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=20,
        )
        purge_jsdelivr_live_cache()
        return True
    except Exception as exc:
        print(f"[{now_cn().isoformat()}] live-data push skipped ({type(exc).__name__}): {exc}", flush=True)
        return False


def run_patrol(iterations: int, interval_sec: int, force: bool = False) -> None:
    pw = get_passcode()
    prev_state = restore_prev_state_from_live_branch(pw)
    print(
        f"[{now_cn().isoformat()}] Starting Stock Anomaly Cloud Patrol: iterations={iterations}, "
        f"interval={interval_sec}s, restored_prev={prev_state is not None}",
        flush=True,
    )

    if not force and is_preopen_warmup_window(now_cn()):
        target_open = now_cn().replace(hour=8, minute=30, second=5, microsecond=0)
        wait_sec = max(0, int((target_open - now_cn()).total_seconds()))
        print(f"[{now_cn().isoformat()}] Pre-open warm-up runner acquired early; waiting {wait_sec}s until 08:30 CST trading window...", flush=True)
        time.sleep(wait_sec)

    for idx in range(iterations):
        t0 = time.time()
        cur_dt = now_cn()
        if idx > 0 and not force and not is_trading_window(cur_dt):
            print(f"[{cur_dt.isoformat()}] Outside A/HK trading window (08:30–16:25 CST Mon-Fri); ending patrol shift cleanly.", flush=True)
            break

        try:
            remote_latest = restore_prev_state_from_live_branch(pw)
            if remote_latest is not None:
                prev_state = remote_latest
            state = collect_cloud_state(passcode=pw, prev_state=prev_state)
            prev_state = state
            enc_obj = encrypt_json(state, pw)
            enc_str = json.dumps(enc_obj, ensure_ascii=False)
            pushed = publish_encrypted_live_branch(enc_str)
            print(
                f"[{now_cn().strftime('%H:%M:%S')}] Tick {idx+1}/{iterations}: pool={state['poolCount']}, "
                f"anomalies={state['activeAnomalyCount']}, inStrike={state['inStrikeCount']}, "
                f"history={len(state['alertHistory'])}, pushed_live={pushed}",
                flush=True,
            )
        except Exception as exc:
            print(f"[{now_cn().isoformat()}] Tick {idx+1}/{iterations} transient error ({type(exc).__name__}): {exc}", flush=True)

        if idx + 1 < iterations:
            if not force and not is_trading_window(now_cn()):
                print(f"[{now_cn().isoformat()}] Trading session closed; ending shift cleanly.", flush=True)
                break
            elapsed = time.time() - t0
            sleep_s = max(15.0, float(interval_sec) - elapsed)
            time.sleep(sleep_s)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--iterations", type=int, default=1)
    ap.add_argument("--interval-sec", type=int, default=300)
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    run_patrol(max(1, args.iterations), args.interval_sec, force=args.force)


if __name__ == "__main__":
    main()
