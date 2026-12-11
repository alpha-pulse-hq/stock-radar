# -*- coding: utf-8 -*-
"""
AES-256-GCM + PBKDF2-HMAC-SHA256 End-to-End Encryption Vault.
100% compatible with Chrome native WebCrypto API (`window.crypto.subtle`).
Ensures zero plaintext stock pool, strike prices, or alert history ever appear in GitHub repo or GitHub Pages HTML.
"""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import os
import pathlib
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

PROJECT_ROOT = pathlib.Path(__file__).resolve().parent.parent
LOCAL_PASS_FILE = PROJECT_ROOT / ".local_passcode"
PBKDF2_ITERATIONS = 150_000
UI_BUILD_VERSION = "2026.12.11.v5"


def get_passcode(explicit: str | None = None) -> str:
    if explicit and explicit.strip():
        return explicit.strip()
    env_p = os.environ.get("STOCK_RADAR_PASSCODE", "").strip()
    if env_p:
        return env_p
    if LOCAL_PASS_FILE.exists():
        p = LOCAL_PASS_FILE.read_text(encoding="utf-8").strip()
        if p:
            return p
    return "8888"


def derive_key(passcode: str, salt: bytes, iterations: int = PBKDF2_ITERATIONS) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", passcode.encode("utf-8"), salt, iterations, dklen=32)


def encrypt_json(payload: Any, passcode: str) -> dict[str, Any]:
    raw_bytes = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    salt = os.urandom(16)
    iv = os.urandom(12)
    key = derive_key(passcode, salt, PBKDF2_ITERATIONS)
    ct_with_tag = AESGCM(key).encrypt(iv, raw_bytes, None)
    now_iso = dt.datetime.now(dt.timezone(dt.timedelta(hours=8))).isoformat(timespec="seconds")
    return {
        "v": 1,
        "alg": "AES-256-GCM",
        "kdf": "PBKDF2-SHA256",
        "iter": PBKDF2_ITERATIONS,
        "salt": base64.b64encode(salt).decode("ascii"),
        "iv": base64.b64encode(iv).decode("ascii"),
        "ct": base64.b64encode(ct_with_tag).decode("ascii"),
        "updatedAt": now_iso,
        "uiVersion": UI_BUILD_VERSION,
    }


def decrypt_json(envelope: dict[str, Any], passcode: str) -> Any:
    salt = base64.b64decode(envelope["salt"])
    iv = base64.b64decode(envelope["iv"])
    ct = base64.b64decode(envelope["ct"])
    iters = int(envelope.get("iter") or PBKDF2_ITERATIONS)
    key = derive_key(passcode, salt, iters)
    plain_bytes = AESGCM(key).decrypt(iv, ct, None)
    return json.loads(plain_bytes.decode("utf-8"))
