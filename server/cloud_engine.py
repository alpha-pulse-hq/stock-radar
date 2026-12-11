# -*- coding: utf-8 -*-
"""
Zero-Gangtise Cloud & Local 5-Minute Stock Pool Anomaly Engine.
- Decrypts `data/exposure_map.enc.json` in memory using `STOCK_RADAR_PASSCODE` (falls back to local `build_map()` only on local PC).
- Fetches batch real-time quotes (`qt.gtimg.cn`) for all pool stocks + same-niche peers + market benchmarks.
- Computes daily % move, 5-minute rapid move (`delta5mPct`), peer divergence, and live Buy-Side IC Strike-Zone / Odds metrics.
- Automatically harvests overseas English RSS (Google News + Bing News) + Chinese News + Official Exchange Filings for triggered stocks,
  auto-translates English headlines to Chinese, synthesizes structured attribution cards, and merges into persistent `alertHistory`.
"""
from __future__ import annotations

import concurrent.futures
import datetime as dt
import email.utils
import json
import os
import pathlib
import re
import sys
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from typing import Any

SERVER_DIR = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = SERVER_DIR.parent
sys.path.insert(0, str(SERVER_DIR))
sys.path.insert(0, str(PROJECT_ROOT))

from crypto_vault import decrypt_json, get_passcode  # noqa: E402

TZ_CN = dt.timezone(dt.timedelta(hours=8))
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

ENC_MAP_FILE = PROJECT_ROOT / "data" / "exposure_map.enc.json"
ENC_SEED_HIST_FILE = PROJECT_ROOT / "data" / "seed_history.enc.json"


def _sf(val: Any, default: float = 0.0) -> float:
    try:
        return float(val)
    except Exception:
        return default


def now_cn() -> dt.datetime:
    return dt.datetime.now(TZ_CN)


def load_exposure_map_secure(passcode: str) -> dict[str, Any]:
    if ENC_MAP_FILE.exists():
        env = json.loads(ENC_MAP_FILE.read_text(encoding="utf-8"))
        return decrypt_json(env, passcode)
    # Local fallback on developer PC if encrypted map hasn't been generated yet
    from build_exposure_map import build_map
    return build_map()


def load_seed_history_secure(passcode: str) -> list[dict[str, Any]]:
    if ENC_SEED_HIST_FILE.exists():
        try:
            env = json.loads(ENC_SEED_HIST_FILE.read_text(encoding="utf-8"))
            res = decrypt_json(env, passcode)
            return res if isinstance(res, list) else []
        except Exception:
            return []
    return []


def fetch_batch_quotes(symbols: list[str]) -> dict[str, dict[str, Any]]:
    uniq = sorted({s for s in symbols if s})
    out: dict[str, dict[str, Any]] = {}
    chunk_size = 55
    for i in range(0, len(uniq), chunk_size):
        chunk = uniq[i : i + chunk_size]
        url = "https://qt.gtimg.cn/q=" + ",".join(chunk)
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            raw = urllib.request.urlopen(req, timeout=8).read().decode("gbk", errors="ignore")
        except Exception:
            continue
        for line in raw.splitlines():
            if "=" not in line or "~" not in line:
                continue
            lhs, rhs = line.split("=", 1)
            sym = lhs.strip().replace("v_", "")
            parts = rhs.strip().strip('";').split("~")
            if len(parts) < 35:
                continue
            px = _sf(parts[3])
            prev = _sf(parts[4])
            chg_pct = _sf(parts[32])
            if px <= 0 and prev > 0:
                px = prev
                chg_pct = 0.0
            out[sym] = {
                "symbol": sym,
                "name": parts[1].strip(),
                "codeRaw": parts[2].strip(),
                "price": px,
                "prevClose": prev,
                "open": _sf(parts[5]),
                "high": _sf(parts[33]),
                "low": _sf(parts[34]),
                "chgPct": chg_pct,
                "quoteTime": parts[30].strip(),
            }
    return out


def extract_quote_date(qt_str: str) -> str:
    m = re.match(r"^(\d{4})[-/]?(\d{2})[-/]?(\d{2})", str(qt_str or "").strip())
    if m:
        return f"{m.group(1)}-{m.group(2)}-{m.group(3)}"
    return ""


def resolve_intraday_first_trigger_iso(
    quote_sym: str,
    day_fmt: str,
    prev_close: float,
    sz: float,
    bf: float,
    abs_pct: float,
    is_down_event: bool,
    fallback_iso: str,
) -> str:
    """Query 1-minute intraday series to pinpoint the exact Beijing Time minute when the stock first breached its threshold."""
    if not quote_sym or prev_close <= 0:
        return fallback_iso
    url = f"https://ifzq.gtimg.cn/appstock/app/minute/query?code={urllib.parse.quote(quote_sym)}"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        raw = urllib.request.urlopen(req, timeout=5).read().decode("utf-8", errors="ignore")
        obj = json.loads(raw)
        mdata = (((obj.get("data") or {}).get(quote_sym) or {}).get("data") or {}).get("data") or []
        if not mdata:
            return fallback_iso
        pts: list[tuple[str, float]] = []
        for r in mdata:
            ps = str(r).split()
            if len(ps) >= 2 and len(ps[0]) == 4 and ps[0].isdigit():
                pts.append((ps[0], _sf(ps[1])))
        if not pts:
            return fallback_iso

        # 1. Exact minute breach of strikeZone, bearFloor, +/-abs_pct, or 2% 5-min jump
        for idx, (hhmm, px_m) in enumerate(pts):
            if px_m <= 0:
                continue
            chg_m = (px_m - prev_close) / prev_close * 100.0
            if is_down_event:
                if (sz > 0 and prev_close > sz and px_m <= sz) or (chg_m <= -abs_pct) or (bf > 0 and px_m <= bf * 1.02 and chg_m <= -1.5):
                    return f"{day_fmt}T{hhmm[:2]}:{hhmm[2:]}:00+08:00"
            else:
                if chg_m >= abs_pct:
                    return f"{day_fmt}T{hhmm[:2]}:{hhmm[2:]}:00+08:00"
            if idx >= 5 and pts[idx - 5][1] > 0:
                d5 = (px_m - pts[idx - 5][1]) / pts[idx - 5][1] * 100.0
                if (is_down_event and d5 <= -2.0) or (not is_down_event and d5 >= 2.0):
                    return f"{day_fmt}T{hhmm[:2]}:{hhmm[2:]}:00+08:00"

        # 2. If triggered by an intra-minute tick high/low (e.g. +3.61% peak between minute closes), use the peak/trough minute
        best_hhmm = min(pts, key=lambda x: x[1])[0] if is_down_event else max(pts, key=lambda x: x[1])[0]
        return f"{day_fmt}T{best_hhmm[:2]}:{best_hhmm[2:]}:00+08:00"
    except Exception:
        return fallback_iso


def parse_pubdate_cn(pd_str: str) -> tuple[str, float]:
    if not pd_str:
        return "", 0.0
    try:
        pdt = email.utils.parsedate_to_datetime(pd_str)
        if pdt.tzinfo is None:
            pdt = pdt.replace(tzinfo=dt.timezone.utc)
        pdt_cn = pdt.astimezone(TZ_CN)
        return pdt_cn.strftime("%m-%d %H:%M"), pdt_cn.timestamp()
    except Exception:
        return pd_str[:16], 0.0


NOISE_TITLE_RE = re.compile(
    r"(Stock Price,\s*News,\s*Quote|Stock Chart|Stock Quote|Quote & Summary|Share Price Today)",
    re.I,
)


def fetch_google_rss(query: str, lang: str = "en", max_items: int = 4, max_age_hours: int = 192) -> list[dict[str, Any]]:
    win = "7d" if max_age_hours > 90 else "3d"
    q_enc = urllib.parse.quote(f"{query} when:{win}")
    if lang == "en":
        url = f"https://news.google.com/rss/search?q={q_enc}&hl=en-US&gl=US&ceid=US:en"
    else:
        url = f"https://news.google.com/rss/search?q={q_enc}&hl=zh-CN&gl=CN&ceid=CN:zh-Hans"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        raw = urllib.request.urlopen(req, timeout=7).read()
        root = ET.fromstring(raw)
        items: list[dict[str, Any]] = []
        min_ts = now_cn().timestamp() - max_age_hours * 3600
        for it in root.findall(".//item"):
            title = (it.findtext("title") or "").strip()
            if NOISE_TITLE_RE.search(title):
                continue
            pd_raw = (it.findtext("pubDate") or "").strip()
            pd_cn, ts = parse_pubdate_cn(pd_raw)
            if ts > 0 and ts < min_ts:
                continue
            src = (it.findtext("source") or f"GoogleNews-{lang.upper()}").strip()
            clean_title = re.sub(r"\s+-\s+[^-]+$", "", title).strip() or title
            if NOISE_TITLE_RE.search(clean_title):
                continue
            items.append(
                {
                    "title": clean_title,
                    "source": src,
                    "timeCn": pd_cn,
                    "ts": ts,
                    "lang": lang,
                    "link": (it.findtext("link") or "").strip(),
                }
            )
            if len(items) >= max_items:
                break
        return items
    except Exception:
        return []


def fetch_bing_rss(query: str, max_items: int = 3, max_age_hours: int = 192) -> list[dict[str, Any]]:
    q_enc = urllib.parse.quote(query)
    url = f"https://www.bing.com/news/search?q={q_enc}&format=rss"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        raw = urllib.request.urlopen(req, timeout=7).read()
        root = ET.fromstring(raw)
        items: list[dict[str, Any]] = []
        min_ts = now_cn().timestamp() - max_age_hours * 3600
        for it in root.findall(".//item"):
            title = (it.findtext("title") or "").strip()
            if NOISE_TITLE_RE.search(title):
                continue
            pd_raw = (it.findtext("pubDate") or "").strip()
            pd_cn, ts = parse_pubdate_cn(pd_raw)
            if ts > 0 and ts < min_ts:
                continue
            has_zh = len(re.findall(r"[\u4e00-\u9fff]", title)) >= 2
            items.append(
                {
                    "title": title,
                    "source": "BingNews",
                    "timeCn": pd_cn,
                    "ts": ts,
                    "lang": "zh" if has_zh else "en",
                    "link": (it.findtext("link") or "").strip(),
                }
            )
            if len(items) >= max_items:
                break
        return items
    except Exception:
        return []


def translate_en_titles_to_zh(titles: list[str]) -> dict[str, str]:
    uniq = [t for t in dict.fromkeys(titles) if t and len(re.findall(r"[\u4e00-\u9fff]", t)) < 3]
    if not uniq:
        return {}
    out: dict[str, str] = {}
    try:
        qs = "&".join(f"q={urllib.parse.quote(t[:220])}" for t in uniq[:12])
        url = f"https://clients5.google.com/translate_a/t?client=dict-chrome-ex&sl=en&tl=zh-CN&{qs}"
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        data = json.loads(urllib.request.urlopen(req, timeout=9).read().decode("utf-8", errors="ignore"))
        if isinstance(data, list):
            if len(uniq[:12]) == 1 and data and isinstance(data[0], str):
                out[uniq[0]] = data[0].strip()
            elif len(data) == len(uniq[:12]):
                for orig, tr in zip(uniq[:12], data):
                    zh = tr[0] if isinstance(tr, list) and tr else str(tr)
                    if zh:
                        out[orig] = zh.strip()
    except Exception:
        pass
    return out


def fetch_eastmoney_announcements(code: str, max_items: int = 3) -> list[dict[str, str]]:
    c = code.upper()
    num = c.split(".")[0]
    ann_type = "HK" if c.endswith(".HK") else "A"
    if ann_type == "HK":
        num = num.zfill(5)
    url = (
        f"https://np-anotice-stock.eastmoney.com/api/security/ann"
        f"?sr=-1&page_size={max_items}&page_index=1&ann_type={ann_type}&stock_list={num}"
    )
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        raw = urllib.request.urlopen(req, timeout=6).read().decode("utf-8", errors="ignore")
        obj = json.loads(raw)
        rows = (obj.get("data") or {}).get("list") or []
        cutoff_date = (now_cn() - dt.timedelta(days=10)).strftime("%Y-%m-%d")
        out: list[dict[str, str]] = []
        for r in rows[:max_items]:
            nd = str(r.get("notice_date", ""))[:10]
            out.append(
                {
                    "date": nd,
                    "isRecent": nd >= cutoff_date,
                    "title": str(r.get("title", "")).strip(),
                }
            )
        return out
    except Exception:
        return []


def compute_live_ic(st: dict[str, Any], px: float) -> dict[str, Any]:
    tb = _sf(st.get("targetBase"))
    sz = _sf(st.get("strikeZone"))
    bf = _sf(st.get("bearFloor"))
    tu = _sf(st.get("targetBull"))
    dps = _sf(st.get("dpsN12m"))
    bby = _sf(st.get("buybackYieldPct")) / 100.0
    if px <= 0 or tb <= 0:
        return {}
    up_pct = ((tb - px + dps) / px + bby) * 100.0
    dn_pct = ((px - bf) / px) * 100.0 if bf > 0 else 0.0
    eff_dn = max(8.0, dn_pct)
    odds = round(max(0.0, up_pct) / eff_dn, 2) if up_pct > 0 else 0.0
    dist_to_strike = round((px - sz) / sz * 100.0, 2) if sz > 0 else None
    return {
        "targetBase": tb,
        "strikeZone": sz,
        "bearFloor": bf,
        "targetBull": tu,
        "dpsN12m": dps,
        "inStrikeZone": bool(sz > 0 and px <= sz),
        "distToStrikePct": dist_to_strike,
        "upsideInclDivPct": round(up_pct, 2),
        "downsideToBearPct": round(-dn_pct, 2),
        "liveOddsRatio": odds,
    }


_CACHED_GEMINI_MODELS: list[str] = []
_WORKING_GEMINI_MODEL: str = ""
_LAST_GEMINI_DIAG: str = ""
_SEARCH_TOOL_COOLDOWN_UNTIL: dict[str, float] = {}


def discover_gemini_flash_models(api_key: str) -> list[str]:
    global _CACHED_GEMINI_MODELS, _LAST_GEMINI_DIAG
    if _CACHED_GEMINI_MODELS:
        return _CACHED_GEMINI_MODELS

    # Prioritize proven Free-Tier-generous models first before newer restricted 3.8+ variants
    preferred = [
        "gemini-2.5-flash",
        "gemini-2.5-flash-lite",
        "gemini-flash-latest",
        "gemini-flash-lite-latest",
        "gemini-2.0-flash",
    ]
    candidates: list[str] = []
    try:
        url = f"https://generativelanguage.googleapis.com/v1beta/models?key={urllib.parse.quote(api_key)}&pageSize=100"
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        data = json.loads(urllib.request.urlopen(req, timeout=10).read().decode("utf-8", errors="ignore"))
        avail_set: set[str] = set()
        other_flash: list[str] = []
        for m in data.get("models", []):
            methods = m.get("supportedGenerationMethods") or []
            if "generateContent" not in methods:
                continue
            nm = str(m.get("name", "")).replace("models/", "")
            low = nm.lower()
            if "gemini" not in low or "flash" not in low:
                continue
            if any(skip in low for skip in ("tts", "image", "audio", "live", "vision", "embedding", "8b", "1.5")):
                continue
            avail_set.add(nm)
            if "preview" not in low and "exp" not in low:
                other_flash.append(nm)

        for p in preferred:
            if p in avail_set and p not in candidates:
                candidates.append(p)
        for o in sorted(other_flash):
            if o not in candidates:
                candidates.append(o)
    except Exception as exc:
        _LAST_GEMINI_DIAG = f"list_models_err:{type(exc).__name__}"

    if not candidates:
        candidates = preferred[:4]
    _CACHED_GEMINI_MODELS = candidates[:8]
    return _CACHED_GEMINI_MODELS


def call_gemini_grounded_attribution(
    item: dict[str, Any],
    st: dict[str, Any],
    peer_summary: str,
    en_leads: list[dict[str, Any]],
    zh_leads: list[dict[str, Any]],
    anns: list[dict[str, Any]],
) -> dict[str, Any] | None:
    """Call active Gemini Flash model with native Google Search Grounding (`googleSearch`), falling back cleanly across models."""
    global _LAST_GEMINI_DIAG, _WORKING_GEMINI_MODEL
    if os.environ.get("SKIP_GEMINI_LIVE") == "1":
        return None
    api_key = (os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY") or "").strip()
    if not api_key:
        return None

    today_str = now_cn().strftime("%Y-%m-%d %H:%M")
    en_ctx = "\n".join(f"- [{x['source']} {x['timeCn']}] {x['title']}" for x in en_leads[:5]) or "暂无预抓英文RSS"
    zh_ctx = "\n".join(f"- [{x['source']} {x['timeCn']}] {x['title']}" for x in zh_leads[:4]) or "暂无预抓中文RSS"
    ann_ctx = "\n".join(f"- [{x['date']}] {x['title']}" for x in anns[:3]) or "近10日无异常公告"

    prompt = f"""当前北京时间：{today_str}。你是一名顶级跨境买方投研总监。
监控池核心股票【{st['name']} ({st['code']})】盘中触发异动（触发信号：{', '.join(item.get('triggers', []))}）：当前现价 {item['price']}（现涨跌幅 {item['chgPct']:+.2f}%），今日盘中最高 {item.get('high', item['price'])}（{item.get('highChgPct', item['chgPct']):+.2f}%）、盘中最低 {item.get('low', item['price'])}（{item.get('lowChgPct', item['chgPct']):+.2f}%），5分钟变动 {item.get('delta5mPct',0):+.2f}%。
盘面同行对比：{peer_summary}。
该股已知核心业务与海外政策/产业链敏感点：{st.get('exposureNote','')}
我方深度研究核心逻辑：{st.get('coreThesis','')[:220]}
我方估值坐标：12M基准目标价 {item['ic'].get('targetBase')}，黄金击球线 ≤{item['ic'].get('strikeZone')}，悲观底 {item['ic'].get('bearFloor')}，实时含息空间 {item['ic'].get('upsideInclDivPct')}%，实时赔率 {item['ic'].get('liveOddsRatio')}:1。清仓红线：{st.get('killSwitch','')[:140]}

预抓取线索（供参考，务必用 Google Search 补充深挖）：
英文线索：
{en_ctx}
中文线索：
{zh_ctx}
最新公告：
{ann_ctx}

请务必调用 Google Search 深入检索过去 1–14 天内与【{st['name']} / {st['code']}】及其海外政策监管、法案死线倒计时（如美国国会信函、白宫OMB名单窗口、财政部COINS规则、欧盟法案关税、集采招采、行业权威媒体如 BioSpace/FierceBiotech/Endpoints/Bloomberg/Reuters 等）相关的外网英文与中文一手动态，并解释为何该股与同行出现上述共振或分化。若确无任何公开事件，如实说明属资金面/调仓波动，严禁编造。

请严格按以下 3 个标签输出精炼中文（总字数控制在 260 字以内，不要多余寒暄）：
[CAUSE]直接点明1-2个最核心的外网悬念/隔夜新动态/国内催化及时间节点，并一句话解释与同行的分化或共振原因[/CAUSE]
[IMPACT]对照我方深度研究底稿与击球价({item['ic'].get('strikeZone')})、实时赔率({item['ic'].get('liveOddsRatio')}:1)，定性是短期事件避险/情绪错杀可击球，还是伤及基本盘，给出明确操作建议[/IMPACT]
[SOURCES]列出核实的2-4个具体信源媒体或机构名称，用 / 分隔[/SOURCES]"""

    models = ([_WORKING_GEMINI_MODEL] if _WORKING_GEMINI_MODEL else []) + [
        m for m in discover_gemini_flash_models(api_key) if m != _WORKING_GEMINI_MODEL
    ]
    now_epoch = now_cn().timestamp()
    # Pass 1: Full Google Search Grounding (`tools: [{"googleSearch": {}}]`), skipping models on 30m search-tool quota cooldown so 0 RPM is wasted
    # Pass 2: Pure LLM synthesis fallback using freshly harvested EN/ZH RSS + Official Filings
    for use_search in (True, False):
        for idx_m, model_name in enumerate(models):
            if use_search:
                if _SEARCH_TOOL_COOLDOWN_UNTIL.get(model_name, 0.0) > now_epoch:
                    continue
                # Try at most top 2 models for search grounding per call to avoid burning 5 RPM on 429s
                if idx_m >= 2:
                    break
            payload_dict: dict[str, Any] = {
                "contents": [{"role": "user", "parts": [{"text": prompt}]}],
                "generationConfig": {"temperature": 0.2},
            }
            if use_search:
                payload_dict["tools"] = [{"googleSearch": {}}]
            body_bytes = json.dumps(payload_dict, ensure_ascii=False).encode("utf-8")
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{model_name}:generateContent?key={urllib.parse.quote(api_key)}"
            try:
                req = urllib.request.Request(url, data=body_bytes, headers={"Content-Type": "application/json", "User-Agent": UA})
                resp_raw = urllib.request.urlopen(req, timeout=38).read().decode("utf-8", errors="ignore")
                resp = json.loads(resp_raw)
                cand = (resp.get("candidates") or [{}])[0]
                parts = (cand.get("content") or {}).get("parts") or []
                full_txt = "\n".join(str(p.get("text", "")) for p in parts if p.get("text") and not p.get("thought")).strip()
                if not full_txt:
                    _LAST_GEMINI_DIAG = f"empty_parts:{model_name}:{cand.get('finishReason','')}"
                    continue

                m_cause = re.search(r"\[CAUSE\]([\s\S]*?)\[/CAUSE\]", full_txt)
                m_imp = re.search(r"\[IMPACT\]([\s\S]*?)\[/IMPACT\]", full_txt)
                m_src = re.search(r"\[SOURCES\]([\s\S]*?)\[/SOURCES\]", full_txt)
                cause_txt = (m_cause.group(1).strip() if m_cause else full_txt[:380]).replace("\n", " ")
                imp_txt = (m_imp.group(1).strip() if m_imp else "").replace("\n", " ")
                src_txt = (m_src.group(1).strip() if m_src else "").replace("\n", " ")

                g_meta = cand.get("groundingMetadata") or {}
                g_chunks = g_meta.get("groundingChunks") or []
                g_links: list[dict[str, str]] = []
                for ch in g_chunks[:6]:
                    w = ch.get("web") or {}
                    if w.get("uri"):
                        g_links.append({"title": w.get("title") or "Google Grounded Source", "link": w["uri"]})

                _WORKING_GEMINI_MODEL = model_name
                tag_prefix = "✨ [Gemini 联网多跳溯源]" if use_search else "✨ [Gemini 智能归因合成]"
                _LAST_GEMINI_DIAG = f"ok:{model_name}:search={use_search}"
                return {
                    "model": model_name,
                    "cause": f"{tag_prefix} {cause_txt}",
                    "impact": imp_txt,
                    "source": src_txt or f"Gemini ({model_name})",
                    "groundedLinks": g_links,
                    "cachedAtTs": int(now_cn().timestamp()),
                    "cachedAtChgPct": item["chgPct"],
                }
            except urllib.error.HTTPError as he:
                err_body = ""
                try:
                    err_body = he.read().decode("utf-8", errors="ignore")[:240]
                except Exception:
                    pass
                if use_search and he.code in (400, 403, 404, 429):
                    _SEARCH_TOOL_COOLDOWN_UNTIL[model_name] = now_epoch + 1800.0
                _LAST_GEMINI_DIAG = f"http_{he.code}:{model_name}:s={use_search}:{err_body}"
                continue
            except Exception as exc:
                _LAST_GEMINI_DIAG = f"err:{model_name}:{type(exc).__name__}"
                continue
    return None


def attribute_single_anomaly(
    item: dict[str, Any],
    st: dict[str, Any],
    cached_prev_alert: dict[str, Any] | None = None,
) -> dict[str, Any]:
    en_leads: list[dict[str, Any]] = []
    zh_leads: list[dict[str, Any]] = []
    seen: set[str] = set()

    per_query_buckets: list[list[dict[str, Any]]] = []
    for q in st.get("enQueries", [])[:4]:
        q_hits = fetch_google_rss(q, lang="en", max_items=3) + fetch_bing_rss(q, max_items=2)
        q_hits.sort(key=lambda x: -x.get("ts", 0))
        bucket: list[dict[str, Any]] = []
        for hit in q_hits:
            k = hit["title"][:45].lower()
            if k and k not in seen:
                seen.add(k)
                bucket.append(hit)
        if bucket:
            per_query_buckets.append(bucket)

    # Round-robin across distinct query buckets first so multi-thread catalysts (e.g. BIOSECURE + COINS Act) both appear in top 3!
    for round_idx in range(3):
        for b in per_query_buckets:
            if round_idx < len(b):
                en_leads.append(b[round_idx])

    zh_qs = [f"{st['name']} 异动 OR 大跌 OR 大涨"] + list(st.get("zhQueries", [])[:2])
    for q in zh_qs[:3]:
        for hit in fetch_google_rss(q, lang="zh", max_items=3) + fetch_bing_rss(q, max_items=2):
            k = hit["title"][:40].lower()
            if k and k not in seen:
                seen.add(k)
                zh_leads.append(hit)

    zh_leads.sort(key=lambda x: -x.get("ts", 0))
    en_leads = en_leads[:6]
    zh_leads = zh_leads[:5]

    tr_map = translate_en_titles_to_zh([x["title"] for x in en_leads])
    for x in en_leads:
        x["titleZh"] = tr_map.get(x["title"], x["title"])

    anns = fetch_eastmoney_announcements(st["code"], max_items=3)
    recent_anns = [a for a in anns if a.get("isRecent")]

    # Synthesize clear Chinese Cause + Buy-Side Verdict
    chg = item["chgPct"]
    px = item["price"]
    ic = item["ic"]
    peers_txt = "、".join(f"{p['name']}{p['chgPct']:+.1f}%" for p in item["peersDetail"][:4]) or "无直接A/H同业"
    peer_summary = f"同行均值 {item['peerAvgChgPct']:+.2f}%（偏离 {item['relVsPeersPct']:+.2f}pct｜{peers_txt}）"

    cause_parts: list[str] = []
    sources_used: list[str] = []

    risk_ann = next(
        (a for a in recent_anns if any(w in a["title"] for w in ("减持", "立案", "调查", "警示", "下修", "亏损", "终止", "诉讼", "质押", "问询"))),
        None,
    )
    pos_ann = next(
        (a for a in recent_anns if any(w in a["title"] for w in ("预增", "回购", "增持", "中标", "分红", "获批", "增长", "合同"))),
        None,
    )

    if risk_ann:
        cause_parts.append(f"【公司公告触发】{risk_ann['date']} 披露《{risk_ann['title']}》")
        sources_used.append("交易所官方公告")
    elif pos_ann and chg > 0:
        cause_parts.append(f"【公司公告催化】{pos_ann['date']} 披露《{pos_ann['title']}》")
        sources_used.append("交易所官方公告")

    if en_leads:
        for idx_e, ld in enumerate(en_leads[:3]):
            zh_t = ld.get("titleZh") or ld["title"]
            tag_e = "【海外一手信源】" if idx_e == 0 else "【外媒交叉线索】"
            cause_parts.append(f"{tag_e}{ld['source']} ({ld['timeCn']})：{zh_t}")
            sources_used.append(ld["source"])

    # Pick relevant Chinese lead (prefer ones mentioning stock name or sector keywords)
    rel_zh = [z for z in zh_leads if st["name"][:2] in z["title"] or any(w in z["title"] for w in st.get("zhQueries", [""])[0].split()[:3])]
    pick_zh = (rel_zh or zh_leads)[:1]
    if pick_zh:
        z0 = pick_zh[0]
        cause_parts.append(f"【国内资讯线索】{z0['source']} ({z0['timeCn']})：{z0['title']}")
        sources_used.append(z0["source"])

    if not recent_anns:
        cause_parts.append("【公告排查】近10日无突发异常公告")
    elif not risk_ann and not pos_ann:
        cause_parts.append(f"【近期常规公告】{recent_anns[0]['date']}《{recent_anns[0]['title'][:36]}》")

    if not en_leads and not rel_zh and not risk_ann and not pos_ann:
        if abs(item["peerAvgChgPct"]) >= 1.6:
            cause_parts.insert(0, "【板块资金共振】同生态位可比公司同步异动，属行业风格/机构篮子调仓共振")
        else:
            cause_parts.insert(0, "【资金面波动】暂未检出确切公开突发利空/利好，倾向机构席位调仓或流动性波动")

    # Buy-Side Verdict (`strike` | `watch` | `risk`)
    ccy_u = "港元" if st["code"].endswith(".HK") else "元"
    sz = _sf(ic.get("strikeZone"))
    tb = _sf(ic.get("targetBase"))
    bf = _sf(ic.get("bearFloor"))
    odds = _sf(ic.get("liveOddsRatio"))
    up_pct = _sf(ic.get("upsideInclDivPct"))
    lo_px = _sf(item.get("low")) or px
    hi_px = _sf(item.get("high")) or px
    lo_chg = _sf(item.get("lowChgPct"), chg)
    hi_chg = _sf(item.get("highChgPct"), chg)
    trig_joined = " ".join(item.get("triggers") or [])
    touched_strike_intraday = bool(sz > 0 and lo_px > 0 and lo_px <= sz and item["prevClose"] > sz)

    if risk_ann or (bf > 0 and lo_px < bf * 0.97 and lo_chg <= -3.5):
        verdict = "risk"
        verdict_label = "风险预警 · 核查止损红线"
        impact = (
            f"现价 {px:.2f}{ccy_u}（日内最低 {lo_px:.2f}{ccy_u}）伴随负面事件或跌穿悲观底线（{bf:.2f}{ccy_u}），请立即对照清仓红线核查：{st.get('killSwitch','')[:95]}"
        )
    elif ic.get("inStrikeZone") and (chg < 0 or touched_strike_intraday):
        verdict = "strike"
        is_fresh = item["prevClose"] > sz
        verdict_label = "情绪错杀 · 新跌入黄金击球区" if is_fresh else "黄金击球区内再下探 · 高赔率窗口"
        impact = (
            f"基本面暴露辨析：{st.get('exposureNote','')[:88]}｜"
            f"现价 {px:.2f}{ccy_u} ≤ 黄金击球锚 {sz:.2f}{ccy_u}（日内最低 {lo_px:.2f}{ccy_u}，12M基准目标 {tb:.2f}{ccy_u}），"
            f"实时含息空间 {up_pct:+.1f}%，不对称赔率升至 {odds:.2f} : 1。"
        )
    elif touched_strike_intraday and px > sz:
        verdict = "strike"
        verdict_label = "盘中触达击球区 · 探底回升"
        impact = (
            f"今日盘中最低下探 {lo_px:.2f}{ccy_u} 已刺破黄金击球锚 ≤{sz:.2f}{ccy_u}（现回升至 {px:.2f}{ccy_u}，12M基准目标 {tb:.2f}{ccy_u}），"
            f"当前含息空间 {up_pct:+.1f}%（赔率 {odds:.2f}:1）；若盘中二次回踩 ≤{sz:.2f}{ccy_u} 可按计划分批击球。"
        )
    elif (chg >= 3.5 or hi_chg >= 3.5) and tb > 0 and hi_px >= tb * 0.98:
        verdict = "watch"
        verdict_label = "冲高触达目标锚 · 切忌追高"
        impact = (
            f"盘中最高 {hi_px:.2f}{ccy_u}（现价 {px:.2f}{ccy_u}）已触达/逼近深度库 12M 基准目标价 {tb:.2f}{ccy_u}（实时含息空间 {up_pct:+.1f}%，赔率 {odds:.2f}:1），"
            f"风险收益比不支持追涨，持仓可逢高分批兑现波段。"
        )
    elif chg < 0 or any(k in trig_joined for k in ("大跌", "急跌", "下探", "熊底")):
        verdict = "watch"
        gap_txt = f"距黄金击球锚 ≤{sz:.2f}{ccy_u} 尚差 {((px-sz)/px*100):.1f}%" if sz > 0 and px > sz else ""
        verdict_label = "下跌溯源 · 持仓观察静待击球"
        impact = (
            f"基本面暴露辨析：{st.get('exposureNote','')[:85]}｜"
            f"现价 {px:.2f}{ccy_u}（日内最低 {lo_px:.2f}{ccy_u}，{gap_txt}，实时赔率 {odds:.2f}:1），未触及止损红线，耐心等待击球价再加仓。"
        )
    else:
        verdict = "watch"
        verdict_label = "盘中冲高异动 · 持仓享受修复" if hi_chg >= 3.5 and chg < 3.5 else "景气异动上行 · 持仓享受修复"
        impact = (
            f"盘中最高摸至 {hi_px:.2f}{ccy_u}（{hi_chg:+.2f}%），现价 {px:.2f}{ccy_u} 距 12M 基准目标价 {tb:.2f}{ccy_u} 仍有 {up_pct:+.1f}% 含息空间（赔率 {odds:.2f}:1），核心逻辑兑现中。"
        )

    ts_now = now_cn()
    day_fmt = extract_quote_date(item.get("quoteTime", "")) or ts_now.strftime("%Y-%m-%d")

    is_down_event = bool(
        touched_strike_intraday
        or any(k in trig_joined for k in ("击球", "大跌", "急跌", "下探", "熊底"))
        or (chg < 0 and "冲高" not in trig_joined and "大涨" not in trig_joined)
    )
    alert_id = f"{day_fmt}_{st['code']}_{'DN' if is_down_event else 'UP'}"
    fallback_iso = ts_now.isoformat(timespec="seconds")
    prev_first_ts = str((cached_prev_alert or {}).get("firstTriggeredAt") or "").strip()
    if prev_first_ts and prev_first_ts.startswith(day_fmt):
        first_trig_iso = prev_first_ts
    else:
        first_trig_iso = resolve_intraday_first_trigger_iso(
            st.get("quoteSymbol", ""),
            day_fmt,
            _sf(item.get("prevClose")),
            sz,
            bf,
            3.5,
            is_down_event,
            fallback_iso,
        )
    final_cause = "；".join(cause_parts)
    final_impact = impact
    final_source = " / ".join(dict.fromkeys(sources_used)) or "实时盘面共振与交易所公告核查"
    ai_powered = False
    ai_meta: dict[str, Any] = {}

    # Check 3-hour Gemini Grounded cache first so 5-min ticks don't waste quota on the same stock
    now_ts = int(ts_now.timestamp())
    if (
        cached_prev_alert
        and cached_prev_alert.get("aiPowered")
        and (now_ts - int(cached_prev_alert.get("geminiCachedAtTs") or 0) < 3 * 3600)
        and abs(chg - _sf(cached_prev_alert.get("geminiCachedAtChgPct"))) < 2.0
    ):
        final_cause = cached_prev_alert.get("cause") or final_cause
        if cached_prev_alert.get("aiImpactRaw"):
            final_impact = f"{cached_prev_alert['aiImpactRaw']}｜最新实时赔率 {odds:.2f}:1（含息 {up_pct:+.1f}%）"
        final_source = cached_prev_alert.get("source") or final_source
        ai_powered = True
        ai_meta = {
            "aiPowered": True,
            "aiImpactRaw": cached_prev_alert.get("aiImpactRaw", ""),
            "groundedLinks": cached_prev_alert.get("groundedLinks", []),
            "geminiCachedAtTs": cached_prev_alert.get("geminiCachedAtTs"),
            "geminiCachedAtChgPct": cached_prev_alert.get("geminiCachedAtChgPct"),
        }
    else:
        gem = call_gemini_grounded_attribution(item, st, peer_summary, en_leads, zh_leads, anns)
        if gem:
            final_cause = gem["cause"]
            if gem.get("impact"):
                final_impact = gem["impact"]
            final_source = gem["source"]
            ai_powered = True
            ai_meta = {
                "aiPowered": True,
                "aiImpactRaw": gem.get("impact", ""),
                "groundedLinks": gem.get("groundedLinks", []),
                "geminiCachedAtTs": gem["cachedAtTs"],
                "geminiCachedAtChgPct": gem["cachedAtChgPct"],
            }

    return {
        "alertId": alert_id,
        "timestamp": first_trig_iso,
        "firstTriggeredAt": first_trig_iso,
        "lastUpdatedAt": fallback_iso,
        "tradeDate": day_fmt,
        "code": st["code"],
        "name": st["name"],
        "sector": st.get("sector", ""),
        "price": f"{px:.2f} {'港元' if st['code'].endswith('.HK') else '元'}",
        "priceNum": px,
        "chgPct": chg,
        "delta5mPct": item.get("delta5mPct", 0.0),
        "peerAvgChgPct": item["peerAvgChgPct"],
        "relVsPeersPct": item["relVsPeersPct"],
        "triggers": item["triggers"],
        "verdict": verdict,
        "verdictLabel": verdict_label,
        "peerSummary": peer_summary,
        "cause": final_cause,
        "impact": final_impact,
        "source": final_source,
        "icSummary": f"基准目标 {tb:.2f}｜击球 ≤{sz:.2f}｜熊底 {bf:.2f}｜实时赔率 {odds:.2f}:1",
        "enLeads": en_leads[:5],
        "zhLeads": zh_leads[:3],
        "filings": anns[:3],
        "aiPowered": ai_powered,
        **ai_meta,
    }


def collect_cloud_state(
    passcode: str | None = None,
    prev_state: dict[str, Any] | None = None,
    abs_pct: float = 3.5,
    rel_pct: float = 3.0,
    rapid_5m_pct: float = 2.0,
) -> dict[str, Any]:
    pw = get_passcode(passcode)
    exp = load_exposure_map_secure(pw)
    stocks_cfg: dict[str, dict[str, Any]] = exp["stocks"]

    prev_prices: dict[str, float] = {}
    prev_quote_dates: dict[str, str] = {}
    prev_history: list[dict[str, Any]] = []
    if prev_state and isinstance(prev_state, dict):
        prev_age_sec = 999999.0
        try:
            pf_dt = dt.datetime.fromisoformat(str(prev_state.get("fetchedAt", "")))
            prev_age_sec = abs((now_cn() - pf_dt).total_seconds())
        except Exception:
            pass
        if prev_age_sec <= 1200:
            for s in prev_state.get("pool", []):
                if s.get("code") and _sf(s.get("price")) > 0:
                    prev_prices[s["code"]] = _sf(s["price"])
                    prev_quote_dates[s["code"]] = extract_quote_date(s.get("quoteTime", ""))
        prev_history = list(prev_state.get("alertHistory") or [])
        for old_la in prev_state.get("liveAlerts") or []:
            if isinstance(old_la, dict) and old_la.get("code"):
                prev_history.append(old_la)
    if not prev_history:
        prev_history = load_seed_history_secure(pw)

    bench_syms = ["sh000300", "sz399006", "hkHSI"]
    all_syms = list(bench_syms)
    for st in stocks_cfg.values():
        all_syms.append(st["quoteSymbol"])
        all_syms.extend(st.get("peerSymbols", []))

    quotes = fetch_batch_quotes(all_syms)
    fetched_iso = now_cn().isoformat(timespec="seconds")

    benchmarks = [
        {
            "symbol": sym,
            "name": {"sh000300": "沪深300", "sz399006": "创业板指", "hkHSI": "恒生指数"}.get(sym, sym),
            "price": quotes.get(sym, {}).get("price", 0.0),
            "chgPct": quotes.get(sym, {}).get("chgPct", 0.0),
            "quoteTime": quotes.get(sym, {}).get("quoteTime", ""),
        }
        for sym in bench_syms
    ]

    all_quote_dates = [
        d for d in (extract_quote_date(q.get("quoteTime", "")) for q in quotes.values()) if d
    ]
    active_market_date = max(all_quote_dates) if all_quote_dates else now_cn().strftime("%Y-%m-%d")

    pool_rows: list[dict[str, Any]] = []
    triggered_candidates: list[dict[str, Any]] = []

    for code, st in stocks_cfg.items():
        q = quotes.get(st["quoteSymbol"])
        if not q or q["price"] <= 0:
            continue
        px = q["price"]
        prev_c = q["prevClose"]
        hi_px = q["high"] if q["high"] > 0 else px
        lo_px = q["low"] if q["low"] > 0 else px
        q_date = extract_quote_date(q["quoteTime"])
        is_stale_prev_day = bool(q_date and active_market_date and q_date < active_market_date)
        chg = 0.0 if is_stale_prev_day else q["chgPct"]
        hi_chg = (
            round((hi_px - prev_c) / prev_c * 100.0, 2)
            if (prev_c > 0 and hi_px > 0 and not is_stale_prev_day)
            else chg
        )
        lo_chg = (
            round((lo_px - prev_c) / prev_c * 100.0, 2)
            if (prev_c > 0 and lo_px > 0 and not is_stale_prev_day)
            else chg
        )
        old_5m_px = prev_prices.get(code, 0.0)
        same_q_day = (not q_date) or (not prev_quote_dates.get(code)) or (prev_quote_dates.get(code) == q_date)
        delta_5m = (
            round((px - old_5m_px) / old_5m_px * 100.0, 2)
            if (old_5m_px > 0 and same_q_day and not is_stale_prev_day)
            else 0.0
        )

        peer_rows = []
        for ps in st.get("peerSymbols", []):
            pq = quotes.get(ps)
            if pq and pq["price"] > 0:
                pq_d = extract_quote_date(pq.get("quoteTime", ""))
                p_c = 0.0 if (pq_d and active_market_date and pq_d < active_market_date) else pq["chgPct"]
                peer_rows.append({"symbol": ps, "name": pq["name"], "chgPct": p_c})
        peer_avg = round(sum(p["chgPct"] for p in peer_rows) / len(peer_rows), 2) if peer_rows else 0.0
        rel_alpha = round(chg - peer_avg, 2) if peer_rows else chg

        ic = compute_live_ic(st, px)
        sz = _sf(ic.get("strikeZone"))
        bf = _sf(ic.get("bearFloor"))

        triggers: list[str] = []
        if chg <= -abs_pct:
            triggers.append(f"大跌 {chg:+.2f}%")
        elif lo_px > 0 and lo_chg <= -abs_pct:
            triggers.append(f"盘中急跌探底 {lo_chg:+.2f}% (最低{lo_px:.2f}，现{chg:+.2f}%)")

        if chg >= abs_pct:
            triggers.append(f"大涨 {chg:+.2f}%")
        elif hi_px > 0 and hi_chg >= abs_pct:
            triggers.append(f"盘中冲高触线 {hi_chg:+.2f}% (最高{hi_px:.2f}，现{chg:+.2f}%)")

        if abs(delta_5m) >= rapid_5m_pct:
            triggers.append(f"5分钟急动 {delta_5m:+.2f}%")

        if peer_rows and abs(rel_alpha) >= rel_pct and abs(chg) >= 2.2:
            triggers.append(f"背离同行 {rel_alpha:+.2f}pct")
        elif peer_rows and (hi_chg - peer_avg >= rel_pct and hi_chg >= 2.2):
            triggers.append(f"盘中逆势领涨同行 +{hi_chg - peer_avg:.2f}pct (最高{hi_chg:+.2f}%)")
        elif peer_rows and (lo_chg - peer_avg <= -rel_pct and lo_chg <= -2.2):
            triggers.append(f"盘中跑输同行 {lo_chg - peer_avg:+.2f}pct (最低{lo_chg:+.2f}%)")

        if sz > 0 and px <= sz and prev_c > sz:
            triggers.append(f"新破击球线 ≤{sz:.2f}")
        elif sz > 0 and lo_px > 0 and lo_px <= sz and prev_c > sz:
            triggers.append(f"盘中刺破击球线 (最低{lo_px:.2f}≤{sz:.2f}，现{px:.2f})")
        elif sz > 0 and px <= sz and chg <= -2.0:
            triggers.append(f"击球区内下探 {chg:+.2f}%")
        elif sz > 0 and lo_px > 0 and lo_px <= sz and lo_chg <= -2.0:
            triggers.append(f"击球区内盘中下探 {lo_chg:+.2f}% (最低{lo_px:.2f})")

        if bf > 0 and ((px <= bf * 1.02 and chg <= -1.5) or (lo_px > 0 and lo_px <= bf * 1.02 and lo_chg <= -1.5)):
            triggers.append(f"逼近熊底 {bf:.2f}")

        row = {
            "code": code,
            "name": st["name"],
            "quoteSymbol": st["quoteSymbol"],
            "sector": st.get("sector", ""),
            "groupTag": st.get("groupTag", ""),
            "price": px,
            "prevClose": prev_c,
            "high": hi_px,
            "low": lo_px,
            "chgPct": chg,
            "highChgPct": hi_chg,
            "lowChgPct": lo_chg,
            "delta5mPct": delta_5m,
            "quoteTime": q["quoteTime"],
            "peerAvgChgPct": peer_avg,
            "relVsPeersPct": rel_alpha,
            "peersDetail": peer_rows,
            "peerSymbols": st.get("peerSymbols", []),
            "ic": ic,
            "triggers": triggers,
            "exposureNote": st.get("exposureNote", ""),
            "coreThesis": st.get("coreThesis", ""),
            "killSwitch": st.get("killSwitch", ""),
        }
        pool_rows.append(row)
        if triggers and not is_stale_prev_day:
            triggered_candidates.append(row)

    # Prioritize strike-zone & downside triggers first, then upside breakouts
    def _cand_sort_key(x: dict[str, Any]) -> tuple[int, float]:
        tj = " ".join(x.get("triggers") or [])
        is_strike_or_dn = any(w in tj for w in ("击球", "大跌", "急跌", "下探", "熊底")) or x["chgPct"] < 0
        return (0 if is_strike_or_dn else 1, x.get("lowChgPct", x["chgPct"]) if is_strike_or_dn else -x.get("highChgPct", x["chgPct"]))

    triggered_candidates.sort(key=_cand_sort_key)

    def _make_cand_aid(item: dict[str, Any], d_fmt: str) -> str:
        tj = " ".join(item.get("triggers") or [])
        sz_v = _sf((item.get("ic") or {}).get("strikeZone"))
        lo_v = _sf(item.get("low")) or _sf(item.get("price"))
        touched_sz = bool(sz_v > 0 and lo_v > 0 and lo_v <= sz_v and _sf(item.get("prevClose")) > sz_v)
        is_dn = bool(
            touched_sz
            or any(k in tj for k in ("击球", "大跌", "急跌", "下探", "熊底"))
            or (item["chgPct"] < 0 and "冲高" not in tj and "大涨" not in tj)
        )
        return f"{d_fmt}_{item['code']}_{'DN' if is_dn else 'UP'}"

    prev_alert_by_key: dict[str, dict[str, Any]] = {}
    for h in prev_history:
        aid = h.get("alertId") or f"{str(h.get('timestamp',''))[:10]}_{h.get('code','')}"
        prev_alert_by_key[aid] = h

    today_prefix = now_cn().strftime("%Y-%m-%d")
    live_alerts: list[dict[str, Any]] = []
    if triggered_candidates:
        import time as _time
        targets = triggered_candidates
        # Serialize when GEMINI_API_KEY is active so Free Tier RPM limits are respected cleanly
        has_gem_key = bool((os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY") or "").strip())
        if has_gem_key and os.environ.get("SKIP_GEMINI_LIVE") != "1":
            new_gem_calls = 0
            for item in targets:
                d_fmt = extract_quote_date(item.get("quoteTime", "")) or active_market_date
                cand_aid = _make_cand_aid(item, d_fmt)
                prev_a = prev_alert_by_key.get(cand_aid)
                is_cached = bool(prev_a and prev_a.get("aiPowered"))
                if not is_cached and new_gem_calls >= 14:
                    # Defer remaining uncached stocks beyond 14 to next 5-min tick
                    os.environ["SKIP_GEMINI_LIVE"] = "1"
                try:
                    if not is_cached and new_gem_calls > 0:
                        _time.sleep(4.0)
                    res_a = attribute_single_anomaly(item, stocks_cfg[item["code"]], prev_a)
                    live_alerts.append(res_a)
                    if not is_cached and res_a.get("aiPowered"):
                        new_gem_calls += 1
                except Exception:
                    continue
            os.environ.pop("SKIP_GEMINI_LIVE", None)
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
                futs = []
                for item in targets:
                    d_fmt = extract_quote_date(item.get("quoteTime", "")) or active_market_date
                    cand_aid = _make_cand_aid(item, d_fmt)
                    futs.append(ex.submit(attribute_single_anomaly, item, stocks_cfg[item["code"]], prev_alert_by_key.get(cand_aid)))
                for f in futs:
                    try:
                        live_alerts.append(f.result())
                    except Exception:
                        continue

    # Retain same-trading-day alerts (e.g. earlier 5-min rapid move or transient peer divergence) on today's intraday board
    live_codes_now = {la["code"] for la in live_alerts}
    pool_by_code = {r["code"]: r for r in pool_rows}
    for h in prev_history:
        if h.get("tradeDate") == active_market_date and h.get("code") in pool_by_code and h["code"] not in live_codes_now:
            r_now = pool_by_code[h["code"]]
            ccy_u = "港元" if h["code"].endswith(".HK") else "元"
            kept = dict(h)
            kept["price"] = f"{r_now['price']:.2f} {ccy_u}"
            kept["priceNum"] = r_now["price"]
            kept["chgPct"] = r_now["chgPct"]
            ic_now = r_now["ic"]
            kept["icSummary"] = (
                f"基准目标 {_sf(ic_now.get('targetBase')):.2f}｜击球 ≤{_sf(ic_now.get('strikeZone')):.2f}｜"
                f"熊底 {_sf(ic_now.get('bearFloor')):.2f}｜实时赔率 {_sf(ic_now.get('liveOddsRatio')):.2f}:1"
            )
            live_alerts.append(kept)
            live_codes_now.add(h["code"])

    def _alert_sort_ts(a: dict[str, Any]) -> tuple[float, str]:
        raw_t = str(a.get("firstTriggeredAt") or a.get("timestamp") or "").strip()
        if raw_t:
            try:
                return (dt.datetime.fromisoformat(raw_t.replace("Z", "+00:00")).timestamp(), str(a.get("code", "")))
            except Exception:
                pass
        td = str(a.get("tradeDate") or "").strip()
        if td:
            try:
                return (dt.datetime.fromisoformat(f"{td}T00:00:00+08:00").timestamp(), str(a.get("code", "")))
            except Exception:
                pass
        return (0.0, str(a.get("code", "")))

    # Sort live_alerts strictly by trigger time descending (newest at the very top)
    live_alerts.sort(key=_alert_sort_ts, reverse=True)

    # Merge live_alerts into persistent multi-day alertHistory (dedup by alertId or sessionSlot+code)
    hist_by_key: dict[str, dict[str, Any]] = {}
    for h in prev_history:
        aid = h.get("alertId") or f"{str(h.get('timestamp',''))[:10]}_{h.get('code','')}"
        hist_by_key[aid] = h
    for la in live_alerts:
        hist_by_key[la["alertId"]] = la

    merged_history = sorted(
        hist_by_key.values(),
        key=_alert_sort_ts,
        reverse=True,
    )[:400]

    pool_rows.sort(key=lambda x: x["chgPct"])
    strike_list = [r for r in pool_rows if r["ic"].get("inStrikeZone")]
    strike_list.sort(key=lambda x: -_sf(x["ic"].get("liveOddsRatio")))

    has_gemini = bool((os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY") or "").strip())
    return {
        "fetchedAt": fetched_iso,
        "activeMarketDate": active_market_date,
        "geminiEnabled": has_gemini,
        "geminiDiag": _LAST_GEMINI_DIAG,
        "poolCount": len(pool_rows),
        "activeAnomalyCount": len(live_alerts),
        "inStrikeCount": len(strike_list),
        "thresholds": {"absPct": abs_pct, "relPct": rel_pct, "rapid5mPct": rapid_5m_pct},
        "benchmarks": benchmarks,
        "liveAlerts": live_alerts,
        "strikePool": [
            {
                "code": r["code"],
                "name": r["name"],
                "sector": r["sector"],
                "price": r["price"],
                "chgPct": r["chgPct"],
                "strikeZone": r["ic"].get("strikeZone"),
                "targetBase": r["ic"].get("targetBase"),
                "bearFloor": r["ic"].get("bearFloor"),
                "upsideInclDivPct": r["ic"].get("upsideInclDivPct"),
                "liveOddsRatio": r["ic"].get("liveOddsRatio"),
            }
            for r in strike_list
        ],
        "pool": pool_rows,
        "alertHistory": merged_history,
    }


if __name__ == "__main__":
    st = collect_cloud_state()
    print(
        f"[OK] Cloud state collected at {st['fetchedAt']}: pool={st['poolCount']}, "
        f"liveAlerts={st['activeAnomalyCount']}, inStrike={st['inStrikeCount']}, history={len(st['alertHistory'])}"
    )
