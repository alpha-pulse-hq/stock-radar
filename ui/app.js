(function () {
  'use strict';

  const PASS_STORE_KEY = 'sr_vault_pass_v1';
  const SEEN_ALERTS_KEY = 'sr_seen_alerts_v1';
  const PREFS_KEY = 'sr_user_prefs_v1';
  const UI_BUILD_VERSION = '2026.12.11.v5';

  function loadPrefs() {
    try {
      return Object.assign({ pollSec: 120, sound: true, absPct: 3.5 }, JSON.parse(localStorage.getItem(PREFS_KEY) || '{}'));
    } catch (e) {
      return { pollSec: 120, sound: true, absPct: 3.5 };
    }
  }

  function savePrefs() {
    try {
      localStorage.setItem(PREFS_KEY, JSON.stringify({ pollSec: state.pollSec, sound: state.sound, absPct: state.absPct }));
    } catch (e) {}
  }

  function loadSeenAlerts() {
    try {
      return new Set(JSON.parse(localStorage.getItem(SEEN_ALERTS_KEY) || '[]'));
    } catch (e) {
      return new Set();
    }
  }

  function saveSeenAlerts(setObj) {
    try {
      const arr = Array.from(setObj).slice(-400);
      localStorage.setItem(SEEN_ALERTS_KEY, JSON.stringify(arr));
    } catch (e) {}
  }

  const prefs = loadPrefs();
  const seenAlerts = loadSeenAlerts();
  let baselineLoaded = seenAlerts.size > 0;

  const state = {
    unlocked: false,
    passcode: '',
    tab: 'intraday', // 'intraday' | 'pool' | 'history'
    search: '',
    poolFilter: 'all', // 'all' | 'strike' | 'drop' | 'up' | 'anomaly'
    poolSort: 'chg_asc', // 'chg_asc' | 'chg_desc' | 'alpha_asc' | 'odds_desc' | 'strike_dist'
    histFilter: 'all', // 'all' | 'strike' | 'drop' | 'risk' | 'watch'
    expandedPoolCodes: {},
    expandedLeadIds: {},
    pollSec: Number(prefs.pollSec ?? 120),
    remainSec: Number(prefs.pollSec ?? 120),
    sound: Boolean(prefs.sound),
    absPct: Number(prefs.absPct || 3.5),
    busy: false,
    lastQuoteLiveAt: '',
    unreadCount: 0,
    toast: '',
    data: null,
  };

  let tickTimer = null;
  let toastTimer = null;
  let nextRefreshAt = 0;
  let lastRefreshAt = 0;
  const livePriceMemory = {}; // code -> { price, ts, tradeDate }
  const localSessionAlerts = {}; // alertId -> alertObj (persists browser-detected intraday alerts across 1m refreshes)

  function extractQuoteDate(qt) {
    const m = String(qt || '').trim().match(/^(\d{4})[-/]?(\d{2})[-/]?(\d{2})/);
    return m ? (m[1] + '-' + m[2] + '-' + m[3]) : '';
  }

  function nowCnIso() {
    const cnMs = Date.now() + 8 * 3600 * 1000;
    return new Date(cnMs).toISOString().slice(0, 19) + '+08:00';
  }

  function formatCnAlertTime(a) {
    const rawTs = String((a && (a.firstTriggeredAt || a.timestamp)) || '').trim();
    const tDate = String((a && a.tradeDate) || '').trim();
    if (rawTs) {
      const parsed = Date.parse(rawTs);
      if (!isNaN(parsed)) {
        const cnIso = new Date(parsed + 8 * 3600 * 1000).toISOString();
        const dPart = tDate || cnIso.slice(0, 10);
        const hmPart = cnIso.slice(11, 16);
        return dPart + ' ' + hmPart;
      }
      if (rawTs.length >= 16) {
        return (tDate || rawTs.slice(0, 10)) + ' ' + rawTs.slice(11, 16);
      }
    }
    return tDate;
  }

  function alertTriggerEpochMs(a) {
    const rawTs = String((a && (a.firstTriggeredAt || a.timestamp)) || '').trim();
    if (rawTs) {
      const parsed = Date.parse(rawTs);
      if (!isNaN(parsed)) return parsed;
    }
    const td = String((a && a.tradeDate) || '').trim();
    if (td) {
      const p2 = Date.parse(td + 'T00:00:00+08:00');
      if (!isNaN(p2)) return p2;
    }
    return 0;
  }

  function esc(s) {
    return String(s ?? '').replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }

  function b64ToBytes(b64) {
    const bin = atob(b64);
    const arr = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
    return arr;
  }

  async function decryptEnvelope(envObj, passcode) {
    if (!envObj || !envObj.ct || !envObj.salt || !envObj.iv) {
      throw new Error('Invalid encrypted envelope');
    }
    const enc = new TextEncoder();
    const keyMat = await crypto.subtle.importKey('raw', enc.encode(passcode), 'PBKDF2', false, ['deriveKey']);
    const aesKey = await crypto.subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt: b64ToBytes(envObj.salt),
        iterations: Number(envObj.iter || 150000),
        hash: 'SHA-256',
      },
      keyMat,
      { name: 'AES-GCM', length: 256 },
      false,
      ['decrypt']
    );
    const plainBuf = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: b64ToBytes(envObj.iv) },
      aesKey,
      b64ToBytes(envObj.ct)
    );
    const txt = new TextDecoder('utf-8').decode(plainBuf);
    return JSON.parse(txt);
  }

  function showToast(msg) {
    state.toast = msg;
    let el = document.getElementById('srToast');
    if (!msg) {
      if (el) el.remove();
      return;
    }
    if (!el) {
      el = document.createElement('div');
      el.id = 'srToast';
      el.className = 'sr-toast';
      document.body.appendChild(el);
    }
    el.textContent = msg;
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(function () {
      state.toast = '';
      if (el) el.remove();
    }, 3400);
  }

  function playChime() {
    if (!state.sound) return;
    try {
      const AudioCtx = window.AudioContext || window.webkitAudioContext;
      if (!AudioCtx) return;
      const ctx = new AudioCtx();
      const now = ctx.currentTime;
      [784, 1046.5].forEach(function (freq, idx) {
        const osc = ctx.createOscillator();
        const gain = ctx.createGain();
        osc.type = 'sine';
        osc.frequency.setValueAtTime(freq, now + idx * 0.14);
        gain.gain.setValueAtTime(0.001, now + idx * 0.14);
        gain.gain.exponentialRampToValueAtTime(0.18, now + idx * 0.14 + 0.02);
        gain.gain.exponentialRampToValueAtTime(0.0001, now + idx * 0.14 + 0.28);
        osc.connect(gain);
        gain.connect(ctx.destination);
        osc.start(now + idx * 0.14);
        osc.stop(now + idx * 0.14 + 0.3);
      });
    } catch (e) {}
  }

  function sendChromeNotification(title, body, alertId) {
    playChime();
    showToast(title + ' — ' + body.slice(0, 60));
    try {
      if (typeof Notification !== 'undefined' && Notification.permission === 'granted') {
        const n = new Notification(title, {
          body: body,
          tag: alertId || 'sr-alert-' + Date.now(),
        });
        n.onclick = function () {
          window.focus();
          state.tab = 'intraday';
          state.unreadCount = 0;
          updateDocTitle();
          renderApp();
          if (alertId) {
            const card = document.getElementById('alert-' + alertId);
            if (card) card.scrollIntoView({ behavior: 'smooth', block: 'center' });
          }
        };
      }
    } catch (e) {}
  }

  function updateDocTitle() {
    document.title = (state.unreadCount > 0 ? '🔴(' + state.unreadCount + ') ' : '') + '核心股票池异动雷达';
  }

  function evaluateAndNotifyAlerts(alertsList) {
    if (!Array.isArray(alertsList) || !alertsList.length) {
      baselineLoaded = true;
      return;
    }
    const fresh = [];
    for (const a of alertsList) {
      const k = a.alertId || (a.tradeDate + '_' + a.code + '_' + (a.chgPct < 0 ? 'DN' : 'UP'));
      if (!seenAlerts.has(k)) {
        seenAlerts.add(k);
        if (baselineLoaded) fresh.push(a);
      }
    }
    saveSeenAlerts(seenAlerts);
    baselineLoaded = true;

    if (fresh.length > 0) {
      state.unreadCount += fresh.length;
      updateDocTitle();
      // Prioritize downside or strike alerts for notification banner
      fresh.sort(function (a, b) {
        if (a.verdict === 'strike' && b.verdict !== 'strike') return -1;
        return a.chgPct - b.chgPct;
      });
      const top = fresh[0];
      const vIcon = top.verdict === 'strike' ? '🟢【错杀入击球区】' : (top.verdict === 'risk' ? '🔴【风险预警】' : '⚡【盘中异动】');
      const chgStr = (top.chgPct >= 0 ? '+' : '') + Number(top.chgPct).toFixed(2) + '%';
      sendChromeNotification(
        vIcon + top.name + ' ' + chgStr + ' (' + top.price + ')',
        (top.cause || '').slice(0, 105) + (fresh.length > 1 ? ' (另有' + (fresh.length - 1) + '只异动)' : ''),
        top.alertId
      );
    }
  }

  // Browser-direct real-time Tencent Finance JSONP quote fetcher (<script src="https://qt.gtimg.cn/q=...">)
  function fetchLiveQuotesJsonp(symbols) {
    return new Promise(function (resolve) {
      const uniq = Array.from(new Set(symbols.filter(Boolean)));
      if (!uniq.length) return resolve({});
      const chunks = [];
      for (let i = 0; i < uniq.length; i += 55) chunks.push(uniq.slice(i, i + 55));

      let done = 0;
      const out = {};
      chunks.forEach(function (chunk) {
        const sc = document.createElement('script');
        sc.src = 'https://qt.gtimg.cn/q=' + chunk.join(',') + '&_t=' + Date.now();
        sc.charset = 'gbk';
        let finished = false;
        const cleanup = function () {
          if (finished) return;
          finished = true;
          if (sc.parentNode) sc.parentNode.removeChild(sc);
          chunk.forEach(function (sym) {
            const raw = window['v_' + sym];
            if (typeof raw === 'string' && raw.indexOf('~') > -1) {
              const p = raw.split('~');
              if (p.length >= 35) {
                const px = parseFloat(p[3]) || 0;
                const prev = parseFloat(p[4]) || 0;
                const chg = parseFloat(p[32]) || 0;
                const hi = parseFloat(p[33]) || 0;
                const lo = parseFloat(p[34]) || 0;
                if (px > 0 || prev > 0) {
                  out[sym] = {
                    price: px > 0 ? px : prev,
                    prevClose: prev,
                    high: hi > 0 ? hi : (px > 0 ? px : prev),
                    low: lo > 0 ? lo : (px > 0 ? px : prev),
                    chgPct: px > 0 ? chg : 0,
                    quoteTime: (p[30] || '').trim(),
                  };
                }
              }
            }
          });
          done++;
          if (done >= chunks.length) resolve(out);
        };
        const tid = setTimeout(cleanup, 4800);
        sc.onload = function () { clearTimeout(tid); cleanup(); };
        sc.onerror = function () { clearTimeout(tid); cleanup(); };
        document.head.appendChild(sc);
      });
    });
  }

  function applyLiveQuotesToData(data, quotesMap) {
    if (!data || !quotesMap || !Object.keys(quotesMap).length) return false;
    let updatedCount = 0;
    const quoteDates = [];

    (data.benchmarks || []).forEach(function (b) {
      const q = quotesMap[b.symbol];
      if (q && q.price > 0) {
        b.price = q.price;
        b.chgPct = q.chgPct;
        b.quoteTime = q.quoteTime;
        const qd = extractQuoteDate(q.quoteTime);
        if (qd) quoteDates.push(qd);
        updatedCount++;
      }
    });

    Object.keys(quotesMap).forEach(function (sym) {
      const qd = extractQuoteDate(quotesMap[sym] && quotesMap[sym].quoteTime);
      if (qd) quoteDates.push(qd);
    });
    quoteDates.sort();
    const activeMarketDate = quoteDates.length
      ? quoteDates[quoteDates.length - 1]
      : (data.activeMarketDate || nowCnIso().slice(0, 10));
    data.activeMarketDate = activeMarketDate;

    // Archive and purge stale cross-day liveAlerts (e.g. yesterday's closing alerts left in an overnight snapshot)
    const histMap = {};
    (data.alertHistory || []).forEach(function (h) {
      const hid = h.alertId || (String(h.timestamp || '').slice(0, 10) + '_' + h.code);
      histMap[hid] = h;
    });
    const currentDayCloudAlerts = [];
    (data.liveAlerts || []).forEach(function (a) {
      const aDate = a.tradeDate || String(a.timestamp || '').slice(0, 10);
      const aid = a.alertId || (aDate + '_' + a.code);
      if (aDate && activeMarketDate && aDate < activeMarketDate) {
        if (!histMap[aid]) histMap[aid] = Object.assign({}, a);
      } else {
        currentDayCloudAlerts.push(a);
      }
    });
    // Prune localSessionAlerts from older trading days
    Object.keys(localSessionAlerts).forEach(function (k) {
      if ((localSessionAlerts[k].tradeDate || '') < activeMarketDate) {
        delete localSessionAlerts[k];
      }
    });
    data.liveAlerts = currentDayCloudAlerts;
    data.alertHistory = Object.keys(histMap)
      .map(function (k) { return histMap[k]; })
      .sort(function (a, b) { return alertTriggerEpochMs(b) - alertTriggerEpochMs(a); })
      .slice(0, 400);

    const cloudAlertCodes = new Set(currentDayCloudAlerts.map(function (a) { return a.code; }));
    const cloudSnapTs = Date.parse(data.fetchedAt || '') || 0;
    const isCloudSnapRecent = cloudSnapTs > 0 && Math.abs(Date.now() - cloudSnapTs) <= 20 * 60 * 1000;
    const nowMs = Date.now();
    const newlyTriggeredLocal = [];

    (data.pool || []).forEach(function (row) {
      const q = quotesMap[row.quoteSymbol];
      if (!q || q.price <= 0) return;
      const qDate = extractQuoteDate(q.quoteTime) || activeMarketDate;
      const isStalePrevDayQuote = Boolean(qDate && activeMarketDate && qDate < activeMarketDate);
      const mem = livePriceMemory[row.code];

      row.price = q.price;
      row.prevClose = q.prevClose || row.prevClose;
      row.high = q.high || row.high || q.price;
      row.low = q.low || row.low || q.price;
      row.chgPct = isStalePrevDayQuote ? 0 : q.chgPct;
      row.highChgPct = (!isStalePrevDayQuote && row.prevClose > 0 && row.high > 0)
        ? Math.round(((row.high - row.prevClose) / row.prevClose) * 10000) / 100
        : row.chgPct;
      row.lowChgPct = (!isStalePrevDayQuote && row.prevClose > 0 && row.low > 0)
        ? Math.round(((row.low - row.prevClose) / row.prevClose) * 10000) / 100
        : row.chgPct;
      if (q.quoteTime) row.quoteTime = q.quoteTime;

      if (mem && mem.tradeDate === qDate && mem.price > 0 && (nowMs - mem.ts) <= 15 * 60 * 1000) {
        if ((nowMs - mem.ts) >= 45 * 1000) {
          row.delta5mPct = Math.round(((q.price - mem.price) / mem.price) * 10000) / 100;
          livePriceMemory[row.code] = { price: q.price, ts: nowMs, tradeDate: qDate };
        }
      } else {
        if (!isCloudSnapRecent || isStalePrevDayQuote) row.delta5mPct = 0;
        livePriceMemory[row.code] = { price: q.price, ts: nowMs, tradeDate: qDate };
      }
      updatedCount++;

      // Recompute peer average
      if (Array.isArray(row.peersDetail) && row.peersDetail.length) {
        row.peersDetail.forEach(function (pd) {
          const pq = quotesMap[pd.symbol];
          if (pq) {
            const pqDate = extractQuoteDate(pq.quoteTime);
            pd.chgPct = (pqDate && activeMarketDate && pqDate < activeMarketDate) ? 0 : pq.chgPct;
          }
        });
        const pSum = row.peersDetail.reduce(function (acc, x) { return acc + Number(x.chgPct || 0); }, 0);
        row.peerAvgChgPct = Math.round((pSum / row.peersDetail.length) * 100) / 100;
        row.relVsPeersPct = Math.round((row.chgPct - row.peerAvgChgPct) * 100) / 100;
      }

      // Recompute live IC coordinates
      const ic = row.ic || {};
      const tb = Number(ic.targetBase || 0);
      const sz = Number(ic.strikeZone || 0);
      const bf = Number(ic.bearFloor || 0);
      const dps = Number(ic.dpsN12m || 0);
      if (tb > 0 && row.price > 0) {
        const up = ((tb - row.price + dps) / row.price) * 100;
        const dn = bf > 0 ? ((row.price - bf) / row.price) * 100 : 0;
        ic.inStrikeZone = Boolean(sz > 0 && row.price <= sz);
        ic.distToStrikePct = sz > 0 ? Math.round(((row.price - sz) / sz) * 10000) / 100 : null;
        ic.upsideInclDivPct = Math.round(up * 100) / 100;
        ic.downsideToBearPct = Math.round(-dn * 100) / 100;
        ic.liveOddsRatio = up > 0 ? Math.round((up / Math.max(8, dn)) * 100) / 100 : 0;
      }

      if (isStalePrevDayQuote) return;

      // Check if browser real-time quote caught a brand-new anomaly (including intraday high/low spikes & dips) before next 5m cloud attribution tick
      const absTh = state.absPct || 3.5;
      const isFreshStrikeNow = sz > 0 && row.price <= sz && row.prevClose > sz;
      const isFreshStrikeLow = !isFreshStrikeNow && sz > 0 && row.low > 0 && row.low <= sz && row.prevClose > sz;
      const isFreshStrike = isFreshStrikeNow || isFreshStrikeLow;
      const isBigMoveNow = Math.abs(row.chgPct) >= absTh;
      const isBigMoveHigh = !isBigMoveNow && row.highChgPct >= absTh;
      const isBigMoveLow = !isBigMoveNow && row.lowChgPct <= -absTh;
      const isBigMove = isBigMoveNow || isBigMoveHigh || isBigMoveLow;
      const isPeerDiv = Math.abs(row.relVsPeersPct || 0) >= 3.0 && Math.abs(row.chgPct) >= 2.2;
      const isRapid5m = Math.abs(row.delta5mPct || 0) >= 2.0;
      if (!cloudAlertCodes.has(row.code) && (isBigMove || isFreshStrike || isPeerDiv || isRapid5m)) {
        const ccy = row.code.endsWith('.HK') ? '港元' : '元';
        const verdict = (isFreshStrike || (ic.inStrikeZone && (row.chgPct < 0 || row.lowChgPct <= -2.0))) ? 'strike' : 'watch';
        const isDnEvt = isFreshStrike || isBigMoveLow || (row.chgPct < 0 && !isBigMoveHigh);
        const aid = activeMarketDate + '_' + row.code + '_' + (isDnEvt ? 'DN' : 'UP');
        const vLabel = isFreshStrikeNow
          ? '实时新跌入黄金击球区'
          : (isFreshStrikeLow ? '盘中触达击球区 · 探底回升' : '盘中实时异动触发');
        const prevLoc = localSessionAlerts[aid];
        const trigIso = (prevLoc && (prevLoc.firstTriggeredAt || prevLoc.timestamp))
          ? (prevLoc.firstTriggeredAt || prevLoc.timestamp)
          : nowCnIso();
        const locAlert = {
          alertId: aid,
          timestamp: trigIso,
          firstTriggeredAt: trigIso,
          tradeDate: activeMarketDate,
          code: row.code,
          name: row.name,
          sector: row.sector,
          price: row.price.toFixed(2) + ' ' + ccy,
          priceNum: row.price,
          chgPct: row.chgPct,
          peerAvgChgPct: row.peerAvgChgPct,
          relVsPeersPct: row.relVsPeersPct,
          triggers: [
            isBigMoveNow ? (row.chgPct < 0 ? '盘中急跌 ' : '盘中急涨 ') + row.chgPct.toFixed(2) + '%' : '',
            isBigMoveHigh ? '盘中冲高触线 +' + row.highChgPct.toFixed(2) + '% (最高' + row.high.toFixed(2) + ')' : '',
            isBigMoveLow ? '盘中急跌探底 ' + row.lowChgPct.toFixed(2) + '% (最低' + row.low.toFixed(2) + ')' : '',
            isRapid5m ? '5分钟急动 ' + (row.delta5mPct >= 0 ? '+' : '') + row.delta5mPct.toFixed(2) + '%' : '',
            isFreshStrikeNow ? '实时新破击球线 ≤' + sz.toFixed(2) : '',
            isFreshStrikeLow ? '盘中刺破击球线 (最低' + row.low.toFixed(2) + '≤' + sz.toFixed(2) + ')' : '',
            isPeerDiv ? '背离同行 ' + row.relVsPeersPct.toFixed(2) + 'pct' : '',
          ].filter(Boolean),
          verdict: verdict,
          verdictLabel: vLabel,
          peerSummary: '同行均值 ' + (row.peerAvgChgPct >= 0 ? '+' : '') + row.peerAvgChgPct.toFixed(2) + '%（偏离 ' + (row.relVsPeersPct >= 0 ? '+' : '') + row.relVsPeersPct.toFixed(2) + 'pct）',
          cause: '⚡ 浏览器实时行情直连率先捕获异动（云端 GitHub 巡检正自动并发检索外媒英文与交易所公告，下一周期自动补齐深度归因）。核心敏感敞口提示：' + (row.exposureNote || row.coreThesis || ''),
          impact: '现价 ' + row.price.toFixed(2) + ccy + '｜12M基准目标 ' + tb.toFixed(2) + ccy + '｜击球锚 ≤' + sz.toFixed(2) + ccy + '｜实时含息空间 ' + (ic.upsideInclDivPct >= 0 ? '+' : '') + ic.upsideInclDivPct.toFixed(1) + '%（赔率 ' + ic.liveOddsRatio.toFixed(2) + ':1）',
          source: '腾讯实时行情直连 + 深度研究库风险暴露底稿',
          icSummary: '基准目标 ' + tb.toFixed(2) + '｜击球 ≤' + sz.toFixed(2) + '｜熊底 ' + bf.toFixed(2) + '｜实时赔率 ' + ic.liveOddsRatio.toFixed(2) + ':1',
          enLeads: [],
          zhLeads: [],
          filings: [],
        };
        localSessionAlerts[aid] = locAlert;
      }
    });

    // Update prices on current-day cloud liveAlerts only
    (data.liveAlerts || []).forEach(function (a) {
      const match = (data.pool || []).find(function (r) { return r.code === a.code; });
      if (match) {
        const ccy = match.code.endsWith('.HK') ? '港元' : '元';
        a.price = match.price.toFixed(2) + ' ' + ccy;
        a.chgPct = match.chgPct;
      }
    });

    // Merge any browser-detected current-day alerts not yet covered by cloud attribution
    Object.keys(localSessionAlerts).forEach(function (aid) {
      const la = localSessionAlerts[aid];
      if (!cloudAlertCodes.has(la.code)) {
        const match = (data.pool || []).find(function (r) { return r.code === la.code; });
        if (match) {
          const ccy = match.code.endsWith('.HK') ? '港元' : '元';
          la.price = match.price.toFixed(2) + ' ' + ccy;
          la.chgPct = match.chgPct;
        }
        newlyTriggeredLocal.push(la);
      }
    });

    if (newlyTriggeredLocal.length > 0) {
      data.liveAlerts = newlyTriggeredLocal.concat(data.liveAlerts || []);
    }
    if (Array.isArray(data.liveAlerts)) {
      data.liveAlerts.sort(function (a, b) { return alertTriggerEpochMs(b) - alertTriggerEpochMs(a); });
    }

    // Rebuild strikePool sorted by liveOddsRatio
    const strikes = (data.pool || []).filter(function (r) { return r.ic && r.ic.inStrikeZone; });
    strikes.sort(function (a, b) { return (b.ic.liveOddsRatio || 0) - (a.ic.liveOddsRatio || 0); });
    data.inStrikeCount = strikes.length;
    data.activeAnomalyCount = (data.liveAlerts || []).length;
    data.strikePool = strikes.map(function (r) {
      return {
        code: r.code,
        name: r.name,
        sector: r.sector,
        price: r.price,
        chgPct: r.chgPct,
        strikeZone: r.ic.strikeZone,
        targetBase: r.ic.targetBase,
        bearFloor: r.ic.bearFloor,
        upsideInclDivPct: r.ic.upsideInclDivPct,
        liveOddsRatio: r.ic.liveOddsRatio,
      };
    });

    return updatedCount > 0;
  }

  async function fetchLatestEncryptedEnvelope() {
    const ts = Date.now();
    const repo = window.__GITHUB_REPO__ || '';
    const urls = [];
    if (repo && repo.indexOf('/') > 0) {
      const parts = repo.split('/');
      // 1) jsDelivr global CDN (purged on every cloud patrol push -> <1s latency, domestic & proxy dual-reachable)
      urls.push('https://cdn.jsdelivr.net/gh/' + repo + '@live-data/radar-payload.enc.json?t=' + ts);
      // 2) GitHub raw live-data branch
      urls.push('https://raw.githubusercontent.com/' + repo + '/refs/heads/live-data/radar-payload.enc.json?t=' + ts);
      urls.push('https://raw.githubusercontent.com/' + repo + '/live-data/radar-payload.enc.json?t=' + ts);
      // 3) GitHub Pages every-20-min synced static snapshot
      urls.push('https://' + parts[0] + '.github.io/' + parts[1] + '/radar-payload.enc.json?t=' + ts);
    }
    if (typeof location !== 'undefined' && location.protocol !== 'file:') {
      urls.push('./radar-payload.enc.json?t=' + ts);
    }

    const settled = await Promise.allSettled(
      urls.map(function (u) {
        const ctrl = new AbortController();
        const tid = setTimeout(function () { ctrl.abort(); }, 5500);
        return fetch(u, { cache: 'no-store', signal: ctrl.signal })
          .then(function (r) {
            if (!r.ok) throw new Error(String(r.status));
            return r.json();
          })
          .finally(function () { clearTimeout(tid); });
      })
    );

    let newestEnv = null;
    let newestTs = 0;
    for (const s of settled) {
      if (s.status === 'fulfilled' && s.value && s.value.ct) {
        const ut = Date.parse(s.value.updatedAt || '') || 1;
        if (ut > newestTs) {
          newestTs = ut;
          newestEnv = s.value;
        }
      }
    }
    if (!newestEnv && window.__INITIAL_ENCRYPTED_PAYLOAD__ && window.__INITIAL_ENCRYPTED_PAYLOAD__.ct) {
      newestEnv = window.__INITIAL_ENCRYPTED_PAYLOAD__;
    }

    // Automatic hot-reload when a newer frontend JS build is deployed on GitHub Pages (bypasses 10m max-age=600 cache)
    if (
      newestEnv &&
      newestEnv.uiVersion &&
      newestEnv.uiVersion !== UI_BUILD_VERSION &&
      typeof location !== 'undefined' &&
      (location.protocol === 'https:' || location.protocol === 'http:')
    ) {
      try {
        const reloadFlagKey = 'sr_hot_reloaded_' + newestEnv.uiVersion;
        if (sessionStorage.getItem(reloadFlagKey) !== '1') {
          sessionStorage.setItem(reloadFlagKey, '1');
          location.replace(location.pathname + '?v=' + encodeURIComponent(newestEnv.uiVersion) + '&t=' + ts);
        }
      } catch (e) {}
    }

    return newestEnv;
  }

  function updateRefreshBtnOnly() {
    const btn = document.getElementById('btnRefresh');
    if (btn) btn.textContent = state.busy ? '⏳ 刷新中...' : '🔄 立即刷新';
  }

  async function refreshAll(isManual) {
    if (!state.unlocked || state.busy) return;
    state.busy = true;
    // Non-destructive topbar button update (matching X-Polymarket Radar renderTopbarOnly)
    updateRefreshBtnOnly();

    try {
      // 1. Fetch latest encrypted cloud attribution snapshot (live-data branch + GitHub Pages fallback)
      const newestEnv = await fetchLatestEncryptedEnvelope();
      if (newestEnv) {
        try {
          const dec = await decryptEnvelope(newestEnv, state.passcode);
          if (dec && Array.isArray(dec.pool)) {
            state.data = dec;
          }
        } catch (e) {}
      }

      // 2. Overlay browser-direct real-time quotes from qt.gtimg.cn via JSONP
      if (state.data && Array.isArray(state.data.pool)) {
        const syms = ['sh000300', 'sz399006', 'hkHSI'];
        state.data.pool.forEach(function (r) {
          syms.push(r.quoteSymbol);
          (r.peerSymbols || []).forEach(function (ps) { syms.push(ps); });
        });
        const liveQ = await fetchLiveQuotesJsonp(syms);
        const hit = applyLiveQuotesToData(state.data, liveQ);
        if (hit) {
          state.lastQuoteLiveAt = nowCnIso().slice(11, 19);
        }
        evaluateAndNotifyAlerts(state.data.liveAlerts || []);
      }

      lastRefreshAt = Date.now();
      if (isManual) {
        showToast('⚡ 已同步最新实时行情与云端自动溯源快照');
      }
    } catch (e) {
      if (isManual) showToast('刷新完成（使用当前最新缓存）');
    } finally {
      state.busy = false;
      nextRefreshAt = state.pollSec > 0 ? Date.now() + state.pollSec * 1000 : 0;
      state.remainSec = state.pollSec;
      renderApp();
    }
  }

  function startAutoTimer() {
    if (tickTimer) clearInterval(tickTimer);
    state.remainSec = state.pollSec;
    if (state.pollSec <= 0) {
      nextRefreshAt = 0;
      return;
    }
    nextRefreshAt = Date.now() + state.pollSec * 1000;
    tickTimer = setInterval(function () {
      if (!state.unlocked || state.pollSec <= 0) return;
      const now = Date.now();
      state.remainSec = Math.max(0, Math.ceil((nextRefreshAt - now) / 1000));
      const cdEl = document.getElementById('srCountdown');
      if (cdEl) {
        const m = String(Math.floor(state.remainSec / 60)).padStart(2, '0');
        const s = String(state.remainSec % 60).padStart(2, '0');
        cdEl.textContent = m + ':' + s;
      }
      if (now >= nextRefreshAt && !state.busy) {
        nextRefreshAt = now + state.pollSec * 1000;
        refreshAll(false);
      }
    }, 1000);
  }

  function handleTabForegroundResume() {
    if (typeof document !== 'undefined' && document.hidden) return;
    if (!state.unlocked || state.busy || state.pollSec <= 0) return;
    const now = Date.now();
    const staleThresholdMs = Math.min(state.pollSec, 45) * 1000;
    if ((nextRefreshAt > 0 && now >= nextRefreshAt) || (lastRefreshAt > 0 && now - lastRefreshAt >= staleThresholdMs)) {
      refreshAll(false);
    }
  }

  if (typeof document !== 'undefined') {
    document.addEventListener('visibilitychange', handleTabForegroundResume);
  }
  if (typeof window !== 'undefined') {
    window.addEventListener('focus', handleTabForegroundResume);
  }

  function renderUnlockGate(errMsg) {
    const root = document.getElementById('app');
    root.innerHTML = `
      <div class="sr-gate">
        <div class="sr-gate-box">
          <div class="sr-gate-logo">🎯</div>
          <div class="sr-gate-title">核心股票池异动自动溯源雷达</div>
          <div class="sr-gate-sub">AES-256-GCM 端到端加密私人终端<br>输入口令后在当前 Chrome 本地解密并自动记住</div>
          <input id="srPassIn" class="sr-gate-in" type="password" placeholder="请输入私人访问口令..." autocomplete="current-password" />
          <button id="srPassBtn" class="sr-gate-btn" type="button">🔓 解锁进入私人雷达</button>
          <div id="srPassErr" class="sr-gate-err">${esc(errMsg || '')}</div>
        </div>
      </div>
    `;
    const inp = document.getElementById('srPassIn');
    const btn = document.getElementById('srPassBtn');
    const tryUnlock = async function () {
      const pw = (inp.value || '').trim();
      if (!pw) return;
      btn.textContent = '正在本地解密...';
      try {
        const env = (window.__INITIAL_ENCRYPTED_PAYLOAD__ && window.__INITIAL_ENCRYPTED_PAYLOAD__.ct)
          ? window.__INITIAL_ENCRYPTED_PAYLOAD__
          : await fetchLatestEncryptedEnvelope();
        const dec = await decryptEnvelope(env, pw);
        state.passcode = pw;
        state.unlocked = true;
        state.data = dec;
        try { localStorage.setItem(PASS_STORE_KEY, pw); } catch (e) {}
        evaluateAndNotifyAlerts(dec.liveAlerts || []);
        renderApp();
        startAutoTimer();
        // Immediately overlay real-time browser quotes
        refreshAll(false);
      } catch (e) {
        btn.textContent = '🔓 解锁进入私人雷达';
        document.getElementById('srPassErr').textContent = '口令错误，AES-256 解密校验未通过';
      }
    };
    btn.onclick = tryUnlock;
    inp.onkeydown = function (ev) { if (ev.key === 'Enter') tryUnlock(); };
    setTimeout(function () { inp.focus(); }, 40);
  }

  function fmtPct(v) {
    const n = Number(v || 0);
    return (n > 0 ? '+' : '') + n.toFixed(2) + '%';
  }

  function pctClass(v) {
    const n = Number(v || 0);
    return n > 0 ? 'txt-up' : (n < 0 ? 'txt-dn' : 'txt-muted');
  }

  function renderAlertCard(a) {
    const chg = Number(a.chgPct || 0);
    const pillCls = chg >= 0 ? 'pill-up' : 'pill-dn';
    const v = a.verdict || 'watch';
    const vCls = v === 'strike' ? 'vpill-strike' : (v === 'risk' ? 'vpill-risk' : 'vpill-watch');
    const vIcon = v === 'strike' ? '🟢 ' : (v === 'risk' ? '🔴 ' : '🟡 ');
    const enLeads = a.enLeads || [];
    const zhLeads = a.zhLeads || [];
    const filings = a.filings || [];
    const gLinks = a.groundedLinks || [];
    const hasDetails = enLeads.length + zhLeads.length + filings.length + gLinks.length > 0;
    const aiBadge = a.aiPowered
      ? `<span style="background:rgba(139,92,246,0.22);border:1px solid #a78bfa;color:#ddd6fe;border-radius:999px;padding:1.5px 8px;font-size:11px;font-weight:800;">✨ Gemini联网深挖</span>`
      : '';

    const trigBadges = (a.triggers || []).map(function (t) {
      return `<span style="background:rgba(59,130,246,0.16);border:1px solid rgba(96,165,250,0.38);color:#bfdbfe;border-radius:6px;padding:1.5px 7px;font-size:11px;font-weight:700;">⚡ ${esc(t)}</span>`;
    }).join('');

    return `
      <article class="sr-alert-card v-${esc(v)}" id="alert-${esc(a.alertId || a.code)}">
        <div class="sr-alert-top">
          <div class="sr-stock-head">
            <span>${esc(a.name)}</span>
            <span class="sr-code">${esc(a.code)}</span>
            <span class="sr-pill ${pillCls}">${fmtPct(chg)} · ${esc(a.price)}</span>
            <span class="${vCls}">${vIcon}${esc(a.verdictLabel)}</span>
            ${trigBadges}
            ${aiBadge}
          </div>
          <div style="display:flex;align-items:center;gap:6px;">
            <button type="button" class="sr-btn" style="padding:3px 8px;font-size:11px;" data-copy-ai="${esc(a.code)}" title="复制带盘面同行分化与已抓线索的深度追问词，可一键粘贴给 Gemini">💬 复制深度追问</button>
            <span class="txt-muted" style="font-size:11.5px;">${esc(formatCnAlertTime(a))}</span>
          </div>
        </div>
        <div class="sr-kv"><strong>📊 盘面共振指纹：</strong>${esc(a.peerSummary || '')}</div>
        <div class="sr-kv"><strong>🔍 自动溯源归因：</strong>${esc(a.cause || '')}</div>
        <div class="sr-kv"><strong>🎯 深度库击球裁决：</strong>${esc(a.impact || '')}</div>
        <div class="sr-ic-bar">
          <span>📚 信源：${esc(a.source || '')}</span>
          <span><strong>${esc(a.icSummary || '')}</strong></span>
        </div>
        ${hasDetails ? `
          <details class="sr-leads-fold" data-fold-id="${esc(a.alertId || a.code)}" ${state.expandedLeadIds[a.alertId || a.code] ? 'open' : ''}>
            <summary>展开原始外媒英文标题、Google搜索信源与公告明细（${enLeads.length + gLinks.length} 条外网 / ${filings.length} 条公告）</summary>
            ${gLinks.map(function (g) {
              return `<div class="sr-lead-li">✨ [Gemini Grounded] <a href="${esc(g.link)}" target="_blank" rel="noopener">${esc(g.title)}</a></div>`;
            }).join('')}
            ${enLeads.map(function (l) {
              return `<div class="sr-lead-li">🌍 [${esc(l.source)} ${esc(l.timeCn)}] <a href="${esc(l.link)}" target="_blank" rel="noopener">${esc(l.titleZh || l.title)}</a> <span class="txt-muted">(${esc(l.title)})</span></div>`;
            }).join('')}
            ${zhLeads.map(function (l) {
              return `<div class="sr-lead-li">📰 [${esc(l.source)} ${esc(l.timeCn)}] <a href="${esc(l.link)}" target="_blank" rel="noopener">${esc(l.title)}</a></div>`;
            }).join('')}
            ${filings.map(function (f) {
              return `<div class="sr-lead-li">📄 [公告 ${esc(f.date)}] ${esc(f.title)}</div>`;
            }).join('')}
          </details>
        ` : ''}
      </article>
    `;
  }

  function renderIntradayView(d) {
    const alerts = (d.liveAlerts || [])
      .slice()
      .sort(function (a, b) { return alertTriggerEpochMs(b) - alertTriggerEpochMs(a); })
      .filter(function (a) {
        if (!state.search.trim()) return true;
        const q = state.search.trim().toLowerCase();
        return [a.code, a.name, a.cause, a.impact, a.verdictLabel].join(' ').toLowerCase().indexOf(q) > -1;
      });
    const strikes = d.strikePool || [];

    return `
      <div class="sr-grid-intraday">
        <section class="sr-panel">
          <div class="sr-panel-head">
            <div class="sr-panel-title">⚡ 当期异动自动溯源与买方裁决（${alerts.length} 只触发）</div>
            <span class="txt-muted" style="font-size:11.8px;">触发阈值：涨跌 ±${state.absPct.toFixed(1)}% / 背离同行 ≥3.0% / 新破击球线</span>
          </div>
          ${alerts.length
            ? alerts.map(renderAlertCard).join('')
            : `<div style="padding:28px 14px;text-align:center;color:var(--muted);">当前盘面平稳，全池 ${d.poolCount || 0} 只核心股票暂无触及 ±${state.absPct.toFixed(1)}% 或新破击球线的突发异动。</div>`
          }
        </section>

        <aside class="sr-panel">
          <div class="sr-panel-head">
            <div class="sr-panel-title">🎯 黄金击球区实时高赔率榜（${strikes.length} 只）</div>
            <span class="txt-muted" style="font-size:11.5px;">现价 ≤ 深度库击球锚</span>
          </div>
          ${strikes.slice(0, 18).map(function (s) {
            const ccy = s.code.endsWith('.HK') ? '港元' : '元';
            return `
              <div class="sr-strike-item">
                <div>
                  <div style="font-weight:800;font-size:13.5px;">
                    ${esc(s.name)} <span class="sr-code">${esc(s.code)}</span>
                    <span class="${pctClass(s.chgPct)}" style="margin-left:5px;">${fmtPct(s.chgPct)}</span>
                  </div>
                  <div class="txt-muted" style="font-size:11.6px;margin-top:2px;">
                    现价 <strong style="color:#fff;">${Number(s.price).toFixed(2)}</strong> ≤ 击球 ${Number(s.strikeZone).toFixed(2)}${ccy}｜目标 ${Number(s.targetBase).toFixed(2)}（含息 +${Number(s.upsideInclDivPct).toFixed(1)}%）
                  </div>
                </div>
                <div class="sr-odds-badge">${Number(s.liveOddsRatio).toFixed(2)} : 1</div>
              </div>
            `;
          }).join('')}
        </aside>
      </div>
    `;
  }

  function renderPoolView(d) {
    let rows = (d.pool || []).slice();
    const q = state.search.trim().toLowerCase();
    if (q) {
      rows = rows.filter(function (r) {
        return [r.code, r.name, r.sector, r.exposureNote].join(' ').toLowerCase().indexOf(q) > -1;
      });
    }
    if (state.poolFilter === 'strike') rows = rows.filter(function (r) { return r.ic && r.ic.inStrikeZone; });
    if (state.poolFilter === 'drop') rows = rows.filter(function (r) { return r.chgPct < 0; });
    if (state.poolFilter === 'up') rows = rows.filter(function (r) { return r.chgPct > 0; });
    if (state.poolFilter === 'anomaly') rows = rows.filter(function (r) { return (r.triggers || []).length > 0; });

    rows.sort(function (a, b) {
      if (state.poolSort === 'chg_desc') return b.chgPct - a.chgPct;
      if (state.poolSort === 'alpha_asc') return (a.relVsPeersPct || 0) - (b.relVsPeersPct || 0);
      if (state.poolSort === 'odds_desc') return ((b.ic && b.ic.liveOddsRatio) || 0) - ((a.ic && a.ic.liveOddsRatio) || 0);
      if (state.poolSort === 'strike_dist') return ((a.ic && a.ic.distToStrikePct) ?? 999) - ((b.ic && b.ic.distToStrikePct) ?? 999);
      return a.chgPct - b.chgPct;
    });

    return `
      <div style="margin-top:11px;display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px;">
        <div class="sr-fpills">
          <button type="button" class="sr-fpill ${state.poolFilter === 'all' ? 'active' : ''}" data-pf="all">全部 (${(d.pool || []).length})</button>
          <button type="button" class="sr-fpill ${state.poolFilter === 'strike' ? 'active' : ''}" data-pf="strike">🎯 处于击球区 (${d.inStrikeCount || 0})</button>
          <button type="button" class="sr-fpill ${state.poolFilter === 'anomaly' ? 'active' : ''}" data-pf="anomaly">⚡ 今日异动</button>
          <button type="button" class="sr-fpill ${state.poolFilter === 'drop' ? 'active' : ''}" data-pf="drop">📉 下跌标的</button>
          <button type="button" class="sr-fpill ${state.poolFilter === 'up' ? 'active' : ''}" data-pf="up">📈 上涨标的</button>
        </div>
        <select id="srPoolSort" class="sr-select">
          <option value="chg_asc" ${state.poolSort === 'chg_asc' ? 'selected' : ''}>按跌幅从大到小（优先排雷）</option>
          <option value="chg_desc" ${state.poolSort === 'chg_desc' ? 'selected' : ''}>按涨幅从高到低</option>
          <option value="alpha_asc" ${state.poolSort === 'alpha_asc' ? 'selected' : ''}>按跑输同行幅度（抓独跌）</option>
          <option value="odds_desc" ${state.poolSort === 'odds_desc' ? 'selected' : ''}>按实时不对称赔率从高到低</option>
          <option value="strike_dist" ${state.poolSort === 'strike_dist' ? 'selected' : ''}>按距黄金击球线最近排序</option>
        </select>
      </div>

      <div class="sr-table-wrap">
        <table class="sr-tbl">
          <thead>
            <tr>
              <th class="txt-l">标的（点击展开暴露底稿）</th>
              <th class="txt-l">细分赛道</th>
              <th>实时现价</th>
              <th>今日涨跌</th>
              <th>同行均值 (相对α)</th>
              <th>黄金击球锚</th>
              <th>12M基准目标</th>
              <th>实时含息空间</th>
              <th>实时赔率</th>
            </tr>
          </thead>
          <tbody>
            ${rows.map(function (r) {
              const ic = r.ic || {};
              const inSz = Boolean(ic.inStrikeZone);
              const expOpen = Boolean(state.expandedPoolCodes[r.code]);
              return `
                <tr class="row-data ${inSz ? 'row-strike' : ''}" data-exp-code="${esc(r.code)}">
                  <td class="txt-l">
                    <strong>${esc(r.name)}</strong> <span class="sr-code">${esc(r.code)}</span>
                    ${inSz ? '<span style="margin-left:5px;color:#6ee7b7;font-size:11px;font-weight:800;">🎯击球区</span>' : ''}
                  </td>
                  <td class="txt-l txt-muted">${esc((r.sector || '').slice(0, 18))}</td>
                  <td><strong>${Number(r.price).toFixed(2)}</strong></td>
                  <td class="${pctClass(r.chgPct)}">${fmtPct(r.chgPct)}</td>
                  <td>
                    <span class="${pctClass(r.peerAvgChgPct)}">${fmtPct(r.peerAvgChgPct)}</span>
                    <span class="txt-muted">(${r.relVsPeersPct >= 0 ? '+' : ''}${Number(r.relVsPeersPct || 0).toFixed(1)})</span>
                  </td>
                  <td style="color:${inSz ? '#6ee7b7' : 'var(--sub)'};font-weight:${inSz ? '800' : '400'};">
                    ${ic.strikeZone ? '≤' + Number(ic.strikeZone).toFixed(2) : '--'}
                  </td>
                  <td>${ic.targetBase ? Number(ic.targetBase).toFixed(2) : '--'}</td>
                  <td class="${pctClass(ic.upsideInclDivPct)}">${ic.upsideInclDivPct != null ? fmtPct(ic.upsideInclDivPct) : '--'}</td>
                  <td><strong style="color:${(ic.liveOddsRatio || 0) >= 2 ? '#6ee7b7' : '#cbd5e1'};">${ic.liveOddsRatio != null ? Number(ic.liveOddsRatio).toFixed(2) + ':1' : '--'}</strong></td>
                </tr>
                ${expOpen ? `
                  <tr class="row-detail">
                    <td colspan="9">
                      <div><strong>🌍 风险暴露与监控敏感源：</strong>${esc(r.exposureNote || '—')}</div>
                      <div style="margin-top:4px;"><strong>💎 买方核心预期差：</strong>${esc(r.coreThesis || '—')}</div>
                      <div style="margin-top:4px;color:#fca5a5;"><strong>🛑 清仓证伪红线：</strong>${esc(r.killSwitch || '—')}</div>
                    </td>
                  </tr>
                ` : ''}
              `;
            }).join('')}
          </tbody>
        </table>
      </div>
    `;
  }

  function renderHistoryView(d) {
    let list = (d.alertHistory || [])
      .slice()
      .sort(function (a, b) { return alertTriggerEpochMs(b) - alertTriggerEpochMs(a); });
    const q = state.search.trim().toLowerCase();
    if (q) {
      list = list.filter(function (a) {
        return [a.code, a.name, a.cause, a.impact, a.source, a.verdictLabel].join(' ').toLowerCase().indexOf(q) > -1;
      });
    }
    if (state.histFilter === 'strike') list = list.filter(function (a) { return a.verdict === 'strike'; });
    if (state.histFilter === 'drop') list = list.filter(function (a) { return Number(a.chgPct || 0) < 0; });
    if (state.histFilter === 'risk') list = list.filter(function (a) { return a.verdict === 'risk'; });
    if (state.histFilter === 'watch') list = list.filter(function (a) { return a.verdict === 'watch'; });

    let curDay = '';
    const blocks = [];
    list.forEach(function (a) {
      const day = a.tradeDate || String(a.timestamp || '').slice(0, 10) || '历史归档';
      if (day !== curDay) {
        curDay = day;
        blocks.push(`<div style="font-size:13.5px;font-weight:800;color:#93c5fd;margin:14px 0 8px;">📅 ${esc(day)} 异动归档记录</div>`);
      }
      blocks.push(renderAlertCard(a));
    });

    return `
      <div style="margin-top:11px;display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px;">
        <div class="sr-fpills">
          <button type="button" class="sr-fpill ${state.histFilter === 'all' ? 'active' : ''}" data-hf="all">全部历史 (${(d.alertHistory || []).length})</button>
          <button type="button" class="sr-fpill ${state.histFilter === 'strike' ? 'active' : ''}" data-hf="strike">🟢 错杀击球信号</button>
          <button type="button" class="sr-fpill ${state.histFilter === 'drop' ? 'active' : ''}" data-hf="drop">📉 仅看下跌溯源</button>
          <button type="button" class="sr-fpill ${state.histFilter === 'risk' ? 'active' : ''}" data-hf="risk">🔴 风险红线预警</button>
          <button type="button" class="sr-fpill ${state.histFilter === 'watch' ? 'active' : ''}" data-hf="watch">🟡 观察 / 止盈记录</button>
        </div>
        <span class="txt-muted" style="font-size:12px;">云端 live-data 分支加密持久保存近 400 条跨月异动归因记录</span>
      </div>
      <div class="sr-panel" style="margin-top:10px;">
        ${blocks.length ? blocks.join('') : '<div style="padding:26px;text-align:center;color:var(--muted);">暂无符合当前筛选条件的历史异动记录。</div>'}
      </div>
    `;
  }

  function renderApp() {
    if (!state.unlocked) return renderUnlockGate();
    const d = state.data || { benchmarks: [], pool: [], liveAlerts: [], strikePool: [], alertHistory: [] };
    const root = document.getElementById('app');

    const notifSup = typeof Notification !== 'undefined';
    const notifPerm = notifSup ? Notification.permission : 'unsupported';
    let notifBtnHtml = '';
    if (!notifSup) {
      notifBtnHtml = `<button type="button" class="sr-btn" id="btnNotifAsk">🔕 当前环境不支持系统通知</button>`;
    } else if (notifPerm === 'granted') {
      notifBtnHtml = `
        <button type="button" class="sr-btn sr-btn-notif-ok" id="btnNotifTest" title="点击发送一条测试 Chrome 系统通知">🟢 Chrome通知已开启 · 点此测试</button>
      `;
    } else if (notifPerm === 'denied') {
      notifBtnHtml = `<button type="button" class="sr-btn" id="btnNotifAsk" title="请在 Chrome 地址栏左侧锁头图标将通知设为允许">🔴 通知被浏览器拦截(点地址栏允许)</button>`;
    } else {
      notifBtnHtml = `<button type="button" class="sr-btn sr-btn-notif-ask" id="btnNotifAsk">🔔 点击开启 Chrome 桌面通知</button>`;
    }

    const m = String(Math.floor(state.remainSec / 60)).padStart(2, '0');
    const s = String(state.remainSec % 60).padStart(2, '0');
    const b0 = d.benchmarks[0] || { name: '沪深300', price: 0, chgPct: 0 };
    const b1 = d.benchmarks[1] || { name: '创业板指', price: 0, chgPct: 0 };
    const b2 = d.benchmarks[2] || { name: '恒生指数', price: 0, chgPct: 0 };

    let bodyHtml = '';
    if (state.tab === 'pool') bodyHtml = renderPoolView(d);
    else if (state.tab === 'history') bodyHtml = renderHistoryView(d);
    else bodyHtml = renderIntradayView(d);

    root.innerHTML = `
      <div class="sr-shell">
        <header class="sr-topbar">
          <div class="sr-brand">
            <div class="sr-brand-icon">🎯</div>
            <div>
              <div class="sr-brand-title">核心股票池盘中异动自动溯源雷达</div>
              <div class="sr-brand-meta">
                <span><i class="sr-dot-live"></i>AES-256 私人加密终端</span>
                <span>｜${d.geminiEnabled ? '<strong style="color:#c4b5fd;">✨Gemini联网大脑:已激活</strong>' : '宽口径7D外媒+公告引擎(配GEMINI_API_KEY可激活AI多跳深挖)'}</span>
                <span>｜云端快照：${esc(String(d.fetchedAt || '').slice(5, 19).replace('T', ' '))}</span>
                ${state.lastQuoteLiveAt ? `<span>｜行情直连：${esc(state.lastQuoteLiveAt)}</span>` : ''}
                ${state.pollSec > 0 ? `<span>｜下次刷新 <strong id="srCountdown" style="color:#93c5fd;">${m}:${s}</strong></span>` : '<span>｜自动刷新已暂停</span>'}
              </div>
            </div>
          </div>

          <div class="sr-actions">
            ${notifBtnHtml}
            <button type="button" class="sr-btn" id="btnSound">${state.sound ? '🔊 提示音:开' : '🔇 提示音:关'}</button>
            <select id="selPoll" class="sr-select" title="自动刷新行情与云端溯源频率">
              <option value="30" ${state.pollSec === 30 ? 'selected' : ''}>每 30 秒刷新</option>
              <option value="60" ${state.pollSec === 60 ? 'selected' : ''}>每 1 分钟刷新</option>
              <option value="120" ${state.pollSec === 120 ? 'selected' : ''}>每 2 分钟刷新</option>
              <option value="300" ${state.pollSec === 300 ? 'selected' : ''}>每 5 分钟刷新</option>
              <option value="0" ${state.pollSec === 0 ? 'selected' : ''}>仅手动刷新</option>
            </select>
            <button type="button" class="sr-btn sr-btn-primary" id="btnRefresh">${state.busy ? '⏳ 刷新中...' : '🔄 立即刷新'}</button>
            <button type="button" class="sr-btn" id="btnLock" title="清除本机记住的口令并回到锁屏">🔒 锁定</button>
          </div>
        </header>

        <section class="sr-anchors">
          <div class="sr-acard">
            <div class="sr-albl"><span>${esc(b0.name)}</span><span>A股基准</span></div>
            <div class="sr-aval ${pctClass(b0.chgPct)}">${fmtPct(b0.chgPct)}</div>
            <div class="sr-asub">${Number(b0.price || 0).toFixed(2)}</div>
          </div>
          <div class="sr-acard">
            <div class="sr-albl"><span>${esc(b1.name)}</span><span>成长基准</span></div>
            <div class="sr-aval ${pctClass(b1.chgPct)}">${fmtPct(b1.chgPct)}</div>
            <div class="sr-asub">${Number(b1.price || 0).toFixed(2)}</div>
          </div>
          <div class="sr-acard">
            <div class="sr-albl"><span>${esc(b2.name)}</span><span>港股基准</span></div>
            <div class="sr-aval ${pctClass(b2.chgPct)}">${fmtPct(b2.chgPct)}</div>
            <div class="sr-asub">${Number(b2.price || 0).toFixed(2)}</div>
          </div>
          <div class="sr-acard">
            <div class="sr-albl"><span>当期触发异动</span><span>自动溯源</span></div>
            <div class="sr-aval" style="color:#fde68a;">${(d.liveAlerts || []).length} 只</div>
            <div class="sr-asub">阈值 ±${state.absPct.toFixed(1)}% / 背离3%</div>
          </div>
          <div class="sr-acard">
            <div class="sr-albl"><span>处于黄金击球区</span><span>高赔率池</span></div>
            <div class="sr-aval" style="color:#6ee7b7;">${d.inStrikeCount || 0} 只</div>
            <div class="sr-asub">全池共 ${d.poolCount || 0} 只核心股</div>
          </div>
          <div class="sr-acard">
            <div class="sr-albl"><span>历史异动档案库</span><span>永久留痕</span></div>
            <div class="sr-aval" style="color:#93c5fd;">${(d.alertHistory || []).length} 条</div>
            <div class="sr-asub">跨日云端加密归档</div>
          </div>
        </section>

        <nav class="sr-nav">
          <div class="sr-tabs">
            <button type="button" class="sr-tab ${state.tab === 'intraday' ? 'active' : ''}" data-tab="intraday">
              ⚡ 盘中异动与自动溯源 <span class="sr-badge-cnt">${(d.liveAlerts || []).length}</span>
            </button>
            <button type="button" class="sr-tab ${state.tab === 'pool' ? 'active' : ''}" data-tab="pool">
              📊 56股全景实时监控 <span class="sr-badge-cnt">${d.poolCount || 0}</span>
            </button>
            <button type="button" class="sr-tab ${state.tab === 'history' ? 'active' : ''}" data-tab="history">
              📜 历史异动溯源档案 <span class="sr-badge-cnt">${(d.alertHistory || []).length}</span>
            </button>
          </div>
          <div class="sr-search-row">
            <input id="srSearch" class="sr-input" type="search" value="${esc(state.search)}" placeholder="🔍 搜股票简称、代码或政策关键词..." />
          </div>
        </nav>

        <main>${bodyHtml}</main>
      </div>
    `;

    bindEvents(root);
  }

  function bindEvents(root) {
    root.querySelectorAll('[data-tab]').forEach(function (btn) {
      btn.onclick = function () {
        state.tab = btn.getAttribute('data-tab');
        state.unreadCount = 0;
        updateDocTitle();
        renderApp();
      };
    });

    const sIn = root.querySelector('#srSearch');
    if (sIn) {
      sIn.oninput = function (e) {
        state.search = e.target.value;
        const pos = e.target.selectionStart;
        renderApp();
        const next = document.getElementById('srSearch');
        if (next) {
          next.focus();
          try { next.setSelectionRange(pos, pos); } catch (err) {}
        }
      };
    }

    const btnAsk = root.querySelector('#btnNotifAsk');
    if (btnAsk) {
      btnAsk.onclick = async function () {
        if (typeof Notification === 'undefined') {
          showToast('当前浏览器环境不支持系统通知，请在 Chrome 独立标签页打开');
          return;
        }
        try {
          const perm = await Notification.requestPermission();
          renderApp();
          if (perm === 'granted') {
            sendChromeNotification('🎯 Chrome 桌面通知已成功开启！', '当核心股票池出现盘中异动或跌入黄金击球区时，将第一时间在此弹窗提醒你。', 'test-welcome');
          } else {
            showToast('请在 Chrome 地址栏左侧锁头处允许“通知”权限');
          }
        } catch (e) {}
      };
    }

    const btnTest = root.querySelector('#btnNotifTest');
    if (btnTest) {
      btnTest.onclick = function () {
        sendChromeNotification(
          '🎯【测试成功】核心股票池异动雷达',
          '每 5 分钟自动刷新行情并穿透外媒/公告溯源，抓到异动将像这样在 Chrome 弹窗提醒你。',
          'test-' + Date.now()
        );
      };
    }

    const btnSound = root.querySelector('#btnSound');
    if (btnSound) {
      btnSound.onclick = function () {
        state.sound = !state.sound;
        savePrefs();
        if (state.sound) playChime();
        renderApp();
      };
    }

    const selPoll = root.querySelector('#selPoll');
    if (selPoll) {
      selPoll.onchange = function (e) {
        state.pollSec = Number(e.target.value);
        savePrefs();
        startAutoTimer();
        renderApp();
      };
    }

    const btnRef = root.querySelector('#btnRefresh');
    if (btnRef) btnRef.onclick = function () { refreshAll(true); };

    const btnLock = root.querySelector('#btnLock');
    if (btnLock) {
      btnLock.onclick = function () {
        try { localStorage.removeItem(PASS_STORE_KEY); } catch (e) {}
        state.unlocked = false;
        state.passcode = '';
        state.data = null;
        if (tickTimer) clearInterval(tickTimer);
        renderUnlockGate();
      };
    }

    root.querySelectorAll('[data-pf]').forEach(function (b) {
      b.onclick = function () { state.poolFilter = b.getAttribute('data-pf'); renderApp(); };
    });

    root.querySelectorAll('[data-hf]').forEach(function (b) {
      b.onclick = function () { state.histFilter = b.getAttribute('data-hf'); renderApp(); };
    });

    const selSort = root.querySelector('#srPoolSort');
    if (selSort) {
      selSort.onchange = function (e) { state.poolSort = e.target.value; renderApp(); };
    }

    root.querySelectorAll('[data-exp-code]').forEach(function (tr) {
      tr.onclick = function () {
        const c = tr.getAttribute('data-exp-code');
        state.expandedPoolCodes[c] = !state.expandedPoolCodes[c];
        renderApp();
      };
    });

    root.querySelectorAll('[data-fold-id]').forEach(function (det) {
      det.ontoggle = function () {
        const fid = det.getAttribute('data-fold-id');
        if (fid) state.expandedLeadIds[fid] = Boolean(det.open);
      };
    });

    root.querySelectorAll('[data-copy-ai]').forEach(function (btn) {
      btn.onclick = async function (e) {
        e.stopPropagation();
        const c = btn.getAttribute('data-copy-ai');
        const allA = [].concat((state.data && state.data.liveAlerts) || [], (state.data && state.data.alertHistory) || []);
        const a = allA.find(function (x) { return x.code === c; });
        if (!a) return;
        const prompt = `请用 Google Search 深度检索外网英文一手信息（包括美国国会/OMB/财政部法案与截止日倒计时、欧盟政策、BioSpace/Bloomberg/Reuters 等行业权威媒体）与国内公告，解释今天【${a.name} (${a.code})】盘中异动 (${fmtPct(a.chgPct)}，现价 ${a.price}) 的真实原因：\n- 盘面同行分化：${a.peerSummary}\n- 雷达已抓线索：${a.cause}\n- 我方估值与击球锚：${a.icSummary}\n请重点回答：1) 外网隔夜新动态与逼近的政策事件死线是什么？2) 为什么该股与同行出现上述分化/共振？3) 属于短期事件避险/错杀还是伤及基本盘？`;
        try {
          await navigator.clipboard.writeText(prompt);
          showToast('💬 已复制深度追问词，可直接粘贴给 Gemini / Antigravity');
        } catch (err) {
          showToast('复制失败，请手动选中复制');
        }
      };
    });
  }

  async function boot() {
    let savedPw = '';
    try { savedPw = localStorage.getItem(PASS_STORE_KEY) || ''; } catch (e) {}
    if (savedPw) {
      try {
        const initEnv = (window.__INITIAL_ENCRYPTED_PAYLOAD__ && window.__INITIAL_ENCRYPTED_PAYLOAD__.ct)
          ? window.__INITIAL_ENCRYPTED_PAYLOAD__
          : await fetchLatestEncryptedEnvelope();
        if (initEnv) {
          const dec = await decryptEnvelope(initEnv, savedPw);
          state.passcode = savedPw;
          state.unlocked = true;
          state.data = dec;
          evaluateAndNotifyAlerts(dec.liveAlerts || []);
          renderApp();
          startAutoTimer();
          refreshAll(false);
          return;
        }
      } catch (e) {
        try { localStorage.removeItem(PASS_STORE_KEY); } catch (err) {}
      }
    }
    renderUnlockGate();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot);
  } else {
    boot();
  }
})();
