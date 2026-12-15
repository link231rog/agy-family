// Custom family usage policy engine:
//   1. Daily pacing (e.g. 6-day average target: above/below daily average, alert-only)
//   2. Workday-limit / weekend free-window exemption (e.g. Saturday 00:00 -> Sunday 09:00 UTC+8)
//   3. Restricted model monitoring & warning (e.g. Gemini 4 Carbon)
// Pure Web-Standard JS (zero runtime dependencies) shared across Cloudflare Workers & Node.js.

import { normalizeModelKey } from '../../core/src/pricing.mjs';
import { normalizeModelName } from '../../core/src/protobuf.mjs';

const HOUR_MS = 3_600_000;
const DAY_MS = 24 * HOUR_MS;

const WEEKDAY_ZH = ['周日', '周一', '周二', '周三', '周四', '周五', '周六'];
const WEEKDAY_EN = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];

export const DEFAULT_POLICY_SETTINGS = Object.freeze({
  pacingEnabled: true,
  pacingDays: 6,
  pacingAlertEnabled: false,
  freeWindowEnabled: false,
  freeWindowDays: Object.freeze([6]),
  freeWindowUntilWeekday: 0,
  freeWindowUntilHour: 9,
  restrictedModels: Object.freeze(['carbon']),
  restrictedModelAction: 'off',
  emailAlertEnabled: false,
  emailProvider: 'resend',
  emailApiKey: '',
  emailFrom: 'onboarding@resend.dev',
  emailTo: '',
  emailNotifyMember: false,
  emailCustomEndpoint: '',
});

function round1(n) {
  return Math.round((Number(n) || 0) * 10) / 10;
}

function round2(n) {
  return Math.round((Number(n) || 0) * 100) / 100;
}

export function normalizePacingDays(raw, fallback = 6) {
  const n = Math.round(Number(raw));
  if (!Number.isFinite(n) || n < 1) return fallback;
  return Math.min(14, n);
}

export function normalizeFreeWindowDays(raw) {
  let list = [];
  if (Array.isArray(raw)) {
    list = raw;
  } else if (typeof raw === 'string' && raw.trim()) {
    list = raw.split(/[,\s]+/).filter(Boolean);
  } else {
    return [];
  }
  const set = new Set();
  for (const item of list) {
    const n = Number(item);
    if (Number.isInteger(n) && n >= 0 && n <= 6) set.add(n);
  }
  return Array.from(set).sort((a, b) => a - b);
}

export function normalizeFreeWindowUntilWeekday(raw) {
  if (raw === null || raw === undefined || raw === '' || raw === 'none') return null;
  const n = Number(raw);
  if (Number.isInteger(n) && n >= 0 && n <= 6) return n;
  return null;
}

export function normalizeFreeWindowUntilHour(raw, fallback = 9) {
  const n = Math.round(Number(raw));
  if (!Number.isFinite(n)) return fallback;
  return Math.max(0, Math.min(23, n));
}

export function normalizeRestrictedModels(raw) {
  let list = [];
  if (Array.isArray(raw)) {
    list = raw;
  } else if (typeof raw === 'string') {
    list = raw.split(/[\n,;，、]+/);
  } else {
    return [];
  }
  const out = [];
  const seen = new Set();
  for (const item of list) {
    const clean = String(item || '')
      .trim()
      .toLowerCase()
      .slice(0, 64);
    if (!clean || seen.has(clean)) continue;
    seen.add(clean);
    out.push(clean);
    if (out.length >= 20) break;
  }
  return out;
}

export function normalizeRestrictedModelAction(raw) {
  const s = String(raw || '').trim().toLowerCase();
  if (s === 'off' || s === 'disabled' || s === 'none') return 'off';
  return 'warn';
}

export function matchRestrictedModel(modelName, restrictedModels = []) {
  const patterns = normalizeRestrictedModels(restrictedModels);
  if (patterns.length === 0) return null;
  const rawLower = String(modelName || '').trim().toLowerCase();
  const displayLower = normalizeModelName(modelName).toLowerCase();
  const keyLower = normalizeModelKey(modelName);
  if (!rawLower && !displayLower && !keyLower) return null;
  for (const pat of patterns) {
    if (
      (rawLower && rawLower.includes(pat)) ||
      (displayLower && displayLower.includes(pat)) ||
      (keyLower && keyLower.includes(pat))
    ) {
      return pat;
    }
  }
  return null;
}

export function formatFreeWindowLabel(settings = {}, lang = 'zh') {
  const names = lang === 'en' ? WEEKDAY_EN : WEEKDAY_ZH;
  const days = normalizeFreeWindowDays(
    settings.freeWindowDays !== undefined ? settings.freeWindowDays : DEFAULT_POLICY_SETTINGS.freeWindowDays,
  );
  const untilDay = normalizeFreeWindowUntilWeekday(
    settings.freeWindowUntilWeekday !== undefined
      ? settings.freeWindowUntilWeekday
      : DEFAULT_POLICY_SETTINGS.freeWindowUntilWeekday,
  );
  const untilHour = normalizeFreeWindowUntilHour(
    settings.freeWindowUntilHour !== undefined
      ? settings.freeWindowUntilHour
      : DEFAULT_POLICY_SETTINGS.freeWindowUntilHour,
  );
  const parts = [];
  if (days.length > 0) {
    parts.push(days.map((d) => names[d]).join(lang === 'en' ? '/' : '、'));
  }
  if (untilDay !== null && untilHour > 0) {
    const hh = String(untilHour).padStart(2, '0');
    parts.push(lang === 'en' ? `${names[untilDay]} < ${hh}:00` : `${names[untilDay]} ${hh}:00 前`);
  }
  if (parts.length === 0) return lang === 'en' ? 'None' : '未配置';
  return parts.join(lang === 'en' ? ' + ' : ' 及 ');
}

function isLocalSlotInFreeWindow(weekday, hour, { days, untilDay, untilHour }) {
  if (days.includes(weekday)) return true;
  if (untilDay !== null && untilHour > 0 && weekday === untilDay && hour < untilHour) return true;
  return false;
}

/**
 * Evaluate whether `now` falls inside the configured free/unrestricted window
 * (e.g. Saturday all day + Sunday before 09:00 local time, right before weekly reset).
 */
export function evaluateFreeWindow(settings = {}, now = Date.now()) {
  const enabled = settings?.freeWindowEnabled === true;
  const tzOffsetMin = Number.isFinite(Number(settings?.timezoneOffsetMin)) ? Number(settings.timezoneOffsetMin) : 480;
  const tzMs = tzOffsetMin * 60_000;
  const days = normalizeFreeWindowDays(
    settings?.freeWindowDays !== undefined ? settings.freeWindowDays : DEFAULT_POLICY_SETTINGS.freeWindowDays,
  );
  const untilDay = normalizeFreeWindowUntilWeekday(
    settings?.freeWindowUntilWeekday !== undefined
      ? settings.freeWindowUntilWeekday
      : DEFAULT_POLICY_SETTINGS.freeWindowUntilWeekday,
  );
  const untilHour = normalizeFreeWindowUntilHour(
    settings?.freeWindowUntilHour !== undefined
      ? settings.freeWindowUntilHour
      : DEFAULT_POLICY_SETTINGS.freeWindowUntilHour,
  );
  const local = new Date(now + tzMs);
  const weekday = local.getUTCDay();
  const hour = local.getUTCHours();
  const active =
    enabled &&
    (days.length > 0 || (untilDay !== null && untilHour > 0)) &&
    isLocalSlotInFreeWindow(weekday, hour, { days, untilDay, untilHour });

  let untilMs = null;
  if (active) {
    // Walk forward hour by hour (max 7 days) to find the exact local hour boundary when restrictions resume.
    const curHourStartUtc = Math.floor((now + tzMs) / HOUR_MS) * HOUR_MS - tzMs;
    for (let step = 1; step <= 7 * 24; step += 1) {
      const probeMs = curHourStartUtc + step * HOUR_MS;
      const probeLocal = new Date(probeMs + tzMs);
      if (
        !isLocalSlotInFreeWindow(probeLocal.getUTCDay(), probeLocal.getUTCHours(), {
          days,
          untilDay,
          untilHour,
        })
      ) {
        untilMs = probeMs;
        break;
      }
    }
  }

  return {
    enabled,
    active,
    weekday,
    hour,
    days,
    untilWeekday: untilDay,
    untilHour,
    untilMs,
    labelZh: formatFreeWindowLabel(settings, 'zh'),
    labelEn: formatFreeWindowLabel(settings, 'en'),
  };
}

function buildPoolPacingEntry({ poolKey, pool, todayPoolUsd, cyclePoolTotalUsd, pacingDays, freeWindowActive }) {
  if (!pool || !pool.available) return null;
  if (pool.unlimited) {
    return {
      poolKey,
      status: 'unlimited',
      todayPct: 0,
      dailyTargetPct: 0,
      deltaPct: 0,
      ratioPct: 0,
      todayUsd: round2(todayPoolUsd),
      freeWindowActive,
    };
  }
  const quotaPct = Math.max(0, Number(pool.quotaPct) || 0);
  const dailyTargetPct = quotaPct / pacingDays;
  const poolConsumedPct = Math.max(
    0,
    Number(pool.attributedConsumedPct !== undefined ? pool.attributedConsumedPct : pool.poolConsumedPct) || 0,
  );
  const todayUsd = Math.max(0, Number(todayPoolUsd) || 0);
  const denomUsd = Math.max(0, Number(cyclePoolTotalUsd || pool.poolTotalUsd) || 0);
  const todayPct =
    todayUsd > 0 && denomUsd > 0 && poolConsumedPct > 0
      ? Math.min(100, (todayUsd / denomUsd) * poolConsumedPct)
      : 0;
  const isZeroQuota = quotaPct === 0;
  const deltaPct = round1(todayPct - dailyTargetPct);
  const ratioPct = dailyTargetPct > 0 ? round1((todayPct / dailyTargetPct) * 100) : todayPct > 0 ? 100 : 0;
  const status = isZeroQuota
    ? todayUsd > 0 || todayPct > 0
      ? 'over'
      : 'under'
    : todayPct > dailyTargetPct + 0.05
      ? 'over'
      : 'under';
  return {
    poolKey,
    status,
    todayPct: round1(todayPct),
    dailyTargetPct: round1(dailyTargetPct),
    deltaPct,
    ratioPct,
    todayUsd: round2(todayUsd),
    provisional: Boolean(pool.provisional),
    freeWindowActive,
  };
}

/**
 * Evaluate a member's today usage against their daily average target (`quotaPct / pacingDays`).
 * Supports subscription (per-pool Gemini / Claude), fixed credit pool, and USD-cap / relative modes.
 */
export function evaluateDailyPacing({
  settings = {},
  quotaMode = 'relative',
  quotaPct = 0,
  todayUsd = 0,
  todayUsdByPool = null,
  cyclePoolTotalUsd = null,
  subscriptionUsage = null,
  poolTotalCredits = 0,
  creditsPerUsd = 100,
  weeklyCapUsd = 0,
  cycleCapUsd = 0,
  freeWindowActive = false,
} = {}) {
  const enabled = settings?.pacingEnabled !== false;
  const days = normalizePacingDays(settings?.pacingDays, DEFAULT_POLICY_SETTINGS.pacingDays);
  const cleanTodayUsd = Math.max(0, Number(todayUsd) || 0);

  if (!enabled) {
    return {
      enabled: false,
      days,
      mode: quotaMode,
      status: 'off',
      todayPct: 0,
      dailyTargetPct: 0,
      deltaPct: 0,
      ratioPct: 0,
      todayUsd: round2(cleanTodayUsd),
      dailyTargetUsd: null,
      poolKey: null,
      pools: null,
      freeWindowActive,
    };
  }

  // 1. Subscription mode (per-pool Gemini / Claude)
  if (
    quotaMode === 'subscription' &&
    subscriptionUsage &&
    (subscriptionUsage.gemini?.available || subscriptionUsage.thirdParty?.available)
  ) {
    const gEntry = buildPoolPacingEntry({
      poolKey: 'gemini',
      pool: subscriptionUsage.gemini,
      todayPoolUsd: todayUsdByPool?.gemini || 0,
      cyclePoolTotalUsd: cyclePoolTotalUsd?.gemini || 0,
      pacingDays: days,
      freeWindowActive,
    });
    const tpEntry = buildPoolPacingEntry({
      poolKey: 'thirdParty',
      pool: subscriptionUsage.thirdParty,
      todayPoolUsd: todayUsdByPool?.thirdParty || 0,
      cyclePoolTotalUsd: cyclePoolTotalUsd?.thirdParty || 0,
      pacingDays: days,
      freeWindowActive,
    });
    const candidates = [gEntry, tpEntry].filter(Boolean);
    const overPools = candidates.filter((p) => p.status === 'over').sort((a, b) => b.ratioPct - a.ratioPct);
    const nonUnlimited = candidates.filter((p) => p.status !== 'unlimited').sort((a, b) => b.ratioPct - a.ratioPct);
    const primary = overPools[0] || nonUnlimited[0] || candidates[0] || null;
    if (primary) {
      return {
        enabled: true,
        days,
        mode: 'subscription',
        status: primary.status,
        todayPct: primary.todayPct,
        dailyTargetPct: primary.dailyTargetPct,
        deltaPct: primary.deltaPct,
        ratioPct: primary.ratioPct,
        todayUsd: round2(cleanTodayUsd),
        dailyTargetUsd: null,
        poolKey: primary.poolKey,
        provisional: Boolean(primary.provisional),
        pools: { gemini: gEntry, thirdParty: tpEntry },
        freeWindowActive,
      };
    }
  }

  // 2. Fixed credit pool mode
  if (quotaMode === 'pool' && Number(poolTotalCredits) > 0) {
    const cleanQuota = Math.max(0, Number(quotaPct) || 0);
    const dailyTargetPct = cleanQuota / days;
    const todayPct = Math.min(100, ((cleanTodayUsd * (Number(creditsPerUsd) || 100)) / Number(poolTotalCredits)) * 100);
    const deltaPct = round1(todayPct - dailyTargetPct);
    const ratioPct = dailyTargetPct > 0 ? round1((todayPct / dailyTargetPct) * 100) : todayPct > 0 ? 100 : 0;
    const status =
      cleanQuota === 0
        ? cleanTodayUsd > 0
          ? 'over'
          : 'under'
        : todayPct > dailyTargetPct + 0.05
          ? 'over'
          : 'under';
    return {
      enabled: true,
      days,
      mode: 'pool',
      status,
      todayPct: round1(todayPct),
      dailyTargetPct: round1(dailyTargetPct),
      deltaPct,
      ratioPct,
      todayUsd: round2(cleanTodayUsd),
      dailyTargetUsd: null,
      poolKey: null,
      pools: null,
      freeWindowActive,
    };
  }

  // 3. Relative mode fallback: compare today USD against weeklyCapUsd / pacingDays (or cycleCapUsd / 30)
  const refWeeklyUsd = Number(weeklyCapUsd) > 0 ? Number(weeklyCapUsd) : Number(settings?.defaultWeeklyCapUsd) || 0;
  const refCycleUsd = Number(cycleCapUsd) > 0 ? Number(cycleCapUsd) : Number(settings?.defaultCycleCapUsd) || 0;
  const dailyTargetUsd =
    refWeeklyUsd > 0 ? round2(refWeeklyUsd / days) : refCycleUsd > 0 ? round2(refCycleUsd / 30) : null;
  if (dailyTargetUsd !== null && dailyTargetUsd > 0) {
    const ratioPct = round1((cleanTodayUsd / dailyTargetUsd) * 100);
    const deltaUsd = round2(cleanTodayUsd - dailyTargetUsd);
    const status = cleanTodayUsd > dailyTargetUsd + 0.01 ? 'over' : 'under';
    return {
      enabled: true,
      days,
      mode: 'usd',
      status,
      todayPct: ratioPct,
      dailyTargetPct: 100,
      deltaPct: round1(ratioPct - 100),
      ratioPct,
      todayUsd: round2(cleanTodayUsd),
      dailyTargetUsd,
      deltaUsd,
      poolKey: null,
      pools: null,
      freeWindowActive,
    };
  }

  const cleanQuota = Math.max(0, Number(quotaPct) || 0);
  return {
    enabled: true,
    days,
    mode: 'relative',
    status: cleanQuota === 0 && cleanTodayUsd > 0 ? 'over' : 'under',
    todayPct: 0,
    dailyTargetPct: round1(cleanQuota / days),
    deltaPct: round1(0 - cleanQuota / days),
    ratioPct: 0,
    todayUsd: round2(cleanTodayUsd),
    dailyTargetUsd: null,
    poolKey: null,
    pools: null,
    freeWindowActive,
  };
}
