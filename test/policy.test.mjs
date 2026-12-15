import assert from 'node:assert/strict';
import test from 'node:test';
import { createApp } from '../packages/server-core/src/index.mjs';
import {
  evaluateDailyPacing,
  evaluateFreeWindow,
  matchRestrictedModel,
} from '../packages/server-core/src/policy.mjs';
import { evaluateMemberLockState } from '../packages/server-core/src/stats/caps-lock.mjs';
import { createSqliteAdapter } from '../packages/server-node/src/db-sqlite.mjs';

function makeUtc8Ms(year, month, day, hour, minute = 0) {
  return Date.UTC(year, month - 1, day, hour - 8, minute, 0, 0);
}

test('free window policy: workday locks, Saturday + Sunday before 09:00 UTC+8 exempts auto-lock, Sunday 09:00 resumes, manual lock stays active', () => {
  const settings = {
    overQuotaAction: 'auto-lock',
    timezoneOffsetMin: 480,
    freeWindowEnabled: true,
    freeWindowDays: [6],
    freeWindowUntilWeekday: 0,
    freeWindowUntilHour: 9,
  };
  const overMember = { id: 'm1', role: 'member', lock_mode: 'auto' };
  const manualLockedMember = { id: 'm2', role: 'member', lock_mode: 'locked', lock_reason: 'manual test' };
  const overSub = {
    gemini: { available: true, poolKey: 'gemini', quotaPct: 20, status: 'over', provisional: false, memberUsd: 25, memberSteps: 30 },
    thirdParty: { available: false },
  };

  // 2026-12-18 is Friday, 2026-12-19 is Saturday, 2026-12-20 is Sunday
  const friNight = makeUtc8Ms(2026, 12, 18, 23, 30);
  const satAfternoon = makeUtc8Ms(2026, 12, 19, 14, 0);
  const sunBeforeReset = makeUtc8Ms(2026, 12, 20, 8, 30);
  const sunAtReset = makeUtc8Ms(2026, 12, 20, 9, 0);

  assert.equal(evaluateFreeWindow(settings, friNight).active, false);
  assert.equal(
    evaluateMemberLockState({ member: overMember, settings, quotaMode: 'subscription', quotaStatus: 'over', subscriptionUsage: overSub, now: friNight }).locked,
    true,
  );

  const satWin = evaluateFreeWindow(settings, satAfternoon);
  assert.equal(satWin.active, true);
  assert.equal(satWin.untilMs, sunAtReset);
  const satLock = evaluateMemberLockState({ member: overMember, settings, quotaMode: 'subscription', quotaStatus: 'over', subscriptionUsage: overSub, now: satAfternoon });
  assert.equal(satLock.locked, false);
  assert.equal(satLock.source, 'free-window');

  // Manual lock must still block during free window
  const satManual = evaluateMemberLockState({ member: manualLockedMember, settings, quotaMode: 'subscription', quotaStatus: 'over', subscriptionUsage: overSub, now: satAfternoon });
  assert.equal(satManual.locked, true);
  assert.equal(satManual.source, 'manual');

  assert.equal(evaluateFreeWindow(settings, sunBeforeReset).active, true);
  assert.equal(
    evaluateMemberLockState({ member: overMember, settings, quotaMode: 'subscription', quotaStatus: 'over', subscriptionUsage: overSub, now: sunBeforeReset }).locked,
    false,
  );

  assert.equal(evaluateFreeWindow(settings, sunAtReset).active, false);
  assert.equal(
    evaluateMemberLockState({ member: overMember, settings, quotaMode: 'subscription', quotaStatus: 'over', subscriptionUsage: overSub, now: sunAtReset }).locked,
    true,
  );
});

test('daily pacing (6-day split): distinguishes above vs below daily average accurately', () => {
  const settings = { pacingEnabled: true, pacingDays: 6 };
  const subUsage = {
    gemini: {
      available: true,
      poolKey: 'gemini',
      quotaPct: 20, // 6-day avg = 3.33% / day
      attributedConsumedPct: 20,
      poolTotalUsd: 100,
      provisional: false,
    },
    thirdParty: { available: false },
  };

  // $25 out of $100 cycle USD => 5.0% of pool today (> 3.33% daily average)
  const over = evaluateDailyPacing({
    settings,
    quotaMode: 'subscription',
    quotaPct: 20,
    todayUsd: 25,
    todayUsdByPool: { gemini: 25, thirdParty: 0 },
    subscriptionUsage: subUsage,
  });
  assert.equal(over.status, 'over');
  assert.equal(over.days, 6);
  assert.equal(over.todayPct, 5);
  assert.equal(over.dailyTargetPct, 3.3);
  assert.ok(over.deltaPct > 0);

  // $8 out of $100 cycle USD => 1.6% of pool today (< 3.33% daily average)
  const under = evaluateDailyPacing({
    settings,
    quotaMode: 'subscription',
    quotaPct: 20,
    todayUsd: 8,
    todayUsdByPool: { gemini: 8, thirdParty: 0 },
    subscriptionUsage: subUsage,
  });
  assert.equal(under.status, 'under');
  assert.equal(under.todayPct, 1.6);
  assert.ok(under.deltaPct < 0);
});

test('restricted model matcher matches Gemini 4 Carbon and custom keywords case-insensitively', () => {
  assert.equal(matchRestrictedModel('Gemini 4 Carbon', ['carbon']), 'carbon');
  assert.equal(matchRestrictedModel('gemini-4-carbon-high', ['carbon']), 'carbon');
  assert.equal(matchRestrictedModel('Gemini 4 Neon', ['carbon']), null);
});

test('end-to-end: restricted carbon model warning, 6-day pacing email alert (no lock), API key redaction, and email test route', async () => {
  const db = createSqliteAdapter(':memory:');
  const sentEmails = [];
  const mockFetch = async (url, init = {}) => {
    sentEmails.push({ url: String(url), headers: init.headers || {}, body: JSON.parse(String(init.body || '{}')) });
    return new Response(JSON.stringify({ id: 'em_test_123' }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  };

  const adminKey = 'adm_policy_test_key_0123456789abcdef';
  const app = createApp({ db, adminKey, fetchFn: mockFetch, autoMigrate: true });
  const req = (path, { method = 'GET', headers = {}, body } = {}) =>
    app(
      new Request(`https://board.example.com${path}`, {
        method,
        headers: {
          ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
          ...headers,
        },
        ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
      }),
    );
  const adminHeaders = { 'X-Admin-Key': adminKey };

  // 1. Configure 6-day pacing alert, carbon restricted model warning, Resend email channel, and weekend free window
  const saveRes = await req('/api/admin/settings', {
    method: 'PATCH',
    headers: adminHeaders,
    body: {
      pacingEnabled: true,
      pacingDays: 6,
      pacingAlertEnabled: true,
      freeWindowEnabled: true,
      freeWindowDays: [6],
      freeWindowUntilWeekday: 0,
      freeWindowUntilHour: 9,
      restrictedModels: ['carbon'],
      restrictedModelAction: 'warn',
      emailAlertEnabled: true,
      emailProvider: 'resend',
      emailApiKey: 're_secret_test_key_12345',
      emailFrom: 'onboarding@resend.dev',
      emailTo: 'owner@example.com',
      emailNotifyMember: true,
      defaultWeeklyCapUsd: 60, // 6-day daily target = $10/day
    },
  });
  assert.equal(saveRes.status, 200);
  const savedJson = await saveRes.json();
  assert.equal(savedJson.settings.emailApiKey, '', 'emailApiKey must be redacted from admin API response');
  assert.equal(savedJson.settings.emailApiKeyConfigured, true);
  assert.equal(savedJson.settings.pacingDays, 6);
  assert.deepEqual(savedJson.settings.restrictedModels, ['carbon']);

  // 2. Test email endpoint sends via Resend API
  const testEmailRes = await req('/api/admin/email-test', { method: 'POST', headers: adminHeaders });
  assert.equal(testEmailRes.status, 200);
  const testEmailJson = await testEmailRes.json();
  assert.equal(testEmailJson.sent, true);
  assert.equal(sentEmails.length, 1);
  assert.equal(sentEmails[0].url, 'https://api.resend.com/emails');
  assert.equal(sentEmails[0].headers.Authorization, 'Bearer re_secret_test_key_12345');
  assert.deepEqual(sentEmails[0].body.to, ['owner@example.com']);

  // 3. Create member Alice and sync Gemini 4 Carbon usage on a workday
  const createRes = await req('/api/admin/members', {
    method: 'POST',
    headers: adminHeaders,
    body: { name: 'Alice', email: 'alice@example.com', quotaPct: 20, weeklyCapUsd: 60 },
  });
  assert.equal(createRes.status, 201);
  const created = await createRes.json();
  const aliceToken = created.token;

  // Use a current workday hour bucket (if today happens to be Saturday/Sunday morning, check carbon warning regardless)
  const now = Date.now();
  const curHour = Math.floor(now / 3_600_000) * 3_600_000;
  const syncRes = await req('/api/sync', {
    method: 'POST',
    headers: { Authorization: `Bearer ${aliceToken}` },
    body: {
      deviceId: 'dev_alice_01',
      clientVersion: '0.7.10',
      buckets: [
        {
          hourMs: curHour,
          source: 'cli',
          model: 'gemini-4-carbon',
          inputTokens: 1_500_000,
          outputTokens: 400_000,
          cacheReadTokens: 0,
          steps: 12,
          estUsd: 14,
        },
      ],
    },
  });
  assert.equal(syncRes.status, 200);
  const syncJson = await syncRes.json();
  // Pacing is alert-only, never auto-locks
  assert.equal(syncJson.member?.lock?.locked, false);

  // 4. Verify restricted model email alert was dispatched (including CC to Alice because emailNotifyMember=true)
  const carbonMail = sentEmails.find((e) => String(e.body.subject || '').includes('受限模型'));
  assert.ok(carbonMail, 'Expected restricted model warning email for Gemini 4 Carbon');
  assert.ok(carbonMail.body.to.includes('owner@example.com'));
  assert.ok(carbonMail.body.to.includes('alice@example.com'));
  // On non-free-window days, 6-day pacing email alert should also fire (and never lock)
  if (!evaluateFreeWindow(savedJson.settings, now).active) {
    const pacingMail = sentEmails.find((e) => String(e.body.subject || '').includes('6 天日均'));
    assert.ok(pacingMail, 'Expected 6-day pacing alert email on workday');
  }

  // 5. Verify board payload surfaces restrictedModelUsage and dailyPacing, and integrity_events logged model.restricted
  const boardRes = await req('/api/board?period=today');
  assert.equal(boardRes.status, 200);
  const board = await boardRes.json();
  const aliceRow = board.members.find((m) => m.name === 'Alice');
  assert.ok(aliceRow);
  assert.equal(aliceRow.restrictedModelUsage.length, 1);
  assert.equal(aliceRow.restrictedModelUsage[0].pattern, 'carbon');
  assert.equal(aliceRow.dailyPacing.enabled, true);
  assert.equal(aliceRow.dailyPacing.days, 6);

  const ovRes = await req('/api/admin/overview', { headers: adminHeaders });
  const ov = await ovRes.json();
  assert.ok(ov.integrityEvents.some((ev) => ev.kind === 'model.restricted'));
});

test('pre-launch regressions: env emailApiKey survives empty DB clear, and overnight carbon sync within 24h still alerts', async () => {
  const db = createSqliteAdapter(':memory:');
  const sentEmails = [];
  const mockFetch = async (url, init = {}) => {
    sentEmails.push({ url: String(url), headers: init.headers || {}, body: JSON.parse(String(init.body || '{}')) });
    return new Response(JSON.stringify({ id: 'em_reg_1' }), { status: 200, headers: { 'Content-Type': 'application/json' } });
  };
  const adminKey = 'adm_policy_reg_key_0123456789abcdef';
  const app = createApp({
    db,
    adminKey,
    envDefaults: { emailApiKey: 're_worker_secret_key' },
    fetchFn: mockFetch,
    autoMigrate: true,
  });
  const req = (path, { method = 'GET', headers = {}, body } = {}) =>
    app(
      new Request(`https://board.example.com${path}`, {
        method,
        headers: { ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}), ...headers },
        ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
      }),
    );
  const adminHeaders = { 'X-Admin-Key': adminKey };

  // Clearing DB emailApiKey must still fall back to Worker Secret envDefaults.emailApiKey
  const patchRes = await req('/api/admin/settings', {
    method: 'PATCH',
    headers: adminHeaders,
    body: {
      clearEmailApiKey: true,
      emailAlertEnabled: true,
      emailProvider: 'resend',
      emailFrom: 'onboarding@resend.dev',
      emailTo: 'owner@example.com',
      restrictedModels: ['carbon'],
      restrictedModelAction: 'warn',
    },
  });
  assert.equal(patchRes.status, 200);
  const patched = await patchRes.json();
  assert.equal(patched.settings.emailApiKeyConfigured, true);

  const createRes = await req('/api/admin/members', {
    method: 'POST',
    headers: adminHeaders,
    body: { name: 'Bob', email: 'bob@example.com' },
  });
  const { token } = await createRes.json();

  // Sync a bucket from 3 hours ago (could fall in previous calendar day around midnight)
  const threeHoursAgo = Math.floor((Date.now() - 3 * 3_600_000) / 3_600_000) * 3_600_000;
  const syncRes = await req('/api/sync', {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}` },
    body: {
      deviceId: 'dev_bob_01',
      clientVersion: '0.7.10',
      buckets: [
        {
          hourMs: threeHoursAgo,
          source: 'cli',
          model: 'gemini-4-carbon',
          inputTokens: 100_000,
          outputTokens: 50_000,
          cacheReadTokens: 0,
          steps: 3,
          estUsd: 2,
        },
      ],
    },
  });
  assert.equal(syncRes.status, 200);
  assert.equal(sentEmails.length, 1);
  assert.equal(sentEmails[0].headers.Authorization, 'Bearer re_worker_secret_key');
  assert.ok(String(sentEmails[0].body.subject || '').includes('受限模型'));
});
