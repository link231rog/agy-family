import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  buildWranglerConfig,
  createMemberInvite,
  deployToCloudflare,
  extractJsonFromCliOutput,
  hostConfigPath,
  hostsRegistryPath,
  parseDeployedWorkerUrl,
  parseUuidFromText,
  readHostConfig,
  readHostsRegistry,
  removeHostEntry,
  resolveHostEntry,
  sanitizeWorkerName,
  setActiveHost,
  stageWorkerWorkspace,
  upsertHostEntry,
  writeHostConfig,
} from '../packages/cli/src/host.mjs';
import { decodeInviteInput } from '../packages/core/src/index.mjs';
import { createApp } from '../packages/server-core/src/index.mjs';
import { createSqliteAdapter } from '../packages/server-node/src/db-sqlite.mjs';

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

test('host helpers parse Wrangler output with warning banners and sanitize names cleanly', () => {
  const noisy = `▲ [WARNING] Proxy environment variables detected. We'll use your proxy for fetch requests.\n[\n  { "uuid": "f500a8a1-42bc-4e95-9d89-e1892794dffe", "name": "agy-family-db" }\n]\n`;
  const parsed = extractJsonFromCliOutput(noisy);
  assert.ok(Array.isArray(parsed));
  assert.equal(parsed[0].uuid, 'f500a8a1-42bc-4e95-9d89-e1892794dffe');

  assert.equal(
    parseUuidFromText('Created DB with database_id = "A1B2C3D4-1111-2222-3333-444455556666"'),
    'a1b2c3d4-1111-2222-3333-444455556666',
  );
  assert.equal(
    parseDeployedWorkerUrl('Uploaded agy-family\n  https://my-fam.alice123.workers.dev\n  schedule: 0 */6 * * *'),
    'https://my-fam.alice123.workers.dev',
  );
  assert.equal(sanitizeWorkerName(' My_Family Board! '), 'my-family-board');
  assert.equal(sanitizeWorkerName(''), 'agy-family');

  const stageDir = mkdtempSync(join(tmpdir(), 'agf-stage-test-'));
  try {
    const cfg = buildWranglerConfig({
      workerName: 'fam-test',
      databaseName: 'fam-test-db',
      databaseId: 'f500a8a1-42bc-4e95-9d89-e1892794dffe',
      boardTitle: 'Test Family',
    });
    const outPath = stageWorkerWorkspace({ packageRoot: REPO_ROOT, stageDir, wranglerConfig: cfg });
    assert.equal(existsSync(outPath), true);
    assert.equal(existsSync(join(stageDir, 'packages/worker/src/index.mjs')), true);
    assert.equal(existsSync(join(stageDir, 'packages/worker/migrations/0005_account_binding.sql')), true);
    assert.equal(existsSync(join(stageDir, 'packages/server-core/src/index.mjs')), true);
    assert.equal(existsSync(join(stageDir, 'packages/core/src/pricing.mjs')), true);
    const written = JSON.parse(readFileSync(outPath, 'utf8'));
    assert.equal(written.d1_databases[0].database_id, 'f500a8a1-42bc-4e95-9d89-e1892794dffe');
  } finally {
    rmSync(stageDir, { recursive: true, force: true });
  }
});

test('deployToCloudflare: fresh deploy provisions D1, deploys before secret put, syncs pricing, and upgrades idempotently', async () => {
  const fakeHome = mkdtempSync(join(tmpdir(), 'agf-host-home-'));
  try {
    const calls = [];
    const mockExec = (args, opts = {}) => {
      calls.push({ args, hasInput: opts.input !== undefined, input: opts.input });
      const key = args.slice(0, 2).join(' ');
      if (args[0] === 'whoami') return { status: 0, stdout: 'Logged in as alice@example.com', stderr: '' };
      if (key === 'd1 list') {
        return { status: 0, stdout: '▲ [WARNING] Proxy\n[]\n', stderr: '' };
      }
      if (key === 'd1 create') {
        return {
          status: 0,
          stdout: 'Created DB\ndatabase_id = "11112222-3333-4444-5555-666677778888"\n',
          stderr: '',
        };
      }
      if (key === 'd1 migrations') {
        assert.ok(args.includes('--remote') && !args.includes('--force'));
        return { status: 0, stdout: 'Applied 5 migrations', stderr: '' };
      }
      if (args[0] === 'deploy') {
        return { status: 0, stdout: 'Deployed!\n  https://fam-board.alice.workers.dev\n', stderr: '' };
      }
      if (key === 'secret put') {
        assert.equal(args[2], 'AGY_FAMILY_ADMIN_KEY');
        assert.match(String(opts.input || ''), /^adm_[0-9a-f]{32}$/);
        assert.equal(String(opts.input || '').endsWith('\n'), false);
        return { status: 0, stdout: 'Success', stderr: '' };
      }
      throw new Error(`Unexpected wrangler call: ${args.join(' ')}`);
    };

    let pricingSyncCalled = 0;
    let cliOnlyEnabled = 0;
    const mockFetch = async (url, init) => {
      assert.match(init.headers['X-Admin-Key'], /^adm_[0-9a-f]{32}$/);
      if (url === 'https://fam-board.alice.workers.dev/api/admin/settings') {
        assert.equal(init.method, 'PATCH');
        assert.equal(JSON.parse(init.body).boardAccessMode, 'cli-only');
        cliOnlyEnabled += 1;
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      assert.equal(url, 'https://fam-board.alice.workers.dev/api/admin/pricing-sync');
      assert.equal(init.method, 'POST');
      pricingSyncCalled += 1;
      return new Response(JSON.stringify({ ok: true, source: 'models.dev', count: 40 }), { status: 200 });
    };

    // 1. Fresh deploy
    const first = await deployToCloudflare({
      packageRoot: REPO_ROOT,
      home: fakeHome,
      workerName: 'fam-board',
      boardTitle: 'Alice Family',
      version: '0.2.8',
      execFn: mockExec,
      fetchFn: mockFetch,
      log: () => {},
    });

    assert.equal(first.ok, true);
    assert.equal(first.url, 'https://fam-board.alice.workers.dev');
    assert.equal(first.databaseId, '11112222-3333-4444-5555-666677778888');
    assert.equal(first.secretUpdated, true);
    assert.equal(first.pricingSync.count, 40);
    assert.equal(pricingSyncCalled, 1);
    assert.equal(cliOnlyEnabled, 1);

    // Ensure `deploy` happened BEFORE `secret put` so brand-new Workers succeed
    const deployIdx = calls.findIndex((c) => c.args[0] === 'deploy');
    const secretIdx = calls.findIndex((c) => c.args[0] === 'secret');
    assert.ok(deployIdx >= 0 && secretIdx > deployIdx);

    // Saved host.json persists all coordinates
    assert.equal(existsSync(hostConfigPath(fakeHome)), true);
    const saved = readHostConfig({ home: fakeHome });
    assert.equal(saved.adminKey, first.adminKey);
    assert.equal(saved.databaseId, '11112222-3333-4444-5555-666677778888');

    // 2. Second deploy (idempotent upgrade): reuses D1 ID and Admin Key without `d1 create` or `secret put`
    calls.length = 0;
    const second = await deployToCloudflare({
      packageRoot: REPO_ROOT,
      home: fakeHome,
      version: '0.2.8',
      execFn: mockExec,
      fetchFn: mockFetch,
      log: () => {},
    });
    assert.equal(second.ok, true);
    assert.equal(second.adminKey, first.adminKey);
    assert.equal(second.databaseId, first.databaseId);
    assert.equal(second.secretUpdated, false);
    assert.equal(calls.some((c) => c.args[0] === 'd1' && c.args[1] === 'create'), false);
    assert.equal(calls.some((c) => c.args[0] === 'secret'), false);
    assert.equal(calls.some((c) => c.args[0] === 'd1' && c.args[1] === 'migrations'), true);
    assert.equal(calls.some((c) => c.args[0] === 'deploy'), true);
  } finally {
    rmSync(fakeHome, { recursive: true, force: true });
  }
});

test('createMemberInvite hits /api/admin/members and generates ready-to-paste join command', async () => {
  const db = createSqliteAdapter(':memory:');
  const app = createApp({
    db,
    adminKey: 'adm_host_test_key',
    publicBaseUrl: 'https://fam.example.com',
  });
  try {
    const fetchFn = (url, init) => app(new Request(url, init));
    const res = await createMemberInvite({
      url: 'https://fam.example.com',
      adminKey: 'adm_host_test_key',
      name: 'Bob',
      role: 'member',
      email: 'bob@gmail.com',
      quotaPct: 25,
      fetchFn,
    });
    assert.equal(res.member.name, 'Bob');
    assert.equal(res.member.emailHint, 'bo***@gmail.com');
    assert.ok(res.joinCommand.startsWith('npm i -g agy-family && agy-family join "agyfam://join?d='));
    assert.ok(res.joinCommand.endsWith('"'));
    assert.ok(!res.joinCommand.includes('--daemon'));
    const decoded = decodeInviteInput(res.inviteUri);
    assert.equal(decoded.url, 'https://fam.example.com');
    assert.equal(decoded.memberName, 'Bob');
    assert.ok(decoded.expectedEmailHash);
  } finally {
    db.close();
  }
});

test('multi-group hosts registry: migrates legacy host.json, switches active group, resolves by name/index/url, and deploys 2nd group without clobbering 1st', async () => {
  const fakeHome = mkdtempSync(join(tmpdir(), 'agf-multigroup-'));
  try {
    // 1. Legacy single host.json is auto-included by readHostsRegistry
    writeHostConfig(
      {
        provider: 'cloudflare',
        workerName: 'group-one',
        databaseName: 'group-one-db',
        databaseId: '11111111-1111-1111-1111-111111111111',
        url: 'https://group-one.alice.workers.dev',
        adminKey: 'adm_11111111111111111111111111111111',
        boardTitle: '一号家庭组',
      },
      { home: fakeHome },
    );

    const reg0 = readHostsRegistry({ home: fakeHome });
    assert.equal(reg0.hosts.length, 1);
    assert.equal(reg0.active, 'group-one');

    // 2. Deploying a second family group via `--name group-two` gets its own DB, Admin Key, cli-only mode, and keeps group-one in hosts.json
    let groupTwoCliOnly = 0;
    const mockExec = (args) => {
      const key = args.slice(0, 2).join(' ');
      if (args[0] === 'whoami') return { status: 0, stdout: 'ok', stderr: '' };
      if (key === 'd1 list') return { status: 0, stdout: '[]', stderr: '' };
      if (key === 'd1 create') {
        assert.equal(args[2], 'group-two-db');
        return { status: 0, stdout: 'database_id = "22222222-2222-2222-2222-222222222222"', stderr: '' };
      }
      if (key === 'd1 migrations') return { status: 0, stdout: 'ok', stderr: '' };
      if (args[0] === 'deploy') return { status: 0, stdout: 'https://group-two.alice.workers.dev', stderr: '' };
      if (key === 'secret put') return { status: 0, stdout: 'ok', stderr: '' };
      throw new Error(`Unexpected: ${args.join(' ')}`);
    };
    const mockFetch = async (url, init) => {
      if (url === 'https://group-two.alice.workers.dev/api/admin/settings') {
        assert.equal(JSON.parse(init.body).boardAccessMode, 'cli-only');
        groupTwoCliOnly += 1;
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      return new Response(JSON.stringify({ ok: true, count: 30, source: 'models.dev' }), { status: 200 });
    };

    const deployed2 = await deployToCloudflare({
      packageRoot: REPO_ROOT,
      home: fakeHome,
      workerName: 'group-two',
      boardTitle: '二号家庭组',
      version: '0.6.2',
      execFn: mockExec,
      fetchFn: mockFetch,
      log: () => {},
    });
    assert.equal(deployed2.id, 'group-two');
    assert.equal(deployed2.databaseId, '22222222-2222-2222-2222-222222222222');
    assert.notEqual(deployed2.adminKey, 'adm_11111111111111111111111111111111');
    assert.equal(groupTwoCliOnly, 1);
    assert.equal(existsSync(hostsRegistryPath(fakeHome)), true);

    const reg1 = readHostsRegistry({ home: fakeHome });
    assert.equal(reg1.hosts.length, 2);
    assert.equal(reg1.active, 'group-two');
    assert.equal(readHostConfig({ home: fakeHome }).url, 'https://group-two.alice.workers.dev');

    // 3. Resolve by 1-based index, id, or URL
    assert.equal(resolveHostEntry('1', { home: fakeHome }).id, 'group-one');
    assert.equal(resolveHostEntry('2', { home: fakeHome }).id, 'group-two');
    assert.equal(resolveHostEntry('group-one', { home: fakeHome }).boardTitle, '一号家庭组');
    assert.equal(resolveHostEntry('https://group-one.alice.workers.dev/', { home: fakeHome }).id, 'group-one');

    // 4. Switch active group back to group-one -> syncs host.json
    const sw = setActiveHost('1', { home: fakeHome });
    assert.equal(sw.entry.id, 'group-one');
    assert.equal(readHostConfig({ home: fakeHome }).id, 'group-one');

    // 5. Link a 3rd self-hosted family group and unlink group-one cleanly
    upsertHostEntry(
      { id: 'vps-group', url: 'https://board.myvps.io', adminKey: 'adm_vps', boardTitle: 'VPS 家庭组' },
      { home: fakeHome, setActive: false },
    );
    assert.equal(readHostsRegistry({ home: fakeHome }).hosts.length, 3);
    assert.equal(readHostConfig({ home: fakeHome }).id, 'group-one');

    const rem = removeHostEntry('group-one', { home: fakeHome });
    assert.equal(rem.removed.id, 'group-one');
    assert.equal(rem.remaining, 2);
    assert.equal(rem.nextActive.id, 'group-two');
    assert.equal(readHostConfig({ home: fakeHome }).id, 'group-two');
  } finally {
    rmSync(fakeHome, { recursive: true, force: true });
  }
});

test('Compose requires a nonempty admin key and the example environment supplies none', () => {
  const compose = readFileSync(join(REPO_ROOT, 'docker-compose.yml'), 'utf8');
  const envExample = readFileSync(join(REPO_ROOT, '.env.example'), 'utf8');
  assert.match(compose, /^\s*AGY_FAMILY_ADMIN_KEY: "\$\{AGY_FAMILY_ADMIN_KEY:\?[^}]+\}"$/m);
  assert.match(envExample, /^AGY_FAMILY_ADMIN_KEY=$/m);
});

test('interactive CLI prompt discovers deduplicated local accounts and supports ↑/↓ arrow-key selection & fallback', async () => {
  const { PassThrough } = await import('node:stream');
  const {
    discoverLocalAccountCandidates,
    selectMenu,
    pickAccountInteractive,
  } = await import('../packages/cli/src/prompt.mjs');

  const fakeHome = join(tmpdir(), `agf-prompt-test-${Date.now()}`);
  const geminiDir = join(fakeHome, '.gemini');
  const desktopDir = join(fakeHome, 'Library', 'Application Support', 'Antigravity');
  const cfgDir = join(fakeHome, '.config', 'agy-family');
  mkdirSync(geminiDir, { recursive: true });
  mkdirSync(desktopDir, { recursive: true });
  mkdirSync(cfgDir, { recursive: true });

  try {
    writeFileSync(join(geminiDir, 'jetski-standalone-oauth-token'), JSON.stringify({ id_token_email: 'active.cli@gmail.com' }));
    writeFileSync(join(desktopDir, 'app_storage.json'), JSON.stringify({ 'agy.onboarding.lastLoginUsername': 'active.desk@gmail.com' }));
    writeFileSync(join(cfgDir, 'master.json'), JSON.stringify({ emailAddress: 'family.master@gmail.com' }));

    const list = await discoverLocalAccountCandidates({ home: fakeHome, platform: 'darwin', env: {} });
    assert.equal(list.length, 3);
    assert.deepEqual(
      list.map((c) => c.email),
      ['active.desk@gmail.com', 'active.cli@gmail.com', 'family.master@gmail.com'],
    );
    assert.match(list[0].sourceLabel, /Desktop/);
    assert.match(list[1].sourceLabel, /CLI/);
    assert.match(list[2].sourceLabel, /已绑定主号/);

    // Also discovers Antigravity 2.x standalone IDE account independently alongside Desktop App (#19)
    const { DatabaseSync } = await import('node:sqlite');
    const ideGlobalDir = join(fakeHome, 'Library', 'Application Support', 'Antigravity IDE', 'User', 'globalStorage');
    mkdirSync(ideGlobalDir, { recursive: true });
    const ideDb = new DatabaseSync(join(ideGlobalDir, 'state.vscdb'));
    ideDb.exec('CREATE TABLE ItemTable (key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB)');
    ideDb
      .prepare('INSERT INTO ItemTable (key, value) VALUES (?, ?)')
      .run(
        'google.google-antigravity',
        Buffer.from(JSON.stringify({ 'antigravity-storage': { 'agy.onboarding.lastLoginUsername': 'active.ide@gmail.com' } }), 'utf8'),
      );
    ideDb.close();
    const listWithIde = await discoverLocalAccountCandidates({ home: fakeHome, platform: 'darwin', env: {} });
    assert.deepEqual(
      listWithIde.map((c) => c.email),
      ['active.desk@gmail.com', 'active.ide@gmail.com', 'active.cli@gmail.com', 'family.master@gmail.com'],
    );
    assert.match(listWithIde[1].sourceLabel, /IDE 当前登录/);

    // 1. Raw-TTY ↑/↓ arrow key test: move down twice then Enter -> selects item[2]
    const rawIn = new PassThrough();
    rawIn.isTTY = true;
    let rawModeStates = [];
    rawIn.setRawMode = (flag) => rawModeStates.push(flag);
    const rawOut = new PassThrough();
    rawOut.isTTY = true;
    let outBuf = '';
    rawOut.on('data', (chunk) => {
      outBuf += chunk.toString('utf8');
    });

    const pRaw = selectMenu({
      title: '选择账号',
      items: [
        { value: 'a', label: 'a@gmail.com' },
        { value: 'b', label: 'b@gmail.com' },
        { value: 'c', label: 'c@gmail.com' },
      ],
      stdin: rawIn,
      stdout: rawOut,
    });
    // Send Down, Down, Enter
    rawIn.write('\x1b[B');
    rawIn.write('\x1b[B');
    rawIn.write('\r');
    const chosen = await pRaw;
    assert.equal(chosen?.value, 'c');
    assert.deepEqual(rawModeStates, [true, false]);
    assert.match(outBuf, /c@gmail\.com/);

    // 2. Non-TTY fallback: typing an email directly selects it immediately
    const lineIn = new PassThrough();
    const lineOut = new PassThrough();
    const pDirect = pickAccountInteractive({
      candidates: list,
      stdin: lineIn,
      stdout: lineOut,
    });
    lineIn.end('custom.owner@gmail.com\n');
    const directRes = await pDirect;
    assert.deepEqual(directRes, { mode: 'account', email: 'custom.owner@gmail.com' });

    // 3. Non-TTY fallback: choosing the skip index returns { mode: 'skip' }
    const skipIn = new PassThrough();
    const skipOut = new PassThrough();
    const pSkip = pickAccountInteractive({
      candidates: list,
      stdin: skipIn,
      stdout: skipOut,
    });
    // 3 candidates + 1 manual + 1 skip = option 5
    skipIn.end('5\n');
    const skipRes = await pSkip;
    assert.deepEqual(skipRes, { mode: 'skip' });
  } finally {
    rmSync(fakeHome, { recursive: true, force: true });
  }
});

test('security audit v0.6.40: createMemberInvite rejects shell-injected inviteUri and buildWranglerConfig sanitizes databaseName', async () => {
  await assert.rejects(
    createMemberInvite({
      url: 'https://fam.example.com',
      adminKey: 'adm_test',
      name: 'Alice',
      fetchFn: async () =>
        new Response(JSON.stringify({ ok: true, member: { name: 'Alice' }, inviteUri: 'agyfam://join?d=abc" && calc #' }), {
          status: 201,
        }),
    }),
    /invalid invite URI/i,
  );
  const cfg = buildWranglerConfig({
    workerName: 'fam-1',
    databaseName: 'my db; rm -rf /',
    databaseId: '11112222-3333-4444-5555-666677778888',
  });
  assert.equal(cfg.d1_databases[0].database_name, 'my-db-rm--rf');
});
