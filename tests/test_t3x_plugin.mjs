// S03–S05 & v1.3.0 modern UI: run the real server controller, overlay rail, drawer, and SettingsView with a local host.
import assert from 'node:assert/strict';
import { isBuiltin } from 'node:module';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { compileFunction, createContext } from 'node:vm';
import { PLUGIN_VERSION, CooldownController, createHandlers, runCli } from '../t3x-team-share/server.mjs';

const source = name => readFileSync(new URL('../t3x-team-share/' + name, import.meta.url), 'utf8');
const web = source('web.js');
const payload = '<script>alert(1)</script><img src=x onerror=alert(2)> https://evil.example/track.png';
const success = data => ({ status: 'ok', data, error_code: null, request_id: null, retryable: false });

const threadState = (share_state = 'locked', fields = {}) => ({ share_state, registered: true, generation: 3, auto_sync: share_state === 'unlocked', ...fields });
const mutation = (state, fields) => success({ thread_status: threadState(state, fields) });
const deferred = () => {
  let resolve;
  const promise = new Promise(r => { resolve = r; });
  return { promise, resolve };
};

function clockBridge(stageResponse, status = threadState('unlocked')) {
  const calls = [], probes = [], timers = new Map();
  let now = 0, counter = 0;
  const run = async args => {
    if (args[0] === 'thread-status') {
      probes.push(args);
      return success(status);
    }
    calls.push(args);
    if (args[0] === 'stage' && stageResponse) return stageResponse;
    if (args[0] === 'projects') return success({ items: [], registered_count: 1, total_count: 0 });
    return { ...success({}), status: args[0] === 'stage' ? 'published' : 'ok' };
  };
  const controller = new CooldownController({
    run, now: () => now,
    setTimer(fn, delay) {
      timers.set(++counter, { fn, due: now + delay });
      return counter;
    },
    clearTimer: id => timers.delete(id),
  });
  const { handlers } = createHandlers({ run, controller });
  async function advance(ms) {
    const end = now + ms;
    for (;;) {
      const next = [...timers.entries()].sort((a, b) => a[1].due - b[1].due)[0];
      if (!next || next[1].due > end) break;
      now = next[1].due;
      timers.delete(next[0]);
      await next[1].fn();
    }
    now = end;
  }
  return { calls, probes, handlers, controller, advance, timers };
}

test('S03: reset at 59s, undo at 59s, deliver exactly once at 60s', async () => {
  const { calls, handlers, advance, timers } = clockBridge();
  const req = { threadId: 'turn-A' };
  const first = await handlers.cooldownSchedule(req);
  assert.equal(first.remainingMs, 60_000);
  await advance(59_000);
  assert.equal((await handlers.cooldownStatus(req)).remainingMs, 1000);
  const merged = await handlers.cooldownSchedule({ ...req, reason: 'file_stable' });
  assert.deepEqual(merged.reasons, ['turn', 'file_stable']);
  assert.equal(merged.merged, 1);
  assert.equal(merged.dueAt, 119_000);
  assert.equal(timers.size, 1);
  await advance(59_000);
  assert.equal((await handlers.cooldownCancel(req)).cancelled, true);
  await advance(120_000);
  assert.deepEqual(calls, []);
  await handlers.cooldownSchedule(req);
  await advance(59_999);
  assert.equal(calls.length, 0);
  await advance(1);
  assert.deepEqual(calls, [['stage', '--thread', 'turn-A', '--now', '--trigger', 'auto', '--actor', 't3x', '--expect-generation', '3']]);
  assert.equal((await handlers.cooldownStatus(req)).pending, false);
  await advance(120_000);
  assert.equal(calls.length, 1);
});

test('S03: manual push cancels only its timer, private and dispose cancel the rest', async () => {
  const { calls, handlers, advance, controller, timers } = clockBridge();
  for (const threadId of ['A', 'B', 'C']) await handlers.cooldownSchedule({ threadId });
  await handlers.push({ threadId: 'A', requestId: 'manual-1' });
  assert.deepEqual(calls[0], ['stage', '--thread', 'A', '--now', '--trigger', 'manual', '--actor', 't3x', '--request-id', 'manual-1']);
  await handlers.private({ threadId: 'B' });
  assert.equal(timers.size, 1);
  controller.dispose();
  await advance(61_000);
  assert.deepEqual(calls.slice(1), [['private', '--thread', 'B']]);
  assert.equal((await handlers.push({ threadId: '' })).status, 'error');
  assert.equal(calls.length, 2);
});

test('S03: CLI bridge keeps structured held results and drops raw diagnostics', async () => {
  const held = { ...success({}), status: 'held', error_code: 'private' };
  const exec = (bin, args, options, done) => {
    assert.equal(bin, 'qa-cli');
    assert.deepEqual(args, ['--json', '--include-t3', 'feed']); // T3-originated: the explicit T3 opt-in
    assert.ok(!options.shell);
    done({ code: 2 }, JSON.stringify(held));
  };
  assert.deepEqual(await runCli(['feed'], { bin: 'qa-cli', exec }), held);
  for (const [err, code] of [[{ killed: true }, 'cli_timeout'], [{ code: 'ENOENT' }, 'cli_unavailable'], [null, 'cli_bad_output']]) {
    const result = await runCli(['feed'], { exec: (bin, args, opts, cb) => cb(err, 'PRIVATE_DIAGNOSTIC') });
    assert.equal(result.error_code, code);
    assert.doesNotMatch(JSON.stringify(result), /PRIVATE_DIAGNOSTIC/);
  }
});

test('S04/S05: API 6, public host, built-in server imports, no markup sinks, no emojis', () => {
  const plugin = JSON.parse(source('plugin.json'));
  assert.equal(plugin.version, '1.4.0');
  assert.equal(PLUGIN_VERSION, plugin.version);
  assert.equal(plugin.apiVersion, 6);
  assert.deepEqual(plugin.permissions, ['ui', 'agent', 'server']);
  assert.deepEqual(plugin.entries.web, ['web.js']);
  assert.equal(plugin.entries.server, 'server.mjs');
  const server = source(plugin.entries.server);
  const imports = [...server.matchAll(/(?:\bfrom\s*|\bimport\s*(?:\(\s*)?)["']([^"']+)["']/g)];
  assert.ok(imports.length);
  for (const [, spec] of imports) assert.ok(spec.startsWith('node:') && isBuiltin(spec));
  assert.doesNotMatch(server, /\brequire\s*\(|\bimport\s*\(/);
  assert.doesNotMatch(web, /outerHTML|(?:<|\bh\(\s*["'])(?:svg|img|a|script|iframe|form|object|embed)\b/i);
  assert.doesNotMatch(web, /host\s*\.\s*t3\b|dangerouslySetInnerHTML|innerHTML|<script\b|\bfetch\s*\(|window\.open|https?:\/\//i);
  assert.doesNotMatch(web, /[\u{1F300}-\u{1FAFF}]/u);
  assert.doesNotMatch(source('styles.css'), /@import|url\s*\(/i);
});

test('Server RPC validates projects, register, and unregister arguments', async () => {
  const calls = [];
  const { handlers } = createHandlers({
    run: async args => {
      calls.push(args);
      return success({ ok: true });
    },
  });
  assert.equal((await handlers.projects()).status, 'ok');
  assert.deepEqual(calls.at(-1), ['projects', '--include-t3']);

  assert.equal(
    (await handlers.register({ slug: 'team-git', t3ProjectIds: ['p1'], roots: ['/Users/dev/team-git'], sources: ['t3'] })).status,
    'ok',
  );
  assert.deepEqual(calls.at(-1), ['register', 'team-git', '--t3-project-id', 'p1', '--root', '/Users/dev/team-git', '--source', 't3']);

  assert.equal((await handlers.unregister({ slug: 'team-git' })).status, 'ok');
  assert.deepEqual(calls.at(-1), ['unregister', 'team-git']);

  assert.equal((await handlers.unregister({ slug: 'Bad Slug!' })).error_code, 'invalid_argument');
  assert.equal((await handlers.register({ slug: '--bad', roots: ['/a'] })).error_code, 'invalid_argument');
  assert.equal((await handlers.register({ slug: 'ok', roots: ['--inject'] })).error_code, 'invalid_argument');
  assert.equal((await handlers.register({ slug: 'ok', sources: ['evil'] })).error_code, 'invalid_argument');
});

// Minimal hook renderer supporting both chat.overlay and host.settings(SettingsView) plus host.storage.
function harness(rpc, { confirm = async () => false, windowWidth = 1280, windowHeight = 800, prefs = {}, english = false } = {}) {
  const overlaySlots = new Map(), settingsSlots = new Map();
  const effects = [], requests = [], storageData = new Map(Object.entries(prefs));
  const timers = new Map();
  let now = 0, timerId = 0;
  function schedule(fn, delay, repeat = false) {
    timers.set(++timerId, { fn, due: now + delay, interval: repeat ? delay : 0 });
    return timerId;
  }
  async function advance(ms) {
    const end = now + ms;
    for (;;) {
      const next = [...timers.entries()].sort((a, b) => a[1].due - b[1].due)[0];
      if (!next || next[1].due > end) break;
      const [id, item] = next;
      now = item.due;
      if (item.interval) item.due += item.interval;
      else timers.delete(id);
      await item.fn();
      await flush();
    }
    now = end;
    await flush();
  }
  let root, settingsComp, context, tree = [], settingsTree = [];
  let thread = { threadId: 'main', environmentId: 'local', running: false };

  function makeSlots(map) {
    return init => {
      const id = context.path + ':' + context.index++;
      if (map === overlaySlots) visited.add(id);
      if (!map.has(id)) map.set(id, init());
      return map.get(id);
    };
  }
  function changed(cell, deps) {
    const old = cell.deps;
    cell.deps = deps;
    return !old || !deps || deps.length !== old.length || deps.some((v, i) => !Object.is(v, old[i]));
  }
  let currentSlot;
  const visited = new Set();
  function memo(fn, deps) {
    const cell = currentSlot(() => ({}));
    if (changed(cell, deps)) cell.value = fn();
    return cell.value;
  }
  const React = {
    Fragment: Symbol('Fragment'),
    useState(initial) {
      const cell = currentSlot(() => {
        const state = { value: typeof initial === 'function' ? initial() : initial };
        state.set = next => { state.value = typeof next === 'function' ? next(state.value) : next; };
        return state;
      });
      return [cell.value, cell.set];
    },
    useRef: current => currentSlot(() => ({ current })),
    useCallback: (fn, deps) => memo(() => fn, deps),
    useMemo: memo,
    useEffect(fn, deps) {
      const cell = currentSlot(() => ({}));
      if (changed(cell, deps)) effects.push(() => { cell.cleanup?.(); cell.cleanup = fn(); });
    },
  };
  const h = (tag, props, ...children) => ({ tag, props: props || {}, children: children.flat(Infinity) });
  const host = {
    React,
    h,
    t: (zh, en) => english ? en : zh,
    agent: { useThreads: () => [thread] },
    dom: { composer: () => ({ getBoundingClientRect: () => ({ top: windowHeight - 90, height: 70, width: 600, right: windowWidth - 100 }) }) },
    storage: {
      use: (key, fallback) => (storageData.has(key) ? storageData.get(key) : fallback),
      set: (key, val) => storageData.set(key, val),
    },
    register(where, component) {
      assert.equal(where, 'chat.overlay');
      root = component;
      return () => { root = null; };
    },
    settings(component) {
      settingsComp = component;
      return () => { settingsComp = null; };
    },
    server: { async call(method, params) { requests.push([method, params]); return rpc(method, params); } },
    confirm,
  };
  const noop = () => {}, listeners = new Map();
  const vm = createContext({
    document: { hidden: false },
    window: {
      innerWidth: windowWidth,
      innerHeight: windowHeight,
      addEventListener(ev, fn) { (listeners.get(ev) || listeners.set(ev, new Set()).get(ev)).add(fn); },
      removeEventListener(ev, fn) { listeners.get(ev)?.delete(fn); },
    },
    requestAnimationFrame: fn => { fn(); return 1; },
    cancelAnimationFrame: noop,
    setInterval: (fn, delay) => schedule(fn, delay, true),
    clearInterval: id => timers.delete(id),
    setTimeout: schedule,
    clearTimeout: id => timers.delete(id),
  });
  const dispose = compileFunction(web, ['host'], { parsingContext: vm })(host);

  function expand(node, path) {
    if (node == null || typeof node === 'boolean') return [];
    if (typeof node === 'string' || typeof node === 'number') return [String(node)];
    const { tag, props, children } = node;
    if (typeof tag === 'function') {
      context = { path: path + '/' + tag.name + ':' + (props.key || ''), index: 0 };
      return expand(tag(props), context.path);
    }
    const content = children.flatMap((child, i) => expand(child, path + '/' + (child?.props?.key ?? i)));
    if (tag === React.Fragment) return content;
    assert.equal(typeof tag, 'string');
    assert.doesNotMatch(tag, /^(script|img|a|iframe|object|link|embed|svg|form|video|audio)$/i);
    for (const [k, v] of Object.entries(props)) {
      assert.doesNotMatch(k, /^(src|srcSet|href|action|poster|innerHTML|dangerouslySetInnerHTML)$/i);
      if (/^on/i.test(k) && v !== undefined) assert.equal(typeof v, 'function');
      if (k === 'style') assert.doesNotMatch(JSON.stringify(v), /url\s*\(/i);
    }
    return [{ tag, props, children: content }];
  }

  async function flush(next = thread) {
    thread = next;
    for (let pass = 0; pass < 4; pass++) {
      visited.clear();
      currentSlot = makeSlots(overlaySlots);
      const environmentId = thread.environmentId || 'local';
      tree = root ? expand(h(root, { threadKey: environmentId + ':' + thread.threadId, environmentId }), 'overlay') : [];
      for (const [key, slot] of overlaySlots) {
        if (!visited.has(key)) { slot.cleanup?.(); overlaySlots.delete(key); }
      }
      for (const effect of effects.splice(0)) effect();
      await new Promise(resolve => setImmediate(resolve));
    }
  }

  async function flushSettings() {
    for (let pass = 0; pass < 4; pass++) {
      currentSlot = makeSlots(settingsSlots);
      settingsTree = settingsComp ? expand(h(settingsComp, {}), 'settings') : [];
      for (const effect of effects.splice(0)) effect();
      await new Promise(resolve => setImmediate(resolve));
    }
  }

  const walk = nodes => nodes.flatMap(n => typeof n === 'string' ? [n] : [n, ...walk(n.children)]);
  const text = n => walk(n.children).filter(c => typeof c === 'string').join('');
  const findIn = (nodes, tag) => walk(nodes).filter(n => n.tag === tag);
  const allIn = nodes => walk(nodes).filter(n => typeof n === 'object');
  const find = tag => findIn(tree, tag);
  const all = () => allIn(tree);
  const byAction = action => {
    const btn = find('button').find(b => b.props['data-action'] === action);
    assert.ok(btn, 'missing action button: ' + action);
    return btn;
  };
  const button = label => {
    const btn = find('button').find(b => text(b) === label);
    assert.ok(btn, 'missing button: ' + label);
    return btn;
  };
  async function clickAction(action) { await byAction(action).props.onClick(); await flush(); }
  async function click(label) { await button(label).props.onClick(); await flush(); }
  async function fireWindow(ev, eventPayload) {
    for (const fn of [...(listeners.get(ev) || [])]) fn(eventPayload);
    await flush();
  }

  return {
    flush,
    advance,
    storageData,
    flushSettings,
    requests,
    find,
    all,
    findSettings: tag => findIn(settingsTree, tag),
    allSettings: () => allIn(settingsTree),
    click,
    clickAction,
    byAction,
    button,
    text,
    fireWindow,
    strings: () => walk(tree).filter(n => typeof n === 'string'),
    settingsStrings: () => walk(settingsTree).filter(n => typeof n === 'string'),
    hasSettings: () => Boolean(settingsComp),
    close() {
      for (const cell of overlaySlots.values()) cell.cleanup?.();
      for (const cell of settingsSlots.values()) cell.cleanup?.();
      dispose();
      assert.equal(root, null);
      assert.equal(settingsComp, null);
    },
  };
}

test('S03/S04: running to idle schedules active thread and rail Undo cancels it cleanly', async t => {
  const bridge = clockBridge();
  const ui = harness((name, params) => bridge.handlers[name](params));
  t.after(() => ui.close());
  const running = { threadId: 'main', environmentId: 'local', running: true };
  await ui.flush(running);
  assert.equal(bridge.timers.size, 0);
  await ui.flush({ ...running, running: false });
  assert.equal(bridge.timers.size, 1);
  assert.ok(ui.strings().some(s => s.includes('60s')));
  await bridge.advance(59_000);
  await ui.clickAction('undo');
  await bridge.advance(61_000);
  assert.equal(bridge.calls.filter(a => a[0] === 'stage').length, 0);
  await ui.clickAction('push');
  assert.equal(bridge.calls.filter(a => a[0] === 'stage').length, 1);
  await ui.clickAction('pull');
  assert.deepEqual(bridge.calls.at(-1), ['sync', '--pull']);
});

test('S03: switching from a running thread to an unrelated idle one cannot schedule the latter', async t => {
  const bridge = clockBridge();
  const ui = harness((name, params) => bridge.handlers[name](params));
  t.after(() => ui.close());
  await ui.flush({ threadId: 'A', environmentId: 'local', running: true });
  await ui.flush({ threadId: 'B', environmentId: 'local', running: false });
  await bridge.advance(60_000);
  assert.deepEqual(bridge.calls.filter(args => args[0] === 'stage'), []);
});

test('S04/S05: right-edge rail, contextual tabs, text-only untrusted data and no implicit writes', async t => {
  const file = 'file:' + payload;
  const item = { share_id: 's', revision_id: 'r', title: 'search-snippet', author: 'alice', project: 'bid', delta: { first_view: true } };
  // Realistic TeamGitService.read() shape: title/author/project/created_at live inside detail.manifest, NOT top-level.
  const detail = {
    share_id: 's',
    revision_id: 'r',
    branch: 'members/alice/mac',
    manifest: {
      share_id: 's',
      revision_id: 'r',
      title: 'title:' + payload,
      author: 'alice',
      project: 'bid',
      created_at: new Date().toISOString(),
      streams: [{ stream_id: 'm', kind: 'main' }, { stream_id: 'c', kind: 'sidechat', title: 'chat:' + payload }],
    },
    verification: { verified: true },
    events: [
      { stream_id: 'm', event_id: '1', type: 'user_message', text: 'body:' + payload },
      { stream_id: 'm', event_id: '2', type: 'tool_summary', text: 'tool:' + payload },
      { stream_id: 'c', event_id: '3', type: 'assistant_final', text: 'side:' + payload },
    ],
    files: [{ logical_path: file, file_version: 1, available: true, mode: 'original', bytes: 100 }],
    delta: { first_view: true, summary: { added: 1 }, files: [{ logical_path: file, change: 'added' }] },
  };
  const ui = harness(name => {
    if (name === 'feed') return success({ items: [item], unread: 1 });
    if (name === 'projects') return success({ items: [{ t3_project_id: 'p1', title: 'Bid', slug: 'bid', registered: true, can_register: true }], registered_count: 1, total_count: 1 });
    if (name === 'read') return success(detail);
    if (name === 'cooldownStatus') return { pending: false };
    if (name === 'triageList') return success({ items: [{ conversation_id: 'c1', title: 'triage:' + payload, suggested_project: 'bid' }] });
    throw Error('unexpected RPC: ' + name);
  });
  t.after(() => ui.close());
  await ui.flush();
  await ui.clickAction('expand');
  assert.deepEqual(ui.find('button').map(b => b.props['data-action']), ['collapse', 'push', 'pull', 'fork', 'team', 'private', 'projects']);
  assert.equal(ui.find('aside').length, 0);
  await ui.clickAction('team');
  assert.equal(ui.find('aside').length, 1);
  // Before selecting a share, detail tabs are NOT prematurely displayed.
  assert.equal(ui.find('nav').length, 0);
  assert.ok(ui.strings().includes(item.title));
  const shareBtn = ui.find('button').find(b => b.props['data-share-id'] === 's');
  assert.ok(shareBtn);
  await shareBtn.props.onClick();
  await ui.flush();
  // H-2: detail header reads manifest.title & manifest.created_at (not stale search snippet).
  assert.ok(ui.find('h3').some(h => ui.text(h) === 'title:' + payload));
  assert.ok(ui.strings().includes('刚刚'));
  const tabs = ui.find('nav')[0].children;
  assert.deepEqual(tabs.map(ui.text), ['变更', '完整对话', '文件', '来源', '待归拢']);
  assert.deepEqual(tabs.filter(b => b.props['aria-selected'] === 'true').map(ui.text), ['变更']);
  assert.ok(ui.strings().includes('新增轮次') && ui.strings().includes(file));
  await ui.click('完整对话');
  assert.ok(ui.strings().includes('body:' + payload));
  assert.ok(!ui.strings().includes('tool:' + payload));
  await ui.click('▸ 工具');
  assert.ok(ui.strings().includes('tool:' + payload));
  await ui.click('▸ 侧聊 · chat:' + payload);
  assert.ok(ui.strings().includes('side:' + payload));
  await ui.click('文件');
  assert.ok(ui.find('code').some(n => ui.text(n) === file));
  await ui.click('来源');
  assert.ok(ui.strings().some(s => s.includes('完整性已通过')));
  await ui.click('待归拢');
  assert.ok(ui.strings().includes('triage:' + payload));
  assert.deepEqual([...new Set(ui.requests.map(([name]) => name))].sort(), ['cooldownStatus', 'feed', 'previouslyShared', 'projects', 'read', 'threadStatus', 'triageList']);
});

test('v1.3: triage explains scope decisions and unknown reasons in both languages', async t => {
  const codes = ['pending_triage_approval', 'forbidden_root:home_dir', 'future_triage_code'];
  for (const english of [false, true]) {
    const ui = threadUI(t, name => name === 'triageList' ? success({
      items: codes.map((reason, i) => ({ conversation_id: 'c' + i, adapter: 'codex', surface: 'cli', reason })),
    }) : undefined, { english });
    await ui.flush();
    await ui.clickAction('team');
    await ui.clickAction('empty-triage');
    const text = ui.strings().join(' ');
    assert.doesNotMatch(text, /pending_triage_approval|forbidden_root|home_dir|future_triage_code/);
    assert.match(text, english ? /Awaiting your approval.*forbidden.*Needs review/ : /等待你批准.*禁止共享.*需要审核/);
  }
});

test('v1.3: attachment omissions translate size limits and never expose raw reasons', async t => {
  const codes = ['missing', 'file_too_large:12345>9', 'bundle_limit:12345', 'reference_only', 'future_omit_code'];
  for (const english of [false, true]) {
    const item = { share_id: 's', revision_id: 'r', title: 'Share' };
    const ui = threadUI(t, name => {
      if (name === 'feed') return success({ items: [item] });
      if (name === 'read') return success({ ...item, manifest: item,
        files: codes.map((omit_reason, i) => ({ logical_path: 'file' + i, mode: 'reference', available: false, omit_reason })) });
    }, { english });
    await ui.flush();
    await ui.clickAction('team');
    await ui.find('button').find(b => b.props['data-share-id'] === 's').props.onClick();
    await ui.flush();
    await ui.click(english ? 'Files' : '文件');
    const text = ui.strings().join(' ');
    assert.doesNotMatch(text, /file_too_large|bundle_limit|12345|reference_only|future_omit_code/);
    assert.match(text, english ? /Original missing.*File size limit.*Bundle size limit.*Reference only.*Original unavailable/
      : /原文件缺失.*单个文件大小限制.*总大小限制.*仅保留引用.*原文件不可用/);
  }
});

test('S04: child threads do not render the rail or start cooldowns', async t => {
  const ui = harness(() => success({}));
  t.after(() => ui.close());
  const child = { threadId: 'child', environmentId: 'local', running: true, child: true };
  await ui.flush(child);
  await ui.flush({ ...child, running: false });
  assert.deepEqual(ui.find('button'), []);
  assert.ok(!ui.requests.some(([name]) => name === 'cooldownSchedule'));
});

test('R4-M6: an early callback rearms only the remaining delay', async () => {
  const { handlers, calls, advance, timers } = clockBridge();
  const req = { threadId: 'early' };
  await handlers.cooldownSchedule(req);
  await advance(57_000);
  const [[id, timer]] = timers;
  timers.delete(id);
  await timer.fn();
  assert.equal(calls.length, 0);
  assert.equal(timers.size, 1);
  assert.equal([...timers.values()][0].due, 60_000);
  assert.equal((await handlers.cooldownStatus(req)).remainingMs, 3000);
  await advance(2999);
  assert.equal(calls.length, 0);
  await advance(1);
  assert.equal(calls.length, 1);
  assert.equal(timers.size, 0);
  assert.equal((await handlers.cooldownStatus(req)).lastOutcome.status, 'published');
});

for (const [status, code] of [['held', 'gate_held'], ['error', 'cli_timeout']]) {
  test('R4-M7: automatic ' + status + ' reaches the overlay translated', async t => {
    const bridge = clockBridge({ ...success({ message: 'PRIVATE_DIAGNOSTIC' }), status, error_code: code });
    const req = { threadId: 'main' };
    await bridge.handlers.cooldownSchedule(req);
    await bridge.advance(60_000);
    const result = await bridge.handlers.cooldownStatus(req);
    assert.equal(result.pending, false);
    assert.equal(result.lastOutcome.status, status);
    assert.equal(result.lastOutcome.error_code, code);
    assert.doesNotMatch(JSON.stringify(result), /PRIVATE_DIAGNOSTIC/);
    const ui = harness((name, params) => bridge.handlers[name](params));
    t.after(() => ui.close());
    await ui.flush();
    assert.ok(ui.strings().some(s => s.includes(status === 'held' ? '安全检查' : '处理超时')));
    assert.ok(!ui.strings().join('').includes(code));
    assert.equal(bridge.calls.filter(args => args[0] === 'stage').length, 1);
    await bridge.handlers.cooldownSchedule(req);
    assert.equal((await bridge.handlers.cooldownStatus(req)).lastOutcome, null);
    bridge.controller.dispose();
  });
}

test('v1.3: an automatic gate hold names its files and the remedy', async t => {
  const data = { blocked_files: [{ path: 'tests/fixtures/secret.txt', code: 'ATTACHMENT_HIGH_RISK' }] };
  const bridge = clockBridge({ ...success(data), status: 'held', error_code: 'gate_held' });
  const req = { threadId: 'main' };
  await bridge.handlers.cooldownSchedule(req);
  await bridge.advance(60_000);
  assert.deepEqual((await bridge.handlers.cooldownStatus(req)).lastOutcome.blocked_files, data.blocked_files);
  const ui = harness((name, params) => bridge.handlers[name](params));
  t.after(() => ui.close());
  await ui.flush();
  const text = ui.strings().join('');
  assert.match(text, /\.teamshareignore.*只推部分轮次.*secret\.txt/);
  assert.doesNotMatch(text, /ATTACHMENT_HIGH_RISK|tests\/fixtures/);
  bridge.controller.dispose();
});

test('v1.3: an automatic publish tells once how many threads lost their offline versions', async t => {
  let at = 60;
  const outcome = () => ({ status: 'published', pushed: true, offline_discarded: 2, at });
  const ui = threadUI(t, name => name === 'cooldownStatus' ? { lastOutcome: outcome() } : undefined, { english: true });
  await ui.flush();
  assert.match(ui.strings().join(''), /Pushed to the team\. Versions saved without a remote were discarded for 2 threads/);
  at = 120;  // the next turn: the same count is no news
  await ui.advance(1000);
  assert.match(ui.strings().join(''), /Pushed to the team/);
  assert.doesNotMatch(ui.strings().join(''), /discarded/);
  const bridge = clockBridge({ ...success({ pushed: true, offline_discarded: 2 }), status: 'published' });
  await bridge.handlers.cooldownSchedule({ threadId: 'main' });
  await bridge.advance(60_000);
  assert.equal((await bridge.handlers.cooldownStatus({ threadId: 'main' })).lastOutcome.offline_discarded, 2);
  bridge.controller.dispose();
});

test('R4-H1: history, two revision delta, handoff, and explicit offline export', async t => {
  const item = { share_id: 's', revision_id: 'r2', author: 'qa', project: 'bid', title: '文稿', delta: { first_view: true } };
  const revisions = ['r1', 'r2'].map(revision_id => ({ revision_id, created_at: '2026-01-01' }));
  const calls = [];
  const { handlers } = createHandlers({
    run: async args => {
      calls.push(args);
      if (args[0] === 'feed') return success({ unread: 1, items: [item] });
      if (args[0] === 'projects') return success({ items: [{ t3_project_id: 'p1', title: 'Bid', slug: 'bid', registered: true, can_register: true }], registered_count: 1, total_count: 1 });
      if (args[0] === 'export') return success({ dir: 'offline' });
      if (args[0] !== 'read') return success({});
      const revision = args[args.indexOf('--rev') + 1];
      const version = revision === 'r1' ? 1 : 2;
      return success({
        share_id: 's',
        revision_id: revision,
        branch: 'members/qa/mac',
        revisions,
        manifest: { share_id: 's', revision_id: revision, author: 'qa', project: 'bid', title: '文稿', created_at: '2026-01-01T00:00:00Z' },
        handoff: 'HANDOFF: ' + payload,
        files: [{ logical_path: '正文.docx', file_version: version, available: true, mode: 'original', bytes: 80 }],
        delta: {
          files: args.includes('--since')
            ? [{ logical_path: '正文.docx', change: 'updated_version', from_version: 1, to_version: 2 }]
            : [],
        },
      });
    },
  });
  const ui = harness((name, params) => handlers[name](params));
  t.after(() => ui.close());
  const selector = title => ui.find('select').find(n => n.props.title === title);
  async function choose(title, value) {
    const select = selector(title);
    assert.ok(select.children.some(option => option.props.value === value));
    await select.props.onChange({ target: { value } });
    await ui.flush();
  }
  await ui.flush();
  await ui.clickAction('team');
  const shareBtn = ui.find('button').find(b => b.props['data-share-id'] === 's');
  await shareBtn.props.onClick();
  await ui.flush();
  await ui.click('▸ 交接卡');
  assert.ok(ui.strings().includes('HANDOFF: ' + payload));
  await ui.click('文件');
  assert.deepEqual(selector('切换版本').children.map(o => o.props.value), ['r1', 'r2']);
  assert.ok(ui.strings().includes('v2'));
  await choose('切换版本', 'r1');
  assert.ok(ui.strings().includes('v1'));
  await choose('切换版本', 'r2');
  await choose('对比基准', 'r1');
  assert.deepEqual(calls.at(-1), ['read', 's', '--rev', 'r2', '--since', 'r1']);
  await ui.click('变更');
  assert.ok(ui.strings().some(s => s.includes('v1 → v2')));
  await ui.click('文件');
  assert.ok(calls.every(([name]) => ['read', 'feed', 'projects', 'thread-status'].includes(name)));
  assert.ok(!ui.requests.some(([name]) => name === 'exportRevision'));
  await ui.clickAction('export-revision');
  assert.deepEqual(calls.filter(([name]) => name === 'export'), [['export', 's', '--rev', 'r2']]);
  assert.equal(ui.requests.filter(([name]) => name === 'exportRevision').length, 1);
});

test('Drawer closes via close button, Escape key, and rail toggle without titlebar overlap', async t => {
  const ui = harness(name => {
    if (name === 'feed') return success({ items: [], unread: 0 });
    if (name === 'projects') return success({ items: [], registered_count: 0, total_count: 0 });
    return { pending: false };
  });
  t.after(() => ui.close());
  await ui.flush();
  assert.equal(ui.find('aside').length, 0);

  await ui.clickAction('team');
  assert.equal(ui.find('aside').length, 1);
  // First-run merged empty state: no empty sidebar, shows onboarding CTA.
  assert.ok(ui.strings().includes('从一个项目开始协作'));
  await ui.clickAction('drawer-close');
  assert.equal(ui.find('aside').length, 0);

  await ui.clickAction('team');
  assert.equal(ui.find('aside').length, 1);
  await ui.fireWindow('keydown', { key: 'Escape' });
  assert.equal(ui.find('aside').length, 0);

  await ui.clickAction('fork');
  assert.equal(ui.find('aside').length, 1);
  await ui.clickAction('fork');
  assert.equal(ui.find('aside').length, 0);

  const css = source('styles.css');
  assert.match(css, /\.t3x-ts-drawer\s*\{[^}]*top:\s*[5-9]\dpx;/);
  assert.match(css, /\.t3x-ts-drawer\s*\{[^}]*-webkit-app-region:\s*no-drag;/);
});

test('SettingsView migrates only explicit legacy label choices and synchronizes both directions', async t => {
  for (const legacy of [undefined, true, false, '1', '0']) {
    const ui = harness(() => success({}), { prefs: legacy === undefined ? {} : { hideRailLabels: legacy } });
    t.after(() => ui.close());
    const visible = legacy === false || legacy === '0';
    await ui.flush();
    const labels = () => ui.all().some(n => n.props.className === 't3x-ts-rail-label');
    assert.equal(labels(), visible);
    if (visible) assert.equal(ui.storageData.get('showRailLabels'), true);
    await ui.flushSettings();
    assert.ok(ui.settingsStrings().includes('显示菜单栏选项中的文字'));
    const sw = ui.findSettings('button').find(b => b.props['data-setting'] === 'showRailLabels');
    assert.equal(sw.props['aria-checked'], String(visible));
    sw.props.onClick();
    await ui.flush();
    assert.equal(labels(), !visible);
    assert.equal(ui.storageData.get('showRailLabels'), !visible);
  }
});

const blocked = project_candidate => success(threadState('blocked', { registered: false, reason: 'unregistered_t3_project', project_candidate }));
const candidate = { name: 'Right project', suggested_slug: 'right', t3_project_id: 'proj1', workspace_root: '/dev/right' };

test('Entry A: either action registers only the backend candidate and unlocks without publishing', async t => {
  for (const action of ['push', 'private']) {
    const ui = harness((name) => {
      if (name === 'threadStatus') return blocked(candidate);
      if (name === 'registerAndUnlock') return mutation('unlocked');
      return success({ items: [{ ...candidate, t3_project_id: 'wrong' }] });
    });
    t.after(() => ui.close());
    await ui.flush();
    await ui.clickAction(action);
    const input = ui.find('input').find(i => i.props['data-field'] === 'register-slug');
    assert.equal(input.props.value, 'right');
    input.props.onChange({ target: { value: 'custom' } });
    await ui.flush();
    await ui.clickAction('register-and-unlock');
    const params = ui.requests.find(([name]) => name === 'registerAndUnlock')[1];
    assert.deepEqual(JSON.parse(JSON.stringify(params)), { threadId: 'main', slug: 'custom', t3ProjectIds: ['proj1'], roots: ['/dev/right'] });
    assert.equal(ui.byAction('private').props['aria-pressed'], 'true');
    assert.ok(!ui.requests.some(([n]) => ['push', 'projects', 'register'].includes(n)));
  }
});

test('Entry A: forbidden root blocks registration with no editable bypass', async t => {
  const forbiddenCand = {
    t3_project_id: 'proj-dl',
    title: 'Downloads',
    workspace_root: '/Users/dev/Downloads',
    suggested_slug: 'downloads',
    forbidden_reason: 'downloads_dir',
    can_register: false,
  };
  const ui = harness(name => {
    if (name === 'feed') return success({ items: [], unread: 0 });
    if (name === 'cooldownStatus') return { pending: false };
    if (name === 'threadStatus') return blocked(forbiddenCand);
    return success({});
  });
  t.after(() => ui.close());
  await ui.flush();

  await ui.clickAction('push');
  assert.ok(ui.strings().some(s => s.includes('安全禁区')));
  assert.equal(ui.find('input').filter(i => i.props['data-field'] === 'register-slug').length, 0);
  assert.equal(ui.find('button').filter(b => b.props['data-action'] === 'register-and-unlock').length, 0);

  // Escape dismisses the popover cleanly.
  await ui.fireWindow('keydown', { key: 'Escape' });
  assert.ok(!ui.strings().some(s => s.includes('安全禁区')));
});

test('Entry B: ProjectManager stages batch register & unregister, disables forbidden rows, and applies', async t => {
  const state = [
    { t3_project_id: 'p1', title: 'Alpha', workspace_root: '/dev/alpha', registered: true, slug: 'alpha', suggested_slug: 'alpha', forbidden_reason: null, can_register: true },
    { t3_project_id: 'p2', title: 'Beta', workspace_root: '/dev/beta', registered: false, slug: '', suggested_slug: 'beta', forbidden_reason: null, can_register: true },
    { t3_project_id: 'p3', title: 'Downloads', workspace_root: '/Users/x/Downloads', registered: false, slug: '', suggested_slug: 'downloads', forbidden_reason: 'downloads_dir', can_register: false },
  ];
  const ops = [];
  const ui = harness((name, params) => {
    if (name === 'feed') return success({ items: [], unread: 0 });
    if (name === 'cooldownStatus') return { pending: false };
    if (name === 'projects') {
      return success({ items: state.map(x => ({ ...x })), registered_count: state.filter(x => x.registered).length, total_count: state.length });
    }
    if (name === 'unregister') {
      ops.push(['unregister', params.slug]);
      const row = state.find(x => x.slug === params.slug);
      row.registered = false;
      row.slug = '';
      return success({ unregistered: true });
    }
    if (name === 'register') {
      ops.push(['register', params.slug, params.t3ProjectIds[0]]);
      const row = state.find(x => x.t3_project_id === params.t3ProjectIds[0]);
      row.registered = true;
      row.slug = params.slug;
      return success({ project: { slug: params.slug } });
    }
    throw Error('unexpected RPC: ' + name);
  });
  t.after(() => ui.close());
  await ui.flush();

  await ui.clickAction('projects');
  assert.ok(ui.strings().includes('1 / 3 已登记'));
  const forbiddenCheck = ui.find('button').find(b => b.props['data-project-key'] === 'p3');
  assert.equal(forbiddenCheck.props.disabled, true);

  // Uncheck Alpha, check Beta, edit Beta slug.
  await ui.find('button').find(b => b.props['data-project-key'] === 'p1').props.onClick();
  await ui.flush();
  await ui.find('button').find(b => b.props['data-project-key'] === 'p2').props.onClick();
  await ui.flush();
  const betaSlug = ui.find('input').find(i => i.props['data-slug-for'] === 'p2');
  assert.ok(betaSlug);
  await betaSlug.props.onChange({ target: { value: 'beta-team' } });
  await ui.flush();

  assert.ok(ui.strings().some(s => s.includes('登记 1 个项目') && s.includes('取消登记 1 个项目')));
  await ui.clickAction('projects-apply');
  assert.deepEqual(ops, [['unregister', 'alpha'], ['register', 'beta-team', 'p2']]);
  assert.ok(ui.strings().includes('1 / 3 已登记'));
  assert.ok(ui.strings().includes('beta-team'));
});

test('Entry A: missing candidate never guesses another project; switch discards the previous draft', async t => {
  const ui = harness((name, req) => name === 'threadStatus' ? blocked(req.threadId === 'T1' ? candidate : null) : success({ items: [candidate] }));
  t.after(() => ui.close());
  await ui.flush({ threadId: 'T1', environmentId: 'local' });
  await ui.clickAction('push');
  assert.ok(ui.strings().includes('登记项目'));
  await ui.flush({ threadId: 'T2', environmentId: 'local' });
  assert.ok(!ui.strings().includes('登记项目'));
  await ui.clickAction('private');
  assert.ok(!ui.strings().includes('登记项目'));
  assert.ok(!ui.requests.some(([n]) => ['projects', 'register', 'registerAndUnlock'].includes(n)));
});

test('EmptyState first-run CTA jumps to Projects workspace and Triage remains reachable with 0 shares', async t => {
  const ui = harness(name => {
    if (name === 'feed') return success({ items: [], unread: 0 });
    if (name === 'projects') return success({ items: [], registered_count: 0, total_count: 0 });
    if (name === 'triageList') return success({ items: [] });
    return { pending: false };
  });
  t.after(() => ui.close());
  await ui.flush();
  await ui.clickAction('team');
  assert.ok(ui.strings().includes('从一个项目开始协作'));
  await ui.clickAction('empty-manage-projects');
  assert.ok(ui.strings().includes('项目管理'));
  // Switch back to Team and reach Triage directly from empty state.
  await ui.find('button').find(b => b.props['data-workspace'] === 'team').props.onClick();
  await ui.flush();
  await ui.clickAction('empty-triage');
  assert.ok(ui.strings().includes('没有待归拢的 CLI / Desktop 会话。'));
});

test('H-2 & L-1: switching shares resets compare baseline, own share hides unread dot, mobile triage nav works', async t => {
  const shareA = { share_id: 'shA', revision_id: 'rA2', title: 'Share A', author: 'alice', project: 'p', delta: { first_view: true } };
  const shareB = { share_id: 'shB', revision_id: 'rB2', title: 'Share B', author: 'me', project: 'p', is_own: true, delta: { first_view: true } };
  const readCalls = [];
  const ui = harness((name, params) => {
    if (name === 'feed') return success({ items: [shareA, shareB], unread: 1 });
    if (name === 'projects') return success({ items: [{ t3_project_id: 'p1', title: 'P', slug: 'p', registered: true, can_register: true }], registered_count: 1, total_count: 1 });
    if (name === 'cooldownStatus') return { pending: false };
    if (name === 'triageList') return success({ items: [] });
    if (name === 'read') {
      readCalls.push(params);
      const isA = params.shareId === 'shA';
      const revs = isA
        ? [{ revision_id: 'rA1', created_at: '2026-01-01' }, { revision_id: 'rA2', created_at: '2026-01-02' }]
        : [{ revision_id: 'rB1', created_at: '2026-01-03' }, { revision_id: 'rB2', created_at: '2026-01-04' }];
      return success({
        share_id: params.shareId,
        revision_id: params.revisionId,
        branch: isA ? 'members/alice/m' : 'members/me/m',
        revisions: revs,
        manifest: { share_id: params.shareId, revision_id: params.revisionId, title: isA ? 'Manifest A' : 'Manifest B', author: isA ? 'alice' : 'me', project: 'p', created_at: '2026-01-04T00:00:00Z' },
        delta: { summary: { new_turns: 1 } },
      });
    }
    throw Error('unexpected RPC: ' + name);
  });
  t.after(() => ui.close());
  await ui.flush();
  await ui.clickAction('team');
  // L-1: own share does NOT get an unread dot; only alice's share gets one.
  assert.equal(ui.all().filter(n => n.props?.className === 't3x-ts-unread-dot').length, 1);
  // L-1: list-triage button reachable from list column and mobile back exits triage.
  await ui.clickAction('list-triage');
  assert.ok(ui.byAction('triage-back'));
  await ui.clickAction('triage-back');

  // Open Share A, select compare=rA1, then switch to Share B and change revision to rB1.
  await ui.find('button').find(b => b.props['data-share-id'] === 'shA').props.onClick();
  await ui.flush();
  const cmp = ui.find('select').find(s => s.props.title === '对比基准');
  await cmp.props.onChange({ target: { value: 'rA1' } });
  await ui.flush();
  assert.equal(readCalls.at(-1).sinceRevisionId, 'rA1');

  await ui.find('button').find(b => b.props['data-share-id'] === 'shB').props.onClick();
  await ui.flush();
  assert.equal(readCalls.at(-1).sinceRevisionId, undefined);
  const revSel = ui.find('select').find(s => s.props.title === '切换版本');
  await revSel.props.onChange({ target: { value: 'rB1' } });
  await ui.flush();
  assert.deepEqual({ ...readCalls.at(-1) }, { shareId: 'shB', revisionId: 'rB1' });
});

test('M-1: seenOutcome tracks timestamps per thread so earlier outcome on thread A is not swallowed after thread B', async t => {
  const outcomes = {
    A: { pending: false, lastOutcome: { status: 'held', error_code: 'gate_held', at: 60 } },
    B: { pending: false, lastOutcome: { status: 'published', error_code: null, unchanged: false, pushed: true, at: 70 } },
  };
  const ui = harness((name, params) => {
    if (name === 'feed') return success({ items: [], unread: 0 });
    if (name === 'threadStatus') return success(threadState('unlocked'));
    if (name === 'cooldownStatus') return outcomes[params.threadId] || { pending: false };
    return success({});
  });
  t.after(() => ui.close());
  // First view thread B (at=70), then switch to thread A (at=60): A's outcome MUST still be shown!
  await ui.flush({ threadId: 'B', environmentId: 'local', running: false });
  assert.ok(ui.strings().includes('已推送到团队'));
  await ui.flush({ threadId: 'A', environmentId: 'local', running: false });
  assert.ok(ui.strings().some(s => s.includes('安全检查')));
});

test('L-2: ProjectManager handles multi-T3-project shared slug via partial replace and single deduplicated unregister', async t => {
  const state = [
    { t3_project_id: 'p1', title: 'Shared One', workspace_root: '/dev/s1', registered: true, slug: 'shared', suggested_slug: 'shared', enabled_sources: ['t3'], binary_policy: 'confirm', forbidden_reason: null, can_register: true },
    { t3_project_id: 'p2', title: 'Shared Two', workspace_root: '/dev/s2', registered: true, slug: 'shared', suggested_slug: 'shared', enabled_sources: ['t3'], binary_policy: 'confirm', forbidden_reason: null, can_register: true },
  ];
  const ops = [];
  const ui = harness((name, params) => {
    if (name === 'feed') return success({ items: [], unread: 0 });
    if (name === 'cooldownStatus') return { pending: false };
    if (name === 'projects') return success({ items: state.map(x => ({ ...x })), registered_count: state.filter(x => x.registered).length, total_count: state.length });
    if (name === 'register') {
      ops.push(['register', params.slug, [...params.t3ProjectIds], Boolean(params.replace)]);
      for (const row of state) {
        row.registered = params.t3ProjectIds.includes(row.t3_project_id);
        row.slug = row.registered ? params.slug : '';
      }
      return success({ project: { slug: params.slug } });
    }
    if (name === 'unregister') {
      ops.push(['unregister', params.slug]);
      for (const row of state) {
        if (row.slug === params.slug) { row.registered = false; row.slug = ''; }
      }
      return success({ unregistered: true });
    }
    throw Error('unexpected RPC: ' + name);
  });
  t.after(() => ui.close());
  await ui.flush();
  await ui.clickAction('projects');

  // Unchecking only p1 replaces 'shared' keeping p2.
  await ui.find('button').find(b => b.props['data-project-key'] === 'p1').props.onClick();
  await ui.flush();
  await ui.clickAction('projects-apply');
  assert.deepEqual(ops, [['register', 'shared', ['p2'], true]]);

  // Fresh mount with both registered, then uncheck BOTH p1 and p2: must call unregister('shared') exactly ONCE.
  ops.length = 0;
  for (const row of state) { row.registered = true; row.slug = 'shared'; }
  const ui2 = harness((name, params) => {
    if (name === 'feed') return success({ items: [], unread: 0 });
    if (name === 'cooldownStatus') return { pending: false };
    if (name === 'projects') return success({ items: state.map(x => ({ ...x })), registered_count: state.filter(x => x.registered).length, total_count: state.length });
    if (name === 'unregister') {
      ops.push(['unregister', params.slug]);
      for (const row of state) {
        if (row.slug === params.slug) { row.registered = false; row.slug = ''; }
      }
      return success({ unregistered: true });
    }
    throw Error('unexpected RPC: ' + name);
  });
  t.after(() => ui2.close());
  await ui2.flush();
  await ui2.clickAction('projects');
  await ui2.find('button').find(b => b.props['data-project-key'] === 'p1').props.onClick();
  await ui2.flush();
  await ui2.find('button').find(b => b.props['data-project-key'] === 'p2').props.onClick();
  await ui2.flush();
  await ui2.clickAction('projects-apply');
  assert.deepEqual(ops, [['unregister', 'shared']]);
});

test('v1.3: partial removal preserves manual and shared roots without adding workspace paths or resetting settings', async t => {
  const items = ['/gone', '/shared', '/shared', '/not-allowed'].map((workspace_root, i) => ({
    slug: 'group', t3_project_id: 'p' + i, registered: true, can_register: true, workspace_root,
    allowed_roots: ['/manual', '/gone', '/shared'], enabled_sources: ['t3', 'codex'], binary_policy: 'auto',
  }));
  const ui = threadUI(t, name => name === 'projects' ? success({ items }) : undefined);
  await ui.flush();
  await ui.clickAction('projects');
  for (const key of ['p0', 'p1']) {
    await ui.find('button').find(b => b.props['data-project-key'] === key).props.onClick();
    await ui.flush();
  }
  await ui.clickAction('projects-apply');
  assert.deepEqual(callsOf(ui, 'register'), [{
    slug: 'group', t3ProjectIds: ['p2', 'p3'], roots: ['/manual', '/shared'], replace: true,
  }]);
});

test('v1.3: partial removal cannot silently retain the last removed root via omitted CLI flags', async t => {
  const items = ['a', 'b'].map(id => ({
    slug: 'group', t3_project_id: id, registered: true, can_register: true, workspace_root: '/' + id, allowed_roots: ['/a'],
  }));
  const ui = threadUI(t, name => name === 'projects' ? success({ items }) : undefined, { english: true });
  await ui.flush();
  await ui.clickAction('projects');
  await ui.find('button').find(b => b.props['data-project-key'] === 'a').props.onClick();
  await ui.flush();
  await ui.clickAction('projects-apply');
  assert.equal(callsOf(ui, 'register').length, 0);
  assert.equal(callsOf(ui, 'unregister').length, 0);
  assert.match(ui.strings().join(' '), /last allowed root/);
});

test('F2: opening triage discovers first, and a failing source does not hide the list', async () => {
  for (const broken of [false, true]) {
    const calls = [];
    const { handlers } = createHandlers({
      run: async args => {
        calls.push(args);
        if (args[0] === 'discover' && broken) throw Error('PRIVATE_DIAGNOSTIC');
        return success(args[0] === 'triage' ? { items: ['known'] } : {});
      },
    });
    assert.deepEqual((await handlers.triageList()).data.items, ['known']);
    assert.deepEqual(calls, [['discover'], ['triage', 'list']]);
  }
});

test('F2: Undo in the rail also keeps the scheduled sync from sending the thread', async () => {
  const { calls, handlers, timers } = clockBridge();
  await handlers.cooldownSchedule({ threadId: 'A' });
  assert.equal((await handlers.undoPublish({ threadId: 'A' })).cancelled, true);
  assert.equal(timers.size, 0);
  assert.deepEqual(calls, [['cancel', 'thread:A']]);
  assert.equal((await handlers.undoPublish({ threadId: '--json' })).error_code, 'invalid_argument');
  assert.equal(calls.length, 1);
});


test('v1.3: status probes detect an outdated CLI only with a successful doctor', async () => {
  for (const code of ['cli_bad_output', 'invalid_argument', 'cli_unavailable']) {
    for (const doctorOK of [true, false]) {
      const calls = [];
      const { handlers } = createHandlers({ run: async args => {
        calls.push(args);
        if (args[0] === 'doctor' && doctorOK) return success({});
        return { status: 'error', error_code: code };
      } });
      const probe = code !== 'cli_unavailable';
      for (const [method, options] of [['threadStatus', ['--thread', 'T']], ['previouslyShared', ['--previously-shared']]]) {
        const res = await handlers[method]({ threadId: 'T' });
        assert.equal(res.error_code, probe && doctorOK ? 'cli_outdated' : code);
        if (probe && doctorOK) assert.equal(res.retryable, false);
        assert.deepEqual(calls.splice(0), [['thread-status', ...options], ...(probe ? [['doctor']] : [])]);
      }
    }
  }
});

test('v1.3: registration precedes unlock of only the requested thread; failed registration stops there', async () => {
  const calls = [];
  const req = { threadId: 'T' };
  const { handlers } = createHandlers({ run: async args => {
    calls.push(args);
    if (args[0] === 'register') return args[1] === 'bad' ? { status: 'held' } : success({ project: 'p' });
    return mutation('unlocked');
  } });
  await handlers.unlockThread(req);
  await handlers.unlockThread({ ...req, via: 'resume' });
  await handlers.lockThread(req);
  await handlers.unprivate({ ...req, confirm: true });
  const args = { ...req, slug: 'p', t3ProjectIds: ['p1'], roots: ['/dev/p'], binaryPolicy: 'confirm', sources: ['t3'], replace: true };
  const res = await handlers.registerAndUnlock(args);
  assert.equal(res.data.thread_status.share_state, 'unlocked');
  assert.equal(res.data.project, 'p');
  assert.deepEqual(calls, [
    ['unlock', '--thread', 'T', '--via', 'unlock'], ['unlock', '--thread', 'T', '--via', 'resume'],
    ['lock', '--thread', 'T'], ['unprivate', '--thread', 'T', '--confirm'],
    ['register', 'p', '--t3-project-id', 'p1', '--root', '/dev/p', '--source', 't3', '--binary-policy', 'confirm', '--replace'],
    ['unlock', '--thread', 'T', '--via', 'unlock'],
  ]);
  assert.equal((await handlers.registerAndUnlock({ ...args, slug: 'bad' })).status, 'held');
  assert.equal(calls.at(-1)[0], 'register');
});

test('v1.3: invalid arguments fail before CLI calls or cancelling an existing timer', async () => {
  const { handlers, calls, probes, timers } = clockBridge();
  await handlers.cooldownSchedule({ threadId: 'T' });
  for (const method of ['threadStatus', 'unlockThread', 'lockThread', 'unprivate', 'registerAndUnlock', 'push', 'cooldownStatus', 'cooldownSchedule', 'undoPublish']) {
    for (const threadId of ['--help', 'a\nb', '', 'x/y', 'T;', 'T '.repeat(200), 1]) {
      assert.equal((await handlers[method]({ threadId, slug: 'p', confirm: true })).error_code, 'invalid_argument');
    }
  }
  for (const [method, fields] of [
    ['unlockThread', { via: 'manual' }], ['unprivate', { confirm: 'true' }], ['unprivate', {}],
    ['registerAndUnlock', { slug: 'p', t3ProjectIds: ['--help'] }], ['push', { requestId: '--help' }],
    ['push', { turns: '2;3' }], ['push', { confirmBinary: ['--unlock'] }], ['push', { unlock: 1 }],
    ['cooldownSchedule', { reason: '--help' }],
  ]) assert.equal((await handlers[method]({ threadId: 'T', ...fields })).error_code, 'invalid_argument');
  assert.deepEqual(calls, []);
  assert.equal(probes.length, 1);
  assert.equal(timers.size, 1);
});

test('v1.3: full manual Push can grant, binary retries and turn ranges cannot', async () => {
  const { handlers, calls } = clockBridge();
  const base = ['stage', '--thread', 'T', '--now', '--trigger', 'manual', '--actor', 't3x'];
  for (const [payload, flags] of [
    [{ unlock: true }, ['--unlock']], [{ unlock: false }, []], [{}, []],
    [{ unlock: true, turns: '2-4' }, ['--turns', '2-4']],
    [{ unlock: true, requestId: 'rq', confirmBinary: ['a b.png'] }, ['--confirm-binary', 'a b.png', '--request-id', 'rq']],
  ]) {
    await handlers.push({ threadId: 'T', ...payload });
    assert.deepEqual(calls.at(-1), [...base, ...flags]);
  }
});

test('v1.3: schedule probes before arming, checks both predicates and preserves rich outcomes', async () => {
  const req = { threadId: 'T' };
  for (const status of [threadState('locked', { auto_sync: true }), threadState('private'), threadState('unlocked', { auto_sync: false })]) {
    const b = clockBridge(null, status);
    const skipped = await b.handlers.cooldownSchedule(req);
    assert.equal(skipped.skipped, true);
    assert.equal(skipped.pending, false);
    assert.ok(skipped.reason);
    assert.deepEqual(b.probes, [['thread-status', '--thread', 'T']]);
    assert.equal(b.timers.size, 0);
  }
  const state = threadState('unlocked', { generation: 42 });
  const data = { unchanged: false, pushed: false, pending_confirm_files: ['photo.jpg'], thread_status: state };
  const b = clockBridge({ data, status: 'held', request_id: 'rid', error_code: 'confirm_required', retryable: true }, state);
  assert.equal((await b.handlers.cooldownSchedule(req)).generation, 42);
  await b.advance(60000);
  assert.deepEqual(b.calls[0].slice(-2), ['--expect-generation', '42']);
  assert.deepEqual((await b.handlers.cooldownStatus(req)).lastOutcome,
    { ...data, blocked_files: [], scanner_unavailable: false, offline_discarded: 0, status: 'held', request_id: 'rid',
      error_code: 'confirm_required', retryable: true, at: 60000 });
  await b.handlers.cooldownSchedule(req);
  await b.handlers.lockThread(req);
  assert.equal(b.timers.size, 0);
});

test('v1.3: Undo cancels even an unresolved probe, reports both queues and preserves core errors', async () => {
  const probe = deferred();
  let core = success({ cancelled: 2, already_sent: false });
  const { handlers, controller } = createHandlers({ run: async args => args[0] === 'thread-status' ? probe.promise : core });
  const req = { threadId: 'T' };
  const pending = handlers.cooldownSchedule(req);
  const undo = await handlers.undoPublish(req);
  const data = { node_cancelled: true, core_cancelled: 2, already_sent: false, core_error: null };
  assert.deepEqual(undo, { status: 'ok', data, ...data, cancelled: true });
  probe.resolve(success(threadState('unlocked')));
  assert.equal((await pending).skipped, true);
  assert.equal(controller.pending.size, 0);
  assert.equal((await handlers.undoPublish(req)).cancelled, true);
  core = success({ cancelled: 0, already_sent: true });
  assert.equal((await handlers.undoPublish(req)).already_sent, true);
  core = { status: 'error', error_code: 'cli_timeout' };
  assert.equal((await handlers.undoPublish(req)).core_error, 'cli_timeout');
});

function threadUI(t, rpc, options) {
  const ui = harness((name, args) => rpc(name, args) ?? (name === 'threadStatus' ? success(threadState()) : success({ items: [] })), options);
  t.after(() => ui.close());
  return ui;
}
const hasClass = (ui, cls) => ui.all().some(n => n.props.className?.split(' ').includes(cls));
const callsOf = (ui, name) => ui.requests.filter(([method]) => method === name).map(([, args]) => JSON.parse(JSON.stringify(args)));

test('Edge rail: ignore pass-by and drag, stay open during interaction, return to idle', async t => {
  const ui = threadUI(t, () => undefined, { prefs: { railCollapsed: false } });
  await ui.flush();
  const rail = () => ui.all().find(n => n.props.role === 'toolbar').props;
  const hidden = () => rail()['aria-hidden'];
  rail().ref.current = { getBoundingClientRect: () => ({ top: 220, bottom: 500 }) };
  const move = (clientX, clientY = 320, buttons = 0) => ui.fireWindow('pointermove', { clientX, clientY, buttons });
  assert.equal(hidden(), true);
  await move(1279, 320, 1);
  await ui.advance(200);
  await move(1279, 40);
  await ui.advance(200);
  await move(1279);
  await ui.advance(80);
  await move(1220);
  await ui.advance(300);
  assert.equal(hidden(), true);
  await move(1279);
  await ui.advance(200);
  assert.equal(hidden(), false);
  rail().onPointerEnter({ pointerType: 'mouse' });
  await ui.flush();
  await ui.advance(1000);
  assert.equal(hidden(), false);
  rail().onPointerLeave();
  await ui.flush();
  await ui.advance(300);
  rail().onPointerEnter({ pointerType: 'mouse' });
  await ui.flush();
  await ui.advance(700);
  assert.equal(hidden(), false);
  await ui.clickAction('team');
  rail().onPointerLeave();
  await ui.flush();
  await ui.advance(1000);
  assert.equal(hidden(), false);
  await ui.clickAction('drawer-close');
  await ui.advance(700);
  assert.equal(hidden(), true);
  assert.equal(ui.storageData.get('railCollapsed'), false);
  assert.equal(callsOf(ui, 'push').length, 0);
});

test('Edge rail: tap allows time to choose, keyboard focus prevents auto-hide', async t => {
  const ui = threadUI(t, () => undefined);
  await ui.flush();
  const rail = () => ui.all().find(n => n.props.role === 'toolbar').props;
  await ui.clickAction('expand');
  await ui.advance(2000);
  assert.equal(rail()['aria-hidden'], false);
  rail().onPointerDown({ pointerType: 'touch' });
  await ui.flush();
  await ui.advance(500);
  rail().onPointerUp({ pointerType: 'touch' });
  await ui.flush();
  await ui.advance(2000);
  assert.equal(rail()['aria-hidden'], false);
  await ui.advance(2100);
  assert.equal(rail()['aria-hidden'], true);
  await ui.clickAction('expand');
  rail().onFocus({ target: { matches: () => true } });
  await ui.flush();
  await ui.advance(5000);
  assert.equal(rail()['aria-hidden'], false);
  rail().onBlur();
  await ui.flush();
  await ui.advance(4100);
  assert.equal(rail()['aria-hidden'], true);
});

test('v1.3: edge notifications, short-view clamping and external tooltip', async t => {
  const ui = threadUI(t, name => {
    if (name === 'feed') return success({ unread: 7 });
    if (name === 'cooldownStatus') return { pending: true, remainingMs: 12000, totalMs: 60000 };
  }, { windowHeight: 300 });
  await ui.flush();
  await ui.clickAction('expand');
  const rail = ui.all().find(n => n.props.role === 'toolbar');
  assert.equal(rail.props.className, 't3x-ts-rail compact');
  assert.equal(rail.props.style.maxHeight, '130px');
  ui.byAction('push').props.onMouseEnter({ currentTarget: { getBoundingClientRect: () => ({ top: 102 }) } });
  await ui.flush();
  const tooltip = ui.all().find(n => n.props.role === 'tooltip');
  assert.equal(tooltip.props.style.top, '102px');
  assert.equal(ui.text(tooltip), '解锁并推送');
  assert.ok(!ui.text(ui.all().find(n => n.props.role === 'toolbar')).includes('解锁并推送'));
  await ui.clickAction('collapse');
  assert.equal(ui.byAction('expand').props['data-notice'], 'true');
  assert.ok(hasClass(ui, 'dot') && hasClass(ui, 't3x-ts-mini-progress'));
  assert.ok(ui.text(ui.byAction('expand')).includes('12s'));
  await ui.clickAction('expand');
  assert.equal(ui.all().find(n => n.props.role === 'toolbar').props['aria-hidden'], false);
  const restored = threadUI(t, () => undefined, { prefs: { railCollapsed: true } });
  await restored.flush();
  assert.ok(restored.byAction('expand'));
  const css = source('styles.css');
  assert.match(css, /\.t3x-ts-rail\.compact\s*\{[^}]*width:\s*40px/);
  assert.match(css, /\.t3x-ts-rail\s*\{[^}]*overflow-y:\s*auto/);
  assert.match(css, /\.t3x-ts-feedback\s*\{[^}]*position:\s*fixed/);
  assert.match(css, /\.t3x-ts-rail-btn:hover[^{}]+ico-unlocked\s*\{[^}]*var\(--ts-accent\)/);
  assert.match(css, /:active[^{}]*\{[^}]*scale\(0\.92\)[^}]*var\(--ts-pressed\)/);
  assert.match(css, /@keyframes t3x-ts-spin/);
});

test('v1.3: confirmed lock state, immediate re-lock, explicit private then two-step removal', async t => {
  const grant = deferred();
  const ui = threadUI(t, name => {
    if (name === 'threadStatus') return success(threadState('locked', { previously_shared: true }));
    if (name === 'unlockThread') return grant.promise;
    if (name === 'lockThread' || name === 'unprivate') return mutation('locked');
    if (name === 'private') return mutation('private');
  });
  await ui.flush();
  const lock = () => ui.byAction('private').props;
  assert.ok(hasClass(ui, 't3x-ts-previous-dot') && hasClass(ui, 't3x-ts-ico-private'));
  assert.equal(lock()['aria-label'], '允许团队共享');
  const first = lock().onClick({ currentTarget: { getBoundingClientRect: () => ({ top: 212 }) } });
  await lock().onClick();
  await ui.flush();
  assert.equal(callsOf(ui, 'unlockThread').length, 1);
  assert.equal(lock()['aria-busy'], 'true');
  assert.equal(lock()['aria-pressed'], 'false');
  grant.resolve(mutation('unlocked'));
  await first;
  await ui.flush();
  assert.equal(lock()['aria-pressed'], 'true');
  assert.ok(hasClass(ui, 't3x-ts-ico-unlocked'));
  assert.equal(lock()['data-result'], 'success');
  const feedback = ui.all().find(n => n.props.className === 't3x-ts-feedback');
  assert.equal(feedback.props.style.top, '212px');
  assert.match(ui.text(feedback), /已解锁，尚未发送/);
  assert.doesNotMatch(ui.text(ui.all().find(n => n.props.role === 'toolbar')), /尚未发送/);
  await ui.advance(1500);
  assert.equal(lock()['data-result'], undefined);
  await ui.clickAction('private');
  assert.equal(callsOf(ui, 'lockThread').length, 1);
  assert.equal(lock()['aria-pressed'], 'false');
  await ui.clickAction('mark-private');
  assert.equal(lock()['data-state'], 'private');
  await ui.clickAction('private');
  await ui.clickAction('unprivate');
  assert.equal(callsOf(ui, 'unprivate').length, 0);
  await ui.clickAction('confirm-unprivate');
  assert.deepEqual(callsOf(ui, 'unprivate'), [{ threadId: 'main', confirm: true }]);
  assert.equal(lock()['data-state'], 'locked');
  assert.equal(callsOf(ui, 'threadStatus').length, 1);
});

test('v1.3: merged consent stays revocable while sync waits for other threads', async t => {
  for (const english of [false, true]) {
    const ui = threadUI(t, name => {
      if (name === 'unlockThread') return mutation('blocked', { root_unlocked: true, reason: 'merged_thread_locked' });
      if (name === 'lockThread') return mutation('locked', { root_unlocked: false });
    }, { english });
    await ui.flush();
    await ui.clickAction('private');
    assert.ok(hasClass(ui, 't3x-ts-ico-unlocked'));
    assert.equal(ui.byAction('private').props['aria-pressed'], 'true');
    const text = ui.strings().join(' ');
    assert.match(text, english ? /thread is unlocked.*sync.*other merged threads/i : /当前对话已解锁.*其他合并对话.*同步/);
    assert.doesNotMatch(text, /merged_thread_locked|next turn|下一轮/);
    await ui.clickAction('push');
    assert.equal(callsOf(ui, 'push').length, 0);
    await ui.clickAction('private');
    assert.deepEqual(callsOf(ui, 'lockThread'), [{ threadId: 'main' }]);
    assert.equal(ui.byAction('private').props['aria-pressed'], 'false');
  }
});

test('v1.3: full Push after a selective publish resumes auto-sync on an open padlock', async t => {
  const ui = threadUI(t, name => name === 'threadStatus'
    ? success(threadState('locked', { root_unlocked: true, auto_sync: false }))
    : name === 'push' ? success({ thread_status: threadState('unlocked', { root_unlocked: true }) }, 'published') : undefined);
  await ui.flush();
  assert.equal(ui.byAction('private').props['aria-pressed'], 'true');
  await ui.clickAction('push');
  assert.deepEqual(callsOf(ui, 'push'), [{ threadId: 'main', unlock: true }]);
});

test('v1.3: merged status from an older CLI does not imply consent', async t => {
  const ui = threadUI(t, name => name === 'threadStatus'
    ? success(threadState('blocked', { reason: 'merged_thread_locked' })) : undefined);
  await ui.flush();
  assert.equal(ui.byAction('private').props['aria-pressed'], 'false');
  await ui.clickAction('private');
  assert.equal(callsOf(ui, 'lockThread').length, 0);
  assert.match(ui.strings().join(' '), /合并的对话/);
});

test('v1.3: slow Push is deduplicated, undoable, never flips early, and explains a hold without codes', async t => {
  const pending = deferred();
  const ui = threadUI(t, name => name === 'push' ? pending.promise : undefined);
  await ui.flush();
  const push = () => ui.byAction('push').props;
  const first = push().onClick();
  await push().onClick();
  await ui.flush();
  assert.deepEqual(callsOf(ui, 'push'), [{ threadId: 'main', unlock: true }]);
  assert.equal(push()['aria-busy'], 'true');
  await ui.advance(8001);
  assert.ok(ui.strings().includes('仍在处理中，可点击撤销...'));
  assert.ok(ui.byAction('undo'));
  assert.equal(callsOf(ui, 'threadStatus').length, 1);
  pending.resolve({ status: 'held', error_code: 'before_enabled_at', data: { thread_status: threadState() } });
  await first;
  await ui.flush();
  assert.equal(push()['aria-busy'], 'false');
  assert.equal(push()['data-result'], 'warn');
  assert.equal(ui.byAction('private').props['aria-pressed'], 'false');
  assert.match(ui.strings().join(''), /早于项目登记时间/);
  assert.doesNotMatch(ui.strings().join(''), /before_enabled_at/);
});

test('v1.3: inherited history requires one confirmation; unlocked Push explicitly skips unlock', async t => {
  for (const action of ['private', 'push']) {
    const ui = threadUI(t, name => {
      if (name === 'threadStatus') return success(threadState('locked', { has_inherited_history: true }));
      if (name === 'unlockThread') return mutation('unlocked');
      if (name === 'push') return { status: 'published', data: { pushed: true, thread_status: threadState('unlocked') } };
    });
    await ui.flush();
    assert.match(ui.byAction('push').props['aria-label'], /分叉/);
    await ui.clickAction(action);
    assert.equal(callsOf(ui, 'push').length + callsOf(ui, 'unlockThread').length, 0);
    await ui.clickAction('confirm-inherited');
    assert.equal(ui.byAction('private').props['aria-pressed'], 'true');
    assert.equal(ui.byAction('push').props['aria-label'], '立即推送');
    await ui.clickAction('push');
    assert.deepEqual(callsOf(ui, 'push').map(p => p.unlock), action === 'push' ? [true, false] : [false]);
  }
});

test('v1.3: binary retries always carry the original request ID without unlock intent', async t => {
  for (const auto of [true, false]) {
    const hold = { status: 'held', error_code: 'confirm_required', request_id: 'rid' };
    const files = ['file.png'];
    const ui = threadUI(t, (name, req) => {
      if (name === 'threadStatus') return success(threadState(auto ? 'unlocked' : 'locked'));
      if (auto && name === 'cooldownStatus') return { lastOutcome: { ...hold, at: 42, pending_confirm_files: files } };
      if (name === 'push') return req.requestId ? { status: 'published', data: { pushed: true } } : { ...hold, data: { pending_confirm_files: files } };
    }, { confirm: async () => true });
    await ui.flush();
    if (!auto) await ui.clickAction('push');
    await ui.advance(2000);
    assert.deepEqual(callsOf(ui, 'push').at(-1), { threadId: 'main', requestId: 'rid', confirmBinary: files });
    assert.equal(callsOf(ui, 'push').length, auto ? 1 : 2);
  }
});

test('v1.3: locked pending queue remains undoable and auto holds stay quiet', async t => {
  for (const error_code of ['thread_locked', 'no_new_content']) {
    const ui = threadUI(t, name => {
      if (name === 'threadStatus') return success(threadState('locked', { pending: { kind: 'retry' } }));
      if (name === 'cooldownStatus') return { lastOutcome: { status: 'held', error_code, at: 60 } };
      if (name === 'undoPublish') return { ...success({ core_cancelled: 1 }), cancelled: true };
    });
    await ui.flush();
    assert.ok(!hasClass(ui, 't3x-ts-feedback'));
    await ui.clickAction('undo');
    assert.deepEqual(callsOf(ui, 'undoPublish'), [{ threadId: 'main' }]);
    assert.ok(!ui.find('button').some(b => b.props['data-action'] === 'undo'));
  }
});

test('v1.3: restore preselects only manual publishes and resumes the chosen threads', async t => {
  const items = [{ thread_id: 'main', title: payload, had_manual_publish: true }, { thread_id: 'B', title: 'B', had_manual_publish: false }];
  const ui = threadUI(t, name => {
    if (name === 'previouslyShared') return success({ items });
    if (name === 'unlockThread') return mutation('unlocked');
    if (name === 'projects') return success({ registered_count: 1 });
  });
  await ui.flush();
  await ui.clickAction('team');
  assert.ok(ui.strings().includes('发现 2 条此前共享的对话已暂停自动同步'));
  assert.deepEqual(ui.find('input').filter(n => n.props.type === 'checkbox').map(n => n.props.checked), [true, false]);
  await ui.clickAction('restore');
  assert.deepEqual(callsOf(ui, 'unlockThread'), [{ threadId: 'main', via: 'resume' }]);
  assert.equal(ui.byAction('private').props['aria-pressed'], 'true');
  await ui.clickAction('dismiss-restore');
  assert.ok(!hasClass(ui, 't3x-ts-restore'));
});


test('v1.3: environment-scoped probes deduplicate while in flight; stale replies cannot change a new thread', async t => {
  const first = deferred();
  let count = 0;
  const ui = threadUI(t, name => {
    if (name === 'threadStatus') return ++count === 1 ? first.promise : success(threadState('private'));
  });
  const local = { threadId: 'same', environmentId: 'local' };
  const other = { ...local, environmentId: 'other' };
  await ui.flush(local);
  await ui.flush(other);
  assert.equal(ui.byAction('private').props['data-state'], 'private');
  await ui.flush(local);
  assert.equal(count, 2);
  await ui.flush(other);
  first.resolve(success(threadState('unlocked')));
  await ui.flush();
  assert.equal(ui.byAction('private').props['data-state'], 'private');
  await ui.advance(3000);
  assert.equal(count, 3);
});

test('v1.3: stale automatic outcomes do not roll back a newer lock or request binary confirmation', async t => {
  let prompts = 0;
  const ui = threadUI(t, name => {
    if (name === 'threadStatus') return success(threadState('locked', { generation: 7 }));
    if (name === 'cooldownStatus') return { lastOutcome: {
      status: 'held', request_id: 'old', at: 2, pending_confirm_files: ['old.png'], thread_status: threadState('unlocked'),
    } };
  }, { confirm: async () => { prompts++; return true; } });
  await ui.flush();
  assert.equal(prompts, 0);
  assert.equal(ui.byAction('private').props['aria-pressed'], 'false');
});

test('v1.3: English publishing feedback separates unchanged, local-only, remote, queued and held', async t => {
  let answer;
  const ui = threadUI(t, name => name === 'push' ? answer : undefined, { english: true });
  await ui.flush();
  assert.equal(ui.byAction('private').props['aria-label'], 'Allow team sharing');
  for (const [status, data, error_code, expected] of [
    ['published', { unchanged: true, pushed: true }, null, /No new content/],
    ['published', { pushed: true }, null, /Pushed to the team/],
    ['published', { pushed: false }, null, /Saved locally/],
    ['queued', {}, null, /Queued/],
    ['held', {}, 'before_enabled_at', /predates registration/],
    ['published', { pushed: true, offline_discarded: 2 }, null,
      /Pushed to the team\. Versions saved without a remote were discarded for 2 threads\. Push again\./],
    ['held', { blocked_files: [{ path: 'notes/secret.txt', code: 'NAME_HIGH_RISK' }] }, 'gate_held',
      /Safety checks found sensitive content.*\.teamshareignore.*only some turns\. \(files: secret\.txt\)/],
    ['held', { scanner_unavailable: true, blocked_files: [] }, 'gate_held', /secret scanner is unavailable/],
    ['held', { scanner_unavailable: true }, 'final_scan_failed', /secret scanner is unavailable/],
    ['held', {}, 'offline_revisions_discarded', /Versions saved without a remote were discarded\. Push again\./],
    ['held', { offline_discarded: 2 }, 'gate_held', /Versions saved without a remote were discarded for 2 threads/],
    ['held', {}, 'conversation_split', /just split from its parent\. Review it and push again/],
    ['held', {}, 'publishing_paused', /Sharing paused/],
    ['held', {}, 'forbidden_root:home_directory', /Sharing is forbidden here/],
    ['error', {}, 'cli_outdated', /Upgrade/],
    ['error', {}, 'unknown_private_diagnostic', /Action failed/],
  ]) {
    answer = { status, data, error_code };
    await ui.clickAction('push');
    assert.match(ui.strings().join(''), expected);
    if (error_code) assert.ok(!ui.strings().join('').includes(error_code));
  }
});

test('v1.3: drawer and rail share one pending Pull and report partial verification failures', async t => {
  const wait = deferred();
  const ui = threadUI(t, name => name === 'pull' ? wait.promise : undefined);
  await ui.flush();
  await ui.clickAction('team');
  const pending = ui.byAction('empty-pull').props.onClick();
  await ui.byAction('pull').props.onClick();
  await ui.flush();
  assert.equal(callsOf(ui, 'pull').length, 1);
  assert.equal(ui.byAction('empty-pull').props['aria-busy'], 'true');
  wait.resolve(success({ pull: { branches_failed: 1, fetch_errors: ['diagnostic'] } }));
  await pending;
  await ui.flush();
  assert.equal(ui.byAction('empty-pull').props['data-result'], 'warn');
  assert.match(ui.strings().join(''), /仅拉取了部分更新/);
  assert.doesNotMatch(ui.strings().join(''), /diagnostic/);
});

test('v1.4: server accepts antigravity source and passes explicit --follow vs --no-follow on triageApprove', async () => {
  const calls = [];
  const { handlers } = createHandlers({
    run: async args => { calls.push(args); return success({}); },
  });
  assert.equal(
    (await handlers.register({ slug: 'demo-app', roots: ['/workspace/demo-app'], sources: ['claude_code', 'codex', 'antigravity'] })).status,
    'ok',
  );
  assert.equal(
    (await handlers.register({ slug: 'default-t3', t3ProjectIds: ['p1'], roots: ['/workspace/default-t3'] })).status,
    'ok',
  );
  assert.deepEqual(calls.at(-1), ['register', 'default-t3', '--t3-project-id', 'p1', '--root', '/workspace/default-t3', '--source', 't3']);
  assert.equal(
    (await handlers.register({ slug: 'default-t3', roots: ['/workspace/default-t3'], replace: true })).status,
    'ok',
  );
  assert.deepEqual(calls.at(-1), ['register', 'default-t3', '--root', '/workspace/default-t3', '--replace']);
  await handlers.triageApprove({ conversationId: 'c1', project: 'demo-app', follow: true });
  await handlers.triageApprove({ conversationId: 'c2', project: 'demo-app', follow: false });
  await handlers.triageApprove({ conversationId: 'c3', project: 'demo-app' });
  assert.deepEqual(calls.slice(3), [
    ['triage', 'approve', 'c1', '--project', 'demo-app', '--follow'],
    ['triage', 'approve', 'c2', '--project', 'demo-app', '--no-follow'],
    ['triage', 'approve', 'c3', '--project', 'demo-app'],
  ]);
});
