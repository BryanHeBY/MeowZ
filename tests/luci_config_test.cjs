// Exercise the LuCI view without a router. RPC writes deliberately reject large
// messages, while the multipart endpoint records the exact UTF-8 payload.
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { test } = require('node:test');
const vm = require('node:vm');
const resources = require('node:path').join(__dirname,
  '../openwrt/luci-app-meowz/htdocs/luci-static/resources');
const source = readFileSync(require('node:path').join(resources, 'view/meowz/config.js'), 'utf8');
const settingsSource = readFileSync(require('node:path').join(resources, 'tools/meowz_settings.js'), 'utf8');
const helperSource = readFileSync(require('node:path').join(resources, 'tools/meowz.js'), 'utf8');
const scratchPattern = /^\/tmp\/meowz-luci-settings-[0-9a-f]{32}\.yaml$/;
const path = '/etc/meowz/config.yaml';

function setup(options = {}) {
  const uploads = [], notifications = [], removed = [], calls = [], timers = [];
  const content = options.content ?? options.textarea?.value ?? 'rules:\r\n  - MATCH,🎯Direct';
  const pending = new Map(), commits = [];
  let live = content;
  const context = vm.createContext({
    Blob, FormData, crypto: require('node:crypto').webcrypto,
    baseclass: { extend: value => value },
    rpc: { declare: () => async () => ({ meowz: { instances: { meowz: { running: !!options.running } } } }) },
    setTimeout: (callback, timeout) => { timers.push({ callback, timeout }); },
    view: { extend: value => value },
    L: { env: { sessionid: 'test-session', cgi_base: '/cgi-bin' },
      resolveDefault: (promise, fallback) => promise.catch(() => fallback) },
    _: value => value,
    E: (tag, attrs, children) => ({ tag, attrs, children, style: {} }),
    document: { getElementById: () => options.textarea ?? ({ value: content }) },
    uci: { load: async () => {}, get: () => undefined },
    ui: {
      // LuCI 23.05 has addNotification(), but no timed notification API.
      addNotification: (...args) => {
        notifications.push(args);
        return { classList: { add() {} }, remove() {} };
      },
      createHandlerFn: (ctx, fn, ...args) => (...rest) => ctx[fn](...args, ...rest)
    },
    fs: {
      read: async () => { throw new Error('RPC read must not be used'); },
      read_direct: async p => {
        assert.equal(p, path);
        if (options.readError) throw new Error(options.readError);
        return live;
      },
      write: async () => { throw new Error('XHR request aborted by browser'); },
      exec: async (command, args) => {
        if (command === '/etc/init.d/meowz') {
          assert.deepEqual(Array.from(args), ['restart']);
          calls.push('restart');
          return options.restartResult ?? { code: 0 };
        }
        assert.equal(command, '/usr/libexec/meowz-validate');
        const commit = args[0] === 'commit';
        const token = args[commit ? 1 : 0];
        assert.equal(args.length, commit ? 2 : 1);
        assert.match(token, /^[0-9a-f]{32}$/);
        const stem = '/tmp/meowz-luci-settings-' + token;
        assert.ok(pending.has(stem + '.yaml'));
        calls.push(commit ? 'commit' : 'validate');
        if (options.execError) throw new Error(options.execError);
        if (options.result?.code) return options.result;
        if (commit) {
          assert.ok(pending.has(stem + '-base.yaml'));
          if (options.onCommit) await options.onCommit();
          if (pending.get(stem + '-base.yaml') !== live)
            return { code: 1, stderr: 'Error: Configuration changed on disk. Reload and try again.' };
          if (options.saveError) return { code: 1, stderr: 'Error: ' + options.saveError };
          live = pending.get(stem + '.yaml');
          commits.push(live);
        }
        return { code: 0 };
      },
      remove: async p => { removed.push(p); pending.delete(p); }
    },
    request: { post: async (url, data, opts) => {
      assert.equal(url, '/cgi-bin/cgi-upload');
      assert.equal(opts.timeout, 0);
      assert.equal(data.get('sessionid'), 'test-session');
      const target = data.get('filename');
      const payload = await data.get('filedata').text();
      uploads.push({ target, payload });
      calls.push(target);
      assert.notEqual(target, path, 'the browser must never overwrite the live config directly');
      pending.set(target, payload);
      if (options.networkError) throw new Error(options.networkError);
      return {
        ok: !options.httpError,
        statusText: options.httpError,
        json: () => options.reply ?? { size: Buffer.byteLength(payload) }
      };
    } }
  });
  vm.runInContext("String.prototype.format = function(value) { return this.replace('%s', value); };", context);
  context.meowz = vm.runInContext('(function() {\n' + helperSource + '\n})()', context);
  context.settings = vm.runInContext('(function() {\n' + settingsSource + '\n})()', context);
  context.settings.prepare = value => {
    if (options.transformError) throw new Error(options.transformError);
    return options.prepare ? options.prepare(value) : value;
  };
  const view = vm.runInContext('(function() {\n' + source + '\n})()', context);
  view.saved = content;
  return { view, content, uploads, notifications, removed, calls, timers, commits,
    live: () => live, replaceExternally: value => { live = value; } };
}

function messages(state) { return JSON.stringify(state.notifications); }

test('large Unicode YAML loads and saves without RPC file transfers', async () => {
  const state = setup({ content: 'rules:\r\n' + '  - DOMAIN,例子.test,🎯Direct\r\n'.repeat(50000) });
  assert.ok(Buffer.byteLength(state.content) > 1024 * 1024);
  assert.equal((await state.view.load()).content, state.content);
  // Invoke the actual rendered Save handler, including its bound path.
  const tree = state.view.render({ path, content: state.content });
  const actions = Array.from(tree.children[3].children).filter(n => n && n.tag === 'button');
  assert.deepEqual(actions.map(b => String(b.children)), ['Revert', 'Validate', 'Save']);
  assert.ok(actions.every(b => b.attrs.type === 'button'));
  await actions[2].attrs.click({});
  const scratch = state.uploads[0].target;
  assert.match(scratch, scratchPattern);
  assert.deepEqual(state.calls, [scratch, scratch.replace(/\.yaml$/, '-base.yaml'), 'commit']);
  assert.deepEqual(state.uploads.map(u => u.payload), [state.content.replace(/\r\n/g, '\n'), state.content]);
  assert.deepEqual(state.removed, state.uploads.map(u => u.target));
  assert.match(messages(state), /Configuration saved/);
  assert.doesNotMatch(JSON.stringify(tree), /<code>/);
});

test('saving appends a trailing newline', async () => {
  const state = setup();
  await state.view.handleSave(null, path);
  assert.equal(state.commits[0], 'rules:\n  - MATCH,🎯Direct\n');
});

for (const result of [{ code: 1, stderr: '\x1b[31mERROR bad YAML\x1b[0m' }, { code: 1 }]) {
  test('invalid configuration never replaces the live file: ' + JSON.stringify(result), async () => {
    const state = setup({ result });
    await state.view.handleSave(null, path);
    assert.equal(state.uploads.length, 2);
    assert.equal(state.commits.length, 0);
    assert.equal(state.live(), state.content);
    assert.match(messages(state), /Configuration not saved/);
    assert.deepEqual(state.removed, state.uploads.map(u => u.target));
  });
}

for (const options of [
  { reply: { failure: [6, 'Permission denied'], message: 'Permission denied' } },
  { httpError: 'Forbidden' },
  { networkError: 'Disconnected' },
  { execError: 'Command timed out' }
]) {
  test('failed transfer/validation is reported and never saves: ' + JSON.stringify(options), async () => {
    const state = setup(options);
    await state.view.handleSave(null, path);
    assert.equal(state.uploads.length, options.execError ? 2 : 1);
    assert.equal(state.live(), state.content);
    assert.equal(state.removed.length, 2);
    assert.match(messages(state), /Configuration not saved/);
    assert.doesNotMatch(messages(state), /Configuration saved/);
  });
}

test('Validate reports transport errors', async () => {
  const state = setup({ execError: 'Command timed out' });
  await state.view.handleValidate();
  assert.match(messages(state), /Unable to validate.*Command timed out/);
});

test('Validate reports success with the LuCI 23.05 notification API', async () => {
  const state = setup();
  await state.view.handleValidate();
  assert.deepEqual(state.notifications.map(n => n[2]), ['info']);
  assert.equal(state.uploads.length, 1);
  assert.deepEqual(state.removed, [state.uploads[0].target]);
});

test('a failed final upload does not claim the configuration was saved', async () => {
  const state = setup({ saveError: 'No space left on device' });
  await state.view.handleSave(null, path);
  const scratch = state.uploads[0].target;
  assert.match(scratch, scratchPattern);
  assert.deepEqual(state.calls, [scratch, scratch.replace(/\.yaml$/, '-base.yaml'), 'commit']);
  assert.match(messages(state), /Configuration not saved.*No space left on device/);
  assert.doesNotMatch(messages(state), /Configuration saved/);
});

test('read failures cannot silently turn an existing configuration into an empty editor', async () => {
  const state = setup({ readError: 'Permission denied' });
  await assert.rejects(state.view.load(), /Permission denied/);
});

// Imported subscriptions must not remove the gateway configuration selected
// in Settings. Use the shipped parser/transformer, not an emulated YAML edit.
test('Configuration Save reapplies LuCI settings before validation and live upload', async () => {
  const resources = require('node:path').join(__dirname, '../openwrt/luci-app-meowz/htdocs/luci-static/resources');
  const load = (name, globals = {}) => vm.runInNewContext('(function() {' +
    readFileSync(require('node:path').join(resources, name), 'utf8') + '\n})()',
    { _: s => s, baseclass: { extend: x => x }, ...globals });
  const yaml = load('tools/meowz_yaml.js');
  const helper = load('tools/meowz_settings.js', { yaml, uci: { get: (_, section, key) => ({
    enabled: '1', mode: 'redirect', dns_hijack: '1', tproxy_port: '7893', dns_port: '1053', panel_port: '9090'
  })[key] } });
  const state = setup({ content: 'rules: []\ndns: {enable: true, listen: 127.0.0.1:7874}\n', prepare: helper.prepare });
  await state.view.handleSave(null, path);
  const scratch = state.uploads[0].target;
  assert.match(scratch, scratchPattern);
  assert.deepEqual(state.calls, [scratch, scratch.replace(/\.yaml$/, '-base.yaml'), 'commit']);
  const saved = yaml.parseDocument(state.commits[0]).toJS();
  assert.equal(saved.listeners[0].port, 7893);
  assert.equal(saved.dns.listen, '0.0.0.0:1053');
});

test('YAML synchronization errors prevent uploads and are reported', async () => {
  const state = setup({ transformError: 'Conflicting listener' });
  await state.view.handleSave(null, path);
  assert.equal(state.uploads.length, 0);
  assert.match(messages(state), /Conflicting listener/);
});

test('saving reloads a running service after writing the validated YAML', async () => {
  const state = setup({ running: true });
  await state.view.handleSave(null, path);
  const scratch = state.uploads[0].target;
  assert.match(scratch, scratchPattern);
  assert.deepEqual(state.calls, [scratch, scratch.replace(/\.yaml$/, '-base.yaml'), 'commit', 'restart']);
  assert.match(messages(state), /service restarted/);
  assert.deepEqual(state.notifications.map(n => n[2]), ['info']);
});

test('saving does not start a stopped service', async () => {
  const state = setup();
  await state.view.handleSave(null, path);
  assert.ok(!state.calls.includes('restart'));
  assert.match(messages(state), /remains stopped/);
  assert.deepEqual(state.notifications.map(n => n[2]), ['info']);
});

test('restart failure is distinguished from a successful disk save', async () => {
  const state = setup({ running: true, restartResult: { code: 1, stderr: 'invalid config' } });
  await state.view.handleSave(null, path);
  assert.match(messages(state), /saved, but restart failed/);
  assert.doesNotMatch(messages(state), /service restarted/);
});

test('editor tracks unsaved changes, reverts, and indents with spaces', async () => {
  const textarea = { value: 'a: 1\n', selectionStart: 0, selectionEnd: 0 };
  const state = setup({ textarea, content: 'a: 1\n' });
  state.view.render({ path, content: 'a: 1\n' });
  state.view.updateStatus();
  assert.equal(state.view.dirty, false);
  assert.equal(state.view.revert.disabled, true);
  assert.match(state.view.status.textContent, /Saved/);

  // Tab inserts two spaces at the caret instead of moving focus.
  let prevented = 0;
  textarea.selectionStart = textarea.selectionEnd = 3;
  state.view.handleKey(path, { key: 'Tab', target: textarea, preventDefault: () => prevented++ });
  assert.equal(textarea.value, 'a:   1\n');
  assert.equal(textarea.selectionStart, 5);
  assert.equal(prevented, 1);
  assert.equal(state.view.dirty, true);
  assert.equal(state.view.revert.disabled, false);
  assert.match(state.view.status.textContent, /Unsaved changes/);

  state.view.handleRevert();
  assert.equal(textarea.value, 'a: 1\n');
  assert.equal(state.view.dirty, false);

  // Ctrl/Cmd+S saves; a successful save clears the dirty state.
  textarea.value = 'a: 2\n';
  state.view.updateStatus();
  state.view.handleKey(path, { key: 's', metaKey: true, target: textarea, preventDefault: () => prevented++ });
  await new Promise(r => setImmediate(r));
  for (let i = 0; i < 20 && state.view.dirty; i++) await new Promise(r => setTimeout(r, 5));
  assert.equal(state.commits.at(-1), 'a: 2\n');
  assert.equal(state.view.dirty, false);
});

// Hold an upload open to exercise keyboard/button races without timing sleeps.
function deferred() {
  let resolve;
  const promise = new Promise(r => { resolve = r; });
  return { promise, resolve };
}

test('overlapping keyboard saves share one operation and preserve newer edits', { timeout: 2000 }, async () => {
  const entered = deferred(), release = deferred();
  const textarea = { value: 'a: edited\n' };
  const state = setup({ textarea, content: 'a: initial\n', onCommit: async () => {
    entered.resolve();
    await release.promise;
  } });
  state.view.render({ path, content: state.content });
  textarea.value = 'a: 1\n';
  const saving = state.view.handleSave(null, path);
  await entered.promise;
  textarea.value = 'a: 2\n';
  state.view.updateStatus();
  const repeated = state.view.handleSave(null, path);
  release.resolve();
  await Promise.all([saving, repeated]);
  assert.equal(state.commits.length, 1);
  assert.equal(textarea.value, 'a: 2\n');
  assert.equal(state.view.saved, 'a: 1\n');
  assert.equal(state.view.dirty, true);
  await state.view.handleSave(null, path);
  assert.equal(state.view.saved, 'a: 2\n');
  assert.equal(state.view.dirty, false);
});

test('concurrent validations use separate scratch files', async () => {
  const state = setup();
  await Promise.all([state.view.validate('a: 1\n'), state.view.validate('a: 2\n')]);
  const targets = state.uploads.map(u => u.target);
  assert.ok(targets.every(t => scratchPattern.test(t)));
  assert.equal(new Set(targets).size, 2);
  assert.deepEqual(state.removed.sort(), targets.sort());
});

test('edits typed during an upload are retained as unsaved', { timeout: 2000 }, async () => {
  const entered = deferred(), release = deferred();
  const textarea = { value: 'a: edited\n' };
  const state = setup({ textarea, content: 'a: initial\n', onCommit: async () => {
    entered.resolve();
    await release.promise;
  } });
  state.view.render({ path, content: state.content });
  textarea.value = 'a: 1\n';
  const saving = state.view.handleSave(null, path);
  await entered.promise;
  textarea.value = 'a: 2\n';
  release.resolve();
  await saving;
  assert.equal(textarea.value, 'a: 2\n');
  assert.equal(state.view.saved, 'a: 1\n');
  assert.equal(state.view.dirty, true);
});

test('a failed save releases the guard so the user can retry', async () => {
  const options = { saveError: 'No space left' };
  const state = setup(options);
  await state.view.handleSave(null, path);
  options.saveError = null;
  await state.view.handleSave(null, path);
  assert.equal(state.calls.filter(call => call === 'commit').length, 2);
  assert.match(messages(state), /Configuration saved/);
});

test('stale editor save preserves new disk bytes and a reloaded edit keeps both unknown fields', async () => {
  const textarea = { value: 'rules: []\nx-old: keep\n' };
  const state = setup({ textarea, content: textarea.value, running: true });
  state.view.render({ path, content: state.content });
  const external = state.content + 'x-external: retained\n';
  state.replaceExternally(external);
  textarea.value = state.content + 'log-level: debug\n';
  await state.view.handleSave(null, path);
  assert.equal(state.live(), external);
  assert.equal(state.commits.length, 0);
  assert.ok(!state.calls.includes('restart'));
  assert.match(messages(state), /Configuration changed on disk/);

  state.view.render(await state.view.load());
  textarea.value = external + 'log-level: debug\n';
  await state.view.handleSave(null, path);
  assert.equal(state.live(), textarea.value);
  assert.equal(state.commits.length, 1);
});

test('an unchanged invalid config does not request a restart', async () => {
  const content = 'strict: true\nmode: invalid\n';
  const state = setup({ content, running: true, result: { code: 1 } });
  state.view.render({ path, content });
  await state.view.handleSave(null, path);
  assert.equal(state.calls.length, 0);
  assert.equal(state.live(), content);
  assert.match(messages(state), /Configuration unchanged/);
});
