import assert from 'node:assert/strict';
import test from 'node:test';

import {
	DEFAULT_ROUTES,
	apply,
	buildRoutes,
	classify,
	classifyProbe,
	collectStrings,
	findCardNumbers,
	mask,
	policyText,
	reportVerdict,
	requestedRoute,
	resolveOptions,
	routeKey
} from '../index.js';

test('classify: a clean engineering brief is not sensitive', () => {
	const verdict = classify('Refactor the parser in src/parse.ts and add unit tests for the tokenizer.');
	assert.equal(verdict.sensitive, false);
	assert.deepEqual(verdict.reasons, []);
});

test('classify: personal data blocks the cheap route', () => {
	const verdict = classify('連絡先: 山田様 yamada@example.co.jp / 090-1234-5678 〒100-0001 東京都千代田区');
	assert.equal(verdict.sensitive, true);
	const ids = verdict.reasons.map((reason) => reason.id);
	assert.ok(ids.includes('email'));
	assert.ok(ids.includes('phone-mobile'));
	assert.ok(ids.includes('jp-postal'));
	assert.ok(ids.includes('jp-address'));
	assert.ok(ids.includes('keigo-name'));
});

test('classify: credentials and confidential markers block the cheap route', () => {
	assert.equal(classify('OPENCODE_API_KEY=oc_sk_abcdefghijklmnop').sensitive, true);
	assert.equal(classify('-----BEGIN RSA PRIVATE KEY-----').sensitive, true);
	assert.equal(classify('この資料は社外秘です。').sensitive, true);
	assert.equal(classify('顧客の請求書PDFを要約して').sensitive, true);
});

test('classify: samples are masked and never echo the raw match', () => {
	const verdict = classify('mail me at yamada@example.co.jp');
	const sample = verdict.reasons[0].samples[0];
	assert.ok(!sample.includes('yamada@example.co.jp'));
	assert.equal(sample, mask('yamada@example.co.jp'));
});

test('classify: allowlist excuses an intentional example', () => {
	const verdict = classify('docs use user@example.com as a placeholder', { allowlist: ['@example\\.com$'] });
	assert.equal(verdict.sensitive, false);
});

test('classify: extra patterns from config are honoured', () => {
	const verdict = classify('project codename SAKURA-7', { extraPatterns: [{ id: 'codename', label: 'codename', pattern: 'SAKURA-\\d+' }] });
	assert.equal(verdict.sensitive, true);
	assert.equal(verdict.reasons[0].id, 'codename');
});

test('classify: an invalid extra pattern cannot disable built-in rules', () => {
	const verdict = classify('call 090-1234-5678', { extraPatterns: [{ id: 'broken', pattern: '([' }] });
	assert.equal(verdict.sensitive, true);
});

test('classify: card numbers require a Luhn-valid run', () => {
	assert.deepEqual(findCardNumbers('order 4111 1111 1111 1111 shipped'), ['4111 1111 1111 1111']);
	assert.deepEqual(findCardNumbers('order 4111 1111 1111 1112 shipped'), []);
	assert.deepEqual(findCardNumbers('built at 2026-10-14T19:04:18'), []);
	assert.equal(classify('card 4242424242424242').sensitive, true);
});

test('classify: a bare local path is a note, not a block', () => {
	const verdict = classify('read /home/deploy/app/config.yml');
	assert.equal(verdict.sensitive, false);
	assert.equal(verdict.notes[0].id, 'local-path');
});

test('buildRoutes: configured routes win and unusable entries are dropped', () => {
	const built = buildRoutes([{ provider: 'local', model: 'qwen3', api: 'chat' }, { provider: 'opencode' }, null]);
	assert.deepEqual(built.routes.map((route) => route.model), ['qwen3']);
	assert.ok(built.keys.has(routeKey('local', 'qwen3')));
	assert.equal(buildRoutes([]).routes.length, DEFAULT_ROUTES.length);
});

test('requestedRoute: only a complete provider/model pair counts', () => {
	assert.deepEqual(requestedRoute({ provider: 'opencode', model: 'x' }), { provider: 'opencode', model: 'x' });
	assert.equal(requestedRoute({ provider: 'opencode' }), undefined);
	assert.equal(requestedRoute({ prompt: 'hi' }), undefined);
});

test('collectStrings: walks nested delegation arguments', () => {
	const strings = collectStrings({ prompt: 'a', nested: { list: ['b', 1, null] } });
	assert.deepEqual(strings.sort(), ['a', 'b']);
});

test('classifyProbe: maps the OpenCode free-tier refusal', () => {
	const body = JSON.stringify({ type: 'error', error: { type: 'FreeTierError', message: "OpenCode's free tier can only be used from within OpenCode." } });
	assert.equal(classifyProbe(403, body).status, 'free-tier-restricted');
	assert.equal(classifyProbe(200, '{}').status, 'usable');
	assert.equal(classifyProbe(400, JSON.stringify({ error: { message: 'Upstream request failed: Model is unavailable.' } })).status, 'model-unavailable');
	assert.equal(classifyProbe(429, '{}').status, 'rate-limited');
});

test('resolveOptions: defaults keep the OpenCode free routes and enforce safety', () => {
	const options = resolveOptions(undefined);
	assert.equal(options.routes.length, DEFAULT_ROUTES.length);
	assert.deepEqual(options.delegationTools, ['subagent', 'subagent_fork']);
	assert.equal(options.enforceSensitiveRouting, true);
	assert.equal(options.injectPolicy, true);
	assert.equal(options.credentialEnv, 'OPENCODE_API_KEY');
});

test('policyText: states both the cheap route and the sensitive rule', () => {
	const options = resolveOptions(undefined);
	const text = policyText(options);
	assert.match(text, /"opencode", model: "nemotron-3-ultra-free"/u);
	assert.match(text, /OMIT `provider`, `model`, and `reasoning_effort`/u);
	assert.match(text, /sensitive_content_check/u);
});

test('reportVerdict: sensitive content recommends the session model', () => {
	const options = resolveOptions(undefined);
	const clean = reportVerdict(classify('refactor the lexer'), options);
	assert.match(clean, /sensitive: false/u);
	assert.match(clean, /suggested: provider "opencode"/u);
	const dirty = reportVerdict(classify('顧客の請求書'), options);
	assert.match(dirty, /sensitive: true/u);
	assert.match(dirty, /inherits the session model/u);
});

/** Minimal host double: records registrations and exposes the event seam. */
function fakeContext() {
	const registered = [];
	const listeners = [];
	const sections = [];
	return {
		registered,
		listeners,
		sections,
		ctx: {
			get(name) {
				if (name === 'systemPrompt') {
					return {
						section(entry) {
							sections.push(entry);
							return () => {};
						}
					};
				}
				return undefined;
			},
			tools: {
				register(definition) {
					registered.push(definition);
					return () => {};
				}
			},
			on(event, handler) {
				listeners.push({ event, handler });
				return () => {};
			},
			logger: { warn() {} }
		}
	};
}

test('apply: registers the policy section, both tools, and the policy listener', () => {
	const { ctx, registered, listeners, sections } = fakeContext();
	const dispose = apply(ctx, {});
	assert.equal(sections.length, 1);
	assert.equal(sections[0].name, 'delegation:cost-router');
	assert.deepEqual(registered.map((tool) => tool.name).sort(), ['cost_route_status', 'sensitive_content_check']);
	assert.equal(listeners.length, 1);
	assert.equal(listeners[0].event, 'tools/pre-execute');
	assert.equal(typeof dispose, 'function');
	dispose();
});

test('sensitive_content_check: returns the verdict text', async () => {
	const { ctx, registered } = fakeContext();
	apply(ctx, {});
	const tool = registered.find((definition) => definition.name === 'sensitive_content_check');
	const clean = await tool.execute({ text: 'add a retry to the http client' }, {});
	assert.match(clean, /sensitive: false/u);
	const dirty = await tool.execute({ text: 'customer 顧客の契約書 090-1234-5678' }, {});
	assert.match(dirty, /sensitive: true/u);
});

test('pre-execute: denies a cheap route when the brief is sensitive', async () => {
	const { ctx, listeners } = fakeContext();
	apply(ctx, {});
	const { handler } = listeners[0];
	const allowed = { kind: 'allow' };

	const sensitiveCall = {
		name: 'subagent',
		arguments: { prompt: 'この契約書を要約して。連絡先は 090-1234-5678', provider: 'opencode', model: 'nemotron-3-ultra-free' }
	};
	const denied = await handler(sensitiveCall, async () => allowed);
	assert.equal(denied.kind, 'deny');
	assert.match(denied.reason, /sensitive-content rules/u);

	const cleanCall = {
		name: 'subagent',
		arguments: { prompt: 'refactor the tokenizer and add tests', provider: 'opencode', model: 'nemotron-3-ultra-free' }
	};
	assert.deepEqual(await handler(cleanCall, async () => allowed), allowed);

	const noRoute = { name: 'subagent', arguments: { prompt: '顧客の契約書', } };
	assert.deepEqual(await handler(noRoute, async () => allowed), allowed);

	const otherTool = { name: 'bash', arguments: { command: 'cat 顧客の契約書.csv', provider: 'opencode', model: 'nemotron-3-ultra-free' } };
	assert.deepEqual(await handler(otherTool, async () => allowed), allowed);
});

test('pre-execute: report-only mode never denies', async () => {
	const { ctx, listeners } = fakeContext();
	apply(ctx, { enforceSensitiveRouting: false });
	const allowed = { kind: 'allow' };
	const denied = await listeners[0].handler(
		{ name: 'subagent', arguments: { prompt: '顧客の契約書 090-1234-5678', provider: 'opencode', model: 'nemotron-3-ultra-free' } },
		async () => allowed
	);
	assert.deepEqual(denied, allowed);
});

test('pre-execute: a non-configured route is left to the host policy', async () => {
	const { ctx, listeners } = fakeContext();
	apply(ctx, {});
	const allowed = { kind: 'allow' };
	const decision = await listeners[0].handler(
		{ name: 'subagent', arguments: { prompt: '顧客の契約書', provider: 'opencode-go', model: 'deepseek-v4.1-flash' } },
		async () => allowed
	);
	assert.deepEqual(decision, allowed);
});
