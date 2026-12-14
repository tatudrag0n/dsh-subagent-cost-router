/**
 * Subagent cost router for DeepSeek Harness.
 *
 * Goal: cut API cost by delegating to a cheap/free model route **only when the
 * delegated content carries no personal, credential, or confidential business
 * information**; otherwise the child keeps the parent session's model.
 *
 * Extension points (Host scope only — no preset or agent change required):
 * - `ctx.systemPrompt.section`  — the routing policy the model follows.
 * - `ctx.tools.register`        — `sensitive_content_check`, `cost_route_status`.
 * - `ctx.on('tools/pre-execute')` — deny a cheap route when the brief is
 *   sensitive. The pre-execute waterfall deliberately cannot rewrite arguments
 *   ("Input rewriting is excluded because arguments are already logged and
 *   presented"), so the safe direction is instructed *and* enforced: sensitive
 *   content must never reach a cheaper/third-party route.
 *
 * @module @local/dsh-subagent-cost-router
 */
import z from '@deepseek-ai/schemastery';
import { defineTool } from '@deepseek-ai/dsh-tools';

/** Tools this plugin watches by default. */
export const DEFAULT_DELEGATION_TOOLS = ['subagent', 'subagent_fork'];

/**
 * Preferred cheap routes, checked into the OpenCode Zen catalog.
 * Every default carries `cost: {input: 0, output: 0}` in pi-ai's catalog.
 */
export const DEFAULT_ROUTES = [
	{ provider: 'opencode', model: 'nemotron-3-ultra-free', reasoningEffort: 'max', api: 'chat' },
	{ provider: 'opencode', model: 'nemotron-3.5-lightning-free', api: 'chat' },
	{ provider: 'opencode', model: 'mimo-v2.6-flash-free', api: 'chat' },
	{ provider: 'opencode', model: 'muse-spark-1.3-contributor-free', api: 'responses' }
];

/** Default OpenCode Zen endpoint (`opencode` provider route). */
export const DEFAULT_ENDPOINT = 'https://opencode.ai/zen/v1';
/** Credential reference resolved through the harness credential seam. */
export const DEFAULT_CREDENTIAL_ENV = 'OPENCODE_API_KEY';
/** System-prompt section name contributed by this plugin. */
export const SECTION_NAME = 'delegation:cost-router';
/** Fallback prompt order when the prompt registry reserves no position. */
export const DEFAULT_SECTION_ORDER = 1500;

/**
 * Built-in detection rules. `block` marks the content as sensitive (never send
 * it to a cheap/third-party route); `note` is reported but does not block.
 */
export const RULES = [
	{ id: 'email', label: 'メールアドレス / email address', severity: 'block', pattern: /[\p{L}\p{N}._%+-]+@[\p{L}\p{N}.-]+\.[\p{L}]{2,}/gu },
	{ id: 'phone-mobile', label: '携帯電話番号 / mobile number', severity: 'block', pattern: /0[789]0[-\s(]?\d{4}[-\s)]?\d{4}/gu },
	{ id: 'phone-landline', label: '固定電話番号 / landline number', severity: 'block', pattern: /0\d{1,3}-\d{2,4}-\d{4}/gu },
	{ id: 'my-number', label: 'マイナンバー等の12桁番号 / 12-digit identifier', severity: 'block', pattern: /(?<![\d-])\d{4}[-\s]\d{4}[-\s]\d{4}(?![\d-])|(?<![\d-])\d{12}(?![\d-])/gu },
	{ id: 'jp-postal', label: '郵便番号 / postal code', severity: 'block', pattern: /〒\s?\d{3}[-ー]?\d{4}/gu },
	{ id: 'jp-address', label: '住所 / street address', severity: 'block', pattern: /(?:北海道|東京都|京都府|大阪府|[\p{Script=Han}]{2,3}県)[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\d]{0,24}(?:市|区|郡|町|村)/gu },
	{ id: 'keigo-name', label: '氏名（敬称つき） / personal name', severity: 'block', pattern: /[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}]{1,8}(?:様|殿)(?![\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}])/gu },
	{ id: 'pii-words', label: '個人情報を示す語 / personal-data keyword', severity: 'block', pattern: /(?:個人情報|マイナンバー|個人番号|基礎年金番号|運転免許証|パスポート番号|口座番号|カード番号|生年月日|本籍|要配慮個人情報)/gu },
	{ id: 'credential', label: 'APIキー・トークン / API key or token', severity: 'block', pattern: /(?:sk-[A-Za-z0-9_-]{16,}|oc_sk_[A-Za-z0-9_-]{10,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.)/gu },
	{ id: 'private-key', label: '秘密鍵 / private key', severity: 'block', pattern: /-----BEGIN [A-Z ]*PRIVATE KEY-----/gu },
	{ id: 'secret-assignment', label: 'パスワード等の代入 / secret assignment', severity: 'block', pattern: /(?:password|passwd|secret|token|api[_-]?key|client[_-]?secret|パスワード)\s*[:=]\s*\S{6,}/giu },
	{ id: 'confidential-marker', label: '機密区分 / confidentiality marker', severity: 'block', pattern: /(?:社外秘|部外秘|機密|極秘|confidential|internal[ -]only|do[ -]not[ -]share|NDA)/giu },
	{ id: 'business-doc', label: '顧客・社内文書 / customer or internal document', severity: 'block', pattern: /(?:顧客|取引先|契約書|見積|請求書|給与|俸給|人事|採用|評価シート|稟議|売上|原価|customer|invoice|payroll|salary|contract)/giu },
	{ id: 'credit-card', label: 'クレジットカード番号 / card number', severity: 'block', detect: findCardNumbers },
	{ id: 'local-path', label: 'ローカル絶対パス / local absolute path', severity: 'note', pattern: /(?:[A-Za-z]:\\|\/Users\/|\/home\/)/gu },
	{ id: 'private-ip', label: 'プライベートIP / private IP', severity: 'note', pattern: /\b(?:10|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}(?:\.\d{1,3})?\b/gu }
];

/** Luhn check used to accept a 13–19 digit run as a real card number. */
function luhn(digits) {
	let sum = 0;
	let double = false;
	for (let index = digits.length - 1; index >= 0; index -= 1) {
		let value = digits.charCodeAt(index) - 48;
		if (double) {
			value *= 2;
			if (value > 9) value -= 9;
		}
		sum += value;
		double = !double;
	}
	return sum % 10 === 0;
}

/** Find Luhn-valid card numbers, so order ids and timestamps do not match. */
export function findCardNumbers(text) {
	const found = [];
	const candidate = /(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)/gu;
	for (const match of text.matchAll(candidate)) {
		const digits = match[0].replace(/\D/gu, '');
		if (digits.length >= 13 && digits.length <= 19 && luhn(digits)) found.push(match[0]);
	}
	return found;
}

/** Reduce a matched value to a non-reversible sample for reports. */
export function mask(value) {
	const text = String(value);
	if (text.length <= 4) return '＊'.repeat(text.length);
	return `${text.slice(0, 2)}${'＊'.repeat(Math.min(8, text.length - 4))}${text.slice(-2)}`;
}

/** Compile the operator-supplied allowlist into regular expressions. */
function compileAllowlist(allowlist) {
	const compiled = [];
	for (const entry of allowlist ?? []) {
		try {
			compiled.push(new RegExp(entry, 'u'));
		} catch {
			// An unusable allowlist entry is ignored rather than breaking detection.
		}
	}
	return compiled;
}

/** Compile operator-supplied extra rules. */
export function compileExtraRules(extraPatterns) {
	const rules = [];
	for (const entry of extraPatterns ?? []) {
		if (entry === null || typeof entry !== 'object') continue;
		const id = typeof entry.id === 'string' && entry.id.length > 0 ? entry.id : `extra-${rules.length + 1}`;
		try {
			rules.push({
				id,
				label: typeof entry.label === 'string' && entry.label.length > 0 ? entry.label : id,
				severity: entry.severity === 'note' ? 'note' : 'block',
				pattern: new RegExp(String(entry.pattern), 'gu')
			});
		} catch {
			// An invalid operator pattern must not disable the built-in rules.
		}
	}
	return rules;
}

/** Collect a rule's matches, ignoring values the allowlist excuses. */
function collectMatches(rule, text, allowlist) {
	let raw;
	if (typeof rule.detect === 'function') raw = rule.detect(text);
	else {
		rule.pattern.lastIndex = 0;
		raw = [...text.matchAll(rule.pattern)].map((match) => match[0]);
	}
	return raw.filter((value) => !allowlist.some((allowed) => allowed.test(value)));
}

/**
 * Classify free text for personal, credential, or confidential content.
 * @param text - the text to inspect.
 * @param options - `allowlist` regex strings, `extraPatterns` rule objects.
 * @returns `{ sensitive, reasons, notes }`; `sensitive` is true when any `block` rule matched.
 */
export function classify(text, options = {}) {
	const value = typeof text === 'string' ? text : '';
	const allowlist = compileAllowlist(options.allowlist);
	const rules = [...RULES, ...compileExtraRules(options.extraPatterns)];
	const reasons = [];
	const notes = [];
	for (const rule of rules) {
		const matches = collectMatches(rule, value, allowlist);
		if (matches.length === 0) continue;
		const entry = {
			id: rule.id,
			label: rule.label,
			severity: rule.severity,
			count: matches.length,
			samples: matches.slice(0, 3).map(mask)
		};
		if (rule.severity === 'note') notes.push(entry);
		else reasons.push(entry);
	}
	return { sensitive: reasons.length > 0, reasons, notes };
}

/** Stable identity for one provider/model pair. */
export function routeKey(provider, model) {
	return `${provider}\u0000${model}`;
}

/** Normalize configured routes and index them for lookups. */
export function buildRoutes(configured) {
	const source = Array.isArray(configured) && configured.length > 0 ? configured : DEFAULT_ROUTES;
	const routes = source
		.filter((route) => route !== null && typeof route === 'object')
		.filter((route) => typeof route.provider === 'string' && route.provider.length > 0 && typeof route.model === 'string' && route.model.length > 0)
		.map((route) => ({
			provider: route.provider,
			model: route.model,
			api: route.api === 'responses' ? 'responses' : 'chat',
			...(typeof route.reasoningEffort === 'string' && route.reasoningEffort.length > 0 ? { reasoningEffort: route.reasoningEffort } : {}),
			...(typeof route.label === 'string' && route.label.length > 0 ? { label: route.label } : {})
		}));
	return { routes, keys: new Set(routes.map((route) => routeKey(route.provider, route.model))) };
}

/** Extract the provider/model pair a delegation call asked for, when it did. */
export function requestedRoute(args) {
	if (args === null || typeof args !== 'object') return undefined;
	const provider = typeof args.provider === 'string' ? args.provider : undefined;
	const model = typeof args.model === 'string' ? args.model : undefined;
	if (provider === undefined || model === undefined) return undefined;
	return { provider, model };
}

/** Gather every string in a tool-call argument tree (bounded). */
export function collectStrings(value, out = [], depth = 0) {
	if (depth > 6 || out.length > 400) return out;
	if (typeof value === 'string') {
		out.push(value);
		return out;
	}
	if (Array.isArray(value)) {
		for (const item of value) collectStrings(item, out, depth + 1);
		return out;
	}
	if (value !== null && typeof value === 'object') {
		for (const item of Object.values(value)) collectStrings(item, out, depth + 1);
	}
	return out;
}

/** Render the routing policy the model reads in its system prompt. */
export function policyText(options) {
	const routes = options.routes;
	const lines = routes
		.map((route, index) => {
			const effort = route.reasoningEffort === undefined ? '' : `, reasoning_effort: ${JSON.stringify(route.reasoningEffort)}`;
			return `${index + 1}. provider: ${JSON.stringify(route.provider)}, model: ${JSON.stringify(route.model)}${effort}`;
		})
		.join('\n');
	return [
		'## サブエージェントの低コスト経路 / Subagent cost routing',
		'',
		'Delegation cost policy (follow it on every `subagent` call):',
		'',
		'1. Decide whether the delegation brief you are about to send — the prompt itself plus every file, log, or snippet it depends on — contains personal data, credentials, or confidential business information. Call the `sensitive_content_check` tool with the exact brief when you are unsure.',
		`2. When it contains none of that, delegate on the cheapest preferred route: pass \`provider\`, \`model\`, and \`reasoning_effort\` (when listed) exactly as below to save API cost.`,
		lines,
		'3. When it does contain any of that, or you cannot rule it out, OMIT `provider`, `model`, and `reasoning_effort` so the child inherits this session\'s model. Never send personal, credential, or confidential business content to a cheaper or third-party route.',
		'',
		'Do not paste secrets, API keys, passwords, customer names, private records, or internal documents into a delegation brief at all; pass file paths instead.',
		'',
		'Notes:',
		`- The preferred routes above may reject a request outside their own client (OpenCode Zen free tier answers HTTP 403 "FreeTierError"). When a route fails that way, run \`cost_route_status\` once, report the result, and delegate on the session model instead of retrying the route.`,
		'- This policy never overrides a user instruction or a tool denial.'
	].join('\n');
}

/** Build the model-facing summary of one classification. */
export function reportVerdict(verdict, options) {
	const lines = [];
	if (verdict.sensitive) {
		lines.push('sensitive: true — do NOT delegate this content to a cheap or third-party route.');
		lines.push('Delegate without provider/model so the child inherits the session model, or remove the sensitive parts.');
	} else {
		lines.push('sensitive: false — the content may be delegated to a preferred low-cost route.');
		if (options.routes.length > 0) {
			const first = options.routes[0];
			lines.push(`suggested: provider ${JSON.stringify(first.provider)}, model ${JSON.stringify(first.model)}${first.reasoningEffort === undefined ? '' : `, reasoning_effort: ${JSON.stringify(first.reasoningEffort)}`}`);
		}
	}
	for (const reason of verdict.reasons) lines.push(`- block [${reason.id}] ${reason.label} ×${reason.count} e.g. ${reason.samples.join(', ')}`);
	for (const note of verdict.notes) lines.push(`- note  [${note.id}] ${note.label} ×${note.count} e.g. ${note.samples.join(', ')}`);
	lines.push(`routes_considered: ${options.routes.map((route) => `${route.provider}/${route.model}`).join(', ') || '(none)'}`);
	return lines.join('\n');
}

/** Classify one HTTP probe outcome into a stable status word. */
export function classifyProbe(status, body) {
	let message = '';
	try {
		const parsed = JSON.parse(body);
		message = String(parsed?.error?.message ?? parsed?.error?.type ?? parsed?.message ?? parsed?.type ?? '').slice(0, 200);
	} catch {
		message = String(body ?? '').slice(0, 200);
	}
	if (status >= 200 && status < 300) return { status: 'usable', detail: 'HTTP 2xx' };
	if (/FreeTierError|free tier can only be used/u.test(body)) return { status: 'free-tier-restricted', detail: message || 'free tier restricted to the vendor client' };
	if (hasModelUnavailable(body)) return { status: 'model-unavailable', detail: message || 'model unavailable upstream' };
	if (status === 401 || status === 403) return { status: 'auth-rejected', detail: message || `HTTP ${status}` };
	if (status === 429) return { status: 'rate-limited', detail: message || 'HTTP 429' };
	return { status: status === 0 ? 'unreachable' : 'error', detail: message || `HTTP ${status}` };
}

/** True when 'model' is followed by 'unavailable' on the same line (linear scan, no backtracking). */
function hasModelUnavailable(body) {
	const text = String(body ?? '').toLowerCase();
	let from = 0;
	for (;;) {
		const at = text.indexOf('model', from);
		if (at === -1) return false;
		const lineEnd = text.indexOf('\n', at);
		const unavailable = text.indexOf('unavailable', at + 5);
		if (unavailable !== -1 && (lineEnd === -1 || unavailable < lineEnd)) return true;
		if (lineEnd === -1) return false;
		from = lineEnd + 1;
	}
}

/** Probe one route through its own wire protocol. */
async function probeRoute(route, options, signal) {
	let base = String(options.endpoint);
	while (base.endsWith('/')) base = base.slice(0, -1);
	const url = route.api === 'responses' ? `${base}/responses` : `${base}/chat/completions`;
	const body =
		route.api === 'responses'
			? { model: route.model, input: 'ping', max_output_tokens: 8, stream: false }
			: { model: route.model, messages: [{ role: 'user', content: 'ping' }], max_tokens: 8, stream: false };
	let response;
	try {
		response = await fetch(url, {
			method: 'POST',
			headers: {
				accept: 'application/json',
				'content-type': 'application/json',
				authorization: `Bearer ${options.apiKey}`,
				'x-opencode-session': 'cost-router-probe',
				'user-agent': 'dsh-subagent-cost-router/1.0.0'
			},
			body: JSON.stringify(body),
			signal
		});
	} catch (error) {
		return { ...route, status: 'unreachable', detail: String(error) };
	}
	const text = await response.text().catch(() => '');
	return { ...route, status: classifyProbe(response.status, text).status, detail: classifyProbe(response.status, text).detail };
}

/** Resolve the probe credential from the credential seam, then the process environment. */
async function resolveApiKey(ctx, envName, signal) {
	const credentials = ctx.get?.('credentials');
	if (credentials !== undefined) {
		try {
			const resolved = await credentials.resolve(envName, signal);
			if (typeof resolved?.value === 'string' && resolved.value.length > 0) return resolved.value;
		} catch {
			// Fall through to the process environment.
		}
	}
	const ambient = process.env[envName];
	return typeof ambient === 'string' && ambient.length > 0 ? ambient : undefined;
}

/** Accepted configuration for the router row; every field is optional. */
export const Config = z.object({
	routes: z.array(z.object({ provider: z.string(), model: z.string(), reasoningEffort: z.string(), api: z.string(), label: z.string() })),
	delegationTools: z.array(z.string()),
	injectPolicy: z.boolean(),
	enforceSensitiveRouting: z.boolean(),
	allowlist: z.array(z.string()),
	extraPatterns: z.array(z.object({ id: z.string(), label: z.string(), pattern: z.string(), severity: z.string() })),
	credentialEnv: z.string(),
	endpoint: z.string(),
	probeTimeoutMs: z.number(),
	policySectionOrder: z.number()
});

/** Resolve the row config into the values the plugin runs with. */
export function resolveOptions(config) {
	const source = config ?? {};
	const built = buildRoutes(source.routes);
	return {
		routes: built.routes,
		routeKeys: built.keys,
		delegationTools: Array.isArray(source.delegationTools) && source.delegationTools.length > 0 ? source.delegationTools : DEFAULT_DELEGATION_TOOLS,
		injectPolicy: source.injectPolicy !== false,
		enforceSensitiveRouting: source.enforceSensitiveRouting !== false,
		allowlist: Array.isArray(source.allowlist) ? source.allowlist : [],
		extraPatterns: Array.isArray(source.extraPatterns) ? source.extraPatterns : [],
		credentialEnv: typeof source.credentialEnv === 'string' && source.credentialEnv.length > 0 ? source.credentialEnv : DEFAULT_CREDENTIAL_ENV,
		endpoint: typeof source.endpoint === 'string' && source.endpoint.length > 0 ? source.endpoint : DEFAULT_ENDPOINT,
		probeTimeoutMs: Number.isFinite(source.probeTimeoutMs) && source.probeTimeoutMs > 0 ? source.probeTimeoutMs : 20000,
		policySectionOrder: Number.isFinite(source.policySectionOrder) ? source.policySectionOrder : DEFAULT_SECTION_ORDER
	};
}

/** Cordis plugin name used by loader diagnostics. */
export const name = 'subagent-cost-router';

/** Host services this plugin contributes to; both are core Host rows. */
export const inject = ['tools', 'systemPrompt'];

/** Register the router with the prompt, tool, and policy seams. */
export function apply(ctx, config) {
	const options = resolveOptions(config);
	const disposers = [];

	if (options.injectPolicy) {
		const prompt = ctx.get?.('systemPrompt') ?? ctx.systemPrompt;
		if (prompt !== undefined && typeof prompt.section === 'function') {
			let order = options.policySectionOrder;
			try {
				const resolvedOrder = prompt.getSectionOrder?.(SECTION_NAME);
				if (typeof resolvedOrder === 'number') order = resolvedOrder;
			} catch {
				// The registry reserves no position for this external name.
			}
			try {
				const dispose = prompt.section({ name: SECTION_NAME, order, text: policyText(options), interpolate: false });
				if (typeof dispose === 'function') disposers.push(dispose);
			} catch (error) {
				ctx.logger?.warn?.(`subagent-cost-router: prompt section rejected: ${String(error)}`);
			}
		}
	}

	disposers.push(
		ctx.tools.register(
			defineTool({
				name: 'sensitive_content_check',
				description:
					'Classify text for personal data, credentials, and confidential business information before delegating it to a subagent. Returns "sensitive: false" when the content is safe for a low-cost route, and "sensitive: true" with the matching rule ids when it must stay on the session model.',
				parameters: {
					text: { type: 'string', required: true, description: 'The exact delegation brief plus any file paths, snippets, or logs it depends on.' }
				},
				output: {
					schema: { type: 'string' },
					render: (_args, value) => [{ type: 'text', text: String(value) }]
				},
				async execute(args) {
					const verdict = classify(typeof args?.text === 'string' ? args.text : '', options);
					return reportVerdict(verdict, options);
				}
			})
		)
	);

	disposers.push(
		ctx.tools.register(
			defineTool({
				name: 'cost_route_status',
				description:
					'Probe every configured low-cost subagent route and report which ones this machine may actually use. Use it after a route fails, instead of retrying the route blindly.',
				parameters: {
					includeDetails: { type: 'boolean', description: 'Include the provider error text for each route.' }
				},
				output: {
					schema: { type: 'string' },
					render: (_args, value) => [{ type: 'text', text: String(value) }]
				},
				async execute(args, exec) {
					const signal = AbortSignal.any([exec.signal, AbortSignal.timeout(options.probeTimeoutMs)]);
					const apiKey = await resolveApiKey(ctx, options.credentialEnv, signal);
					const lines = [`endpoint: ${options.endpoint}`, `credential (${options.credentialEnv}): ${apiKey === undefined ? 'missing' : 'resolved'}`];
					if (apiKey === undefined) {
						lines.push('No credential resolved, so no route can be probed. Store the credential or export the environment variable.');
						return lines.join('\n');
					}
					let firstUsable;
					for (const route of options.routes) {
						const result = await probeRoute(route, { ...options, apiKey }, signal);
						if (result.status === 'usable' && firstUsable === undefined) firstUsable = `${route.provider}/${route.model}`;
						lines.push(`- ${route.provider}/${route.model} [${route.api}]: ${result.status}${args?.includeDetails === false ? '' : ` — ${result.detail}`}`);
					}
					lines.push(`first_usable: ${firstUsable ?? '(none)'}`);
					if (firstUsable === undefined && options.routes.some((route) => route.provider === 'opencode')) {
						lines.push('OpenCode Zen free-tier models answer 403 FreeTierError outside the OpenCode client; point `routes` at a route this machine may use (for example a local OpenAI-compatible server) instead.');
					}
					return lines.join('\n');
				}
			})
		)
	);

	const onPreExecute = async (exec, next) => {
		const decision = await next();
		try {
			if (!options.delegationTools.includes(exec?.name)) return decision;
			const route = requestedRoute(exec?.arguments);
			if (route === undefined) return decision;
			if (!options.routeKeys.has(routeKey(route.provider, route.model))) return decision;
			const text = collectStrings(exec.arguments).join('\n');
			const verdict = classify(text, options);
			if (!verdict.sensitive) return decision;
			if (!options.enforceSensitiveRouting) {
				ctx.logger?.warn?.(`subagent-cost-router: sensitive content routed to ${route.provider}/${route.model} (report only)`);
				return decision;
			}
			return {
				kind: 'deny',
				reason: [
					`subagent-cost-router refused ${route.provider}/${route.model} for this delegation: the call arguments match sensitive-content rules (${verdict.reasons.map((reason) => reason.id).join(', ')}).`,
					'Personal data, credentials, and confidential business information must not be sent to a low-cost or third-party route.',
					'Repeat the call without `provider`, `model`, and `reasoning_effort` so the child inherits this session\'s model, or remove the sensitive parts and confirm with the user first.'
				].join('\n')
			};
		} catch (error) {
			ctx.logger?.warn?.(`subagent-cost-router: pre-execute check failed open: ${String(error)}`);
			return decision;
		}
	};
	disposers.push(ctx.on('tools/pre-execute', onPreExecute));

	return () => {
		for (const dispose of disposers.reverse()) {
			try {
				dispose();
			} catch {
				// Disposal errors must not mask the remaining cleanup.
			}
		}
	};
}

export { classifyProbe as probeStatusOfRoute };
