/**
 * Real-pipeline activation check: boots cordis with the shipped
 * `dsh-tools` registry and `dsh-system-prompt` service, mounts this plugin, and
 * exercises the registered tools and the pre-execute policy listener.
 */
import { Context } from '@deepseek-ai/cordis';
import ToolsDefault, { defineTool } from '@deepseek-ai/dsh-tools';
import * as PromptNs from '@deepseek-ai/dsh-system-prompt';
import * as Router from '/root/dsh-subagent-cost-router/index.js';

const root = new Context();
await root.plugin(ToolsDefault, {});
await root.plugin(PromptNs.default ?? PromptNs, {});
await root.plugin(Router, {});

const fail = (message) => {
	console.error(`FAIL: ${message}`);
	process.exitCode = 1;
};

const checkTool = root.tools.get('sensitive_content_check');
const statusTool = root.tools.get('cost_route_status');
if (checkTool === undefined) fail('sensitive_content_check is not registered');
if (statusTool === undefined) fail('cost_route_status is not registered');
console.log('registered tools:', root.tools.schemas().map((schema) => schema.name).sort().join(', '));

// The policy section must reach the assembled system prompt.
const prompt = await root.systemPrompt.assemble({});
const text = typeof prompt === 'string' ? prompt : JSON.stringify(prompt);
console.log('prompt carries policy section:', text.includes('Subagent cost routing'));
if (!text.includes('Subagent cost routing')) fail('policy section missing from assembled prompt');

// Exercise the classification tool through the real registry pipeline.
const cleanRun = await root.tools.execute({ callId: 'c1', name: 'sensitive_content_check', arguments: { text: 'refactor the tokenizer' }, signal: new AbortController().signal });
console.log('clean verdict:', JSON.stringify(cleanRun).slice(0, 160));

// Register a stand-in delegation tool so the real policy pipeline can run.
root.tools.register(defineTool({ name: 'subagent', description: 'stand-in', parameters: { prompt: { type: 'string', required: true }, provider: { type: 'string' }, model: { type: 'string' } }, output: { schema: { type: 'string' }, render: () => [] }, async execute() { return 'delegated'; } }));

const signal = new AbortController().signal;
const denied = await root.tools.execute({
	callId: 'c2',
	name: 'subagent',
	arguments: { prompt: '顧客の契約書を要約して。連絡先は 090-1234-5678', provider: 'opencode', model: 'nemotron-3-ultra-free' },
	signal
});
console.log('sensitive + cheap route =>', JSON.stringify(denied).slice(0, 220));
if (denied.isError !== true) fail('a sensitive delegation to a cheap route must be denied');

const allowed = await root.tools.execute({
	callId: 'c3',
	name: 'subagent',
	arguments: { prompt: 'refactor the tokenizer and add tests', provider: 'opencode', model: 'nemotron-3-ultra-free' },
	signal
});
console.log('clean + cheap route =>', JSON.stringify(allowed).slice(0, 160));
if (allowed.isError !== false) fail('a clean delegation to a cheap route must run');

const inherited = await root.tools.execute({
	callId: 'c4',
	name: 'subagent',
	arguments: { prompt: '顧客の契約書を要約して' },
	signal
});
console.log('sensitive + session model =>', JSON.stringify(inherited).slice(0, 160));
if (inherited.isError !== false) fail('a sensitive delegation on the session model must run');

await root.fiber.dispose();
console.log(process.exitCode === 1 ? 'ACTIVATION CHECK: FAILED' : 'ACTIVATION CHECK: PASSED');
