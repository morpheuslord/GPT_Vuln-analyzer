import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
// @ts-expect-error plain .mjs script without types
import { lintWorkflow } from '../scripts/lint-workflows.mjs';

const dir = join(__dirname, '..', 'workflows');
const files = readdirSync(dir).filter((f) => f.endsWith('.json'));
const load = (f: string) => readFileSync(join(dir, f), 'utf8');

describe('example workflows', () => {
	it('ships both examples', () => {
		expect(files.sort()).toEqual(['attack-surface-diff.json', 'cloudtrail-triage-s3.json']);
	});

	it.each(files)('%s lints clean', (f) => {
		expect(lintWorkflow(load(f))).toEqual([]);
	});

	it.each(files)('%s starts from a schedule trigger and has a disabled notify placeholder', (f) => {
		const wf = JSON.parse(load(f));
		const types = wf.nodes.map((n: { type: string }) => n.type);
		expect(types).toContain('n8n-nodes-base.scheduleTrigger');
		const notify = wf.nodes.filter((n: { name: string }) => n.name.includes('placeholder'));
		expect(notify.length).toBeGreaterThan(0);
		expect(notify.every((n: { disabled: boolean }) => n.disabled)).toBe(true);
		expect(types).toContain('n8n-nodes-base.stickyNote');
	});

	it('the attack-surface example has both Slack and email placeholders', () => {
		const names = JSON.parse(load('attack-surface-diff.json')).nodes.map((n: { type: string }) => n.type);
		expect(names).toEqual(expect.arrayContaining(['n8n-nodes-base.slack', 'n8n-nodes-base.emailSend']));
	});
});

describe('lintWorkflow rejects bad input', () => {
	const gva = (extra = {}) => ({ name: 'G', type: 'n8n-nodes-gva.gva', parameters: { operation: 'runTool' }, credentials: { gvaApi: {} }, ...extra });
	it.each([
		['garbage', 'not json{', /not valid JSON/],
		['empty object', '{}', /no nodes/],
		['dangling connection', JSON.stringify({ nodes: [gva()], connections: { G: { main: [[{ node: 'Nope' }]] } } }), /unknown node Nope/],
		['bad operation', JSON.stringify({ nodes: [gva({ parameters: { operation: 'rm -rf' } })], connections: {} }), /bad operation/],
		['missing credential', JSON.stringify({ nodes: [gva({ credentials: {} })], connections: {} }), /credential/],
		['embedded token', JSON.stringify({ nodes: [gva({ note: 'Bearer abcdef' })], connections: {} }), /secret/],
		['duplicate names', JSON.stringify({ nodes: [gva(), gva()], connections: {} }), /duplicate/],
	])('%s', (_n, text, re) => {
		expect(lintWorkflow(text as string).join(';')).toMatch(re as RegExp);
	});
});
