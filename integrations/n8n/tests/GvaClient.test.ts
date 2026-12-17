import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import nock from 'nock';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { GvaApiError, GvaTimeoutError } from '../src/errors';
import { GvaClient } from '../src/GvaClient';
import { fetchSender } from './support/fetchSender';

const BASE = 'http://gva.test:8000';
const TOKEN = 'sekrit-token-123';
const client = (base = BASE) => new GvaClient({ baseUrl: base, sender: fetchSender(TOKEN) });
const run = (state: string) => ({ run_id: 'r-1', state, finding_counts: {}, errors: {} });

beforeEach(() => nock.disableNetConnect());
afterEach(() => {
	nock.cleanAll();
	nock.enableNetConnect();
	vi.useRealTimers();
});

describe('construction', () => {
	it('normalises trailing slashes and keeps a path prefix', async () => {
		nock(BASE).get('/api/health').reply(200, { status: 'ok' });
		await expect(client(`${BASE}/api///`).health()).resolves.toEqual({ status: 'ok' });
	});

	it.each(['ftp://x.test', 'file:///etc/passwd', 'javascript:alert(1)', 'not a url', ''])(
		'rejects base URL %j',
		(url) => {
			expect(() => client(url)).toThrow(GvaApiError);
		},
	);

	it('rejects credentials embedded in the base URL', () => {
		expect(() => client('http://user:pw@gva.test')).toThrow(/credentials/);
	});
});

describe('requests', () => {
	it('sends the bearer token', async () => {
		nock(BASE, { reqheaders: { authorization: `Bearer ${TOKEN}` } }).get('/tools').reply(200, []);
		await expect(client().listTools()).resolves.toEqual([]);
	});

	it('omits the header when no token is configured', async () => {
		nock(BASE, { badheaders: ['authorization'] }).get('/health').reply(200, { status: 'ok' });
		await new GvaClient({ baseUrl: BASE, sender: fetchSender() }).health();
	});

	it('posts scans and workflow runs', async () => {
		const ref = { run_id: 'r-1', status_url: '/runs/r-1', events_url: '', findings_url: '' };
		nock(BASE).post('/scans', { tool: 'dns', target: 'example.com' }).reply(202, ref);
		nock(BASE).post('/workflows/runs', { workflow_path: 'w.yaml', inputs: { a: 1 } }).reply(202, ref);
		await expect(client().startScan({ tool: 'dns', target: 'example.com' })).resolves.toEqual(ref);
		await expect(client().startWorkflow({ workflow_path: 'w.yaml', inputs: { a: 1 } })).resolves.toEqual(ref);
	});

	it('builds the findings query and skips empty values', async () => {
		nock(BASE)
			.get('/runs/r-1/findings')
			.query({ min_severity: 'high', diff: 'new', limit: '10' })
			.reply(200, { items: [], hypotheses: [], total: 0, offset: 0, limit: 10 });
		const page = await client().listFindings('r-1', { min_severity: 'high', diff: 'new', limit: 10, state: '' });
		expect(page.total).toBe(0);
	});

	it('follows next_offset across pages and respects the max', async () => {
		const f = (n: number) => ({ fingerprint: `f${n}`, tool: 't', subject: 's', severity: 'low', state: 'AGREE' });
		nock(BASE).get('/runs/r-1/findings').query({ offset: '0', limit: '500' }).reply(200, { items: [f(1), f(2)], next_offset: 2, total: 3 });
		nock(BASE).get('/runs/r-1/findings').query({ offset: '2', limit: '500' }).reply(200, { items: [f(3)], next_offset: null, total: 3 });
		expect(await client().listAllFindings('r-1')).toHaveLength(3);

		nock(BASE).get('/runs/r-1/findings').query({ offset: '0', limit: '500' }).reply(200, { items: [f(1), f(2)], next_offset: 2, total: 9 });
		expect(await client().listAllFindings('r-1', {}, 1)).toHaveLength(1);
	});

	it('stops paging when a server keeps returning empty pages', async () => {
		nock(BASE).get('/runs/r-1/findings').query(true).reply(200, { items: [], next_offset: 5, total: 9 });
		expect(await client().listAllFindings('r-1')).toEqual([]);
	});
});

describe('errors', () => {
	it.each([401, 403, 404, 500])('maps HTTP %i to GvaApiError without leaking the token', async (status) => {
		nock(BASE).get('/runs/r-1').reply(status, { code: 'x', detail: 'nope' });
		const err = await client().getRun('r-1').catch((e) => e);
		expect(err).toBeInstanceOf(GvaApiError);
		expect(err.status).toBe(status);
		expect(err.code).toBe('x');
		expect(err.message).not.toContain(TOKEN);
	});

	it('survives an error body that is not JSON and truncates huge details', async () => {
		nock(BASE).get('/runs/r-1').reply(502, '<html>bad gateway</html>');
		const a = await client().getRun('r-1').catch((e) => e);
		expect(a.message).toContain('HTTP 502');
		nock(BASE).get('/runs/r-1').reply(400, { code: 'c', detail: 'x'.repeat(5000) });
		const b = await client().getRun('r-1').catch((e) => e);
		expect(b.message.length).toBeLessThan(500);
	});

	it('uses an injected sender instead of fetch and passes the full URL', async () => {
		const seen: string[] = [];
		const c = new GvaClient({
			baseUrl: BASE,
			sender: async (req) => {
				seen.push(`${req.method} ${req.url}`);
				return { status: 200, body: [] };
			},
		});
		await c.listTools();
		expect(seen).toEqual([`GET ${BASE}/tools`]);
	});

	it('hides the sender failure details', async () => {
		const c = new GvaClient({ baseUrl: BASE, sender: async () => { throw new Error(`secret ${TOKEN}`); } });
		const err = await c.listTools().catch((e) => e);
		expect(err.status).toBe(0);
		expect(err.message).not.toContain(TOKEN);
	});

	it('rejects a 200 with a non-JSON body', async () => {
		nock(BASE).get('/tools').reply(200, 'hello');
		await expect(client().listTools()).rejects.toThrow(/non-JSON/);
	});

	it('reports network failure as status 0', async () => {
		nock(BASE).get('/tools').replyWithError('boom');
		const err = await client().listTools().catch((e) => e);
		expect(err).toBeInstanceOf(GvaApiError);
		expect(err.status).toBe(0);
	});

	it.each(['', '../x', 'a/b', 'r 1', '?x=1', 'x'.repeat(200)])('rejects run id %j before any request', async (id) => {
		await expect(client().getRun(id)).rejects.toThrow(GvaApiError);
		await expect(client().listFindings(id)).rejects.toThrow(GvaApiError);
	});
});

describe('waitForRun', () => {
	it('polls until the run succeeds', async () => {
		nock(BASE).get('/runs/r-1').reply(200, run('queued'));
		nock(BASE).get('/runs/r-1').reply(200, run('running'));
		nock(BASE).get('/runs/r-1').reply(200, run('succeeded'));
		const done = await client().waitForRun('r-1', { intervalMs: 1 });
		expect(done.state).toBe('succeeded');
	});

	it('returns a failed run instead of throwing', async () => {
		nock(BASE).get('/runs/r-1').reply(200, { ...run('failed'), exit_code: 3 });
		expect((await client().waitForRun('r-1', { intervalMs: 1 })).exit_code).toBe(3);
	});

	it('times out when the run is stuck running', async () => {
		nock(BASE).get('/runs/r-1').times(100).reply(200, run('running'));
		await expect(client().waitForRun('r-1', { intervalMs: 5, timeoutMs: 30 })).rejects.toBeInstanceOf(GvaTimeoutError);
	});

	it('propagates API errors raised while polling', async () => {
		nock(BASE).get('/runs/r-1').reply(404, { code: 'not_found', detail: 'no run' });
		await expect(client().waitForRun('r-1', { intervalMs: 1 })).rejects.toThrow(/404/);
	});
});

describe('shipped code', () => {
	// n8n's community node checks flag global fetch and timers; the package must not use them.
	it.each(['src/GvaClient.ts', 'src/errors.ts', 'src/types.ts', 'nodes/Gva/Gva.node.ts', 'credentials/GvaApi.credentials.ts'])(
		'%s uses no global fetch or timers',
		(file) => {
			const text = readFileSync(join(__dirname, '..', file), 'utf8');
			expect(text).not.toMatch(/\bfetch\s*\(|\bsetTimeout\b|\bsetInterval\b|typeof fetch/);
		},
	);
});
