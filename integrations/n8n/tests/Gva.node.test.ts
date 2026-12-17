import nock from 'nock';
import { NodeOperationError } from 'n8n-workflow';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { GvaApi } from '../credentials/GvaApi.credentials';
import { Gva } from '../nodes/Gva/Gva.node';

const BASE = 'http://gva.test:8000';
const TOKEN = 'sekrit-token-123';
const ref = { run_id: 'r-1', status_url: '/runs/r-1', events_url: '', findings_url: '' };
const run = (state: string, extra = {}) => ({ run_id: 'r-1', state, finding_counts: {}, errors: {}, ...extra });
const finding = (n: number) => ({ fingerprint: `f${n}`, tool: 'dns', subject: 'a.test', severity: 'high', state: 'AGREE' });

/** A minimal stand-in for IExecuteFunctions: one parameter map per input item. */
function fakeContext(params: Record<string, unknown>[], opts: { continueOnFail?: boolean; baseUrl?: string } = {}) {
	return {
		getInputData: () => params.map(() => ({ json: {} })),
		getCredentials: async () => ({ baseUrl: opts.baseUrl ?? BASE, apiToken: TOKEN }),
		getNodeParameter: (name: string, i: number, fallback?: unknown) => (name in params[i] ? params[i][name] : fallback),
		getNode: () => ({ name: 'GVA', type: 'n8n-nodes-gva.gva', typeVersion: 1, position: [0, 0], parameters: {} }),
		continueOnFail: () => opts.continueOnFail ?? false,
		helpers: {
			// Stand-in for n8n's helper: applies the credential token the way the authenticate block would.
			httpRequestWithAuthentication: async (_cred: string, o: { method: string; url: string; body?: unknown }) => {
				const res = await fetch(o.url, {
					method: o.method,
					headers: { Authorization: `Bearer ${TOKEN}`, 'Content-Type': 'application/json' },
					body: o.body === undefined ? undefined : JSON.stringify(o.body),
				});
				const text = await res.text();
				let body: unknown = text;
				try {
					body = text ? JSON.parse(text) : undefined;
				} catch {
					// raw text stays as is
				}
				return { statusCode: res.status, body };
			},
		},
	} as never;
}

const exec = (params: Record<string, unknown>[], opts = {}) => new Gva().execute.call(fakeContext(params, opts));

beforeEach(() => nock.disableNetConnect());
afterEach(() => {
	nock.cleanAll();
	nock.enableNetConnect();
});

describe('Run tool', () => {
	const base = { operation: 'runTool', tool: 'dns', target: 'example.com', inputs: '{}', wait: false };

	it('starts a scan without waiting and returns the run reference', async () => {
		nock(BASE).post('/scans', { tool: 'dns', target: 'example.com', inputs: {} }).reply(202, ref);
		const [out] = await exec([base]);
		expect(out[0].json).toMatchObject({ run_id: 'r-1' });
	});

	it('passes run options through', async () => {
		nock(BASE)
			.post('/scans', { tool: 'dns', target: 'example.com', inputs: {}, llm_mode: 'off', providers: ['openai', 'ollama'], allow_intrusive: true })
			.reply(202, ref);
		await exec([{ ...base, options: { llmMode: 'off', providers: ' openai, ollama,, ', allowIntrusive: true } }]);
	});

	it('waits for success and returns the run', async () => {
		nock(BASE).post('/scans').reply(202, ref);
		nock(BASE).get('/runs/r-1').reply(200, run('running'));
		nock(BASE).get('/runs/r-1').reply(200, run('succeeded', { exit_code: 0 }));
		const [out] = await exec([{ ...base, wait: true }]);
		expect(out[0].json).toMatchObject({ state: 'succeeded' });
	}, 10000);

	it('fails the node with the exit code when the run fails', async () => {
		nock(BASE).post('/scans').reply(202, ref);
		nock(BASE).get('/runs/r-1').reply(200, run('failed', { exit_code: 3, errors: { dns: 'resolver down' } }));
		await expect(exec([{ ...base, wait: true }])).rejects.toThrow(/exit code 3.*resolver down/);
	});

	it.each(['not json', '[1,2]', 'null', '"str"'])('rejects invalid Inputs JSON %j naming the field', async (inputs) => {
		const err = await exec([{ ...base, inputs }]).catch((e) => e);
		expect(err).toBeInstanceOf(NodeOperationError);
		expect(err.message).toContain('Inputs (JSON)');
	});

	it('maps a server-side scope violation to a readable node error', async () => {
		nock(BASE).post('/scans').reply(403, { code: 'scope_violation', detail: 'out of scope' });
		await expect(exec([base])).rejects.toThrow(/403.*out of scope/);
	});
});

describe('Run workflow', () => {
	it('sends a server path as workflow_path', async () => {
		nock(BASE).post('/workflows/runs', { workflow_path: 'wf.yaml', inputs: { x: 1 } }).reply(202, ref);
		await exec([{ operation: 'runWorkflow', workflowSource: 'path', workflow: 'wf.yaml', inputs: { x: 1 }, wait: false }]);
	});

	it('sends YAML text as workflow', async () => {
		nock(BASE).post('/workflows/runs', { workflow: 'name: a\n', inputs: {} }).reply(202, ref);
		await exec([{ operation: 'runWorkflow', workflowSource: 'yaml', workflow: 'name: a\n', inputs: '{}', wait: false }]);
	});

	it('fails with a timeout when the run never finishes', async () => {
		nock(BASE).post('/workflows/runs').reply(202, ref);
		nock(BASE).get('/runs/r-1').times(50).reply(200, run('running'));
		// timeoutSeconds is in seconds, so use the smallest legal value and let one poll pass.
		await expect(
			exec([{ operation: 'runWorkflow', workflowSource: 'path', workflow: 'w', inputs: '{}', wait: true, timeoutSeconds: 0.01 }]),
		).rejects.toThrow(/did not finish/);
	}, 10000);
});

describe('authentication', () => {
	it('sends requests through the credential helper with the bearer token', async () => {
		nock(BASE, { reqheaders: { authorization: `Bearer ${TOKEN}` } }).get('/runs/r-1').reply(200, run('succeeded'));
		await exec([{ operation: 'getRun', runId: 'r-1' }]);
	});
});

describe('Get run', () => {
	it('fetches one run', async () => {
		nock(BASE).get('/runs/r-1').reply(200, run('succeeded'));
		const [out] = await exec([{ operation: 'getRun', runId: 'r-1' }]);
		expect(out).toHaveLength(1);
	});

	it('rejects a hostile run id without calling the API', async () => {
		await expect(exec([{ operation: 'getRun', runId: '../../etc' }])).rejects.toThrow(/Run ID/);
	});
});

describe('List findings', () => {
	it('emits one item per finding and applies filters', async () => {
		nock(BASE)
			.get('/runs/r-1/findings')
			.query({ min_severity: 'high', diff: 'new', limit: '2' })
			.reply(200, { items: [finding(1), finding(2)], hypotheses: [], total: 2, offset: 0, limit: 2 });
		const [out] = await exec([
			{ operation: 'listFindings', runId: 'r-1', returnAll: false, limit: 2, filters: { minSeverity: 'high', diff: 'new' } },
		]);
		expect(out.map((o) => o.json.fingerprint)).toEqual(['f1', 'f2']);
	});

	it('yields zero items for an empty page', async () => {
		nock(BASE).get('/runs/r-1/findings').query(true).reply(200, { items: [], hypotheses: [], total: 0, offset: 0, limit: 50 });
		const [out] = await exec([{ operation: 'listFindings', runId: 'r-1', returnAll: false, limit: 50 }]);
		expect(out).toEqual([]);
	});

	it('returns all pages when asked', async () => {
		nock(BASE).get('/runs/r-1/findings').query({ offset: '0', limit: '500' }).reply(200, { items: [finding(1)], next_offset: 1, total: 2 });
		nock(BASE).get('/runs/r-1/findings').query({ offset: '1', limit: '500' }).reply(200, { items: [finding(2)], next_offset: null, total: 2 });
		const [out] = await exec([{ operation: 'listFindings', runId: 'r-1', returnAll: true }]);
		expect(out).toHaveLength(2);
	});
});

describe('execute behaviour', () => {
	it('processes several input items independently and pairs them', async () => {
		nock(BASE).get('/runs/a').reply(200, run('succeeded', { run_id: 'a' }));
		nock(BASE).get('/runs/b').reply(200, run('succeeded', { run_id: 'b' }));
		const [out] = await exec([
			{ operation: 'getRun', runId: 'a' },
			{ operation: 'getRun', runId: 'b' },
		]);
		expect(out.map((o) => o.pairedItem)).toEqual([{ item: 0 }, { item: 1 }]);
	});

	it('turns errors into items under continueOnFail and keeps going', async () => {
		nock(BASE).get('/runs/a').reply(404, { code: 'not_found', detail: 'no run' });
		nock(BASE).get('/runs/b').reply(200, run('succeeded', { run_id: 'b' }));
		const [out] = await exec(
			[
				{ operation: 'getRun', runId: 'a' },
				{ operation: 'getRun', runId: 'b' },
			],
			{ continueOnFail: true },
		);
		expect(out[0].json.error).toMatch(/404/);
		expect(out[1].json.run_id).toBe('b');
	});

	it('rejects an unknown operation', async () => {
		await expect(exec([{ operation: 'explode' }])).rejects.toThrow(/Unknown operation/);
	});

	it('rejects a bad base URL from the credential', async () => {
		await expect(exec([{ operation: 'getRun', runId: 'a' }], { baseUrl: 'ftp://x' })).rejects.toThrow(/http/);
	});

	it('never puts the token in an error message', async () => {
		nock(BASE).get('/runs/a').reply(500, { code: 'internal_error', detail: 'oops' });
		const err = await exec([{ operation: 'getRun', runId: 'a' }]).catch((e) => e);
		expect(String(err.message)).not.toContain(TOKEN);
	});
});

describe('credentials', () => {
	const cred = new GvaApi();
	it('has base URL and a masked token field', () => {
		const names = cred.properties.map((p) => p.name);
		expect(names).toEqual(['baseUrl', 'apiToken']);
		expect(cred.properties[1].typeOptions).toMatchObject({ password: true });
	});
	it('authenticates with a bearer header and tests an authenticated endpoint', () => {
		expect(JSON.stringify(cred.authenticate)).toContain('Bearer');
		expect(cred.test.request.url).toBe('/tools');
	});
});

describe('node description', () => {
	it('exposes the four operations', () => {
		const values = new Gva().description.properties
			.filter((p) => p.name === 'operation')
			.flatMap((p) => (p.options as { value: string }[]).map((o) => o.value));
		expect(values.sort()).toEqual(['getRun', 'listFindings', 'runTool', 'runWorkflow']);
	});
});
