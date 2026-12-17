import { NodeConnectionTypes, NodeOperationError } from 'n8n-workflow';
import type {
	IDataObject,
	IExecuteFunctions,
	IHttpRequestMethods,
	INodeExecutionData,
	INodeType,
	INodeTypeDescription,
} from 'n8n-workflow';
import { GvaClient } from '../../src/GvaClient';
import type { HttpSender } from '../../src/GvaClient';
import type { FindingQuery, Run, RunOptions } from '../../src/types';

type Handler = (ctx: IExecuteFunctions, client: GvaClient, i: number) => Promise<IDataObject[]>;

const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'].map((v) => ({ name: v, value: v }));
const forOps = (...operation: string[]) => ({ show: { resource: ['run'], operation } });
const runIdField = (operation: string, resource = 'run') => ({
	displayName: 'Run ID',
	name: 'runId',
	type: 'string' as const,
	default: '',
	required: true,
	displayOptions: { show: { resource: [resource], operation: [operation] } },
});

export class Gva implements INodeType {
	description: INodeTypeDescription = {
		displayName: 'GVA',
		name: 'gva',
		icon: 'file:gva.svg',
		group: ['transform'],
		version: 1,
		subtitle: '={{$parameter["operation"]}}',
		description: 'Run GVA security triage tools and workflows and read their findings',
		defaults: { name: 'GVA' },
		inputs: [NodeConnectionTypes.Main],
		outputs: [NodeConnectionTypes.Main],
		credentials: [{ name: 'gvaApi', required: true }],
		properties: [
			{
				displayName: 'Resource',
				name: 'resource',
				type: 'options',
				noDataExpression: true,
				options: [
					{ name: 'Run', value: 'run' },
					{ name: 'Finding', value: 'finding' },
				],
				default: 'run',
			},
			{
				displayName: 'Operation',
				name: 'operation',
				type: 'options',
				noDataExpression: true,
				displayOptions: { show: { resource: ['run'] } },
				options: [
					{ name: 'Run Tool', value: 'runTool', action: 'Run a tool' },
					{ name: 'Run Workflow', value: 'runWorkflow', action: 'Run a workflow' },
					{ name: 'Get Run', value: 'getRun', action: 'Get a run' },
				],
				default: 'runTool',
			},
			{
				displayName: 'Operation',
				name: 'operation',
				type: 'options',
				noDataExpression: true,
				displayOptions: { show: { resource: ['finding'] } },
				options: [{ name: 'List Findings', value: 'listFindings', action: 'List findings of a run' }],
				default: 'listFindings',
			},
			{
				displayName: 'Tool',
				name: 'tool',
				type: 'string',
				default: '',
				required: true,
				placeholder: 'dns',
				description: 'Tool name, as listed by GET /tools',
				displayOptions: forOps('runTool'),
			},
			{
				displayName: 'Target',
				name: 'target',
				type: 'string',
				default: '',
				description: "Value for the tool's primary input. Leave empty when using Inputs only.",
				displayOptions: forOps('runTool'),
			},
			{
				displayName: 'Workflow Source',
				name: 'workflowSource',
				type: 'options',
				options: [
					{ name: 'File Path on the GVA Server', value: 'path' },
					{ name: 'YAML Text', value: 'yaml' },
				],
				default: 'path',
				displayOptions: forOps('runWorkflow'),
			},
			{
				displayName: 'Workflow',
				name: 'workflow',
				type: 'string',
				typeOptions: { rows: 6 },
				default: '',
				required: true,
				description: 'A path the server can read, or the workflow YAML itself',
				displayOptions: forOps('runWorkflow'),
			},
			{
				displayName: 'Inputs (JSON)',
				name: 'inputs',
				type: 'json',
				default: '{}',
				description: 'Tool inputs, or workflow input overrides',
				displayOptions: forOps('runTool', 'runWorkflow'),
			},
			{
				displayName: 'Wait for Completion',
				name: 'wait',
				type: 'boolean',
				default: true,
				description: 'Whether to poll until the run finishes and fail the node if it fails',
				displayOptions: forOps('runTool', 'runWorkflow'),
			},
			{
				displayName: 'Timeout (Seconds)',
				name: 'timeoutSeconds',
				type: 'number',
				default: 1800,
				typeOptions: { minValue: 1 },
				displayOptions: { show: { resource: ['run'], operation: ['runTool', 'runWorkflow', 'getRun'], wait: [true] } },
			},
			{
				displayName: 'Options',
				name: 'options',
				type: 'collection',
				placeholder: 'Add Option',
				default: {},
				displayOptions: forOps('runTool', 'runWorkflow'),
				options: [
					{
						displayName: 'LLM Mode',
						name: 'llmMode',
						type: 'options',
						options: [
							{ name: 'Server Default', value: '' },
							{ name: 'Blind Then Reveal', value: 'blind-reveal' },
							{ name: 'Seeded', value: 'seeded' },
							{ name: 'Off', value: 'off' },
						],
						default: '',
					},
					{ displayName: 'Providers', name: 'providers', type: 'string', default: '', description: 'Comma-separated provider names' },
					{ displayName: 'Allow Intrusive', name: 'allowIntrusive', type: 'boolean', default: false },
				],
			},
			runIdField('getRun'),
			{
				displayName: 'Wait for Completion',
				name: 'wait',
				type: 'boolean',
				default: false,
				displayOptions: forOps('getRun'),
			},
			runIdField('listFindings', 'finding'),
			{
				displayName: 'Return All',
				name: 'returnAll',
				type: 'boolean',
				default: false,
				displayOptions: { show: { resource: ['finding'] } },
			},
			{
				displayName: 'Limit',
				name: 'limit',
				type: 'number',
				default: 50,
				typeOptions: { minValue: 1, maxValue: 500 },
				displayOptions: { show: { resource: ['finding'], returnAll: [false] } },
			},
			{
				displayName: 'Filters',
				name: 'filters',
				type: 'collection',
				placeholder: 'Add Filter',
				default: {},
				displayOptions: { show: { resource: ['finding'] } },
				options: [
					{ displayName: 'Minimum Severity', name: 'minSeverity', type: 'options', options: SEVERITIES, default: 'high' },
					{
						displayName: 'Diff',
						name: 'diff',
						type: 'options',
						options: ['new', 'unchanged', 'resolved'].map((v) => ({ name: v, value: v })),
						default: 'new',
					},
					{ displayName: 'State', name: 'state', type: 'string', default: '', placeholder: 'AGREE' },
					{ displayName: 'Include Hypotheses', name: 'includeHypotheses', type: 'boolean', default: false },
				],
			},
		],
	};

	private static readonly handlers: Record<string, Handler> = {
		runTool: (ctx, client, i) =>
			Gva.startAndMaybeWait(ctx, i, client, async (opts) =>
				client.startScan({
					tool: ctx.getNodeParameter('tool', i) as string,
					target: (ctx.getNodeParameter('target', i, '') as string) || undefined,
					inputs: Gva.json(ctx, i),
					...opts,
				}),
			),
		runWorkflow: (ctx, client, i) =>
			Gva.startAndMaybeWait(ctx, i, client, async (opts) => {
				const source = ctx.getNodeParameter('workflowSource', i) as string;
				const workflow = ctx.getNodeParameter('workflow', i) as string;
				return client.startWorkflow({
					...(source === 'yaml' ? { workflow } : { workflow_path: workflow }),
					inputs: Gva.json(ctx, i),
					...opts,
				});
			}),
		getRun: async (ctx, client, i) => {
			const runId = ctx.getNodeParameter('runId', i) as string;
			const run = ctx.getNodeParameter('wait', i, false)
				? await client.waitForRun(runId, { timeoutMs: Gva.timeoutMs(ctx, i) })
				: await client.getRun(runId);
			return [run as unknown as IDataObject];
		},
		listFindings: async (ctx, client, i) => {
			const runId = ctx.getNodeParameter('runId', i) as string;
			const f = ctx.getNodeParameter('filters', i, {}) as IDataObject;
			const query: FindingQuery = {
				min_severity: (f.minSeverity as FindingQuery['min_severity']) || undefined,
				diff: (f.diff as FindingQuery['diff']) || undefined,
				state: (f.state as string) || undefined,
				include_hypotheses: f.includeHypotheses ? true : undefined,
			};
			if (ctx.getNodeParameter('returnAll', i)) {
				return (await client.listAllFindings(runId, query)) as unknown as IDataObject[];
			}
			const page = await client.listFindings(runId, { ...query, limit: ctx.getNodeParameter('limit', i) as number });
			return page.items as unknown as IDataObject[];
		},
	};

	async execute(this: IExecuteFunctions): Promise<INodeExecutionData[][]> {
		const creds = await this.getCredentials('gvaApi');
		let client: GvaClient;
		try {
			client = new GvaClient({ baseUrl: String(creds.baseUrl ?? ''), sender: Gva.sender(this) });
		} catch (error) {
			throw new NodeOperationError(this.getNode(), (error as Error).message);
		}

		const out: INodeExecutionData[] = [];
		const items = this.getInputData();
		for (let i = 0; i < items.length; i++) {
			try {
				const handler = Gva.handlers[this.getNodeParameter('operation', i) as string];
				if (!handler) throw new NodeOperationError(this.getNode(), 'Unknown operation', { itemIndex: i });
				for (const json of await handler(this, client, i)) out.push({ json, pairedItem: { item: i } });
			} catch (error) {
				if (this.continueOnFail()) {
					out.push({ json: { error: (error as Error).message }, pairedItem: { item: i } });
					continue;
				}
				if (error instanceof NodeOperationError) throw error;
				throw new NodeOperationError(this.getNode(), (error as Error).message, { itemIndex: i });
			}
		}
		return [out];
	}

	/** Sends through n8n so the credential's auth block, proxy and TLS settings apply. */
	private static sender(ctx: IExecuteFunctions): HttpSender {
		return async ({ method, url, body }) => {
			const reply = (await ctx.helpers.httpRequestWithAuthentication.call(ctx, 'gvaApi', {
				method: method as IHttpRequestMethods,
				url,
				body: body as IDataObject | undefined,
				json: true,
				returnFullResponse: true,
				ignoreHttpStatusErrors: true,
			})) as { statusCode: number; body: unknown };
			return { status: reply.statusCode, body: reply.body };
		};
	}

	private static json(ctx: IExecuteFunctions, i: number): Record<string, unknown> {
		const raw = ctx.getNodeParameter('inputs', i, '{}') as string | object;
		try {
			const value = typeof raw === 'string' ? JSON.parse(raw || '{}') : raw;
			if (value === null || typeof value !== 'object' || Array.isArray(value)) throw new Error('not an object');
			return value as Record<string, unknown>;
		} catch {
			throw new NodeOperationError(ctx.getNode(), 'Inputs (JSON) must be a valid JSON object', { itemIndex: i });
		}
	}

	private static timeoutMs(ctx: IExecuteFunctions, i: number): number {
		return (ctx.getNodeParameter('timeoutSeconds', i, 1800) as number) * 1000;
	}

	private static runOptions(ctx: IExecuteFunctions, i: number): RunOptions {
		const o = ctx.getNodeParameter('options', i, {}) as IDataObject;
		const providers = String(o.providers ?? '')
			.split(',')
			.map((p) => p.trim())
			.filter(Boolean);
		return {
			llm_mode: (o.llmMode as RunOptions['llm_mode']) || undefined,
			providers: providers.length ? providers : undefined,
			allow_intrusive: o.allowIntrusive ? true : undefined,
		};
	}

	/** Start a run, then (when asked) poll it; a failed run fails the node with its exit code. */
	private static async startAndMaybeWait(
		ctx: IExecuteFunctions,
		i: number,
		client: GvaClient,
		start: (opts: RunOptions) => Promise<{ run_id: string }>,
	): Promise<IDataObject[]> {
		const ref = await start(Gva.runOptions(ctx, i));
		if (!ctx.getNodeParameter('wait', i, true)) return [ref as unknown as IDataObject];
		const run: Run = await client.waitForRun(ref.run_id, { timeoutMs: Gva.timeoutMs(ctx, i) });
		if (run.state === 'failed') {
			const why = run.error?.detail ?? Object.values(run.errors ?? {})[0] ?? 'run failed';
			throw new NodeOperationError(ctx.getNode(), `GVA run ${run.run_id} failed (exit code ${run.exit_code ?? '?'}): ${why}`, { itemIndex: i });
		}
		return [run as unknown as IDataObject];
	}
}
