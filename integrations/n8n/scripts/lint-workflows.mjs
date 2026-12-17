// Checks the example n8n workflows are importable in shape and carry no secrets.
// Run as `npm run lint:workflows`; the vitest suite imports the same function.
import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

export const OPERATIONS = ['runTool', 'runWorkflow', 'getRun', 'listFindings'];
const SECRET = /Bearer\s+[A-Za-z0-9]|xox[abp]-|[A-Fa-f0-9]{32,}|sk-[A-Za-z0-9]{10,}/;

/** Returns a list of problems found in one workflow JSON text (empty when fine). */
export function lintWorkflow(text) {
	let wf;
	try {
		wf = JSON.parse(text);
	} catch {
		return ['not valid JSON'];
	}
	const problems = [];
	const nodes = Array.isArray(wf.nodes) ? wf.nodes : [];
	if (!nodes.length) problems.push('no nodes');
	if (!wf.connections || typeof wf.connections !== 'object') problems.push('no connections');
	const names = new Set(nodes.map((n) => n.name));
	if (names.size !== nodes.length) problems.push('duplicate node names');
	for (const [from, outs] of Object.entries(wf.connections ?? {})) {
		if (!names.has(from)) problems.push(`connection from unknown node ${from}`);
		for (const branch of outs.main ?? []) {
			for (const link of branch) if (!names.has(link.node)) problems.push(`connection to unknown node ${link.node}`);
		}
	}
	for (const n of nodes.filter((x) => x.type === 'n8n-nodes-gva.gva')) {
		if (!OPERATIONS.includes(n.parameters?.operation)) problems.push(`${n.name}: bad operation`);
		if (n.credentials?.gvaApi === undefined) problems.push(`${n.name}: missing gvaApi credential`);
	}
	if (SECRET.test(text)) problems.push('looks like it contains a secret');
	return problems;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
	const dir = join(dirname(fileURLToPath(import.meta.url)), '..', 'workflows');
	let failed = false;
	for (const file of readdirSync(dir).filter((f) => f.endsWith('.json'))) {
		const problems = lintWorkflow(readFileSync(join(dir, file), 'utf8'));
		for (const p of problems) console.error(`${file}: ${p}`);
		failed ||= problems.length > 0;
	}
	process.exit(failed ? 1 : 0);
}
