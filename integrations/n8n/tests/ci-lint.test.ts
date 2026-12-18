import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { parse } from 'yaml';
import { describe, expect, it } from 'vitest';

const root = join(__dirname, '..', '..', '..');
const read = (p: string) => readFileSync(join(root, p), 'utf8');
const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'];

/** Pull every ```yaml block out of a Markdown doc. */
const yamlBlocks = (md: string) => [...md.matchAll(/```yaml\n([\s\S]*?)```/g)].map((m) => m[1]);

describe('action.yml', () => {
	const action = parse(read('action.yml'));

	it('has the documented inputs with descriptions', () => {
		for (const name of ['workflow', 'scope', 'providers', 'llm-mode', 'fail-on']) {
			expect(action.inputs[name]?.description, name).toBeTruthy();
		}
		expect(action.inputs.workflow.required).toBe(true);
	});

	it('defaults to safe values', () => {
		expect(SEVERITIES).toContain(action.inputs['fail-on'].default);
		expect(action.inputs['llm-mode'].default).toBe('off');
		expect(action.inputs['image-tag'].default).not.toBe('latest');
	});

	it('declares the outputs with descriptions', () => {
		for (const name of ['sarif-path', 'json-path', 'markdown-path', 'new-findings', 'exit-code']) {
			expect(action.outputs[name]?.description, name).toBeTruthy();
			expect(action.outputs[name].value, name).toMatch(/^\$\{\{ steps\./);
		}
	});

	it('runs the GHCR image and never interpolates inputs into shell text', () => {
		const text = read('action.yml');
		expect(text).toContain('ghcr.io/morpheuslord/gva:$IN_IMAGE_TAG');
		for (const step of action.runs.steps) {
			expect(step.run ?? '', step.name).not.toMatch(/\$\{\{\s*inputs\./);
		}
	});

	it('writes outputs through GITHUB_OUTPUT, never the deprecated set-output command', () => {
		expect(read('action.yml')).not.toContain('::set-output');
		expect(read('action.yml')).toContain('$GITHUB_OUTPUT');
	});

	it('forwards the env names GVA really reads, by name only', () => {
		const run: string = action.runs.steps.find((s: { id?: string }) => s.id === 'run').run;
		for (const name of ['OPENAI_API_KEY', 'ANTHROPIC_API_KEY', 'GEMINI_API_KEY', 'GEOIP_API_KEY', 'IP2LOCATION_API_KEY']) {
			expect(run, name).toContain(name);
		}
		expect(run).not.toContain('IPGEOLOCATION_API_KEY');
		expect(run).toMatch(/\^GVA_/);
		expect(run).not.toMatch(/-e "\$name=|-e "\$\{!name\}/);
	});

	it('uses gva run flags that the CLI defines', () => {
		const run: string = action.runs.steps.find((s: { id?: string }) => s.id === 'run').run;
		const flags = new Set([...run.matchAll(/(?<![\w-])(--[a-z][a-z-]+)/g)].map((m) => m[1]).filter((f) => !['--rm', '--user'].includes(f)));
		const known = ['--input', '--scope', '--state', '--output', '--out-dir', '--fail-on', '--fail-on-conflict', '--llm-mode', '--providers', '--allow-intrusive', '--dry-run', '--no-color', '--quiet'];
		for (const f of flags) expect(known, f).toContain(f);
	});

	it('reports only files written by this run and accepts an image digest', () => {
		const text = read('action.yml');
		expect(text).toContain('-newer "$RUNNER_TEMP/gva-run-start"');
		expect(text).toContain('ghcr.io/morpheuslord/gva@$IN_IMAGE_TAG');
	});

	it('offers progress and verbose inputs that default to the CLI behaviour', () => {
		expect(action.inputs.progress.default).toBe('auto');
		expect(action.inputs.verbose.default).toBe('false');
		const run: string = action.runs.steps.find((s: { id?: string }) => s.id === 'run').run;
		expect(run).toContain('^(auto|bar|plain|off)$');
		expect(run).toContain('^(true|false)$');
		// Passed as settings so an image that predates the progress flags still runs.
		expect(run).toContain('GVA_PROGRESS__MODE="$IN_PROGRESS"');
		expect(run).toContain('GVA_PROGRESS__VERBOSE=true');
	});

	it('collects reports before the gate step so SARIF survives a failing gate', () => {
		const names: string[] = action.runs.steps.map((s: { id?: string; name: string }) => s.id ?? s.name);
		expect(names.indexOf('collect')).toBeGreaterThan(names.indexOf('run'));
		expect(names[names.length - 1]).toBe('Apply the gate');
	});
});

describe('action.yml path checks', () => {
	// Pull the bash regex out of the action so the test follows whatever it says.
	const re = new RegExp(read('action.yml').match(/safe_path\(\) \{ \[\[ "\$1" =~ (\S+) &&/)![1]);
	const ok = (p: string) => re.test(p) && !p.includes('..');

	it.each(['.gva', 'gva-report', 'ci/gva.yaml', './ci/gva.yaml', '.github/gva/workflow.yaml'])('accepts %s', (p) => {
		expect(ok(p)).toBe(true);
	});

	it.each(['/etc/passwd', '../x', 'a/../b', '-rf', '', 'a b', 'a;b', '$(id)', 'x\ny'])('rejects %j', (p) => {
		expect(ok(p)).toBe(false);
	});

	it('the declared defaults pass', () => {
		const inputs = parse(read('action.yml')).inputs;
		for (const k of ['state-dir', 'report-dir']) expect(ok(inputs[k].default), k).toBe(true);
	});
});

describe('GitHub Action docs', () => {
	const path = 'docs/integrations/github-action.md';
	it('exists and shows SARIF upload that runs even when the gate fails', () => {
		expect(existsSync(join(root, path))).toBe(true);
		const md = read(path);
		expect(md).toContain('github/codeql-action/upload-sarif');
		expect(md).toContain('if: always()');
		expect(md).toContain('security-events: write');
	});
	it('has YAML examples that parse', () => {
		const blocks = yamlBlocks(read(path));
		expect(blocks.length).toBeGreaterThan(0);
		for (const b of blocks) expect(() => parse(b)).not.toThrow();
	});
});

describe('GitLab template', () => {
	const text = read('integrations/gitlab/gva.gitlab-ci.yml');
	const tpl = parse(text);

	it('uses the pinned GHCR image with the entrypoint cleared', () => {
		expect(tpl['.gva-base'].image.name).toContain('ghcr.io/morpheuslord/gva:${GVA_IMAGE_TAG}');
		expect(tpl.variables.GVA_IMAGE_TAG).not.toBe('latest');
		expect(tpl['.gva-base'].image.entrypoint).toEqual(['']);
	});

	it('persists state through a branch-keyed cache even when the job fails', () => {
		const cache = tpl['.gva-base'].cache;
		expect(cache.paths).toContain('${GVA_STATE_DIR}/');
		expect(cache.when).toBe('always');
		expect(cache.key).toContain('CI_COMMIT_REF_SLUG');
		expect(cache.fallback_keys.length).toBeGreaterThan(0);
	});

	it('keeps SARIF, JSON and Markdown artifacts even on failure', () => {
		const art = tpl['.gva-base'].artifacts;
		expect(art.when).toBe('always');
		expect(art.expire_in).toBeTruthy();
		const joined = art.paths.join(' ');
		for (const ext of ['sarif', 'json', 'md']) expect(joined).toContain(ext);
	});

	it('exposes the documented variables with sane defaults', () => {
		for (const v of ['GVA_WORKFLOW', 'GVA_SCOPE', 'GVA_PROVIDERS', 'GVA_LLM_MODE', 'GVA_FAIL_ON']) {
			expect(tpl.variables, v).toHaveProperty(v);
		}
		expect(SEVERITIES).toContain(tpl.variables.GVA_FAIL_ON);
		expect(tpl.variables.GVA_ALLOW_FINDINGS).toBe('false');
		expect(tpl.variables.GVA_PROGRESS__MODE).toBe('auto');
		expect(tpl.variables.GVA_PROGRESS__VERBOSE).toBe('false');
		expect(tpl.gva.extends).toBe('.gva-base');
	});

	it('holds no secrets', () => {
		expect(text).not.toMatch(/sk-[A-Za-z0-9]{10,}|Bearer\s+[A-Za-z0-9]|[A-Fa-f0-9]{32,}/);
	});

	it('documentation include example parses', () => {
		const path = 'docs/integrations/gitlab.md';
		expect(existsSync(join(root, path))).toBe(true);
		for (const b of yamlBlocks(read(path))) expect(() => parse(b)).not.toThrow();
	});
});
