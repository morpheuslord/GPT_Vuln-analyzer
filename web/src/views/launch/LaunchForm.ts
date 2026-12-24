import type { LLMMode, Scope, ScanRequest, ToolInfo, WorkflowRunRequest } from "@/api/contract";
import { holdsSecret, isSecretName } from "@/domain/secrets";

export type LaunchMode = "tool" | "workflow";
export type ScopeChoice = "none" | "draft";
export type WorkflowSource = "text" | "path";
export type FieldKind = "string" | "integer" | "number" | "boolean" | "enum" | "list" | "json";

/** One input of a tool, read from its JSON Schema. */
export interface InputField {
  name: string;
  label: string;
  description: string;
  kind: FieldKind;
  required: boolean;
  options: string[];
  minimum?: number;
  maximum?: number;
  defaultValue?: unknown;
  /** Holds a password, token or code, so it is never repeated outside its own field. */
  secret?: boolean;
}

export interface FieldError {
  /** The control's key: "tool", "target", "input.<name>", "mfa", "providers", ... */
  field: string;
  message: string;
}

export interface WorkflowInput {
  key: string;
  value: string;
}

/** Everything the launch form holds. Raw text, as typed; parsing happens on submit. */
export interface LaunchValues {
  mode: LaunchMode;
  tool: string;
  target: string;
  inputs: Record<string, string | boolean>;
  scopeChoice: ScopeChoice;
  findingsRunId: string;
  workflowSource: WorkflowSource;
  workflowText: string;
  workflowPath: string;
  workflowInputs: WorkflowInput[];
  providers: string[];
  llmMode: LLMMode;
  allowIntrusive: boolean;
  /** Held in memory only, sent once, then cleared. Never stored. */
  mfa: string;
}

type Json = Record<string, unknown>;

/** The one-time code has a field of its own on the form, and the server refuses it among the inputs. */
const MFA_INPUT = "mfa_token";

/**
 * Reads the input fields of a tool from the JSON Schema its Pydantic input model exports.
 * Handles what those schemas contain: plain types, `Optional[...]` (`anyOf` with null),
 * enums behind a local `$ref`, and lists of strings. Anything else is a JSON field.
 */
export class ToolSchema {
  constructor(private readonly schema: Json = {}) {}

  fields(): InputField[] {
    const properties = (this.schema.properties ?? {}) as Record<string, Json>;
    const required = new Set(Array.isArray(this.schema.required) ? (this.schema.required as string[]) : []);
    return Object.entries(properties).map(([name, raw]) => this.field(name, raw ?? {}, required.has(name)));
  }

  /**
   * The input `target` fills on the server: a property named "target", else the first
   * required text property. Tools with none (they read findings) take no target.
   */
  primary(): InputField | null {
    const fields = this.fields();
    return (
      fields.find((field) => field.name === "target") ??
      fields.find((field) => field.required && field.kind === "string") ??
      null
    );
  }

  private field(name: string, raw: Json, required: boolean): InputField {
    const resolved = this.resolve(raw);
    const kind = ToolSchema.kind(resolved);
    const number = (value: unknown) => (typeof value === "number" && Number.isFinite(value) ? value : undefined);
    return {
      name,
      label: typeof raw.title === "string" ? raw.title : ToolSchema.humanise(name),
      description: typeof raw.description === "string" ? raw.description : "",
      kind,
      required,
      options: kind === "enum" ? (resolved.enum as unknown[]).map(String) : [],
      minimum: number(resolved.minimum) ?? ToolSchema.above(number(resolved.exclusiveMinimum), kind),
      maximum: number(resolved.maximum) ?? ToolSchema.below(number(resolved.exclusiveMaximum), kind),
      defaultValue: raw.default ?? resolved.default,
      // Pydantic marks a SecretStr as a write-only password.
      secret:
        resolved.format === "password" || resolved.writeOnly === true || (kind === "string" && isSecretName(name)) || undefined,
    };
  }

  /** Follow one local `$ref` and pick the non-null branch of an `Optional`. */
  private resolve(raw: Json): Json {
    let node = raw;
    const branches = (node.anyOf ?? node.oneOf) as Json[] | undefined;
    if (Array.isArray(branches)) {
      const real = branches.filter((branch) => branch && branch.type !== "null");
      if (real.length === 1) node = { ...node, ...real[0] };
    }
    if (typeof node.$ref === "string") {
      const match = /^#\/(?:\$defs|definitions)\/([^/]+)$/.exec(node.$ref);
      const defs = (this.schema.$defs ?? this.schema.definitions ?? {}) as Record<string, Json>;
      const target = match ? defs[match[1]!] : undefined;
      if (target) node = { ...target, ...node, $ref: undefined };
    }
    return node;
  }

  private static kind(node: Json): FieldKind {
    if (Array.isArray(node.enum) && node.enum.length > 0) return "enum";
    switch (node.type) {
      case "string":
        return "string";
      case "integer":
        return "integer";
      case "number":
        return "number";
      case "boolean":
        return "boolean";
      case "array": {
        const items = (node.items ?? {}) as Json;
        return items.type === "string" ? "list" : "json";
      }
      default:
        return "json";
    }
  }

  private static above(value: number | undefined, kind: FieldKind): number | undefined {
    return value === undefined ? undefined : kind === "integer" ? Math.floor(value) + 1 : value;
  }

  private static below(value: number | undefined, kind: FieldKind): number | undefined {
    return value === undefined ? undefined : kind === "integer" ? Math.ceil(value) - 1 : value;
  }

  private static humanise(name: string): string {
    const words = name.replace(/[_-]+/g, " ").trim();
    return words ? words[0]!.toUpperCase() + words.slice(1) : name;
  }
}

/**
 * The run launcher's form model: what the user typed, its checks, and the exact request
 * body for `POST /scans` or `POST /workflows/runs`. Immutable; `with` returns a copy.
 * It checks only what the UI can know (required fields, number bounds, the MFA code's
 * shape); scope, tools and providers are checked again by the server.
 */
export class LaunchForm {
  static readonly MFA_PATTERN = /^\d{6,8}$/;

  readonly values: LaunchValues;

  constructor(
    readonly tools: readonly ToolInfo[],
    values: Partial<LaunchValues> = {},
    readonly usableProviders: readonly string[] = [],
  ) {
    const llmMode: LLMMode = usableProviders.length ? "blind-reveal" : "off";
    this.values = {
      mode: "tool",
      tool: "",
      target: "",
      inputs: {},
      scopeChoice: "none",
      findingsRunId: "",
      workflowSource: "text",
      workflowText: "",
      workflowPath: "",
      workflowInputs: [],
      providers: [...usableProviders],
      llmMode,
      allowIntrusive: false,
      mfa: "",
      ...values,
    };
    // With no usable provider there is nothing to ask, whatever an older form remembered.
    if (!usableProviders.length) this.values.llmMode = "off";
    // An input that was never set, or was not kept from the last launch, shows the tool's own default.
    this.values.inputs = { ...Object.fromEntries(this.inputFields().map((field) => [field.name, LaunchForm.initial(field)])), ...this.values.inputs };
  }

  with(patch: Partial<LaunchValues>): LaunchForm {
    return new LaunchForm(this.tools, { ...this.values, ...patch }, this.usableProviders);
  }

  get mode(): LaunchMode {
    return this.values.mode;
  }

  /**
   * Pick a tool, with its inputs at their defaults. A secret typed as the last tool's target goes with
   * that tool, so it can't turn up in the next one's plain Target field.
   */
  withTool(name: string): LaunchForm {
    const { target: typed } = this.values;
    const target = this.primaryField()?.secret || holdsSecret(typed) ? "" : typed;
    return this.with({ tool: name, target, inputs: {}, allowIntrusive: false, findingsRunId: "" });
  }

  get tool(): ToolInfo | undefined {
    return this.tools.find((item) => item.name === this.values.tool);
  }

  /** The tool's inputs except the ones with a field of their own: the target and the MFA code. */
  inputFields(): InputField[] {
    const schema = new ToolSchema(this.tool?.input_schema);
    const primary = schema.primary()?.name;
    return schema.fields().filter((field) => field.name !== primary && field.name !== MFA_INPUT);
  }

  primaryField(): InputField | null {
    return new ToolSchema(this.tool?.input_schema).primary();
  }

  /** The inputs whose value differs from what the tool starts with. An emptied one is left to the server. */
  changedInputs(): InputField[] {
    return this.inputFields().filter((field) => {
      const value = this.values.inputs[field.name];
      if (field.kind === "boolean") return (value === true) !== (LaunchForm.initial(field) === true);
      return typeof value === "string" && value.trim() !== "" && value !== LaunchForm.initial(field);
    });
  }

  requiresIntrusiveConsent(): boolean {
    return this.values.mode === "tool" && this.tool?.tier === "intrusive";
  }

  /** Every problem with the form, in the order the fields appear on the page. */
  validate(scope: { ok: boolean } | null = null): FieldError[] {
    const errors: FieldError[] = [];
    const v = this.values;
    if (v.mode === "tool") {
      const tool = this.tool;
      if (!tool) {
        errors.push({ field: "tool", message: "Choose a tool." });
      } else {
        if (tool.status !== "ok") errors.push({ field: "tool", message: `This tool cannot run on the server: ${tool.status}` });
        const primary = this.primaryField();
        if (primary && !v.target.trim()) errors.push({ field: "target", message: `Enter the ${primary.label.toLowerCase()}.` });
        for (const field of this.inputFields()) {
          const message = LaunchForm.check(field, v.inputs[field.name]);
          if (message) errors.push({ field: `input.${field.name}`, message });
        }
        if (tool.consumes_findings && !v.findingsRunId) {
          errors.push({ field: "findings", message: "Choose the run whose findings this tool reads." });
        }
        if (v.scopeChoice === "draft" && scope && !scope.ok) {
          errors.push({ field: "scope", message: "Your scope draft has errors. Fix them on the Scope page." });
        }
        if (this.requiresIntrusiveConsent() && !v.allowIntrusive) {
          errors.push({ field: "intrusive", message: "Confirm that intrusive probes are allowed for this target." });
        }
      }
    } else if (v.workflowSource === "text") {
      if (!v.workflowText.trim()) errors.push({ field: "workflow", message: "Paste the workflow YAML." });
    } else {
      const path = v.workflowPath.trim();
      if (!path) errors.push({ field: "workflowPath", message: "Enter the workflow file's path on the server." });
      else if (!/\.ya?ml$/i.test(path)) errors.push({ field: "workflowPath", message: "Workflow files end in .yml or .yaml." });
    }
    if (v.mode === "workflow") {
      const keys = v.workflowInputs.map((row) => row.key.trim()).filter(Boolean);
      if (v.workflowInputs.some((row) => !row.key.trim() && row.value.trim())) {
        errors.push({ field: "workflowInputs", message: "Every input value needs a name." });
      } else if (new Set(keys).size !== keys.length) {
        errors.push({ field: "workflowInputs", message: "Each input name may appear once." });
      }
    }
    if (v.llmMode !== "off" && this.chosenProviders().length === 0) {
      errors.push({ field: "providers", message: "Choose at least one provider, or turn model analysis off." });
    }
    if (v.mfa && !LaunchForm.MFA_PATTERN.test(v.mfa)) {
      errors.push({ field: "mfa", message: "An MFA code is 6 to 8 digits." });
    }
    return errors;
  }

  toScanRequest(scope: Scope | null = null): ScanRequest {
    const v = this.values;
    const inputs: Record<string, unknown> = {};
    for (const field of this.inputFields()) {
      const value = LaunchForm.convert(field, v.inputs[field.name]);
      if (value !== undefined) inputs[field.name] = value;
    }
    const request: ScanRequest = { tool: v.tool, inputs, ...this.options() };
    if (this.primaryField() && v.target.trim()) request.target = v.target.trim();
    if (v.scopeChoice === "draft" && scope) request.scope = scope;
    if (this.tool?.consumes_findings && v.findingsRunId) request.findings_run_id = v.findingsRunId;
    return request;
  }

  toWorkflowRequest(): WorkflowRunRequest {
    const v = this.values;
    const inputs: Record<string, unknown> = {};
    for (const row of v.workflowInputs) {
      if (row.key.trim()) inputs[row.key.trim()] = row.value;
    }
    const source = v.workflowSource === "text" ? { workflow: v.workflowText } : { workflow_path: v.workflowPath.trim() };
    return { ...source, inputs, ...this.options() };
  }

  /**
   * What the browser may store: only what was picked from the choices on the page. Nothing that was
   * typed or pasted is in here, so a secret can't be either, whatever field it was put in.
   */
  choices(): Partial<LaunchValues> {
    const { mode, tool, scopeChoice, findingsRunId, workflowSource, providers, llmMode, allowIntrusive } = this.values;
    const picked = this.inputFields().filter((field) => !field.secret && (field.kind === "boolean" || field.kind === "enum"));
    const inputs = Object.fromEntries(picked.map((field) => [field.name, this.values.inputs[field.name]!]));
    return { mode, tool, scopeChoice, findingsRunId, workflowSource, providers, llmMode, allowIntrusive, inputs };
  }

  /**
   * What the page itself may refill the form with until it is reloaded. Never the MFA code, nor an
   * input the tool marks as secret, nor any text that looks like it holds a credential.
   */
  remembered(): Partial<LaunchValues> {
    const { mfa: _mfa, ...kept } = this.values;
    const secretInputs = new Set(this.inputFields().flatMap((field) => (field.secret ? [field.name] : [])));
    const plain = (text: string) => (holdsSecret(text) ? "" : text);
    return {
      ...kept,
      target: this.primaryField()?.secret ? "" : plain(kept.target),
      inputs: Object.fromEntries(
        Object.entries(kept.inputs).filter(
          ([name, value]) => name !== MFA_INPUT && !secretInputs.has(name) && !(typeof value === "string" && holdsSecret(value)),
        ),
      ),
      workflowText: plain(kept.workflowText),
      workflowInputs: kept.workflowInputs.map(({ key, value }) => ({ key, value: isSecretName(key) ? "" : plain(value) })),
    };
  }

  chosenProviders(): string[] {
    return this.values.providers.filter((name) => this.usableProviders.includes(name));
  }

  private options(): Pick<ScanRequest, "providers" | "llm_mode" | "allow_intrusive" | "mfa_token"> {
    const v = this.values;
    const options: Pick<ScanRequest, "providers" | "llm_mode" | "allow_intrusive" | "mfa_token"> = {
      llm_mode: v.llmMode,
      allow_intrusive: this.requiresIntrusiveConsent() ? v.allowIntrusive : false,
    };
    if (v.llmMode !== "off") options.providers = this.chosenProviders();
    if (v.mfa) options.mfa_token = v.mfa;
    return options;
  }

  private static initial(field: InputField): string | boolean {
    const value = field.defaultValue;
    if (field.kind === "boolean") return value === true;
    if (value === undefined || value === null) return "";
    if (field.kind === "list" && Array.isArray(value)) return value.map(String).join("\n");
    if (field.kind === "json") return JSON.stringify(value, null, 2);
    return String(value);
  }

  /** Why a raw value is not acceptable for the field, or null when it is. */
  private static check(field: InputField, raw: string | boolean | undefined): string | null {
    if (field.kind === "boolean") return null;
    const text = typeof raw === "string" ? raw.trim() : "";
    if (!text) return field.required ? `Enter ${field.label.toLowerCase()}.` : null;
    switch (field.kind) {
      case "integer":
      case "number": {
        const ok = field.kind === "integer" ? /^-?\d+$/.test(text) : /^-?(\d+\.?\d*|\.\d+)(e-?\d+)?$/i.test(text);
        if (!ok) return field.kind === "integer" ? "Enter a whole number." : "Enter a number.";
        const value = Number(text);
        if (field.minimum !== undefined && value < field.minimum) return `Use ${field.minimum} or more.`;
        if (field.maximum !== undefined && value > field.maximum) return `Use ${field.maximum} or less.`;
        return null;
      }
      case "enum":
        return field.options.includes(text) ? null : `Choose one of: ${field.options.join(", ")}.`;
      case "json":
        try {
          JSON.parse(text);
          return null;
        } catch {
          return "This field takes JSON, and what is here does not parse.";
        }
      default:
        return null;
    }
  }

  /** The typed value to send, or undefined to leave the input to the server's default. */
  private static convert(field: InputField, raw: string | boolean | undefined): unknown {
    if (field.kind === "boolean") return raw === true;
    const text = typeof raw === "string" ? raw.trim() : "";
    if (!text) return undefined;
    switch (field.kind) {
      case "integer":
      case "number":
        return Number(text);
      case "list":
        return text
          .split("\n")
          .map((line) => line.trim())
          .filter(Boolean);
      case "json":
        return JSON.parse(text);
      default:
        return text;
    }
  }
}
