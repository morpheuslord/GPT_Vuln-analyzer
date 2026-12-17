import Ajv, { type ErrorObject, type ValidateFunction } from "ajv";
import { isMap, isNode, isScalar, isSeq, LineCounter, parseDocument, type Document } from "yaml";

import type { Scope } from "@/api/contract";

import { scopeSchema } from "./scopeSchema";

export interface ScopeIssue {
  /** 1-based line in the draft, or null when the problem is not tied to one line. */
  line: number | null;
  /** Where in the scope, like "allow.ports[0]"; empty for the whole file. */
  path: string;
  message: string;
}

export type ScopeParse = { ok: true; value: Scope } | { ok: false; errors: ScopeIssue[] };

export interface ScopeSummary {
  allowCidrs: number;
  allowDomains: number;
  allowUrls: number;
  denyEntries: number;
  allowIntrusive: boolean;
  allowStateChangingApi: boolean;
  nonProduction: boolean;
}

type Segment = string | number;
type Range = readonly [number, number, number];

const STORAGE_KEY = "gva.scope.draft";
const SIDES = ["allow", "deny"] as const;

let validator: ValidateFunction | null = null;

/** One compiled validator for the whole app; compiling is the slow part. */
function validate(value: unknown): ErrorObject[] {
  if (!validator) {
    const ajv = new Ajv({ allErrors: true, strict: false, verbose: true, validateFormats: false });
    validator = ajv.compile(scopeSchema());
  }
  return validator(value) ? [] : [...(validator.errors ?? [])];
}

function pathText(segments: readonly Segment[]): string {
  return segments.reduce<string>(
    (text, segment) => (typeof segment === "number" ? `${text}[${segment}]` : text ? `${text}.${segment}` : segment),
    "",
  );
}

/**
 * The scope file a user is writing in the browser, before it goes out with a launch.
 * Parsing is defensive (the text may be pasted from anywhere): a size cap, an alias cap
 * against "billion laughs", duplicate keys refused. It is then checked against the same
 * JSON Schema the server's `Scope` model has, and every problem points at a line.
 *
 * The draft is not a secret, so it is kept in localStorage and survives a reload. Checks
 * that need the network or the server's judgement ("too broad", IDNA, resolution) stay on
 * the server and come back as launch errors.
 */
export class ScopeDraft {
  static readonly MAX_BYTES = 256 * 1024;
  static readonly MAX_ALIASES = 50;

  constructor(readonly text: string) {}

  static load(storage: Storage | null = ScopeDraft.defaultStorage()): ScopeDraft {
    try {
      return new ScopeDraft(storage?.getItem(STORAGE_KEY) ?? "");
    } catch {
      return new ScopeDraft("");
    }
  }

  save(storage: Storage | null = ScopeDraft.defaultStorage()): void {
    storage?.setItem(STORAGE_KEY, this.text);
  }

  private static defaultStorage(): Storage | null {
    try {
      return globalThis.localStorage ?? null;
    } catch {
      return null;
    }
  }

  parse(): ScopeParse {
    if (this.text.length > ScopeDraft.MAX_BYTES || new TextEncoder().encode(this.text).length > ScopeDraft.MAX_BYTES) {
      return ScopeDraft.fail(null, "", `Scope is too large. Keep it under ${ScopeDraft.MAX_BYTES / 1024} KiB.`);
    }
    if (!this.text.trim()) return ScopeDraft.fail(null, "", "Scope is empty.");

    const lines = new LineCounter();
    const doc = parseDocument(this.text, { lineCounter: lines, uniqueKeys: true, prettyErrors: true });
    if (doc.errors.length) {
      return {
        ok: false,
        errors: doc.errors.map((error) => ({
          line: error.linePos?.[0]?.line ?? null,
          path: "",
          message: error.message.split("\n")[0] ?? error.message,
        })),
      };
    }

    let value: unknown;
    try {
      value = doc.toJS({ maxAliasCount: ScopeDraft.MAX_ALIASES });
    } catch {
      return ScopeDraft.fail(null, "", "Scope uses too many YAML aliases. Write the lists out instead.");
    }
    if (value === null || value === undefined) return ScopeDraft.fail(null, "", "Scope is empty.");
    if (typeof value !== "object" || Array.isArray(value)) {
      return ScopeDraft.fail(1, "", "A scope file is a mapping with allow, deny, safety and limits.");
    }

    const locate = new Locator(doc, lines);
    const { normalised, issues } = ScopeDraft.normalisePorts(value as Record<string, unknown>, locate);
    for (const error of validate(normalised)) issues.push(ScopeDraft.describe(error, locate));
    if (issues.length) return { ok: false, errors: ScopeDraft.dedupe(issues) };
    // Sent as written: the server parses port shorthand like "1-1024" itself.
    return { ok: true, value: value as Scope };
  }

  /** Counts and safety flags for the plain-language summary, or null when the draft is invalid. */
  summary(): ScopeSummary | null {
    const parsed = this.parse();
    if (!parsed.ok) return null;
    const scope = parsed.value as Record<string, Record<string, unknown> | undefined>;
    const count = (side: "allow" | "deny", key: string) => {
      const list = scope[side]?.[key];
      return Array.isArray(list) ? list.length : 0;
    };
    const flag = (key: string) => scope.safety?.[key] === true;
    return {
      allowCidrs: count("allow", "cidrs"),
      allowDomains: count("allow", "domains"),
      allowUrls: count("allow", "urls"),
      denyEntries: ["cidrs", "domains", "urls", "ports"].reduce((sum, key) => sum + count("deny", key), 0),
      allowIntrusive: flag("allow_intrusive"),
      allowStateChangingApi: flag("allow_state_changing_api"),
      nonProduction: flag("non_production"),
    };
  }

  /** The 0-based character offset where a 1-based line starts, for moving the caret there. */
  offsetOfLine(line: number): number {
    let offset = 0;
    for (let current = 1; current < line; current += 1) {
      const next = this.text.indexOf("\n", offset);
      if (next < 0) return this.text.length;
      offset = next + 1;
    }
    return offset;
  }

  private static fail(line: number | null, path: string, message: string): ScopeParse {
    return { ok: false, errors: [{ line, path, message }] };
  }

  /**
   * Turn the port shorthand the server accepts (443, "443", "1-1024") into the
   * `{start, end}` objects its JSON Schema describes, so Ajv can check the rest. Entries
   * that are not a port or range are reported here, once, with their line.
   */
  private static normalisePorts(
    value: Record<string, unknown>,
    locate: Locator,
  ): { normalised: Record<string, unknown>; issues: ScopeIssue[] } {
    const issues: ScopeIssue[] = [];
    const normalised: Record<string, unknown> = { ...value };
    for (const side of SIDES) {
      const rules = value[side];
      if (typeof rules !== "object" || rules === null || Array.isArray(rules)) continue;
      const ports = (rules as Record<string, unknown>).ports;
      if (!Array.isArray(ports)) continue;
      const fixed = ports.map((entry, index) => {
        const where: Segment[] = [side, "ports", index];
        if (typeof entry === "object" && entry !== null) return entry;
        const range = ScopeDraft.portRange(entry);
        if (typeof range === "string") {
          issues.push({ line: locate.line(where), path: pathText(where), message: range });
          return { start: 1, end: 1 };
        }
        return range;
      });
      normalised[side] = { ...(rules as Record<string, unknown>), ports: fixed };
    }
    return { normalised, issues };
  }

  /** A port or range, or the reason it is not one. */
  private static portRange(entry: unknown): { start: number; end: number } | string {
    const text = typeof entry === "number" ? String(entry) : typeof entry === "string" ? entry.trim() : null;
    const shown = typeof entry === "string" ? JSON.stringify(entry.slice(0, 40)) : String(entry);
    const match = text === null ? null : /^(-?\d{1,6})(?:\s*-\s*(\d{1,6}))?$/.exec(text);
    if (!match) return `${shown} is not a port or a range like 1-1024.`;
    const start = Number(match[1]);
    const end = match[2] === undefined ? start : Number(match[2]);
    if (start < 1 || end < 1 || start > 65535 || end > 65535) return `${shown}: ports run from 1 to 65535.`;
    if (end < start) return `${shown}: the range runs backwards.`;
    return { start, end };
  }

  private static describe(error: ErrorObject, locate: Locator): ScopeIssue {
    const segments: Segment[] = error.instancePath
      .split("/")
      .slice(1)
      .map((part) => part.replace(/~1/g, "/").replace(/~0/g, "~"))
      .map((part) => (/^\d+$/.test(part) ? Number(part) : part));
    if (error.keyword === "additionalProperties") {
      const key = String((error.params as { additionalProperty?: unknown }).additionalProperty ?? "");
      const known = Object.keys(((error.parentSchema as { properties?: object } | undefined)?.properties ?? {}) as object);
      const where = [...segments, key];
      const hint = known.length ? ` Expected one of: ${known.join(", ")}.` : "";
      return { line: locate.line(where, true), path: pathText(where), message: `Unknown key "${key.slice(0, 60)}".${hint}` };
    }
    const subject = pathText(segments) || "The scope";
    const message =
      error.keyword === "type"
        ? `${subject} should be ${ScopeDraft.article((error.params as { type?: string }).type ?? "value")}.`
        : `${subject} ${error.message ?? "is not valid"}.`;
    return { line: locate.line(segments), path: pathText(segments), message };
  }

  private static article(type: string): string {
    const words: Record<string, string> = {
      array: "a list",
      object: "a mapping",
      string: "text",
      integer: "a whole number",
      number: "a number",
      boolean: "true or false",
    };
    return words[type] ?? `a ${type}`;
  }

  private static dedupe(issues: ScopeIssue[]): ScopeIssue[] {
    const seen = new Set<string>();
    return issues
      .filter((issue) => {
        const key = `${issue.line}|${issue.path}|${issue.message}`;
        return !seen.has(key) && Boolean(seen.add(key));
      })
      .sort((a, b) => (a.line ?? 0) - (b.line ?? 0));
  }
}

/** Finds the line of a path (like allow.ports[0]) in the parsed YAML document. */
class Locator {
  constructor(
    private readonly doc: Document,
    private readonly lines: LineCounter,
  ) {}

  line(segments: readonly Segment[], preferKey = false): number | null {
    let node: unknown = this.doc.contents;
    let range: Range | null | undefined = isNode(node) ? node.range : null;
    for (const [index, segment] of segments.entries()) {
      const last = index === segments.length - 1;
      if (isMap(node)) {
        const pair = node.items.find((item) => isScalar(item.key) && String(item.key.value) === String(segment));
        if (!pair) break;
        const keyRange = isScalar(pair.key) ? pair.key.range : null;
        node = pair.value;
        range = (last && preferKey ? keyRange : null) ?? (isNode(node) ? node.range : null) ?? keyRange ?? range;
      } else if (isSeq(node) && typeof segment === "number") {
        const item = node.items[segment];
        if (item === undefined) break;
        node = item;
        if (isNode(item) && item.range) range = item.range;
      } else {
        break;
      }
    }
    return range ? this.lines.linePos(range[0]).line : null;
  }
}
