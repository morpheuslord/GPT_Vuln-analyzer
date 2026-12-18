import { describe, expect, it } from "vitest";

import { EXAMPLE_SCOPE, scopeSchema } from "./scopeSchema";
import { ScopeDraft, type ScopeIssue } from "./ScopeDraft";

function errorsOf(text: string): ScopeIssue[] {
  const parsed = new ScopeDraft(text).parse();
  if (parsed.ok) throw new Error("expected the draft to be refused");
  return parsed.errors;
}

class MemoryStorage {
  readonly items = new Map<string, string>();
  getItem(key: string) {
    return this.items.get(key) ?? null;
  }
  setItem(key: string, value: string) {
    this.items.set(key, value);
  }
}

describe("scopeSchema", () => {
  it("takes the scope definitions from the API contract", () => {
    const schema = scopeSchema() as { $ref: string; $defs: Record<string, unknown> };
    expect(schema.$ref).toBe("#/$defs/Scope");
    expect(Object.keys(schema.$defs).sort()).toEqual(["Limits", "PortRange", "SafetyPolicy", "Scope", "ScopeRules"]);
  });
});

describe("ScopeDraft", () => {
  it("accepts the example and sends it as written", () => {
    const parsed = new ScopeDraft(EXAMPLE_SCOPE).parse();
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    // The server reads port shorthand itself, so the value keeps "1-65535".
    expect(parsed.value.allow?.ports).toEqual(["1-65535"]);
    expect(new ScopeDraft(EXAMPLE_SCOPE).summary()).toEqual({
      allowCidrs: 1,
      allowDomains: 2,
      allowUrls: 1,
      denyEntries: 2,
      allowIntrusive: false,
      allowStateChangingApi: false,
      nonProduction: false,
    });
  });

  it("accepts ports written as numbers, strings, ranges and objects", () => {
    const parsed = new ScopeDraft('allow:\n  ports: [443, "8443", 1-1024, {start: 20, end: 22}]\n').parse();
    expect(parsed.ok).toBe(true);
  });

  it("says when the draft is empty", () => {
    for (const text of ["", "   \n\n", "# only a comment\n", "~\n"]) {
      expect(errorsOf(text)).toEqual([{ line: null, path: "", message: "Scope is empty." }]);
    }
  });

  it("refuses a draft over 256 KiB before parsing it", () => {
    const errors = errorsOf(`allow:\n  domains: ["${"a".repeat(ScopeDraft.MAX_BYTES)}"]\n`);
    expect(errors[0]?.message).toBe("Scope is too large. Keep it under 256 KiB.");
    // Counted in bytes, so multi-byte text cannot slip past a character count.
    expect(errorsOf("é".repeat(ScopeDraft.MAX_BYTES / 2 + 1))[0]?.message).toMatch(/too large/);
  });

  it("points YAML syntax errors at a line", () => {
    const errors = errorsOf("allow:\n  cidrs: [192.0.2.0/24\ndeny: {}\n");
    expect(errors[0]?.line).toBeGreaterThanOrEqual(2);
    expect(errors[0]?.message).not.toContain("\n");
  });

  it("refuses duplicate keys", () => {
    const errors = errorsOf("allow: {}\nallow: {}\n");
    expect(errors[0]?.line).toBe(2);
  });

  it("refuses a list or plain text at the top", () => {
    for (const text of ["- a\n- b\n", "just text", "42"]) {
      expect(errorsOf(text)).toEqual([
        { line: 1, path: "", message: "A scope file is a mapping with allow, deny, safety and limits." },
      ]);
    }
  });

  it("names unknown keys and what was expected", () => {
    const errors = errorsOf("allow:\n  cidr: [192.0.2.0/24]\n");
    expect(errors).toEqual([
      { line: 2, path: "allow.cidr", message: 'Unknown key "cidr". Expected one of: cidrs, domains, ports, urls.' },
    ]);
  });

  it("says what type a value should be, in words", () => {
    expect(errorsOf("allow:\n  domains: example.com\n")).toEqual([
      { line: 2, path: "allow.domains", message: "allow.domains should be a list." },
    ]);
    expect(errorsOf("allow:\n  cidrs: [5]\n")[0]?.message).toBe("allow.cidrs[0] should be text.");
    expect(errorsOf("safety:\n  allow_intrusive: yes please\n")[0]?.message).toBe(
      "safety.allow_intrusive should be true or false.",
    );
  });

  it("reports each bad port once, with its line", () => {
    const errors = errorsOf('allow:\n  domains: [example.com]\n  ports: [80, "70000", 90-80, http]\n');
    expect(errors.map((error) => [error.line, error.path, error.message])).toEqual([
      [3, "allow.ports[1]", '"70000": ports run from 1 to 65535.'],
      [3, "allow.ports[2]", '"90-80": the range runs backwards.'],
      [3, "allow.ports[3]", '"http" is not a port or a range like 1-1024.'],
    ]);
  });

  it("refuses YAML alias bombs instead of expanding them", () => {
    const bomb = [
      'a: &a ["lol","lol","lol","lol","lol","lol","lol","lol","lol"]',
      "b: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a]",
      "c: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b]",
      "d: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c]",
      "e: [*d,*d,*d,*d,*d,*d,*d,*d,*d]",
    ].join("\n");
    expect(errorsOf(bomb)).toEqual([
      { line: null, path: "", message: "Scope uses too many YAML aliases. Write the lists out instead." },
    ]);
  });

  it("keeps hostile keys as short plain text", () => {
    const key = `<script>alert(1)</script>${"x".repeat(200)}`;
    const errors = errorsOf(`"${key}": 1\n`);
    expect(errors[0]?.message.startsWith('Unknown key "<script>alert(1)</script>')).toBe(true);
    expect(errors[0]?.message.length).toBeLessThan(200);
  });

  it("finds where each line starts", () => {
    const draft = new ScopeDraft("a\nbc\nd");
    expect([1, 2, 3, 9].map((line) => draft.offsetOfLine(line))).toEqual([0, 2, 5, 6]);
  });

  it("saves to and loads from storage, and survives one that throws", () => {
    const storage = new MemoryStorage();
    new ScopeDraft("allow: {}\n").save(storage as unknown as Storage);
    expect(ScopeDraft.load(storage as unknown as Storage).text).toBe("allow: {}\n");
    expect(ScopeDraft.load(null).text).toBe("");
    const broken = {
      getItem() {
        throw new Error("denied");
      },
    } as unknown as Storage;
    expect(ScopeDraft.load(broken).text).toBe("");
  });
});
