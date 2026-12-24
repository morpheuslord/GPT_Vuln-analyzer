import { describe, expect, it } from "vitest";

import { holdsSecret, isSecretName, withoutSecrets } from "./secrets";

const JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJkZW1vIn0.c2lnbmF0dXJl";

describe("isSecretName", () => {
  it.each(["token", "mfa_token", "api_key", "apiKey", "PASSWORD", "session-token", "client_secret", "jwt", "Authorization"])("takes %s as a credential", (name) => {
    expect(isSecretName(name)).toBe(true);
  });

  it.each(["token_env", "passwords_file", "keyword", "max_tokens", "target", "key", ""])("leaves %s alone", (name) => {
    expect(isSecretName(name)).toBe(false);
  });
});

describe("holdsSecret", () => {
  it.each([
    ["a JWT", JWT],
    ["a JWT inside other text", `curl -H "X: ${JWT}"`],
    ["a bearer header", "Bearer abcdef123456"],
    ["a sign-in inside an address", "https://user:hunter2@example.com/"],
    ["a signed link", "https://bucket.example.com/a?X-Amz-Signature=abc123"],
    ["a private key", "-----BEGIN RSA PRIVATE KEY-----"],
    ["an AWS access key ID", "AKIAIOSFODNN7EXAMPLE"],
    ["YAML with a password", "steps:\n  - tool: api\n    password: hunter2"],
    ["JSON with a token", '{"api_token": "abc"}'],
    ["a shell assignment", "export MFA_CODE=123456"],
  ])("finds %s", (_what, text) => {
    expect(holdsSecret(text)).toBe(true);
  });

  it.each([
    ["a host", "www.example.com"],
    ["an address with a plain query", "https://example.com/search?q=tls&page=2"],
    ["an ordinary workflow", "name: external\nscope: scopes/example.yaml\nsteps:\n  - tool: subdomains\n  - tool: score"],
    ["a variable that holds the secret", "token_env: API_TOKEN"],
    ["a reference to a secret", "password: ${DB_PASSWORD}\ntoken: {{ inputs.token }}"],
    ["an empty secret field", "token: null"],
    ["nothing", ""],
  ])("leaves %s alone", (_what, text) => {
    expect(holdsSecret(text)).toBe(false);
  });

  it("stays fast on long hostile text", () => {
    const started = performance.now();
    holdsSecret("eyJ" + "a.".repeat(20_000));
    holdsSecret("?" + "key".repeat(5_000));
    holdsSecret("a".repeat(100_000) + ":");
    expect(performance.now() - started).toBeLessThan(1_500);
  });
});

describe("withoutSecrets", () => {
  it("hides sign-ins and signed parts and keeps the rest of the address", () => {
    expect(withoutSecrets("https://user:hunter2@example.com/a?page=2&token=abc")).toBe("https://***@example.com/a?page=2&token=***");
  });
});
