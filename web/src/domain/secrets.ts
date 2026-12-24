/**
 * Spots credentials in what a person types, so the UI can leave them out of what it repeats on
 * screen and out of what it keeps in the browser. It is a safety net for free text; a field the
 * server marks as secret is always treated as one, whatever it holds.
 */

/** Names that say the text is a credential itself, not a file or a variable that holds one. */
const SECRET_NAME =
  /(?:^|[_-])(?:pass|pwd|password|passwd|passphrase|secret|token|jwt|cookie|authorization|credentials?|(?:api|access|private|secret)[_-]?key|(?:mfa|otp|pass)[_-]?code)$/i;

const SECRET_SHAPES: readonly RegExp[] = [
  // A signed or encrypted token (JWS or JWE); its header always starts with {" in base64url.
  /\beyJ[\w-]{8,}\.[\w-]*\.[\w-]*/,
  /\bBearer\s+[\w.~+/-]{8,}/i,
  /-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----/,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/,
  /\bgh[opsur]_\w{20,}/,
  /\bxox[abeoprs]-[\w-]{10,}/,
  // OpenAI and Anthropic, then Google. The server redacts the same shapes from what it logs.
  /\bsk-[\w-]{8,}/,
  /\bAIza[\w-]{20,}/,
];

/** `Basic` followed by base64, which is only a sign-in when it decodes to `user:password`. */
const BASIC = /\bBasic\s+([A-Za-z0-9+/]{4,}={0,2})/gi;

/** `name: value` or `name = value`, as YAML, JSON, INI and shell write it. */
const ASSIGNMENT = /([\w-]{1,64})["']?\s{0,8}[:=]\s{0,8}["']?([^\s"',}]+)/g;

/**
 * A pointer to a secret kept elsewhere (`$NAME`, `${NAME}`, `$(command)`, `{{ input }}`), or no value
 * at all. A `$` followed by anything else can be the start of a real password.
 */
const REFERENCE = /^(?:\$[A-Z_][A-Z0-9_]*$|\$\{|\$\(|\{\{|(?:null|true|false|~)$)/;

/** Works on `client_secret`, `client-secret` and `clientSecret` alike. */
export function isSecretName(name: string): boolean {
  return SECRET_NAME.test(name.trim().replace(/([a-z0-9])([A-Z])/g, "$1_$2"));
}

function isSignIn(base64: string): boolean {
  try {
    return atob(base64).includes(":");
  } catch {
    return false;
  }
}

/** A web address can carry a sign-in or a signed link. This hides those parts and keeps the rest. */
export function withoutSecrets(text: string): string {
  return text
    .replace(/(\/\/)[^/?#\s]*@/g, "$1***@")
    .replace(/([?&#;][^=&#\s]*(?:token|secret|password|passwd|signature|credential|key|sig|auth|code)[^=&#\s]*=)[^&#\s]*/gi, "$1***");
}

/** True when the text looks like it holds a credential: in an address, by its shape, or by its name. */
export function holdsSecret(text: string): boolean {
  if (withoutSecrets(text) !== text) return true;
  if (SECRET_SHAPES.some((shape) => shape.test(text))) return true;
  for (const [, encoded] of text.matchAll(BASIC)) if (isSignIn(encoded!)) return true;
  for (const [, name, value] of text.matchAll(ASSIGNMENT)) {
    if (isSecretName(name!) && !REFERENCE.test(value!)) return true;
  }
  return false;
}
