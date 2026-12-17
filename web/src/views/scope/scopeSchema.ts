import contract from "@/api/contract.schema.json";

/** The `$defs` a scope file uses, taken from the checked-in API contract. */
const SCOPE_DEFS = ["Scope", "ScopeRules", "PortRange", "SafetyPolicy", "Limits"] as const;

type JsonSchema = Record<string, unknown>;

/**
 * The JSON Schema of a scope file, exactly as the server's `Scope` model describes it.
 * Only the definitions a scope needs are copied, so Ajv never compiles the rest of the
 * contract. Formats (CIDR, URL) are left to the server, which checks them again anyway.
 */
export function scopeSchema(): JsonSchema {
  const defs = (contract as { $defs: Record<string, JsonSchema> }).$defs;
  const picked: Record<string, JsonSchema> = {};
  for (const name of SCOPE_DEFS) {
    const def = defs[name];
    if (!def) throw new Error(`The API contract has no ${name} definition; regenerate contract.schema.json.`);
    picked[name] = def;
  }
  return { $ref: "#/$defs/Scope", $defs: picked };
}

/** The example from the design spec (section 5.4), offered by "Load example". */
export const EXAMPLE_SCOPE = `# What GVA may touch. Deny rules always win over allow rules.
allow:
  cidrs: [10.0.0.0/24]
  domains: ["example.com", "*.example.com"]
  urls: ["https://api.example.com/"]
  ports: [1-65535]
deny:
  cidrs: [10.0.0.1/32]
  domains: ["vpn.example.com"]
safety:
  allow_intrusive: false        # profiles 5-10, NSE vuln, state-changing API tests
  allow_state_changing_api: false
  non_production: false         # must be true for state-changing API tests
limits:
  requests_per_second: 5
  max_hosts: 256
`;
