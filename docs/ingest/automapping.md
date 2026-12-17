# Automapping unknown formats

When no built-in or reviewed format matches an object, GVA can ask an LLM to write a mapping
for it. The model never maps records: it proposes a `MappingSpec` (a parser plus
field-to-OCSF rules), and GVA checks that spec in code before using it, deterministically, for
every record.

Automapping is off when `--llm-mode off` is set, when no provider is usable, with
`--no-automap`, and in `--dry-run`. An unknown object is then stored as masked raw lines, which
keyword Sigma rules and the read-only queries can still see.

## Flow

1. **Structural key.** The object's shape (sorted JSON keys, or line shapes with digits and
   letters collapsed) is hashed. A spec accepted earlier for the same shape is taken from the
   cache with no model call.
2. **Sample and held-out split.** Lines are masked (secrets replaced by `REDACTED`) and
   normalised (escape sequences and bidi controls removed). The first third, at most 40
   records chosen for different shapes, is the sample; the rest is held out and never shown
   to the model.
3. **Prompt.** The sample, plus for each observed field the five best OCSF attributes from at
   most three candidate event classes. The model never sees the whole schema, and the prompt
   marks the sample as untrusted data.
4. **Checks.** The answer must be a `MappingSpec` and must pass the spec compiler: every target
   is a real OCSF attribute of its class, the class is one GVA maps, regular expressions have
   named groups and no nested repeats or backreferences, the name is not a built-in's. Then it
   is run over the held-out lines: at least 90% must parse, 95% map to valid OCSF events, 90%
   have a valid time, and the spec must cover 30% of the fields. A spec that reads a field the
   sample never showed is refused.
5. **Retry.** A refused spec is retried with the reasons attached, up to
   `llm_max_retries + 1` times per provider, then the next provider is tried.
6. **Accepted.** The spec is saved with its validation numbers and used for every record of
   the object, and for later objects with the same shape.

An object shape that fails is not tried again in the same run.

## The cache

Accepted specs are kept in `<data dir>/ingest/specs/`, one JSON file per structural key,
readable only by you (0600 in a 0700 folder). Every cached file is compiled again when it is
read; a corrupt, oversized or unsafe file is ignored with a warning, so editing the cache can
never put an unsafe spec on the record path.

## Reviewing a spec

Copy a cached file (or write one by hand) into a folder, review it, and pass the folder with
`--spec-dir`. A reviewed spec looks like this:

```yaml
name: payments_audit
parser:
  kind: json_lines
default_class_uid: 6003
fields:
  - {source: when, target: time, transform: iso8601}
  - {source: actor, target: actor.user.name}
  - {source: verb, target: api.operation}
  - {source: client_ip, target: src_endpoint.ip, transform: ip}
principal: actor
operation: verb
src_ip: client_ip
```

Parser kinds: `json_records`, `json_lines`, `header_delimited`, `w3c`, `zeek_tsv`,
`quoted_delimited`, `regex`, `azure_flow_tuples`, `evtx`. Transforms: `none`, `str`, `int`,
`float`, `lower`, `upper`, `epoch_s`, `epoch_ms`, `iso8601`, `clf_time`, `w3c_datetime`,
`syslog_time`, `ip`, `bool`, `map` (with `value_map`).
