# Rule credits

GVA does not write most of its rules and does not copy them into its repository. It fetches
them from the projects below, on your machine, when you run `gva rules update`. The rules belong
to their authors. Thank you to every one of them.

`gva rules credits` prints the same list for what you have installed, with the commit.

## Attribution on matches

Every match from a rule that is not GVA's own shows the rule's author, source and licence,
in the JSON, SARIF, Markdown and HTML reports, the terminal UI and the web UI:

```text
Rule: Suspicious Curl Pipe to Shell by Jane Doe, SigmaHQ (DRL-1.1)
```

SigmaHQ's Detection Rule License requires the author to be named wherever a match is shown.
GVA does this for every source, so nothing needs to be set up.

## SigmaHQ

| | |
| --- | --- |
| Credit | SigmaHQ and contributors |
| Licence | [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License) (`DRL-1.1`) |
| Link | <https://github.com/SigmaHQ/sigma> |
| GVA uses | The `rules/` folders whose log sources GVA stores: cloud, web, network, Linux, Windows and application. |
| Default | On, after you run `gva rules update`. |

The Sigma specification and logo are public domain; the rules are under DRL 1.1. The licence
asks that the rule's author is shown with a match and that the licence is kept with the rule.
GVA keeps the licence file in each install and shows the author on every match.

## OWASP Core Rule Set

| | |
| --- | --- |
| Credit | OWASP CRS project and contributors |
| Licence | [Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0) (`Apache-2.0`) |
| Link | <https://github.com/coreruleset/coreruleset> |
| GVA uses | `rules/*.conf`, reading the request URI, filename, arguments, user agent and method. Log lines carry no request bodies, so body rules are skipped. |
| Default | On, after you run `gva rules update`. |

## Elastic detection-rules

| | |
| --- | --- |
| Credit | Elastic and contributors |
| Licence | [Elastic License 2.0](https://www.elastic.co/licensing/elastic-license) (`Elastic-2.0`) |
| Link | <https://github.com/elastic/detection-rules> |
| GVA uses | `query` rules (KQL subset) and `threshold` rules for log sources GVA stores. EQL, machine learning and new-terms rules are skipped. |
| Default | Off. You opt in. |

The Elastic License 2.0 is not an open-source licence and it restricts providing the rules as
a hosted or managed service. GVA runs them on your machine for your own use. Read the licence
before you turn this on, especially if you run GVA as a service for others.

```text
gva rules source enable elastic
gva rules update elastic
```

## Wazuh ruleset

| | |
| --- | --- |
| Credit | Wazuh, Inc. and contributors |
| Licence | Read from the repository's `LICENSE` file when installed (`gva rules credits` shows it). |
| Link | <https://github.com/wazuh/wazuh> |
| GVA uses | `ruleset/rules` XML: matches on message, regex, fields, source address and user, frequency rules and `if_sid` chains. Rules that need a decoder with no mappable field are skipped. |
| Default | Off. You opt in. |

The Wazuh repository states two licences: the engine under the AGPL-3.0 and the rest, including
the ruleset, under the GPL-2.0. Check the file for the commit you installed. GVA fetches the rules,
reads them as data and does not combine them with its own code or ship them.

```text
gva rules source enable wazuh
gva rules update wazuh
```

## The GVA rule pack

| | |
| --- | --- |
| Credit | The GVA project |
| Licence | MIT |
| Link | <https://github.com/morpheuslord/GPT_Vuln-analyzer> |
| GVA uses | Bundled: the 17 triage rules and the cloud Sigma rules. |

## Adding credits for your own sources

A source you add carries the `credit` and `license` you give it. They are shown on every match
from that source and in `gva rules credits`. A source without a licence is not accepted.

## Licences in practice

* GVA does not redistribute upstream rules. They are downloaded, kept in `<data dir>/rules/` with
  their licence files, and used on your machine.
* If you copy rules out of that folder into something you publish, follow the licence of the
  source you copied from.
* See also `THIRD_PARTY_NOTICES` in the repository.
