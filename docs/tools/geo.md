# geo

`gva scan geo --target IP_OR_HOST [...]`

A passive tool: nothing is sent to the target. It asks several public sources where an address is and who runs it.

## Sources

| Source | Key |
|--------|-----|
| ipgeolocation.io | `GVA_GEO__GEOIP_API_KEY` or `GEOIP_API_KEY` (optional; the source is skipped without it) |
| InternetData | none |
| IP2Location.io | none (1,000 lookups a day); `GVA_GEO__IP2LOCATION_API_KEY` or `IP2LOCATION_API_KEY` raises the limit |
| RDAP (via rdap.org) | none: network name, country, registry remarks |
| RIPEstat | none: origin ASN, holder, announced prefix |
| PeeringDB | none: network notes and aliases |

Without any key, InternetData and IP2Location still give the two sources the tool needs. Keys are read through GVA's
settings (`[settings.geo]` in the config file works too), stay secret values until a request is sent, and are never
written to facts, raw data or logs (request URLs are logged without their query string).

Each address is looked up once, however many targets name it.

## How the location is decided

* At least two sources must return a country, otherwise no location is reported (`GVA-GEO-002`).
* If all agree on the country, that is reported. A city is reported only when two sources give coordinates within
  100 km and compatible city names. The coordinates are the ones one source returned, never an average.
* If sources disagree, precision drops: to the country when a majority agrees (three or more sources), to nothing
  otherwise (`GVA-GEO-001`).
* Out-of-range coordinates, `0,0`, and non-numeric values are discarded before anything is compared.
* Anycast, cloud and router-looking addresses are flagged (`GVA-GEO-003`) because database locations are poor for them,
  and their location is limited to the country.
* Private, loopback, carrier-grade NAT (100.64.0.0/10) and other non-public addresses are flagged and never sent to any
  outside service. An IPv6 address that embeds an IPv4 one (`::ffff:10.0.0.1`) is judged by the IPv4 address.

All three rules are informational (severity INFO).

## What the LLM may do

Name sibling ASNs found in registry or PeeringDB free text (citing the span) and classify the hosting type. It cannot
add a country, city or coordinates, and registry text is treated as untrusted data. Any ASN a claim names must appear
in a fact or in a span the claim cites, or it is refuted.
