# pcap

Offline triage of a packet capture (`gva scan pcap --target capture.pcap`). Tier: `passive`. Needs the optional extra: `pip install 'gpt-vuln-analyzer[pcap]'` (Scapy, GPL-2.0, kept optional on purpose). Without it the tool reports itself unavailable and names the extra; nothing else breaks.

## What the deterministic layer computes

One streaming pass over the whole file, never the first N packets:

- totals (packets, bytes, duration), protocol mix, top talkers by bytes, top ports
- one record per conversation with packet and byte counts and the first and last frame numbers
- ARP bindings: an IP seen with more than one MAC is `PCAP-ARP-001` (covers requests and replies; ARP probes from 0.0.0.0 bind nothing); gratuitous ARP bursts are `PCAP-ARP-002`
- cleartext credentials (`PCAP-CRED-001`): HTTP `Authorization` (any scheme), form and JSON passwords, user:password in URLs, FTP, POP3/IMAP, SMTP AUTH (inline and step by step), Telnet keystrokes after a password prompt. Both directions of each conversation are joined before matching, so a secret split across packets is still found. Only kind, frames and secret length are kept
- cookies, session tokens and API keys are masked in every payload preview but are not reported as findings
- wide fan-out from one source (`PCAP-SCAN-001`), DNS names that look like tunnelling (`PCAP-DNS-001`), EAPOL frames (`PCAP-EAPOL-001`)

## What the model sees

Facts with exact counts, one compact line per conversation (flagged ones first, at most 200, with an explicit "N more" line), and short escaped payload previews. IPs and hostnames are replaced by placeholders, and fact ids and subjects never hold an address. Credentials are masked before anything is stored. The lookups answer only after the evidence pack is built, so their text always passes through the same quarantine. The model never counts: every number is a fact.

Read-only lookups: `get_stream(conv_id)` and `get_packets(conv_id, first_frame, last_frame)` (at most 50 lines).

## Limits

`max_bytes` (256 MiB), `max_packets` (2,000,000) and `max_conversations` (50,000) are bomb guards. When one is hit, or damaged data stops the read, the report carries a warning and a skipped-check entry: the aggregates then cover only the part that was read. Empty, tiny and non-capture files, pipes and devices fail with a clear error; a symlink to a capture is followed. pcap, pcapng and gzip-wrapped captures are read (gzip is spotted by its content, and decompressed bytes count toward `max_bytes`). A record or block that claims an impossible length (over 64 MiB) stops the read with a warning instead of allocating it. Payload samples are capped at 32 MiB for the whole capture and MAC lists at 16 per address.
