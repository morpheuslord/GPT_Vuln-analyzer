# pcap

Offline triage of a packet capture (`gva scan pcap capture.pcap`). Tier: `passive`. Needs the optional extra: `pip install 'gpt-vuln-analyzer[pcap]'` (Scapy, GPL-2.0, kept optional on purpose).

## What the deterministic layer computes

One streaming pass over the whole file, never the first N packets:

- totals (packets, bytes, duration), protocol mix, top talkers by bytes, top ports
- one record per conversation with packet and byte counts and the first and last frame numbers
- ARP bindings: an IP seen with more than one MAC is `PCAP-ARP-001` (covers requests and replies); gratuitous ARP bursts are `PCAP-ARP-002`
- cleartext credentials (`PCAP-CRED-001`): HTTP Basic and form posts, FTP, POP3/IMAP, SMTP AUTH, Telnet password prompts. Only kind, frame and secret length are kept
- wide fan-out from one source (`PCAP-SCAN-001`), DNS names that look like tunnelling (`PCAP-DNS-001`), EAPOL frames (`PCAP-EAPOL-001`)

## What the model sees

Facts with exact counts, one compact line per conversation (flagged ones first, at most 200, with an explicit "N more" line), and short escaped payload previews. IPs and hostnames are replaced by placeholders. Credentials are masked before anything is stored. The model never counts: every number is a fact.

Read-only lookups: `get_stream(conv_id)` and `get_packets(conv_id, first_frame, last_frame)` (at most 50 lines).

## Limits

`max_bytes` (256 MiB), `max_packets` (2,000,000) and `max_conversations` (50,000) are bomb guards. When one is hit, or damaged data stops the read, the report carries a warning and a skipped-check entry: the aggregates then cover only the part that was read. Empty, one-byte and non-capture files fail with a clear error. pcap, pcapng and gzip-wrapped captures are read.
