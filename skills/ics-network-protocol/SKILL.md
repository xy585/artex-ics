---
name: ics-network-protocol
description: "Capture, identify and replay proprietary ICS TCP/UDP protocols with tshark and small Python/PowerShell scripts; build minimal frames for dynamic validation."
---

# ICS Network Protocol

Use this skill when the target exposes a proprietary or weakly documented protocol.

## Capture

- `pcap_interfaces` — list capture interfaces.
- `pcap_start(interface, bpf_filter, label)` — passive baseline; capture only the target's loopback/interface.
- Reproduce a normal client action (UI login, project download, status poll) and stop.
- `pcap_read(session, display_filter, max_packets)` — inspect frames; `pcap_follow_tcp` for a stream.

## Identify the frame

- Length prefix (1/2/4 bytes, endianness), magic, opcode, sequence, CRC.
- Delimiters/newlines vs binary TLV.
- Authentication handshake; session tokens.
- Compare a valid request with an invalid one to learn the parser's error path.

## Craft a minimal frame

Use Python's `socket`/`struct` (stdlib) or PowerShell `TcpClient`. Write the script under the intent run directory. Keep it deterministic:

```python
import socket, struct
payload = b"IMPORT " + b"A"*1024
s = socket.create_connection(("127.0.0.1", 9555), timeout=3)
s.sendall(struct.pack("<I", len(payload)) + payload)
print(s.recv(4096))
s.close()
```

## Safety

- Only send to the target host/port in scope. No live PLC, no production network.
- Do not send destructive protocol commands (write tag, download logic, stop PLC) unless the operator explicitly approved and the lab is isolated.
- Save every request/response and the pcap as evidence; bind them to the hypothesis/finding.

## Output

A protocol note (framing, opcodes, auth), a reproducible client script, and pcap artifacts. Hand a concrete sink hypothesis to `ics-static-triage` or a dynamic test to `ics-dynamic-validation`.
