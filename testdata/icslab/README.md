# ICSLab — local vulnerable ICS simulator

**Intentionally vulnerable. Local lab only.** Do not expose this service to a
network, install it on a production host, or connect it to a real PLC.

ICSLab exists so the ARTEX-ICS workflow can be tested reproducibly without
touching real industrial software.

## Build and install

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
powershell -ExecutionPolicy Bypass -File .\install.ps1   # elevated for service mode
```

Without elevation, `install.ps1` starts a hidden console process instead of a
Windows service. The resolver still finds the install path, process and TCP
listener; the service-only evidence (service name/account) requires elevation.

## Surfaces and deliberate bugs

| ID | Surface | Bug |
| --- | --- | --- |
| V1 | TCP 9555 `IMPORT <payload>` | stack buffer overflow (`char buf[256]`, unchecked `memcpy`) |
| V2 | TCP 9555 `DIAG <path>` | arbitrary file read / path traversal |
| V3 | TCP 9555 `PROJECT <path>` | heap buffer overflow (16-bit length copied into a 1024-byte heap buffer) |
| V4 | `\\.\pipe\icslab_admin` | unauthenticated `STATUS` / `SETMODE` |
| V5 | service install | optionally a non-quoted service path with a writable install dir (local privilege escalation) |

Protocol: 4-byte little-endian length, then the command bytes.

### Manual smoke test

```powershell
$p = [Text.Encoding]::ASCII.GetBytes('PING')
$len = [BitConverter]::GetBytes([int]$p.Length)
$c = [Net.Sockets.TcpClient]::new('127.0.0.1',9555)
$s = $c.GetStream(); $s.Write($len,0,4); $s.Write($p,0,$p.Length); $s.Flush()
(New-Object IO.StreamReader($s)).ReadLine()
$c.Close()
```

V1 PoC payload: `IMPORT ` + 1024 'A's (also demonstrates crash/overflow).
V3 PoC: `PROJECT C:\ICSLab\samples\crash.icsp`.

## Uninstall

```powershell
powershell -ExecutionPolicy Bypass -File .\uninstall.ps1
```
