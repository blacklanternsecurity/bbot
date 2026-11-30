# Security Policy

Reporting, response times, and disclosure follow the [Black Lantern Security policy](https://github.com/blacklanternsecurity/.github/blob/main/SECURITY.md). This file adds what's specific to BBOT.

## Threat model

BBOT connects to hosts it doesn't trust and processes what they send back. We assume every scanned target and third-party source may be hostile, and that a target already controls everything BBOT sees from it.

## What we treat as a vulnerability

- Code execution on the machine running BBOT
- Reading or writing files OUTSIDE of the BBOT scan directory or a configured output folder
- Sending the operator's API keys or other secrets somewhere they weren't meant to go, including a target steering a module's authenticated request to a host it controls
- A single site able to intentionally crash or kill the whole BBOT process

An issue that only appears under extremely unusual non-default configuration may not be accepted as a vulnerability.

## What we treat as a bug (please open a normal issue)

- A target hanging or slowing a scan, or causing an error in one of its modules
- A target making BBOT send requests outside the scan's scope, such as to internal hosts, when no secrets go with them
- BBOT getting its own results wrong, such as false positives or a result attributed to the wrong request

## What we treat as neither

- A target lying about itself: fake headers, banners, or version strings, or pages built to look vulnerable. BBOT reports what a target sends and has no way to know when it's lying.


## By design

- **Custom headers and cookies (`-H`, `-C`)** are a convenience feature with no security guarantees. BBOT can attach them to any request it makes to a target, and they follow redirects, so they can reach hosts outside your scope. Don't use them for credentials you need to keep private. Reports of them reaching other sites through normal use will be closed.
- **Passive modules send your targets to third-party services.** Looking up subdomains in certificate logs, DNS datasets, and search APIs means those services see what you're scanning. If that matters for an engagement, leave those modules out.
- **Target TLS certificates aren't verified by default** (`web.ssl_verify_target: false`), so anyone on the network path to a target can change what BBOT sees from it. BBOT's own infrastructure traffic, such as API calls and tool and wordlist downloads, is verified (`web.ssl_verify_infrastructure: true`).
- **Presets and config are trusted input.** A preset can load modules from any directory (`module_dirs`) and set any option, so loading one means running its code. Only load presets you trust.
- **External tools BBOT runs**, such as nuclei and trufflehog, are separate projects. Report bugs in them upstream.
