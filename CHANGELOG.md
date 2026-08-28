# SwitchGhost changelog

## 0.6.0 — CTF Lab Harness

- Added shared C++ `LabHarness` module for GUI and CLI.
- Added an eighth Qt workspace: **CTF LAB HARNESS**.
- Added `switchghost-cli lab` command.
- Hard lab policy requires explicit operator confirmation and refuses public-routable targets.
- Private/loopback/link-local/IPv6-ULA resolution is accepted; optional exact allowlist narrows scope further.
- Added per-phase SIP health checking and a **health fuse** that aborts remaining lab validators after target loss.
- Added sequential built-in lab phases for Digest/oracle, state-machine, registrar, parser differential and SIP rewrite validation.
- Added optional focus on a specific `CVE-*` or `EDB-*` applicability entry without executing public exploit source.
- Added per-session evidence sealing: summary, health state, fingerprint, vulnerability intel, applicability, Carrier Assault correlation, raw request/response probes, before/after baselines and drift.
- Added optional target-scoped PCAP evidence using local `tcpdump` when capture permissions are available.
- Added CLI exact target allowlisting via repeatable `--allow HOST`.
- Added regression checks for operator confirmation, public-target rejection, loopback acceptance, exact allowlist narrowing and lab report formatting.
- Preserved Carrier Assault, extension enumeration, fingerprinting, vulnerability intelligence, PCAP Lab, TLS, baseline and optional SIP registration behavior.

## 0.5.0 — Carrier Assault Deck

- Added Carrier Assault exploit-condition engine, state-machine and registrar canaries, validator records, attack-chain correlation and exposure scoring.
