# SwitchGhost 0.6.0 — Carrier Assault + CTF Lab Harness

SwitchGhost is a standalone C++ PBX/SIP security workbench with a Qt6 GUI and full CLI. A SIP account is **not required** for auditing. Optional legitimate SIP REGISTER/UNREGISTER stays isolated from the audit, Carrier Assault, and CTF Lab engines.

## 0.6.0: CTF Lab Harness

0.6 adds a dedicated **CTF LAB HARNESS** above the 0.5 Carrier Assault engine. It is designed for intentionally vulnerable Asterisk/PBX CTF VMs and disposable private lab systems where you want stronger proof and better evidence without turning SwitchGhost into a generic arbitrary exploit-code runner.

The harness is deliberately constrained:

- an explicit operator confirmation is mandatory;
- targets must resolve only to private/loopback/link-local/IPv6-ULA addresses;
- an optional exact allowlist can narrow scope further and never overrides the private-target requirement;
- only built-in non-destructive validators are executed;
- downloaded/public exploit source is **not** executed;
- a SIP health probe runs after every validator phase;
- if a previously responsive target stops answering, the **health fuse** aborts the remaining phases;
- evidence can be sealed to a per-session directory with raw SIP request/response material, before/after baselines, correlation output, and an optional target-scoped PCAP.

### Lab validator phases

The default lab run executes:

1. pre-validation SIP health + standard fingerprint baseline;
2. Digest challenge / account-oracle validation;
3. random no-dialog/no-subscription SIP state-machine canaries;
4. random-AOR, zero-expiry registrar canaries;
5. bounded SIP parser differential corpus;
6. Via/Contact rewrite / SIP ALG sentinel;
7. fingerprint-driven NVD + Exploit-DB metadata + CISA KEV applicability correlation;
8. post-validation SIP health + before/after drift seal.

Each active validator is followed by a health check before the next phase is allowed to run.

### Public CVE / Exploit-DB focus

The harness can focus the applicability report on one public identifier:

```bash
./build/switchghost-cli lab 10.0.0.213 5060 udp \
  --lab-confirm \
  --id CVE-2025-12345 \
  --evidence-dir "$HOME/switchghost-evidence"
```

or:

```bash
./build/switchghost-cli lab 10.0.0.213 5060 udp \
  --lab-confirm \
  --id EDB-12345 \
  --evidence-dir "$HOME/switchghost-evidence"
```

`MATCHED`/`LIKELY` still means observable product/version/service preconditions line up with the public metadata. SwitchGhost does not run the public payload itself.

### Evidence seal

With `--evidence-dir`, each run creates a unique directory such as:

```text
switchghost-lab-a1b2c3d4e5f6/
  summary.txt
  pre-health.txt
  post-health.txt
  fingerprint.txt
  vulnerability-intel.txt
  applicability.txt
  correlation.txt
  raw-probes.txt
  baseline-before.sgb
  baseline-after.sgb
  baseline-diff.txt
  lab-session.pcap          # only when --pcap succeeds
```

`raw-probes.txt` includes the actual built-in SIP canary requests and responses. The optional PCAP uses local `tcpdump` and may require capture privileges/capabilities.

### CLI lab examples

Basic isolated CTF run:

```bash
./build/switchghost-cli lab 10.0.0.213 5060 udp --lab-confirm
```

Evidence + optional packet capture:

```bash
./build/switchghost-cli lab 10.0.0.213 5060 udp \
  --lab-confirm \
  --evidence-dir "$HOME/sg-ctf" \
  --pcap
```

Narrow the already-private target to an exact allowlist entry:

```bash
./build/switchghost-cli lab 10.0.0.213 5060 udp \
  --lab-confirm \
  --allow 10.0.0.213
```

Disable individual lab validators if needed:

```text
--no-intel
--no-digest
--no-state
--no-registrar
--no-parser
--no-rewrite
```

## GUI workspaces

1. **AUDIT DECK** — standard/deep PBX posture, multi-evidence fingerprint, vulnerability intel and applicability.
2. **CARRIER ASSAULT** — deep audit + safe exploit-condition canaries + attack-chain score.
3. **CTF LAB HARNESS** — private-only isolated-lab validator workflow with health fuse and evidence sealing.
4. **EXTENSION ENUM** — differential extension discovery with random-invalid controls.
5. **PCAP LAB** — passive SIP/RTP capture analysis.
6. **SIP AUTH** — optional legitimate registration channel.
7. **BASELINE VAULT** — posture drift.
8. **REPORT VAULT** — export the current report.

The GUI retains the telecom-inspired vector icon and dark switch-console visual identity. No external logo/icon asset is required.

### GUI CTF workflow

For an Asterisk CTF VM:

1. Open **CTF LAB HARNESS**.
2. Enter the private VM address and SIP port.
3. Optionally enter a CVE/EDB identifier and an account-name hint.
4. Choose an evidence directory if you want sealed artifacts/PCAP.
5. Check the explicit isolated-lab authorization box.
6. Click **ARM CTF HARNESS + RUN SAFE VALIDATORS**.
7. Watch **HEALTH FUSE**. A target-loss event stops remaining validators automatically.
8. Review the final report in the lab page or **REPORT VAULT**.

## Carrier Assault retained from 0.5

Carrier Assault remains available for authorized PBX/SBC assessment and produces individual evidence-backed validator records such as:

- `SG-AUTHZ-001` — unauthenticated state-changing SIP acceptance
- `SG-DIGEST-002` — weak Digest / nonce-reuse / account-oracle preconditions
- `SG-PARSER-003` — parser-normalization differential acceptance
- `SG-STATE-004` — transaction/dialog state-machine boundary acceptance
- `SG-REG-005` — registrar canary acceptance
- `SG-CVE-006` — public CVE/EDB applicability correlation
- `SG-EDGE-007` — internal topology disclosure
- `SG-EDGE-008` — signaling rewrite / SIP ALG evidence

It correlates independent findings into attack chains and generates an exposure score/rating. This remains a prioritization aid, not proof of compromise.

## Existing security capabilities

- scored multi-evidence PBX/SBC fingerprinting from SIP banners, Digest realms, methods, `Allow`/`Supported`, raw headers, transport behavior, management-page evidence and TLS clues;
- signatures for Asterisk/FreePBX/Issabel/Elastix, FreeSWITCH/FusionPBX, 3CX, Kamailio, OpenSIPS, Metaswitch/Perimeta, AudioCodes/Mediant, Oracle/Acme Packet, Ribbon/Sonus/GENBAND, BroadWorks, Cisco, Avaya, Grandstream, Yeastar, Mitel and related telecom families;
- NIST NVD + Exploit-DB metadata + CISA KEV correlation;
- non-destructive public exploit applicability classification;
- differential extension enumeration with a 100-candidate cap and minimum 150 ms inter-probe delay;
- SIP ALG/rewrite detection;
- topology leakage analysis;
- Digest algorithm/qop/realm/nonce analysis;
- deep SIP TLS/certificate posture;
- bounded parser-normalization and low-volume resilience probes;
- passive PCAP/PCAPNG analysis via local `tshark`;
- baseline save/diff;
- optional legitimate Digest REGISTER/UNREGISTER.

## Main CLI commands

```text
switchghost-cli audit <host> [port] [udp|tcp] [options]
switchghost-cli assault <host> [port] [udp|tcp] [options]
switchghost-cli lab <host> [port] [udp|tcp] --lab-confirm [options]
switchghost-cli fingerprint <host> [port] [udp|tcp]
switchghost-cli intel <host> [port] [udp|tcp]
switchghost-cli validate <host> [port] [udp|tcp]
switchghost-cli intel-product <product> [version]
switchghost-cli extensions <host> <first> <last> [port] [udp|tcp] [--delay MS] [--report FILE]
switchghost-cli pcap <capture.pcap|pcapng> [--report FILE]
switchghost-cli tls <host> [port]
switchghost-cli baseline-show <baseline.sgb>
switchghost-cli register <domain> <registrar> <username> <password> [port] [udp|tcp]
switchghost-cli unregister <domain> <registrar> <username> <password> [port] [udp|tcp]
```

## Build

```bash
./build.sh --clean
```

Outputs:

```text
build/switchghost       # Qt6 GUI
build/switchghost-cli   # full CLI
```

The builder supports common Linux package managers, FreeBSD `pkg`, and macOS/Homebrew. Qt6 Core/Widgets/Concurrent is required for the GUI. `tshark` is optional and used by PCAP LAB. `tcpdump` is optional and used only when the CTF Lab evidence PCAP option is armed.

## Safety boundary

SwitchGhost is intended for systems you own or are explicitly authorized to assess. Active SIP probes can trigger IDS/IPS, SBC rate controls or alarms.

The CTF Lab Harness is proof-oriented but intentionally not an arbitrary exploit launcher. A confirmed condition means SwitchGhost reproduced an observable vulnerable protocol/configuration behavior using its built-in bounded canary. It does not mean shell access, code execution, credential recovery, or compromise occurred.
