# SwitchGhost 0.6.0 validation notes

## Clean core / CLI build

Validated with CMake C++17 using the project's normal warnings:

```text
-Wall -Wextra -Wpedantic
```

The 0.6 core and CLI compile cleanly after adding `LabHarness.cpp`.

## CTest

```text
1/1 switchghost-core-test PASS
```

The regression suite retains the 0.5 Carrier Assault, fingerprint, extension enumeration, optional SIP Digest registration, topology, Digest-hardening, baseline, PCAP and fake NVD/Exploit-DB/CISA tests.

New lab-policy regression coverage verifies:

- loopback target + explicit confirmation -> accepted;
- missing operator confirmation -> rejected;
- public-routable `8.8.8.8` -> rejected;
- an exact allowlist can reject a different private/loopback target;
- matching exact allowlist -> accepted;
- CTF Lab report formatter includes the expected lab-harness identity/safety boundary.

## End-to-end `switchghost-cli lab` smoke test

The real 0.6 CLI was run against a local UDP mock PBX that identifies as `Asterisk/20.5.1` and behaves like a conservative registrar/state machine.

Command shape:

```bash
switchghost-cli lab 127.0.0.1 <dynamic-port> udp \
  --lab-confirm \
  --no-intel \
  --evidence-dir <temp-dir> \
  --report <report>
```

Observed result:

- return code `0`;
- pre-validation SIP health reachable;
- multi-evidence fingerprint: `Asterisk 20.5.1`;
- Digest/oracle phase completed;
- no-dialog `CANCEL/BYE/NOTIFY` canaries rejected with 481;
- zero-expiry registrar canaries challenged with 401;
- bounded parser corpus completed;
- SIP rewrite phase completed;
- target remained reachable after every validator;
- final **HEALTH FUSE CLEAR**;
- report and evidence bundle written successfully.

The smoke fixture deliberately returned 200 to the parser-edge OPTIONS corpus, and Carrier Assault correlation promoted that into parser-tolerance evidence. This confirms that the lab harness feeds its collected probes into the same exploit-condition correlation core rather than maintaining a separate findings model.

## Evidence bundle smoke test

The smoke run created:

```text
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
```

`raw-probes.txt` contains full built-in canary request/response evidence.

Optional `lab-session.pcap` requires local `tcpdump` plus sufficient capture privileges; failure to start the capture does not abort the validation run and is recorded as a harness warning.

## GUI source validation

0.6 adds **CTF LAB HARNESS** between Carrier Assault and Extension Enum. The page contains:

- private lab target/SIP/TLS vector;
- optional CVE/EDB focus;
- safe-validator module selection;
- evidence-directory selection;
- optional PCAP capture;
- mandatory isolated-lab confirmation;
- live health-fuse status;
- full report output.

The current build container does not have Qt6 Core/Widgets/Concurrent development headers, so the native GUI binary could not be compiled here. The GUI source is included and the project builder still requires a real Qt6 GUI target for a full `build.sh` success.

## Safety checks retained

- extension range hard cap: 100 candidates;
- extension delay floor: 150 ms;
- low-volume resilience cap retained;
- state-machine canaries use random non-existent transaction/dialog/subscription identifiers;
- registrar canaries use random non-existent AORs and zero-expiry semantics;
- lab targets are private/loopback only;
- health fuse aborts after target loss;
- no credential cracking;
- no intentionally destructive crash/DoS testing;
- no arbitrary downloaded public exploit payload execution.

## Packaged ZIP verification

The final `SwitchGhost-0.6.0-source.zip` was extracted into a fresh directory and rebuilt with GUI disabled because Qt6 development headers are absent in this container. The packaged source produced:

```text
compiler warnings: 0
CTest: 1/1 PASS
```

The packaged CLI was also used for a policy smoke check against public-routable `8.8.8.8`; the CTF Lab command rejected the target before sending validation traffic.

## Focused public-candidate smoke test

Using fake local NVD/Exploit-DB/CISA feeds, a focused `CVE-2026-1111` Asterisk authentication/SIP fixture produced:

```text
Applicability: LIKELY
Safe validator coverage: LAB-DIGEST, LAB-PARSER
```

This verifies the description-driven safe-validator coverage mapping while retaining the no-public-payload-execution boundary.
