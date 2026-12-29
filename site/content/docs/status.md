+++
title = "Support"
weight = 80
description = "Which DLMS/COSEM services, security suites and transports dlms-cosem-kit supports, which meters it was tested with, and its limits."

[extra]
seo_title = "Supported services, meters and limits"
+++

## Supported

| Area | |
|---|---|
| Referencing | logical names; short names with feature `sn` |
| Authentication | none, password (LLS), HLS with GMAC |
| Services | GET, SET, ACTION and their lists, ACCESS, READ, WRITE, unconfirmed WRITE |
| Block transfer | service blocks in both directions, general block transfer with windows and recovery |
| Protection | AES-GCM in suites 0, 1 and 2; global, dedicated and broadcast keys; key wrap |
| Profiles | by time and by entry; null, short rows, differences and compact arrays undone |
| Pushes | received over HDLC, M-Bus and the wrapper; sent |
| Transports | HDLC, TCP/UDP wrapper, P1 telegrams (DSMR 2 to 5, eMUCs) |

## Shown by tests

| | Evidence |
|---|---|
| Pushes of installed meters | Seven captures published by other projects: Aidon, Iskraemeco AM550, Kaifa MA304 and Netz NÖ, Kamstrup, Landis+Gyr E450 (two) |
| Ciphers | NIST vectors for AES-GCM, RFC 3394 for key wrap |
| Association messages | Published examples of the initiate exchange |
| Checksums | Published check values |
| Client and server together | Every service, over memory and sockets |
| Robustness | Fuzzed decoders and engines, no panic code on Cortex-M |

Two of the captures were encrypted again with made-up names and keys, to protect the owners of the
meters. They show that framing and content are right, not the cipher.

## Not shown

**Requests against a meter.** The client and the server have only met each other, so they could share
a mistake. These points are derived from other sources than the text of the standard. Check them first
if your meter disagrees:

- how the window and the streaming bit of general block transfer are read
- the order of the lists in an ACCESS response
- how differences in compact profiles are added

Please [report](https://github.com/hupe1980/dlms-cosem-kit/issues) what you find with a real meter,
also when it works.

**An audit.** Nobody outside the project has reviewed the security.

## Not supported

- Signatures, key agreement and certificates of suites 1 and 2
- HLS with MD5, SHA-1, SHA-256, ECDSA or a manufacturer's own mechanism; HLS with short names
- `general-ciphering`, `general-signing` and compression
- Pushes of some Czech meters that leave out type tags
- Mode E of the optical port
- An async client: use `ClientSession`
- Push schedules
