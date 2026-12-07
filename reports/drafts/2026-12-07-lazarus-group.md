---
title: Lazarus Group weekly assessment — 2026-12-07
date: '2026-12-07'
summary: 'Weekly reporting on Lazarus Group. New articles retained: 5.'
tags:
- threat-intelligence
- lazarus-group
draft: true
---

## Bottom Line Up Front

[ANALYST WRITES]

## Key Judgments

[ANALYST WRITES]

Confidence scale — low / moderate / high.

## What's New This Week

- “Anthropic’s Nov. 30, 2026 release of four theoretical papers on lattice cryptography, produced using unreleased Claude models, sparked alarm across global markets, boardrooms and security teams.” [Source 1](https://unit42.paloaltonetworks.com/cryptographic-threat-horizon/)
- “The reaction stemmed from fears that AI had cracked current encryption or weakened the new standards designed to protect data from future quantum attacks.” [Source 1](https://unit42.paloaltonetworks.com/cryptographic-threat-horizon/)
- “During Operation FlashHole, North Korea’s Selective Pisces \(aka Lazarus Group, tracked by Unit 42 for espionage and network disruption\) wrapped its LPEClient malware delivery in ML-KEM-1024 alongside GOST and Threefish encryption to thwart network inspection tools.” [Source 1](https://unit42.paloaltonetworks.com/cryptographic-threat-horizon/)
- “By March 2026, Kyber ransomware brought hybrid CRYSTALS-Kyber encryption to Windows extortion, underscoring a clear reality: Threat actors across cybercrime and espionage are already deploying post-quantum tools while defenders debate migration timelines.” [Source 1](https://unit42.paloaltonetworks.com/cryptographic-threat-horizon/)
- “As of November 2026, Microsoft Threat Intelligence has observed both state-sponsored and financially motivated threat actors such as Storm-0940, Storm-3358, Onyx Sleet, Pearl Sleet, Crystal Typhoon, and Salt Typhoon integrating ARTEX into their tooling.” [Source 2](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/)
- “Threat actors are leveraging immutable public ledgers such as Bitcoin transactions, EVM smart contracts via techniques like EtherHiding, TRON wallets, and Solana memo programs to store, mask, and persistently update their operational endpoints.” [Source 3](https://blog.talosintelligence.com/the-challenge-of-defending-against-bulletproof-dead-drops-on-public-blockchains/)
- “Cisco Talos discovered malicious infrastructure associated with a financially motivated threat group we are tracking as UAT-12643.” [Source 4](https://blog.talosintelligence.com/uat-12643-suspected-north-korea-aligned-actor-blends-blockchain-resilience-with-targeted-infostealing/)
- “In October 2026, state-sponsored threat actors expanded their attacks beyond their traditional spear phishing-centric activities to directly target development environments, cloud services, virtual asset infrastructure, and network equipment.” [Source 5](https://asec.ahnlab.com/en/96569/)

| ID | Name | Source |
| --- | --- | --- |
| T1046 | Network Service Discovery | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/) |
| T1090.001 | Internal Proxy | [Source 5](https://asec.ahnlab.com/en/96569/) |
| T1102 | Web Service | [Source 3](https://blog.talosintelligence.com/the-challenge-of-defending-against-bulletproof-dead-drops-on-public-blockchains/) |
| T1110 | Brute Force | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/) |
| T1505.003 | Web Shell | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/) |
| T1566 | Phishing | [Source 4](https://blog.talosintelligence.com/uat-12643-suspected-north-korea-aligned-actor-blends-blockchain-resilience-with-targeted-infostealing/) |
| T1573 | Encrypted Channel | [Source 1](https://unit42.paloaltonetworks.com/cryptographic-threat-horizon/) |
| T1595 | Active Scanning | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/) |

## Outlook

[ANALYST WRITES]

## IOC Appendix

| Type | Value | Source |
| --- | --- | --- |
| CVE | `CVE-2022-21894` | [Source 5](https://asec.ahnlab.com/en/96569/) |
| CVE | `CVE-2026-20127` | [Source 5](https://asec.ahnlab.com/en/96569/) |
| DOMAIN | `gofile[.]io` | [Source 4](https://blog.talosintelligence.com/uat-12643-suspected-north-korea-aligned-actor-blends-blockchain-resilience-with-targeted-infostealing/) |
| DOMAIN | `ipwhois[.]app` | [Source 4](https://blog.talosintelligence.com/uat-12643-suspected-north-korea-aligned-actor-blends-blockchain-resilience-with-targeted-infostealing/) |
| DOMAIN | `mlq[.]ai` | [Source 1](https://unit42.paloaltonetworks.com/cryptographic-threat-horizon/) |
| DOMAIN | `webhook[.]site` | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/) |
| IPV4 | `41[.]216[.]188[.]11` | [Source 4](https://blog.talosintelligence.com/uat-12643-suspected-north-korea-aligned-actor-blends-blockchain-resilience-with-targeted-infostealing/) |
| URL | `hxxps://upload[.]gofile[.]io/uploadFile` | [Source 4](https://blog.talosintelligence.com/uat-12643-suspected-north-korea-aligned-actor-blends-blockchain-resilience-with-targeted-infostealing/) |

## Sources

1. [Perspectives on the Cryptographic Threat Horizon](https://unit42.paloaltonetworks.com/cryptographic-threat-horizon/)
2. [What defenders need to know about ARTEX, the agentic AI framework threat actors abuse](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/)
3. [The challenge of defending against bulletproof dead drops on public blockchains](https://blog.talosintelligence.com/the-challenge-of-defending-against-bulletproof-dead-drops-on-public-blockchains/)
4. [UAT-12643: Suspected North Korea-aligned actor blends blockchain resilience with targeted infostealing](https://blog.talosintelligence.com/uat-12643-suspected-north-korea-aligned-actor-blends-blockchain-resilience-with-targeted-infostealing/)
5. [October 2026: Major APT Group Trends](https://asec.ahnlab.com/en/96569/)

## AI Note

- Articles collected: 199
- Articles kept: 5
- Model errors: 6
- Technique IDs dropped: 1
- Incomplete source coverage: CISA Advisories
- Article pages unavailable, publisher-supplied feed text reviewed: 5

[ANALYST WRITES] What did the tool get wrong?
