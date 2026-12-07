---
title: CyberAv3ngers weekly assessment — 2026-12-07
date: '2026-12-07'
summary: 'Weekly reporting on CyberAv3ngers. New articles retained: 3.'
tags:
- threat-intelligence
- cyberav3ngers
draft: true
---

## Bottom Line Up Front

[ANALYST WRITES]

## Key Judgments

[ANALYST WRITES]

Confidence scale — low / moderate / high.

## What's New This Week

- “We identified and analyzed Neural Override, a Python-based remote access Trojan \(RAT\) for Windows controlled through Telegram.” [Source 1](https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/)
- “The malware uses the OpenRouter API to access large language models \(LLMs\) to analyze compromised systems.” [Source 1](https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/)
- “It then autonomously runs ransomware, distributed denial-of-service \(DDoS\) attacks, credential theft, persistence routines and SCADA commands based on the AI's recommendations.” [Source 1](https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/)
- “We tracked five successive builds of Neural Override over one month.” [Source 1](https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/)
- “Unit 42 is on track to handle more than 30% more incident response \(IR\) cases in 2026 than in 2025.” [Source 2](https://unit42.paloaltonetworks.com/incident-response-tipping-point/)
- “Hours spent per case rose 63%, and about two-thirds of those extra hours come from cases where attackers used AI.” [Source 2](https://unit42.paloaltonetworks.com/incident-response-tipping-point/)
- “We identified and analyzed a sustained campaign by a group we have identified as TGR-STA-1128 \(aka CyberAv3ngers, Storm-0784\).” [Source 3](https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/)
- “This group targeted internet-exposed industrial control systems \(ICS\) for water, wastewater and energy organizations in the U.S. and the UK.” [Source 3](https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/)
- “Our research, conducted as part of our OT Threat Research Lab in partnership with Siemens ProductCERT, shows the group’s evolution from highly visible human-machine interface \(HMI\) defacement to manipulation of safety controls.” [Source 3](https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/)

| ID | Name | Source |
| --- | --- | --- |
| T1053.005 | Scheduled Task | [Source 1](https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/) |
| T1486 | Data Encrypted for Impact | [Source 1](https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/) |
| T1543.003 | Windows Service | [Source 1](https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/) |
| T1547.001 | Registry Run Keys / Startup Folder | [Source 1](https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/) |
| T1555.003 | Credentials from Web Browsers | [Source 1](https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/) |
| T1588.002 | Tool | [Source 2](https://unit42.paloaltonetworks.com/incident-response-tipping-point/) |

## Outlook

[ANALYST WRITES]

## IOC Appendix

| Type | Value | Source |
| --- | --- | --- |
| CVE | `CVE-2026-1731` | [Source 2](https://unit42.paloaltonetworks.com/incident-response-tipping-point/) |
| CVE | `CVE-2026-88771` | [Source 2](https://unit42.paloaltonetworks.com/incident-response-tipping-point/) |
| CVE | `CVE-2026-88772` | [Source 2](https://unit42.paloaltonetworks.com/incident-response-tipping-point/) |
| DOMAIN | `api[.]telegram[.]org` | [Source 1](https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/) |
| DOMAIN | `asp[.]net` | [Source 3](https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/) |
| DOMAIN | `manybot[.]io` | [Source 1](https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/) |
| DOMAIN | `openrouter[.]ai` | [Source 1](https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/) |
| DOMAIN | `systemhelper[.]py` | [Source 1](https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/) |
| DOMAIN | `your-c2[.]com` | [Source 1](https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/) |
| IPV4 | `135[.]136[.]1[.]133` | [Source 3](https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/) |
| IPV4 | `141[.]11[.]164[.]153` | [Source 3](https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/) |
| IPV4 | `175[.]110[.]121[.]0` | [Source 3](https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/) |
| IPV4 | `175[.]110[.]121[.]107` | [Source 3](https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/) |
| IPV4 | `175[.]110[.]121[.]108` | [Source 3](https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/) |
| IPV4 | `175[.]110[.]121[.]39` | [Source 3](https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/) |
| IPV4 | `175[.]110[.]121[.]41` | [Source 3](https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/) |
| IPV4 | `175[.]110[.]121[.]42` | [Source 3](https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/) |
| IPV4 | `185[.]225[.]17[.]225` | [Source 3](https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/) |
| IPV4 | `185[.]82[.]73[.]0` | [Source 3](https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/) |
| IPV4 | `185[.]82[.]73[.]161` | [Source 3](https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/) |
| IPV4 | `185[.]82[.]73[.]162` | [Source 3](https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/) |
| IPV4 | `185[.]82[.]73[.]164` | [Source 3](https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/) |
| IPV4 | `185[.]82[.]73[.]165` | [Source 3](https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/) |
| IPV4 | `185[.]82[.]73[.]167` | [Source 3](https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/) |
| IPV4 | `185[.]82[.]73[.]168` | [Source 3](https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/) |
| IPV4 | `185[.]82[.]73[.]170` | [Source 3](https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/) |
| IPV4 | `185[.]82[.]73[.]171` | [Source 3](https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/) |
| IPV4 | `185[.]82[.]73[.]175` | [Source 3](https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/) |
| IPV4 | `193[.]187[.]148[.]113` | [Source 3](https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/) |
| IPV4 | `194[.]5[.]212[.]153` | [Source 3](https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/) |
| IPV4 | `5[.]252[.]179[.]25` | [Source 3](https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/) |
| IPV4 | `88[.]80[.]150[.]0` | [Source 3](https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/) |
| IPV4 | `88[.]80[.]150[.]199` | [Source 3](https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/) |
| IPV4 | `88[.]80[.]150[.]200` | [Source 3](https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/) |
| IPV4 | `88[.]80[.]150[.]202` | [Source 3](https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/) |
| SHA256 | `5138f443dfd519c77adcfc1f86821cd1821a558e3e2c5a09b9cc6aab84639657` | [Source 1](https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/) |
| SHA256 | `6641e154aeabb9bd9a19ac385a90233c177541635f8c1d873365f434c580d4aa` | [Source 3](https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/) |
| SHA256 | `7eb8b6b1b5934a5f1011320c27a25e30d69c76a8a338a42b74eeccb04080e06e` | [Source 1](https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/) |
| SHA256 | `8a4dda1f502269be2d2c21ad97fdbe732a8bb17936c04eb75ed680c553178529` | [Source 3](https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/) |
| SHA256 | `bfaa12c5196123fd159b631a08fb126b55cdd1a8236fe6d19f5c66530360367d` | [Source 1](https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/) |
| SHA256 | `cee0bc699073dbcf97b68e05110a29503b844748bcd2492cbae0f6882a3775e0` | [Source 1](https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/) |
| SHA256 | `e7c63a717539e2c78a1600dbb69ce0c48d9707832c8a747e9d211a6a711b1cd9` | [Source 1](https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/) |
| SHA256 | `fb9abe6285fc0152b35673b36a5fbf1893bf8592fac7e352357ab4bdeccd67f1` | [Source 1](https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/) |

## Sources

1. [Neural Override: The Evolution of a Python RAT That Uses AI to Plan Its Own Attacks and Target SCADA Systems](https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/)
2. [Incident Response at a Tipping Point: Why Agentic Attacks Demand Faster Decisions](https://unit42.paloaltonetworks.com/incident-response-tipping-point/)
3. [The Evolution of CyberAv3ngers Water and Wastewater Systems Targeting](https://unit42.paloaltonetworks.com/cyberav3ngers-ics-attacks/)

## AI Note

- Articles collected: 19
- Articles kept: 3
- Model errors: 3
- Technique IDs dropped: 2
- Incomplete source coverage: CISA Advisories
- Article pages unavailable, publisher-supplied feed text reviewed: 1

[ANALYST WRITES] What did the tool get wrong?
