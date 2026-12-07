---
title: Lazarus Group weekly assessment — 2026-12-07
date: '2026-12-07'
summary: 'Reporting on Lazarus Group published in the 7 days before 2026-12-07. New
  articles retained: 12.'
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

Covers articles published in the 7 days before 2026-12-07.

- “Anthropic’s Nov. 30, 2026 release of four theoretical papers on lattice cryptography, produced using unreleased Claude models, sparked alarm across global markets, boardrooms and security teams.” [Source 1](https://unit42.paloaltonetworks.com/cryptographic-threat-horizon/)
- “During Operation FlashHole, North Korea’s Selective Pisces \(aka Lazarus Group, tracked by Unit 42 for espionage and network disruption\) wrapped its LPEClient malware delivery in ML-KEM-1024 alongside GOST and Threefish encryption to thwart network inspection tools.” [Source 1](https://unit42.paloaltonetworks.com/cryptographic-threat-horizon/)
- “The malicious code was not just a static payload sitting in one package. It was a self-propagating worm that researchers named Shai-Hulud.” [Source 2](https://dev.to/bhavik168/npm-supply-chain-attacks-2025-2026-the-list-and-what-to-do-3a8k)
- “The Ethereum Foundation has warned that BN254, a cryptographic curve used by Tornado Cash and other zero-knowledge systems, should now be considered insecure—even against attackers using conventional computers.” [Source 3](https://news.ssbcrack.com/ethereum-foundation-warns-tornado-cash-users-to-withdraw-funds-after-bn254-deemed-insecure/)
- “Researchers Justin Drake and Antonio Sanso wrote that “BN254 should now be treated as insecure, including against classical, non-quantum attackers.”” [Source 4](https://thecurrencyanalytics.com/altcoins/ethereum-foundation-bn254-flaw-tornado-cash-withdrawal-312821)
- “In February 2025, about $1.5 billion in crypto was taken from the exchange Bybit, and the FBI said North Korea was responsible \[1\].” [Source 7](https://nhimg.org/bybit-hack-beginners-guide)
- “Safe said a developer's computer was compromised, and hidden code later changed what Bybit's approvers signed \[3\]\[4\].” [Source 7](https://nhimg.org/bybit-hack-beginners-guide)
- “ApeChain halted operations after an attacker inflated an APE balance and bridged tokens to Ethereum, stealing approximately $9.9 million in ApeCoin.” [Source 11](https://mallory.ai/stories/01a23d87-2458-7750-b53d-fa5fea869477)
- “Binance reported that attackers accessed its wallet-signing infrastructure on October 29, 2026, after compromising an employee’s computer via a fake recruitment interview and malware.” [Source 12](https://en.coin-turk.com/abu-dhabi-court-sets-six-week-window-in-binance-hack-asset-recovery-case/)

| ID | Name | Source |
| --- | --- | --- |
| T1047 | Windows Management Instrumentation | [Source 8](https://intel.threadlinqs.com/threat/TL-2026-7329) |
| T1059.007 | JavaScript | [Source 8](https://intel.threadlinqs.com/threat/TL-2026-7329) |
| T1102.001 | Dead Drop Resolver | [Source 8](https://intel.threadlinqs.com/threat/TL-2026-7329) |
| T1113 | Screen Capture | [Source 8](https://intel.threadlinqs.com/threat/TL-2026-7329) |
| T1195 | Supply Chain Compromise | [Source 2](https://dev.to/bhavik168/npm-supply-chain-attacks-2025-2026-the-list-and-what-to-do-3a8k) |
| T1195 | Supply Chain Compromise | [Source 7](https://nhimg.org/bybit-hack-beginners-guide) |
| T1203 | Exploitation for Client Execution | [Source 10](https://cartademexico.com/nota/lazarus-y-la-doctrina-norcoreana-de-disuasion-1) |
| T1204 | User Execution | [Source 10](https://cartademexico.com/nota/lazarus-y-la-doctrina-norcoreana-de-disuasion-1) |
| T1218.011 | Rundll32 | [Source 8](https://intel.threadlinqs.com/threat/TL-2026-7329) |
| T1486 | Data Encrypted for Impact | [Source 9](https://zerohour.day/item/2d161c5f333f2d8b7b8eead46cb07e7786453515) |
| T1539 | Steal Web Session Cookie | [Source 7](https://nhimg.org/bybit-hack-beginners-guide) |
| T1565 | Data Manipulation | [Source 4](https://thecurrencyanalytics.com/altcoins/ethereum-foundation-bn254-flaw-tornado-cash-withdrawal-312821) |
| T1566 | Phishing | [Source 10](https://cartademexico.com/nota/lazarus-y-la-doctrina-norcoreana-de-disuasion-1) |
| T1566 | Phishing | [Source 12](https://en.coin-turk.com/abu-dhabi-court-sets-six-week-window-in-binance-hack-asset-recovery-case/) |

## Outlook

[ANALYST WRITES]

## IOC Appendix

| Type | Value | Source |
| --- | --- | --- |
| DOMAIN | `api[.]masscan[.]cloud` | [Source 2](https://dev.to/bhavik168/npm-supply-chain-attacks-2025-2026-the-list-and-what-to-do-3a8k) |
| DOMAIN | `aviatrix[.]ai` | [Source 8](https://intel.threadlinqs.com/threat/TL-2026-7329) |
| DOMAIN | `bhavikmehta[.]dev` | [Source 2](https://dev.to/bhavik168/npm-supply-chain-attacks-2025-2026-the-list-and-what-to-do-3a8k) |
| DOMAIN | `cirg[.]org` | [Source 8](https://intel.threadlinqs.com/threat/TL-2026-7329) |
| DOMAIN | `esentire[.]com` | [Source 8](https://intel.threadlinqs.com/threat/TL-2026-7329) |
| DOMAIN | `filev2[.]getsession[.]org` | [Source 2](https://dev.to/bhavik168/npm-supply-chain-attacks-2025-2026-the-list-and-what-to-do-3a8k) |
| DOMAIN | `industrialcyber[.]co` | [Source 8](https://intel.threadlinqs.com/threat/TL-2026-7329) |
| DOMAIN | `mlnmlnnrdhcaddwll4zqvfd2vyqsgtgj473gjoehwna2v4sizdukheyd[.]onion` | [Source 8](https://intel.threadlinqs.com/threat/TL-2026-7329) |
| DOMAIN | `npmjs[.]com` | [Source 2](https://dev.to/bhavik168/npm-supply-chain-attacks-2025-2026-the-list-and-what-to-do-3a8k) |
| DOMAIN | `unit42[.]paloaltonetworks[.]com` | [Source 9](https://zerohour.day/item/2d161c5f333f2d8b7b8eead46cb07e7786453515) |
| IPV4 | `51[.]89[.]50[.]152` | [Source 8](https://intel.threadlinqs.com/threat/TL-2026-7329) |
| SHA256 | `45bff0df2c408b3f589aed984cc331b617021ecbea57171dac719b5f545f5e8d` | [Source 8](https://intel.threadlinqs.com/threat/TL-2026-7329) |
| SHA256 | `4ed176edb75ae2114cda8cfb3f83ac2ecdc4476fa1ef30ad8c81a54c0a223a29` | [Source 8](https://intel.threadlinqs.com/threat/TL-2026-7329) |
| SHA256 | `6ccacb7567b6c0bd2ca8e68ff59d5ef21e8f47fc1af70d4d88a421f1fc5280fc` | [Source 8](https://intel.threadlinqs.com/threat/TL-2026-7329) |
| URL | `hxxps://decrypt[.]co/384656/tornado-cash-users-told-to-calmly-withdraw-as-ethereum-foundation-flags-bn254-flaw` | [Source 5](https://gazewire.com/economy/fintech-and-crypto/ethereum-foundation-flags-bn254-curve-as-insecure-urges-tornado-cash-withdrawals) |
| URL | `hxxps://safefoundation[.]org/blog/safe-ecosystem-foundation-statement` | [Source 7](https://nhimg.org/bybit-hack-beginners-guide) |
| URL | `hxxps://thehackernews[.]com/2025/03/safewallet-confirms-north-korean[.]html` | [Source 7](https://nhimg.org/bybit-hack-beginners-guide) |
| URL | `hxxps://www[.]bybit[.]com/en/press/post/bybit-confirms-security-integrity-amid-safe-wallet-incident-no-compromise-in-infrastructure-blt9986889e919da8d2` | [Source 7](https://nhimg.org/bybit-hack-beginners-guide) |
| URL | `hxxps://www[.]cisa[.]gov/news-events/analysis-reports/ar21-126b` | [Source 8](https://intel.threadlinqs.com/threat/TL-2026-7329) |
| URL | `hxxps://www[.]eluniversal[.]com[.]mx/mundo/lazarus-y-la-doctrina-norcoreana-de-disuasion/` | [Source 10](https://cartademexico.com/nota/lazarus-y-la-doctrina-norcoreana-de-disuasion-1) |
| URL | `hxxps://www[.]ic3[.]gov/PSA/2025/PSA250226` | [Source 7](https://nhimg.org/bybit-hack-beginners-guide) |
| URL | `hxxps://www[.]rapid7[.]com/blog/post/tr-kyber-ransomware-double-trouble-windows-esxi-attacks-explained/` | [Source 8](https://intel.threadlinqs.com/threat/TL-2026-7329) |
| URL | `hxxps://www[.]sygnia[.]co/blog/sygnia-investigation-bybit-hack/` | [Source 7](https://nhimg.org/bybit-hack-beginners-guide) |

## Sources

1. [Perspectives on the Cryptographic Threat Horizon](https://unit42.paloaltonetworks.com/cryptographic-threat-horizon/)
2. [npm Supply Chain Attacks 2025-2026: The List and What to Do](https://dev.to/bhavik168/npm-supply-chain-attacks-2025-2026-the-list-and-what-to-do-3a8k)
3. [Ethereum Foundation Warns Tornado Cash Users to Withdraw Funds After BN254 Deemed Insecure](https://news.ssbcrack.com/ethereum-foundation-warns-tornado-cash-users-to-withdraw-funds-after-bn254-deemed-insecure/)
4. [Ethereum Foundation Flags BN254 Flaw, Urges Withdrawals](https://thecurrencyanalytics.com/altcoins/ethereum-foundation-bn254-flaw-tornado-cash-withdrawal-312821)
5. [Ethereum Foundation Warns BN254 Insecure, Tornado Cash Users Urged to Withdraw — GazeWire](https://gazewire.com/economy/fintech-and-crypto/ethereum-foundation-flags-bn254-curve-as-insecure-urges-tornado-cash-withdrawals)
6. [Detecting MITRE ATT&amp;CK T1562.001: Impairing Defenses](https://forokd.com/understanding-and-detecting-mitre-attck-t1562-001/)
7. [The Bybit Hack for Beginners: $1.5bn Crypto Theft](https://nhimg.org/bybit-hack-beginners-guide)
8. [Cryptographic Threat Horizon: Post-Quantum Crypto Adoption by Ransomware/APT Actors and Harvest-Now-Decrypt-Later Risk \(Unit 42\)](https://intel.threadlinqs.com/threat/TL-2026-7329)
9. [Anthropic lattice attack called impractical against current ML-KEM](https://zerohour.day/item/2d161c5f333f2d8b7b8eead46cb07e7786453515)
10. [Lazarus y la doctrina norcoreana de disuasión](https://cartademexico.com/nota/lazarus-y-la-doctrina-norcoreana-de-disuasion-1)
11. [ApeChain Halts After $9.9M Theft as POTS Money and DiversiFi Also Suffer Exploits](https://mallory.ai/stories/01a23d87-2458-7750-b53d-fa5fea869477)
12. [Abu Dhabi court sets six-week window in Binance hack asset recovery case](https://en.coin-turk.com/abu-dhabi-court-sets-six-week-window-in-binance-hack-asset-recovery-case/)

## AI Note

- Articles collected: 149
- Articles kept: 12
- Model errors: 30
- Technique IDs dropped: 1
- Incomplete source coverage: Brave Search
- Article pages unavailable, publisher-supplied feed text reviewed: 1

[ANALYST WRITES] What did the tool get wrong?
