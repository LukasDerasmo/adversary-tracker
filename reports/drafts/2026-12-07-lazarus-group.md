---
title: Lazarus Group weekly assessment — 2026-12-07
date: '2026-12-07'
summary: 'Weekly reporting on Lazarus Group. New articles retained: 14.'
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

- “During Operation FlashHole, North Korea’s Selective Pisces \(aka Lazarus Group, tracked by Unit 42 for espionage and network disruption\) wrapped its LPEClient malware delivery in ML-KEM-1024 alongside GOST and Threefish encryption to thwart network inspection tools.” [Source 1](https://unit42.paloaltonetworks.com/cryptographic-threat-horizon/)
- “By March 2026, Kyber ransomware brought hybrid CRYSTALS-Kyber encryption to Windows extortion, underscoring a clear reality: Threat actors across cybercrime and espionage are already deploying post-quantum tools while defenders debate migration timelines.” [Source 1](https://unit42.paloaltonetworks.com/cryptographic-threat-horizon/)
- “Government assessments and open-source intelligence show nation-state operators intercepting and archiving bulk encrypted traffic at internet transit hubs, undersea cables and telecom choke points.” [Source 1](https://unit42.paloaltonetworks.com/cryptographic-threat-horizon/)
- “In February 2025, the cryptocurrency exchange Bybit, based in Dubai, was hacked in what became the biggest crypto exchange theft to date.” [Source 2](https://en.wikipedia.org/wiki/Lazarus_Group)
- “Recent activity includes tailored phishing and social-engineering campaigns using fake résumés and portfolio sites aimed at South Korean organizations, as well as operations against South Korean software, construction, and communications-equipment manufacturing organizations.” [Source 3](https://mallory.ai/actors/019abb75-d1b0-74a8-b6fa-cf05e6f8cfaf)
- “Public reporting ties Lazarus and Lazarus-linked clusters to thefts from cryptocurrency bridges and exchanges, including major incidents attributed by investigators to North Korea-linked operators such as APT38.” [Source 3](https://mallory.ai/actors/019abb75-d1b0-74a8-b6fa-cf05e6f8cfaf)
- “Palo Alto Networks Unit 42 reviewed Anthropic’s Nov. 30, 2026 lattice-cryptography papers, produced with unreleased Claude models, and the 21-member Cryptography Incident Review Group assessment.” [Source 12](https://zerohour.day/item/2d161c5f333f2d8b7b8eead46cb07e7786453515)
- “Only one paper describes a “galactic” quantum method against structured lattices in ML-KEM and ML-DSA; both say it needs far more than 2^1,000 quantum steps and gives no advantage on today’s computers.” [Source 12](https://zerohour.day/item/2d161c5f333f2d8b7b8eead46cb07e7786453515)
- “Unit 42 also notes ransomware crews and North Korea’s Selective Pisces have already deployed post-quantum encryption.” [Source 12](https://zerohour.day/item/2d161c5f333f2d8b7b8eead46cb07e7786453515)

| ID | Name | Source |
| --- | --- | --- |
| T1070.006 | Timestomp | [Source 3](https://mallory.ai/actors/019abb75-d1b0-74a8-b6fa-cf05e6f8cfaf) |
| T1078 | Valid Accounts | [Source 11](https://www.cartademexico.com/nota/lazarus-y-la-doctrina-norcoreana-de-disuasion-1) |
| T1204 | User Execution | [Source 11](https://www.cartademexico.com/nota/lazarus-y-la-doctrina-norcoreana-de-disuasion-1) |
| T1486 | Data Encrypted for Impact | [Source 2](https://en.wikipedia.org/wiki/Lazarus_Group) |
| T1486 | Data Encrypted for Impact | [Source 12](https://zerohour.day/item/2d161c5f333f2d8b7b8eead46cb07e7786453515) |
| T1498 | Network Denial of Service | [Source 2](https://en.wikipedia.org/wiki/Lazarus_Group) |
| T1566 | Phishing | [Source 2](https://en.wikipedia.org/wiki/Lazarus_Group) |
| T1566 | Phishing | [Source 3](https://mallory.ai/actors/019abb75-d1b0-74a8-b6fa-cf05e6f8cfaf) |
| T1566 | Phishing | [Source 11](https://www.cartademexico.com/nota/lazarus-y-la-doctrina-norcoreana-de-disuasion-1) |
| T1566.004 | Spearphishing Voice | [Source 13](https://www.imperum.io/blog/threat-actors-types-apt-groups) |
| T1573 | Encrypted Channel | [Source 1](https://unit42.paloaltonetworks.com/cryptographic-threat-horizon/) |
| T1574.001 | DLL | [Source 3](https://mallory.ai/actors/019abb75-d1b0-74a8-b6fa-cf05e6f8cfaf) |
| T1621 | Multi-Factor Authentication Request Generation | [Source 13](https://www.imperum.io/blog/threat-actors-types-apt-groups) |

## Outlook

[ANALYST WRITES]

## IOC Appendix

| Type | Value | Source |
| --- | --- | --- |
| CVE | `CVE-2021-21551` | [Source 3](https://mallory.ai/actors/019abb75-d1b0-74a8-b6fa-cf05e6f8cfaf) |
| CVE | `CVE-2021-215516` | [Source 3](https://mallory.ai/actors/019abb75-d1b0-74a8-b6fa-cf05e6f8cfaf) |
| CVE | `CVE-2023-23397` | [Source 10](https://brandefense.io/knowledge-hub/apt-groups/) |
| CVE | `CVE-2024-381939` | [Source 3](https://mallory.ai/actors/019abb75-d1b0-74a8-b6fa-cf05e6f8cfaf) |
| CVE | `CVE-2025-49113` | [Source 3](https://mallory.ai/actors/019abb75-d1b0-74a8-b6fa-cf05e6f8cfaf) |
| CVE | `CVE-2025-4911311` | [Source 3](https://mallory.ai/actors/019abb75-d1b0-74a8-b6fa-cf05e6f8cfaf) |
| CVE | `CVE-2025-66376` | [Source 10](https://brandefense.io/knowledge-hub/apt-groups/) |
| CVE | `CVE-2026-102764` | [Source 10](https://brandefense.io/knowledge-hub/apt-groups/) |
| CVE | `CVE-2026-10961810` | [Source 3](https://mallory.ai/actors/019abb75-d1b0-74a8-b6fa-cf05e6f8cfaf) |
| CVE | `CVE-2026-10961910` | [Source 3](https://mallory.ai/actors/019abb75-d1b0-74a8-b6fa-cf05e6f8cfaf) |
| CVE | `CVE-2026-6882032` | [Source 3](https://mallory.ai/actors/019abb75-d1b0-74a8-b6fa-cf05e6f8cfaf) |
| DOMAIN | `attack[.]mitre[.]org` | [Source 13](https://www.imperum.io/blog/threat-actors-types-apt-groups) |
| DOMAIN | `baesystemsai[.]blogspot[.]co[.]uk` | [Source 2](https://en.wikipedia.org/wiki/Lazarus_Group) |
| DOMAIN | `crossexamined[.]org` | [Source 5](https://en.wikipedia.org/wiki/Lazarus_of_Bethany) |
| DOMAIN | `ebird[.]org` | [Source 4](https://en.wikipedia.org/wiki/Lazarus_taxon) |
| DOMAIN | `films[.]com` | [Source 14](https://en.wikipedia.org/wiki/Jedi) |
| DOMAIN | `finextra[.]com` | [Source 2](https://en.wikipedia.org/wiki/Lazarus_Group) |
| DOMAIN | `inverse[.]com` | [Source 14](https://en.wikipedia.org/wiki/Jedi) |
| DOMAIN | `lostandfoundnature[.]com` | [Source 4](https://en.wikipedia.org/wiki/Lazarus_taxon) |
| DOMAIN | `news[.]mongabay[.]com` | [Source 4](https://en.wikipedia.org/wiki/Lazarus_taxon) |
| DOMAIN | `phys[.]org` | [Source 4](https://en.wikipedia.org/wiki/Lazarus_taxon) |
| DOMAIN | `proofpoint[.]com` | [Source 2](https://en.wikipedia.org/wiki/Lazarus_Group) |
| DOMAIN | `recentlyextinctspecies[.]com` | [Source 4](https://en.wikipedia.org/wiki/Lazarus_taxon) |
| DOMAIN | `scyfilove[.]com` | [Source 14](https://en.wikipedia.org/wiki/Jedi) |
| DOMAIN | `searchforlostbirds[.]org` | [Source 4](https://en.wikipedia.org/wiki/Lazarus_taxon) |
| DOMAIN | `secureworks[.]com` | [Source 2](https://en.wikipedia.org/wiki/Lazarus_Group) |
| DOMAIN | `theecologist[.]org` | [Source 4](https://en.wikipedia.org/wiki/Lazarus_taxon) |
| DOMAIN | `themarysue[.]com` | [Source 14](https://en.wikipedia.org/wiki/Jedi) |
| DOMAIN | `threatpost[.]com` | [Source 2](https://en.wikipedia.org/wiki/Lazarus_Group) |
| DOMAIN | `unit42[.]paloaltonetworks[.]com` | [Source 12](https://zerohour.day/item/2d161c5f333f2d8b7b8eead46cb07e7786453515) |
| DOMAIN | `us-cert[.]cisa[.]gov` | [Source 2](https://en.wikipedia.org/wiki/Lazarus_Group) |
| DOMAIN | `www[.]cyberpolicy[.]com` | [Source 2](https://en.wikipedia.org/wiki/Lazarus_Group) |
| DOMAIN | `www[.]kaspersky[.]com` | [Source 2](https://en.wikipedia.org/wiki/Lazarus_Group) |
| DOMAIN | `www[.]marinespecies[.]org` | [Source 4](https://en.wikipedia.org/wiki/Lazarus_taxon) |
| DOMAIN | `www[.]rewild[.]org` | [Source 4](https://en.wikipedia.org/wiki/Lazarus_taxon) |
| DOMAIN | `www[.]riskbasedsecurity[.]com` | [Source 2](https://en.wikipedia.org/wiki/Lazarus_Group) |
| DOMAIN | `www[.]vatican[.]va` | [Source 5](https://en.wikipedia.org/wiki/Lazarus_of_Bethany) |
| URL | `hxxps://attack[.]mitre[.]org/groups/G0007/G0007-enterprise-layer[.]json` | [Source 10](https://brandefense.io/knowledge-hub/apt-groups/) |
| URL | `hxxps://raw[.]githubusercontent[.]com/BRANDEFENSE/threat-actor-dataset/main/data/apt-groups[.]csv` | [Source 10](https://brandefense.io/knowledge-hub/apt-groups/) |
| URL | `hxxps://www[.]eluniversal[.]com[.]mx/mundo/lazarus-y-la-doctrina-norcoreana-de-disuasion/` | [Source 11](https://www.cartademexico.com/nota/lazarus-y-la-doctrina-norcoreana-de-disuasion-1) |

## Sources

1. [Perspectives on the Cryptographic Threat Horizon](https://unit42.paloaltonetworks.com/cryptographic-threat-horizon/)
2. [Lazarus Group](https://en.wikipedia.org/wiki/Lazarus_Group)
3. [Lazarus](https://mallory.ai/actors/019abb75-d1b0-74a8-b6fa-cf05e6f8cfaf)
4. [Lazarus taxon](https://en.wikipedia.org/wiki/Lazarus_taxon)
5. [Lazarus of Bethany](https://en.wikipedia.org/wiki/Lazarus_of_Bethany)
6. [Lazarus \(British TV series\)](https://en.wikipedia.org/wiki/Lazarus_%28British_TV_series%29)
7. [Cronos: Lazarus DLC Is Finally Here. Here's Everything You Need to Know.](https://www.vice.com/en/article/cronos-lazarus-dlc-is-finally-here-heres-everything-you-need-to-know/)
8. [Cronos: Lazarus Wiki](https://cronoslazaruswiki.wiki/en)
9. [Labyrinth Chollima](https://www.crowdstrike.com/en-us/adversaries/labyrinth-chollima/)
10. [APT Groups List by Country and Sector - Brandefense](https://brandefense.io/knowledge-hub/apt-groups/)
11. [Lazarus y la doctrina norcoreana de disuasión](https://www.cartademexico.com/nota/lazarus-y-la-doctrina-norcoreana-de-disuasion-1)
12. [Anthropic lattice attack called impractical against current ML-KEM](https://zerohour.day/item/2d161c5f333f2d8b7b8eead46cb07e7786453515)
13. [Threat Actors: Types, APT Groups and What to Track \| Imperum \| Blog](https://www.imperum.io/blog/threat-actors-types-apt-groups)
14. [Jedi](https://en.wikipedia.org/wiki/Jedi)

## AI Note

- Articles collected: 187
- Articles kept: 14
- Model errors: 54
- Technique IDs dropped: 0
- Incomplete source coverage: Brave Search
- Article pages unavailable, publisher-supplied feed text reviewed: 1
- Skipped an article after two invalid model responses: https://en.wikipedia.org/wiki/2026\_Binance\_hack
- Skipped an article after two invalid model responses: https://en.wikipedia.org/wiki/Ed\_Craven
- Skipped an article after two invalid model responses: https://en.wikipedia.org/wiki/The\_Lazarus\_Project\_\(TV\_series\)
- Skipped an article after two invalid model responses: https://www.thexboxhub.com/in-cronos-lazarus-youll-discover-the-origins-of-the-warden/
- Skipped an article after two invalid model responses: https://en.wikipedia.org/wiki/2014\_Sony\_Pictures\_hack

[ANALYST WRITES] What did the tool get wrong?
