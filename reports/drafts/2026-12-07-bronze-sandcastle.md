---
title: Bronze Sandcastle weekly assessment — 2026-12-07
date: '2026-12-07'
summary: 'Weekly reporting on Bronze Sandcastle. New articles retained: 15.'
tags:
- threat-intelligence
- bronze-sandcastle
draft: true
---

## Bottom Line Up Front

[ANALYST WRITES]

## Key Judgments

[ANALYST WRITES]

Confidence scale — low / moderate / high.

## What's New This Week

- “In a follow-up report published on December 2, 2026, Apiiro said it identified 80,409 espionage commands sent via GitHub and against victims in 23 countries from two years of operations using the GitDoor backdoor.” [Source 1](https://thehackernews.com/2026/12/github-commit-history-exposes-80409.html)
- “A Chinese-speaking, PRC-aligned actor \(tracked by Sophos as Bronze Sandcastle, exposed by Kaspersky as Operation ShadowCloud\) has run a roughly two-year espionage campaign against government and political targets in Asia, Africa, Latin America and elsewhere.” [Source 2](https://intel.threadlinqs.com/threat/TL-2026-7406)
- “A high-severity flaw in the Acronis Backup plugin for cPanel and Plesk, tracked as CVE-2026-87887, is already under active attack and has been added to CISA’s Known Exploited Vulnerabilities catalog.” [Source 3](https://www.cyware.com/resources/threat-briefings/daily-threat-briefing/cyware-daily-threat-intelligence-december-04-2026)
- “Inc Ransomware is pressuring Nvidia after claiming to have stolen 650GB of internal data, including chip software, technology roadmaps, and partner details spanning from 2019 to 2026.” [Source 3](https://www.cyware.com/resources/threat-briefings/daily-threat-briefing/cyware-daily-threat-intelligence-december-04-2026)
- “It abused Microsoft SharePoint, GitHub and Ably to hide command-and-control traffic, posting instructions for infected machines, deleting them hours later, and reporting results through separate repositories.” [Source 4](https://thefactum.ai/articles/c268f9e8-c063-4813-b94b-215e43f450ec)
- “Apiiro indicates that the group has targeted various sectors including government entities, private organizations, and military installations.” [Source 5](https://infinitebrief.com/blog/chinese-espionage-campaign-github-data)
- “Between October 10 and 22, 2026, the group tested GitLab as a fallback C2 channel.” [Source 8](https://gazewire.com/technology-innovation/cybersecurity/github-commit-history-reveals-80-000-espionage-commands-in-two-year-chinese-linked-operation)
- “An operation dubbed MIOU uses fake “MCP servers” on GitHub to lure users of AI coding agents such as Claude and Cursor, posing as tooling for the Lighter and Aster crypto exchanges, according to Cyware’s December 4 briefing, citing reporting by The Hacker News.” [Source 9](https://que.com/operation-shadowcloud-the-espionage-campaign-that-turned-github-into-a-two-year-spy-network/)

| ID | Name | Source |
| --- | --- | --- |
| T1003.001 | LSASS Memory | [Source 2](https://intel.threadlinqs.com/threat/TL-2026-7406) |
| T1003.002 | Security Account Manager | [Source 2](https://intel.threadlinqs.com/threat/TL-2026-7406) |
| T1003.003 | NTDS | [Source 2](https://intel.threadlinqs.com/threat/TL-2026-7406) |
| T1027 | Obfuscated Files or Information | [Source 2](https://intel.threadlinqs.com/threat/TL-2026-7406) |
| T1027.007 | Dynamic API Resolution | [Source 2](https://intel.threadlinqs.com/threat/TL-2026-7406) |
| T1053.005 | Scheduled Task | [Source 2](https://intel.threadlinqs.com/threat/TL-2026-7406) |
| T1053.005 | Scheduled Task | [Source 12](https://www.spectrum.security/threats/gitdoor-decoded-espionage-tasking) |
| T1053.005 | Scheduled Task | [Source 13](https://cybersecuritynews.com/chinese-espionage-commands-exposed/) |
| T1055 | Process Injection | [Source 2](https://intel.threadlinqs.com/threat/TL-2026-7406) |
| T1056.001 | Keylogging | [Source 2](https://intel.threadlinqs.com/threat/TL-2026-7406) |
| T1057 | Process Discovery | [Source 2](https://intel.threadlinqs.com/threat/TL-2026-7406) |
| T1059.001 | PowerShell | [Source 14](https://fosswire.org/news/apiiro-finds-80409-espionage-commands-hidden-in-public-githu) |
| T1059.003 | Windows Command Shell | [Source 2](https://intel.threadlinqs.com/threat/TL-2026-7406) |
| T1068 | Exploitation for Privilege Escalation | [Source 2](https://intel.threadlinqs.com/threat/TL-2026-7406) |
| T1068 | Exploitation for Privilege Escalation | [Source 15](https://www.techjuice.pk/github-espionage-commands-operation-shadowcloud-chinese-hackers/) |
| T1070.004 | File Deletion | [Source 2](https://intel.threadlinqs.com/threat/TL-2026-7406) |
| T1070.004 | File Deletion | [Source 12](https://www.spectrum.security/threats/gitdoor-decoded-espionage-tasking) |
| T1071.001 | Web Protocols | [Source 12](https://www.spectrum.security/threats/gitdoor-decoded-espionage-tasking) |
| T1071.001 | Web Protocols | [Source 15](https://www.techjuice.pk/github-espionage-commands-operation-shadowcloud-chinese-hackers/) |
| T1078 | Valid Accounts | [Source 3](https://www.cyware.com/resources/threat-briefings/daily-threat-briefing/cyware-daily-threat-intelligence-december-04-2026) |
| T1078 | Valid Accounts | [Source 10](https://www.scworld.com/brief/operation-shadowcloud-espionage-campaign-utilizes-github-for-command-and-control) |
| T1102 | Web Service | [Source 1](https://thehackernews.com/2026/12/github-commit-history-exposes-80409.html) |
| T1102 | Web Service | [Source 4](https://thefactum.ai/articles/c268f9e8-c063-4813-b94b-215e43f450ec) |
| T1102 | Web Service | [Source 5](https://infinitebrief.com/blog/chinese-espionage-campaign-github-data) |
| T1102 | Web Service | [Source 6](https://mallory.ai/stories/01a23ce1-955e-7315-b550-ed19693f2ea4) |
| T1102 | Web Service | [Source 7](https://www.securityweek.com/github-history-exposes-two-years-of-chinese-espionage-orders/) |
| T1102 | Web Service | [Source 8](https://gazewire.com/technology-innovation/cybersecurity/github-commit-history-reveals-80-000-espionage-commands-in-two-year-chinese-linked-operation) |
| T1102 | Web Service | [Source 9](https://que.com/operation-shadowcloud-the-espionage-campaign-that-turned-github-into-a-two-year-spy-network/) |
| T1102 | Web Service | [Source 10](https://www.scworld.com/brief/operation-shadowcloud-espionage-campaign-utilizes-github-for-command-and-control) |
| T1102 | Web Service | [Source 12](https://www.spectrum.security/threats/gitdoor-decoded-espionage-tasking) |
| T1102 | Web Service | [Source 14](https://fosswire.org/news/apiiro-finds-80409-espionage-commands-hidden-in-public-githu) |
| T1102.001 | Dead Drop Resolver | [Source 8](https://gazewire.com/technology-innovation/cybersecurity/github-commit-history-reveals-80-000-espionage-commands-in-two-year-chinese-linked-operation) |
| T1102.001 | Dead Drop Resolver | [Source 11](https://dev.to/aiza-hextyx/operation-shadowcloud-a-technical-deep-dive-into-github-based-c2-cloud-identity-abuse-and-the-4a31) |
| T1102.001 | Dead Drop Resolver | [Source 13](https://cybersecuritynews.com/chinese-espionage-commands-exposed/) |
| T1140 | Deobfuscate/Decode Files or Information | [Source 15](https://www.techjuice.pk/github-espionage-commands-operation-shadowcloud-chinese-hackers/) |
| T1219 | Remote Access Tools | [Source 15](https://www.techjuice.pk/github-espionage-commands-operation-shadowcloud-chinese-hackers/) |
| T1484 | Domain or Tenant Policy Modification | [Source 7](https://www.securityweek.com/github-history-exposes-two-years-of-chinese-espionage-orders/) |
| T1567.002 | Exfiltration to Cloud Storage | [Source 12](https://www.spectrum.security/threats/gitdoor-decoded-espionage-tasking) |
| T1588 | Obtain Capabilities | [Source 10](https://www.scworld.com/brief/operation-shadowcloud-espionage-campaign-utilizes-github-for-command-and-control) |

## Outlook

[ANALYST WRITES]

## IOC Appendix

| Type | Value | Source |
| --- | --- | --- |
| CVE | `CVE-2026-136858` | [Source 3](https://www.cyware.com/resources/threat-briefings/daily-threat-briefing/cyware-daily-threat-intelligence-december-04-2026) |
| CVE | `CVE-2026-136858` | [Source 9](https://que.com/operation-shadowcloud-the-espionage-campaign-that-turned-github-into-a-two-year-spy-network/) |
| CVE | `CVE-2026-139281` | [Source 3](https://www.cyware.com/resources/threat-briefings/daily-threat-briefing/cyware-daily-threat-intelligence-december-04-2026) |
| CVE | `CVE-2026-139281` | [Source 9](https://que.com/operation-shadowcloud-the-espionage-campaign-that-turned-github-into-a-two-year-spy-network/) |
| CVE | `CVE-2026-42980` | [Source 1](https://thehackernews.com/2026/12/github-commit-history-exposes-80409.html) |
| CVE | `CVE-2026-42980` | [Source 2](https://intel.threadlinqs.com/threat/TL-2026-7406) |
| CVE | `CVE-2026-42980` | [Source 8](https://gazewire.com/technology-innovation/cybersecurity/github-commit-history-reveals-80-000-espionage-commands-in-two-year-chinese-linked-operation) |
| CVE | `CVE-2026-42980` | [Source 15](https://www.techjuice.pk/github-espionage-commands-operation-shadowcloud-chinese-hackers/) |
| CVE | `CVE-2026-87887` | [Source 3](https://www.cyware.com/resources/threat-briefings/daily-threat-briefing/cyware-daily-threat-intelligence-december-04-2026) |
| CVE | `CVE-2026-87887` | [Source 9](https://que.com/operation-shadowcloud-the-espionage-campaign-that-turned-github-into-a-two-year-spy-network/) |
| DOMAIN | `ably[.]io` | [Source 2](https://intel.threadlinqs.com/threat/TL-2026-7406) |
| DOMAIN | `ably[.]net` | [Source 2](https://intel.threadlinqs.com/threat/TL-2026-7406) |
| DOMAIN | `api[.]github[.]com` | [Source 1](https://thehackernews.com/2026/12/github-commit-history-exposes-80409.html) |
| DOMAIN | `api[.]github[.]com` | [Source 2](https://intel.threadlinqs.com/threat/TL-2026-7406) |
| DOMAIN | `api[.]github[.]com` | [Source 12](https://www.spectrum.security/threats/gitdoor-decoded-espionage-tasking) |
| DOMAIN | `blog[.]adafruit[.]com` | [Source 14](https://fosswire.org/news/apiiro-finds-80409-espionage-commands-hidden-in-public-githu) |
| DOMAIN | `buildersemp[.]sharepoint[.]com` | [Source 2](https://intel.threadlinqs.com/threat/TL-2026-7406) |
| DOMAIN | `cskautogo[.]sharepoint[.]com` | [Source 2](https://intel.threadlinqs.com/threat/TL-2026-7406) |
| DOMAIN | `ekmt[.]tw` | [Source 2](https://intel.threadlinqs.com/threat/TL-2026-7406) |
| DOMAIN | `file[.]io` | [Source 2](https://intel.threadlinqs.com/threat/TL-2026-7406) |
| DOMAIN | `github[.]com` | [Source 1](https://thehackernews.com/2026/12/github-commit-history-exposes-80409.html) |
| DOMAIN | `gitlab[.]com` | [Source 1](https://thehackernews.com/2026/12/github-commit-history-exposes-80409.html) |
| DOMAIN | `gofile[.]io` | [Source 2](https://intel.threadlinqs.com/threat/TL-2026-7406) |
| DOMAIN | `graph[.]microsoft[.]com` | [Source 2](https://intel.threadlinqs.com/threat/TL-2026-7406) |
| DOMAIN | `hexnode[.]com` | [Source 2](https://intel.threadlinqs.com/threat/TL-2026-7406) |
| DOMAIN | `login[.]microsoftonline[.]com` | [Source 2](https://intel.threadlinqs.com/threat/TL-2026-7406) |
| DOMAIN | `raw[.]githubusercontent[.]com` | [Source 1](https://thehackernews.com/2026/12/github-commit-history-exposes-80409.html) |
| DOMAIN | `rest[.]ably[.]io` | [Source 12](https://www.spectrum.security/threats/gitdoor-decoded-espionage-tasking) |
| DOMAIN | `secnews[.]gr` | [Source 2](https://intel.threadlinqs.com/threat/TL-2026-7406) |
| DOMAIN | `sharepoint[.]read` | [Source 11](https://dev.to/aiza-hextyx/operation-shadowcloud-a-technical-deep-dive-into-github-based-c2-cloud-identity-abuse-and-the-4a31) |
| IPV4 | `27[.]102[.]66[.]162` | [Source 2](https://intel.threadlinqs.com/threat/TL-2026-7406) |
| URL | `hxxps://MAJ[.]COM` | [Source 9](https://que.com/operation-shadowcloud-the-espionage-campaign-that-turned-github-into-a-two-year-spy-network/) |
| URL | `hxxps://api[.]github[.]com/repos/LatonyCharnleyaW` | [Source 2](https://intel.threadlinqs.com/threat/TL-2026-7406) |
| URL | `hxxps://apiiro[.]com/blog/gitdoor` | [Source 11](https://dev.to/aiza-hextyx/operation-shadowcloud-a-technical-deep-dive-into-github-based-c2-cloud-identity-abuse-and-the-4a31) |
| URL | `hxxps://dl[.]acronis[.]com/u/ci/cpanel/stable/rpm/acronis-backup-cpanel-1[.]9[.]3-1031[.]el7[.]x86_64[.]rpm` | [Source 3](https://www.cyware.com/resources/threat-briefings/daily-threat-briefing/cyware-daily-threat-intelligence-december-04-2026) |
| URL | `hxxps://learn[.]microsoft[.]com/en-us/graph/overview` | [Source 11](https://dev.to/aiza-hextyx/operation-shadowcloud-a-technical-deep-dive-into-github-based-c2-cloud-identity-abuse-and-the-4a31) |
| URL | `hxxps://modelcontextprotocol[.]io/` | [Source 11](https://dev.to/aiza-hextyx/operation-shadowcloud-a-technical-deep-dive-into-github-based-c2-cloud-identity-abuse-and-the-4a31) |
| URL | `hxxps://securelist[.]com/operation-shadowcloud-gitdoor/122004/` | [Source 2](https://intel.threadlinqs.com/threat/TL-2026-7406) |
| URL | `hxxps://securelist[.]com/operation-shadowcloud-gitdoor/122004/` | [Source 11](https://dev.to/aiza-hextyx/operation-shadowcloud-a-technical-deep-dive-into-github-based-c2-cloud-identity-abuse-and-the-4a31) |
| URL | `hxxps://securelist[.]com/operation-shadowcloud-graphdoor/122005/` | [Source 11](https://dev.to/aiza-hextyx/operation-shadowcloud-a-technical-deep-dive-into-github-based-c2-cloud-identity-abuse-and-the-4a31) |
| URL | `hxxps://t[.]co/A3FdwAOTcuOpen` | [Source 6](https://mallory.ai/stories/01a23ce1-955e-7315-b550-ed19693f2ea4) |
| URL | `hxxps://t[.]co/xhHTzn8vMYOpen` | [Source 6](https://mallory.ai/stories/01a23ce1-955e-7315-b550-ed19693f2ea4) |
| URL | `hxxps://thehackernews[.]com/2026/12/github-commit-history-exposes-80409[.]html` | [Source 8](https://gazewire.com/technology-innovation/cybersecurity/github-commit-history-reveals-80-000-espionage-commands-in-two-year-chinese-linked-operation) |
| URL | `hxxps://www[.]hextyx[.]com/ai-agent-tool-security-mcp[.]html` | [Source 11](https://dev.to/aiza-hextyx/operation-shadowcloud-a-technical-deep-dive-into-github-based-c2-cloud-identity-abuse-and-the-4a31) |
| URL | `hxxps://www[.]hextyx[.]com/ai-runtime-security-immune-system[.]html` | [Source 11](https://dev.to/aiza-hextyx/operation-shadowcloud-a-technical-deep-dive-into-github-based-c2-cloud-identity-abuse-and-the-4a31) |
| URL | `hxxps://www[.]kaspersky[.]com/about/press-releases/kaspersky-operation-shadowcloud-targets-government-networks-across-asia-and-africa` | [Source 11](https://dev.to/aiza-hextyx/operation-shadowcloud-a-technical-deep-dive-into-github-based-c2-cloud-identity-abuse-and-the-4a31) |
| URL | `hxxps://www[.]securityweek[.]com/github-history-exposes-two-years-of-chinese-espionage-orders/` | [Source 4](https://thefactum.ai/articles/c268f9e8-c063-4813-b94b-215e43f450ec) |
| URL | `hxxps://www[.]securityweek[.]com/github-history-exposes-two-years-of-chinese-espionage-orders/` | [Source 11](https://dev.to/aiza-hextyx/operation-shadowcloud-a-technical-deep-dive-into-github-based-c2-cloud-identity-abuse-and-the-4a31) |
| URL | `hxxps://www[.]sophos[.]com/en-us/blog/bronze-sandcastle-deploys-modified-meterpreter-shells` | [Source 2](https://intel.threadlinqs.com/threat/TL-2026-7406) |
| URL | `hxxps://www[.]sophos[.]com/en-us/blog/bronze-sandcastle-deploys-modified-meterpreter-shells` | [Source 11](https://dev.to/aiza-hextyx/operation-shadowcloud-a-technical-deep-dive-into-github-based-c2-cloud-identity-abuse-and-the-4a31) |

## Sources

1. [GitHub Commit History Exposes 80,409 Espionage Commands From Chinese-Speaking Hackers](https://thehackernews.com/2026/12/github-commit-history-exposes-80409.html)
2. [Bronze Sandcastle / Operation ShadowCloud: GitDoor and GraphDoor Espionage Using Public GitHub Repositories, SharePoint and Ably for C2](https://intel.threadlinqs.com/threat/TL-2026-7406)
3. [Cyware Daily Threat Intelligence - December 04, 2026](https://www.cyware.com/resources/threat-briefings/daily-threat-briefing/cyware-daily-threat-intelligence-december-04-2026)
4. [Chinese-speaking cyber group hid 80,000 espionage commands in public GitHub histories](https://thefactum.ai/articles/c268f9e8-c063-4813-b94b-215e43f450ec)
5. [Chinese Espionage Campaign Uncovered with GitHub Data](https://infinitebrief.com/blog/chinese-espionage-campaign-github-data)
6. [Public GitHub History Exposes 80,409 Commands From China-Linked Espionage Campaign](https://mallory.ai/stories/01a23ce1-955e-7315-b550-ed19693f2ea4)
7. [GitHub History Exposes Two Years of Chinese Espionage Orders](https://www.securityweek.com/github-history-exposes-two-years-of-chinese-espionage-orders/)
8. [GitHub Commit History Exposes 80K Espionage Commands in ShadowCloud Campaign — GazeWire](https://gazewire.com/technology-innovation/cybersecurity/github-commit-history-reveals-80-000-espionage-commands-in-two-year-chinese-linked-operation)
9. [Operation ShadowCloud: The Espionage Campaign That Turned GitHub Into a Two-Year Spy Network](https://que.com/operation-shadowcloud-the-espionage-campaign-that-turned-github-into-a-two-year-spy-network/)
10. [Operation ShadowCloud espionage campaign utilizes GitHub for command-and-control](https://www.scworld.com/brief/operation-shadowcloud-espionage-campaign-utilizes-github-for-command-and-control)
11. [Operation ShadowCloud: A Technical Deep Dive Into GitHub-Based C2, Cloud Identity Abuse, and the Next AI Agent Supply-Chain Threat](https://dev.to/aiza-hextyx/operation-shadowcloud-a-technical-deep-dive-into-github-based-c2-cloud-identity-abuse-and-the-4a31)
12. [GitDoor decoded espionage tasking](https://www.spectrum.security/threats/gitdoor-decoded-espionage-tasking)
13. [80,409 Espionage Commands by Chinese-Speaking Hackers Exposed on GitHub](https://cybersecuritynews.com/chinese-espionage-commands-exposed/)
14. [Apiiro finds 80,409 espionage commands hidden in public GitHub commit history](https://fosswire.org/news/apiiro-finds-80409-espionage-commands-hidden-in-public-githu)
15. [GitHub Commit History Exposes 80,409 Espionage Commands](https://www.techjuice.pk/github-espionage-commands-operation-shadowcloud-chinese-hackers/)

## AI Note

- Articles collected: 144
- Articles kept: 15
- Model errors: 16
- Technique IDs dropped: 5
- Incomplete source coverage: Brave Search
- Article pages unavailable, publisher-supplied feed text reviewed: 1
- Skipped an article after two invalid model responses: https://hackersonlineclub.com/gitdoor-espionage-commands-decoded-github/

[ANALYST WRITES] What did the tool get wrong?
