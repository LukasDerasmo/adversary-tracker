---
title: Lazarus Group weekly assessment — 2026-12-07
date: '2026-12-07'
summary: 'Weekly reporting on Lazarus Group. New articles retained: 3.'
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
- “As of November 9, 2026, Microsoft Threat Intelligence investigated a software supply chain compromise affecting Q-Dir and DesktopOK, applications developed by SoftwareOK.” [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/)
- “The altered files launch the legitimate application as cover while silently installing DeviceSync, a Python-based remote access trojan \(RAT\).” [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/)
- “Microsoft Defender investigations identified persistence and recurring command-and-control \(C2\) communication, with attackers using the Python RAT for system discovery and searches for AI and machine-learning software.” [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/)
- “On some devices, attackers also deployed a separate native backdoor that maintained its own C2 connections and supported plugin execution, extending the intrusion beyond the Python agent.” [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/)
- “Microsoft investigated an intrusion at an internet service provider where rapid, adaptive activity across Linux systems was consistent with AI-assisted orchestration.” [Source 3](https://www.microsoft.com/en-us/security/blog/2026/12/01/threat-actors-use-ai-assisted-framework-to-target-linux-systems-cyberstrike/)
- “About seven minutes after the first recovered command, the operation queried subscriber records; within 13 minutes, it uploaded PHP shells to three peer servers, and it later configured an internal relay after direct outbound connections failed.” [Source 3](https://www.microsoft.com/en-us/security/blog/2026/12/01/threat-actors-use-ai-assisted-framework-to-target-linux-systems-cyberstrike/)
- “Beyond the ISP intrusion, Microsoft has observed seven additional intrusions that share a common task-ID naming and shell command patterns along with high-tempo, iterative tradecraft.” [Source 3](https://www.microsoft.com/en-us/security/blog/2026/12/01/threat-actors-use-ai-assisted-framework-to-target-linux-systems-cyberstrike/)

| ID | Name | Source |
| --- | --- | --- |
| T1059.001 | PowerShell | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) |
| T1059.003 | Windows Command Shell | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) |
| T1090 | Proxy | [Source 3](https://www.microsoft.com/en-us/security/blog/2026/12/01/threat-actors-use-ai-assisted-framework-to-target-linux-systems-cyberstrike/) |
| T1140 | Deobfuscate/Decode Files or Information | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) |
| T1505.003 | Web Shell | [Source 3](https://www.microsoft.com/en-us/security/blog/2026/12/01/threat-actors-use-ai-assisted-framework-to-target-linux-systems-cyberstrike/) |
| T1534 | Internal Spearphishing | [Source 3](https://www.microsoft.com/en-us/security/blog/2026/12/01/threat-actors-use-ai-assisted-framework-to-target-linux-systems-cyberstrike/) |
| T1547.001 | Registry Run Keys / Startup Folder | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) |
| T1573 | Encrypted Channel | [Source 1](https://unit42.paloaltonetworks.com/cryptographic-threat-horizon/) |
| T1588.002 | Tool | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) |

## Outlook

[ANALYST WRITES]

## IOC Appendix

| Type | Value | Source |
| --- | --- | --- |
| DOMAIN | `c1a2[.]top` | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) |
| DOMAIN | `cloudfronts[.]top` | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) |
| DOMAIN | `db[.]inc` | [Source 3](https://www.microsoft.com/en-us/security/blog/2026/12/01/threat-actors-use-ai-assisted-framework-to-target-linux-systems-cyberstrike/) |
| DOMAIN | `internet-money[.]xyz` | [Source 3](https://www.microsoft.com/en-us/security/blog/2026/12/01/threat-actors-use-ai-assisted-framework-to-target-linux-systems-cyberstrike/) |
| DOMAIN | `mail[.]c1a2[.]top` | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) |
| DOMAIN | `mlq[.]ai` | [Source 1](https://unit42.paloaltonetworks.com/cryptographic-threat-horizon/) |
| DOMAIN | `ntfy[.]sh` | [Source 3](https://www.microsoft.com/en-us/security/blog/2026/12/01/threat-actors-use-ai-assisted-framework-to-target-linux-systems-cyberstrike/) |
| IPV4 | `2[.]26[.]80[.]51` | [Source 3](https://www.microsoft.com/en-us/security/blog/2026/12/01/threat-actors-use-ai-assisted-framework-to-target-linux-systems-cyberstrike/) |
| IPV4 | `47[.]238[.]130[.]37` | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) |
| IPV4 | `47[.]238[.]204[.]139` | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) |
| IPV4 | `47[.]239[.]64[.]37` | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) |
| IPV4 | `78[.]47[.]123[.]137` | [Source 3](https://www.microsoft.com/en-us/security/blog/2026/12/01/threat-actors-use-ai-assisted-framework-to-target-linux-systems-cyberstrike/) |
| IPV4 | `8[.]210[.]203[.]136` | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) |
| IPV4 | `8[.]210[.]20[.]147` | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) |
| IPV4 | `8[.]210[.]69[.]51` | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) |
| SHA256 | `1b7b7947527a05f0fae268b16894440549c2dd512d421a06960e27b5fb1d5fa0` | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) |
| SHA256 | `1e94b4d50d9d10e20b509d4606c7ca0b35d35c6d7f0bf24242c4050c238e054d` | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) |
| SHA256 | `2035d4fd9474e8f765ea23b16b748018c0001cdd82e68991b768d7d4b654ce55` | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) |
| SHA256 | `288ec3ce9379e2f29f246d2fb1286bdf95c4dade99d6b037ead18db35b2a859c` | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) |
| SHA256 | `2d382bd5998d06dc6a7ab111c077e4468c6d7694af94933f869976115f8e139c` | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) |
| SHA256 | `393d2f9f05affa88aaa19f29f041d28fe5c3e1fc2fd84c76d1e2f1aa6da74a83` | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) |
| SHA256 | `434b67dd403c74752b336fbb4fc94ee3a6fb615168e3fd31baea71d1a356ecd8` | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) |
| SHA256 | `4b2097d8cbec7d29068111628a7689941c047fcf5478ab0796b9638979c2a535` | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) |
| SHA256 | `551e5744b24019f016f9ee8dd3a2c00429da587b20321abaef55c18c0a655a5d` | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) |
| SHA256 | `5b43284e48edee4acbab49bc5a68eb21d3a369a058d859689b6a5dd2042a5e2a` | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) |
| SHA256 | `7524fcf3ffc44fc2e9a53af761c2a308edac31d02df3dfb1a4b57504243aec48` | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) |
| SHA256 | `7afa1e77c115eaa7798237039fde67c8a69686e7d9a4034a8df54aff2d1a126d` | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) |
| SHA256 | `7b4d5c4ab6db6ccdd0a0ad40d4177c85e7c1daa7c58b691303ff9608e8397b6c` | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) |
| SHA256 | `8ac6901a941788ab9675a9ec9bebdbc00074cb76f19a7d84c2e1b0ddbcee4f48` | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) |
| SHA256 | `8c172c421129bda890b504e89d1bb72af477be9896b22a576920c050442b4a04` | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) |
| SHA256 | `9c70b61a4c0da2dd6d8c998a52c7b60c9d4005e2e36e658e94af9f18fb4f13f1` | [Source 3](https://www.microsoft.com/en-us/security/blog/2026/12/01/threat-actors-use-ai-assisted-framework-to-target-linux-systems-cyberstrike/) |
| SHA256 | `b45ba4a1d9a25116b94e95ef48d63fffda7d77bd358d17d74c7575ce39986b84` | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) |
| SHA256 | `b64997b57f3b9459fef2ba8d5ab5826a72b1532937c8f9104d63c9f5d5266924` | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) |
| SHA256 | `bdbbe28cde3dee061536e524bc2a14316015db0c958cad83023790d32a4f8d99` | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) |
| SHA256 | `be30ca3f9298487611dd1d689d963665d8a74e494ad22006b6257518acf8ca44` | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) |
| SHA256 | `c12651f2988bb5e05afd1f4b1e6bce618111a4703f1aadc006bfacc6ac7e1d90` | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) |
| SHA256 | `c41bd9eefd7a63fa329b24144a3483abac012ebc11bd5606b6c8295251d46422` | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) |
| SHA256 | `ca512d73d5b91f415342e8dfd98aaacb8125cbd448ef95e784af64ab45705ff6` | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) |
| SHA256 | `cf9e2433540d0b8ae8c9f4c9d5f11770343d413c1cfb201c5edae7155f88585a` | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) |
| SHA256 | `d1a2cf8882c254156848f4a12b6c6837a3cf0e460f876c6f8b00d32a1560640a` | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) |
| SHA256 | `ee782d990bdeb1d8dd12ad36f1202f8810c63be92a56ad382ba8f117a5c05be3` | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) |
| SHA256 | `efff67d3ac9fc5f70710c3d915f58c1e9a35ad86a3bc9f716ba72533f13ee1a1` | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) |
| SHA256 | `f96cab94d9f0e0000dfef8b9fce16bcefd23679443cc8ba8f7811a55ea5799ec` | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) |
| SHA256 | `ff4ec1cca4746e33d1205ed434e1e2ac9cee71fec477b032f56d3bde577626d2` | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) |
| URL | `hxxps://mail[.]c1a2[.]top/dl/7zr[.]exe` | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) |
| URL | `hxxps://mail[.]c1a2[.]top/dl/dsv2_py39_agent[.]7z` | [Source 2](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/) |

## Sources

1. [Perspectives on the Cryptographic Threat Horizon](https://unit42.paloaltonetworks.com/cryptographic-threat-horizon/)
2. [Unpacking the SoftwareOK attack chain: A Python RAT and native backdoor](https://www.microsoft.com/en-us/security/blog/2026/12/02/unpacking-the-softwareok-attack-chain-a-python-rat-and-native-backdoor/)
3. [Threat actors use AI-assisted framework to target Linux systems](https://www.microsoft.com/en-us/security/blog/2026/12/01/threat-actors-use-ai-assisted-framework-to-target-linux-systems-cyberstrike/)

## AI Note

- Articles collected: 37
- Articles kept: 3
- Model errors: 0
- Technique IDs dropped: 0
- Incomplete source coverage: CISA Advisories
- Article pages unavailable, publisher-supplied feed text reviewed: 2

[ANALYST WRITES] What did the tool get wrong?
