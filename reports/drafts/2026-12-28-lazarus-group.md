---
title: Lazarus Group weekly assessment — 2026-12-28
date: '2026-12-28'
summary: 'Reporting on Lazarus Group published in the 7 days before 2026-12-28. New
  articles retained: 16.'
tags:
- threat-intelligence
- lazarus-group
draft: true
---

## Bottom Line Up Front

Auto-filled: one sentence per story, copied word for word from its cited source. Edit before publishing.

- Lazarus Deploys Rewritten BLINDINGCAN With Tools to Decrypt Chrome and Edge Passwords: “Cybersecurity researchers have identified a new generation of a backdoor called BLINDINGCAN that has been put to use by the North Korea-linked Lazarus Group \(aka Hidden Cobra\), targeting a machine in Japan in November 2026.” [Source 1](https://thehackernews.com/2026/12/lazarus-deploys-rewritten-blindingcan.html)
- North Korean Hackers Used US AI in $400M Crypto Theft Scheme: “In an accompanying security advisory, the bureau attributed FaceStealer to state-sponsored hackers known by several names, including Sapphire Sleet, BlueNoroff and APT38.” [Source 7](https://crypto.news/binance-employees-north-korea-facestealer-crypto-hack/)
- North Korean Hackers Use Fake Teams Meetings to Steal Crypto Wallets From 1,900 Victims: “A North Korea-linked group tracked as Cloverworm \(aka BlueNoroff, Sapphire Sleet, APT38\) has used fake Microsoft Teams and Zoom meetings to compromise more than 1,900 people in over two dozen countries.” [Source 8](https://gbhackers.com/fake-microsoft-teams-calls/)

[ANALYST WRITES]

## Key Judgments

[ANALYST WRITES]

Confidence scale — low / moderate / high.

## What's New This Week

Covers articles published in the 7 days before 2026-12-28.

### Lazarus Deploys Rewritten BLINDINGCAN With Tools to Decrypt Chrome and Edge Passwords

- “Cybersecurity researchers have identified a new generation of a backdoor called BLINDINGCAN that has been put to use by the North Korea-linked Lazarus Group \(aka Hidden Cobra\), targeting a machine in Japan in November 2026.” [Source 1](https://thehackernews.com/2026/12/lazarus-deploys-rewritten-blindingcan.html)
- “In November 2026, a Lazarus Group intrusion in Japan revealed a sophisticated malware toolchain featuring a rewritten BLINDINGCAN backdoor with modern cryptographic and evasion techniques.” [Source 15](https://radar.offseq.com/threat/an-almost-complete-lazarus-attack-chain-new-sideloading-rewritten-blindingcan-plugins-da8de2c8f9605640)
- “The malware now uses X25519 instead of RSA-2048 to exchange keys, ChaCha20 instead of AES to encrypt sessions, LZMA instead of zlib to compress data, and libcurl instead of WinINet to handle network traffic.” [Source 4](https://securityaffairs.com/206492/cyber-warfare-2/lazarus-rewrites-blindingcan-backdoor-after-intrusion-in-japan.html)

Named in reporting: Lazarus Group; Lazarus; Hidden Cobra  
Sources (official, then research, then press): [Source 1](https://thehackernews.com/2026/12/lazarus-deploys-rewritten-blindingcan.html), [Source 4](https://securityaffairs.com/206492/cyber-warfare-2/lazarus-rewrites-blindingcan-backdoor-after-intrusion-in-japan.html), [Source 11](https://vuink.com/post/vogvzrf-d-dft/north-koreas-lazarus-hackers-target-chrome-edge-passwords-new-blindingcan-malware-98083)  
Also reported by: [Source 9](https://www.scworld.com/brief/north-korea-linked-lazarus-group-updates-blindingcan-backdoor), [Source 14](https://dev.to/strongthium/a-rebuilt-blindingcan-that-runs-netstat-and-whoami-without-a-process-2d21), [Source 15](https://radar.offseq.com/threat/an-almost-complete-lazarus-attack-chain-new-sideloading-rewritten-blindingcan-plugins-da8de2c8f9605640)  
ATT&CK: T1027, T1056.001, T1059, T1059.001, T1543.003, T1555.003, T1566.001 · IOCs: 14

### North Korean Hackers Used US AI in $400M Crypto Theft Scheme

- “In an accompanying security advisory, the bureau attributed FaceStealer to state-sponsored hackers known by several names, including Sapphire Sleet, BlueNoroff and APT38.” [Source 7](https://crypto.news/binance-employees-north-korea-facestealer-crypto-hack/)
- “North Korean hackers used American artificial intelligence services at nearly every stage of a cryptocurrency theft operation that combined stolen identities, secretly recorded webcam footage and fraudulent video meetings, according to an investigation published by The Wall Street Journal on December 25, 2026.” [Source 5](https://insight.tmcnet.com/insight/north-korean-hackers-used-us-ai-in-400m-crypto-theft-scheme-c5800d)
- “A new investigation has linked the compromise of at least five Binance employees' computers to a North Korean hacking campaign that the Federal Bureau of Investigation \(FBI\) says stole more than $400 million in cryptocurrency.” [Source 7](https://crypto.news/binance-employees-north-korea-facestealer-crypto-hack/)
- “Even though the FBI announced its disruption of FaceStealer infrastructure in November 2026 \(publishing its advisory on November 10\), servers tied to the campaign remained active until December 12, 2026, a 32-day persistence window during which the crew compromised more than 50 additional victims in the final week alone.” [Source 12](https://i10x.ai/news/north-korea-facestealer-four-us-ai-chatbots-400m-crypto-theft)

Named in reporting: Sapphire Sleet; FaceStealer; Sapphire Sleet, UNC1069, Stardust Chollima, APT38, and BlueNoroff; TraderTraitor  
Sources (official, then research, then press): [Source 5](https://insight.tmcnet.com/insight/north-korean-hackers-used-us-ai-in-400m-crypto-theft-scheme-c5800d), [Source 10](https://hol.org/blog/facestealer-north-korea-ai-binance), [Source 12](https://i10x.ai/news/north-korea-facestealer-four-us-ai-chatbots-400m-crypto-theft)  
Also reported by: [Source 16](https://news.bitcoin.com/security/wsj-uncovers-undisclosed-binance-breaches-before-6-3b-heist/), [Source 7](https://crypto.news/binance-employees-north-korea-facestealer-crypto-hack/), [Source 13](https://wwwhatsnew.com/2026/12/28/facestealer-hackers-norcoreanos-videollamadas-falsas-criptomonedas-ia/)  
ATT&CK: T1102, T1204.002, T1566, T1566.002, T1568.003 · IOCs: 1

### North Korean Hackers Use Fake Teams Meetings to Steal Crypto Wallets From 1,900 Victims

- “A North Korea-linked group tracked as Cloverworm \(aka BlueNoroff, Sapphire Sleet, APT38\) has used fake Microsoft Teams and Zoom meetings to compromise more than 1,900 people in over two dozen countries.” [Source 8](https://gbhackers.com/fake-microsoft-teams-calls/)
- “North Korean hackers used fake Microsoft Teams and Zoom meetings to spread malware in a campaign that compromised more than 1,900 victims across more than two dozen countries.” [Source 6](https://cybersecuritynews.com/fake-teams-meetings/)

Named in reporting: Cloverworm  
Sources (official, then research, then press): [Source 8](https://gbhackers.com/fake-microsoft-teams-calls/), [Source 6](https://cybersecuritynews.com/fake-teams-meetings/)  
ATT&CK: T1059.001, T1059.002, T1204.002, T1543.004, T1566.002 · IOCs: 71

### Mentioned in passing

These name the group, but none of their verified summary sentences does, so they aren't counted as reporting on it.

- SECURITY AFFAIRS MALWARE NEWSLETTER ROUND 128: [Source 2](https://securityaffairs.com/206609/breaking-news/security-affairs-malware-newsletter-round-128.html)
- security-affairs-newsletter-round-610-by-pierluigi-paganini-international-edition-2: [Source 3](https://securityaffairs.com/206578/breaking-news/security-affairs-newsletter-round-610-by-pierluigi-paganini-international-edition-2.html)


| ID | Name | Sources |
| --- | --- | --- |
| T1027 | Obfuscated Files or Information | [Source 14](https://dev.to/strongthium/a-rebuilt-blindingcan-that-runs-netstat-and-whoami-without-a-process-2d21) |
| T1056.001 | Keylogging | [Source 1](https://thehackernews.com/2026/12/lazarus-deploys-rewritten-blindingcan.html), [Source 4](https://securityaffairs.com/206492/cyber-warfare-2/lazarus-rewrites-blindingcan-backdoor-after-intrusion-in-japan.html), [Source 15](https://radar.offseq.com/threat/an-almost-complete-lazarus-attack-chain-new-sideloading-rewritten-blindingcan-plugins-da8de2c8f9605640) |
| T1059 | Command and Scripting Interpreter | [Source 11](https://vuink.com/post/vogvzrf-d-dft/north-koreas-lazarus-hackers-target-chrome-edge-passwords-new-blindingcan-malware-98083) |
| T1059.001 | PowerShell | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/), [Source 14](https://dev.to/strongthium/a-rebuilt-blindingcan-that-runs-netstat-and-whoami-without-a-process-2d21) |
| T1059.002 | AppleScript | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| T1102 | Web Service | [Source 5](https://insight.tmcnet.com/insight/north-korean-hackers-used-us-ai-in-400m-crypto-theft-scheme-c5800d) |
| T1204.002 | Malicious File | [Source 5](https://insight.tmcnet.com/insight/north-korean-hackers-used-us-ai-in-400m-crypto-theft-scheme-c5800d), [Source 6](https://cybersecuritynews.com/fake-teams-meetings/), [Source 13](https://wwwhatsnew.com/2026/12/28/facestealer-hackers-norcoreanos-videollamadas-falsas-criptomonedas-ia/) |
| T1543.003 | Windows Service | [Source 1](https://thehackernews.com/2026/12/lazarus-deploys-rewritten-blindingcan.html), [Source 4](https://securityaffairs.com/206492/cyber-warfare-2/lazarus-rewrites-blindingcan-backdoor-after-intrusion-in-japan.html), [Source 9](https://www.scworld.com/brief/north-korea-linked-lazarus-group-updates-blindingcan-backdoor), [Source 15](https://radar.offseq.com/threat/an-almost-complete-lazarus-attack-chain-new-sideloading-rewritten-blindingcan-plugins-da8de2c8f9605640) |
| T1543.004 | Launch Daemon | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| T1555.003 | Credentials from Web Browsers | [Source 11](https://vuink.com/post/vogvzrf-d-dft/north-koreas-lazarus-hackers-target-chrome-edge-passwords-new-blindingcan-malware-98083) |
| T1566 | Phishing | [Source 7](https://crypto.news/binance-employees-north-korea-facestealer-crypto-hack/), [Source 16](https://news.bitcoin.com/security/wsj-uncovers-undisclosed-binance-breaches-before-6-3b-heist/) |
| T1566.001 | Spearphishing Attachment | [Source 9](https://www.scworld.com/brief/north-korea-linked-lazarus-group-updates-blindingcan-backdoor) |
| T1566.002 | Spearphishing Link | [Source 5](https://insight.tmcnet.com/insight/north-korean-hackers-used-us-ai-in-400m-crypto-theft-scheme-c5800d), [Source 6](https://cybersecuritynews.com/fake-teams-meetings/), [Source 13](https://wwwhatsnew.com/2026/12/28/facestealer-hackers-norcoreanos-videollamadas-falsas-criptomonedas-ia/) |
| T1568.003 | DNS Calculation | [Source 10](https://hol.org/blog/facestealer-north-korea-ai-binance) |

## Outlook

[ANALYST WRITES]

## IOC Appendix

| Type | Value | Source |
| --- | --- | --- |
| CVE | `CVE-2026-161164` | [Source 10](https://hol.org/blog/facestealer-north-korea-ai-binance) |
| DOMAIN | `coolinfo[.]online` | [Source 15](https://radar.offseq.com/threat/an-almost-complete-lazarus-attack-chain-new-sideloading-rewritten-blindingcan-plugins-da8de2c8f9605640) |
| DOMAIN | `directormanage[.]site` | [Source 15](https://radar.offseq.com/threat/an-almost-complete-lazarus-attack-chain-new-sideloading-rewritten-blindingcan-plugins-da8de2c8f9605640) |
| DOMAIN | `kopiaiagent[.]com` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| DOMAIN | `taennslieve[.]com` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| DOMAIN | `teams[.]microschats[.]com` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| DOMAIN | `teams[.]microsinfos[.]com` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| DOMAIN | `teams[.]us02live[.]com` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| DOMAIN | `teamsliva[.]com` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| DOMAIN | `teamslivc[.]com` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| DOMAIN | `teamslive[.]co` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| DOMAIN | `teamslivex[.]com` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| DOMAIN | `teanslive[.]com` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| DOMAIN | `tearnsliues[.]com` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| DOMAIN | `teemsliivc[.]com` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| DOMAIN | `teemslive[.]com` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| DOMAIN | `teennslieves[.]com` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| DOMAIN | `termsliva[.]com` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| DOMAIN | `termslivz[.]com` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| DOMAIN | `tezmslives[.]com` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| DOMAIN | `thriddata[.]com` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| DOMAIN | `ui01webzoom[.]us` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| DOMAIN | `uq02webzoom[.]us` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| DOMAIN | `usa03webzoom[.]us` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| DOMAIN | `ut03webzoom[.]us` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| DOMAIN | `uu03webzoom[.]us` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| DOMAIN | `ux01webzoom[.]us` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| DOMAIN | `web01zoom[.]com` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| DOMAIN | `yi[.]amt[.]land` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| DOMAIN | `zoom[.]uc01web[.]us` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| DOMAIN | `zoom[.]us10web[.]us` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| IPV4 | `104[.]145[.]210[.]107` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| IPV4 | `163[.]5[.]254[.]207` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| IPV4 | `175[.]45[.]177[.]251` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| IPV4 | `188[.]227[.]197[.]136` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| IPV4 | `83[.]136[.]209[.]22` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| IPV4 | `83[.]136[.]210[.]229` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| SHA256 | `06fbbccea6d160b4e5f88965e577346a7d6c417c51ec6ab481e22f4b9e709049` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| SHA256 | `3295a2ff4f8eeaf28805d0f0713d7be7e6282edc2f9377a19e994f7b201875d4` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| SHA256 | `39a356841932c1729d6c59525cc1207a05d54080f1bae2e9768b7ca9a8480b66` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| SHA256 | `5a1a2bfba235bee74a42fe208978f17463a63a6638ca8a1c0b53903acc07604b` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| SHA256 | `5b2657c7274f5dd9713dc00bda902bfa81b55496c28f800034ee000d102df5f3` | [Source 15](https://radar.offseq.com/threat/an-almost-complete-lazarus-attack-chain-new-sideloading-rewritten-blindingcan-plugins-da8de2c8f9605640) |
| SHA256 | `5c59372facac655de2245234c5d920421d4ec0246f6e638671627c597d7dce15` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| SHA256 | `5e00a393039736afcdd3a724ffd777b1966a68a778738ef784a2ed1d4d3cb2d4` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| SHA256 | `6153ee1f6687b88f40d6b41e6885588662f1444360abd3b9f49bf769b2b63d4f` | [Source 15](https://radar.offseq.com/threat/an-almost-complete-lazarus-attack-chain-new-sideloading-rewritten-blindingcan-plugins-da8de2c8f9605640) |
| SHA256 | `65d9bad2a743038bf27ed8afde624a5de13cdf8e25fb4539e80e9b98e6aab1d3` | [Source 15](https://radar.offseq.com/threat/an-almost-complete-lazarus-attack-chain-new-sideloading-rewritten-blindingcan-plugins-da8de2c8f9605640) |
| SHA256 | `70fdb649c40d9bd08a64151b0308827602bbe6733c381e835ca24f933e76652a` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| SHA256 | `7415e51c3c2074ff1a802449c7e1c0c3b3d95520d110d1e467ff4349eb8251c8` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| SHA256 | `74337d6c0f500cc195d87a8c5f155a7c0736fbcdce4a47f2e2a12191a6a6f492` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| SHA256 | `78b8e4f228e7742d5f944de97025cdbd20f1294e50def820715048d552e5c123` | [Source 15](https://radar.offseq.com/threat/an-almost-complete-lazarus-attack-chain-new-sideloading-rewritten-blindingcan-plugins-da8de2c8f9605640) |
| SHA256 | `7cd0dc1e115c0e17071ffd4e4a51aaccaaa5b1e6bbc31c6f98d286384b21bb41` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| SHA256 | `8e666f2a65191c4fe1edd378657022d80992398d4ccdb058bb41499299163d24` | [Source 15](https://radar.offseq.com/threat/an-almost-complete-lazarus-attack-chain-new-sideloading-rewritten-blindingcan-plugins-da8de2c8f9605640) |
| SHA256 | `91daa436bfef0bb7bd57350a97fa0e67000395ae937a0e1afe4dc264d80e619b` | [Source 15](https://radar.offseq.com/threat/an-almost-complete-lazarus-attack-chain-new-sideloading-rewritten-blindingcan-plugins-da8de2c8f9605640) |
| SHA256 | `93479fab71b4d60225d502ffc8f18fc00f74bd2e30a7ee70d18c78886d639266` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| SHA256 | `a1109f1d0b297eda0b6161a02c56959e8e26c246a2412b3dba4b3bd16dfd85a2` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| SHA256 | `a67f8157cf7c946e1c301e1a1d325fccae83a1106ffba7c4a0c0cdfad5882c75` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| SHA256 | `ad3e15a6ecd1a8170351c160782ebba27be91b5ea7b321ab36eb50210e8ba6dc` | [Source 15](https://radar.offseq.com/threat/an-almost-complete-lazarus-attack-chain-new-sideloading-rewritten-blindingcan-plugins-da8de2c8f9605640) |
| SHA256 | `b0589ba662ed62472e8f27a72ee2b7ef0ec093a484b389687f14bf314a6227b4` | [Source 15](https://radar.offseq.com/threat/an-almost-complete-lazarus-attack-chain-new-sideloading-rewritten-blindingcan-plugins-da8de2c8f9605640) |
| SHA256 | `b05b306636b59a8e6b615b2c33e420b024f6ed470b02840aa73903e3f409c564` | [Source 15](https://radar.offseq.com/threat/an-almost-complete-lazarus-attack-chain-new-sideloading-rewritten-blindingcan-plugins-da8de2c8f9605640) |
| SHA256 | `bc183e2088c4a3874c4048463dc5f6bda91399a6ad958eea3de5ccff49a9541a` | [Source 15](https://radar.offseq.com/threat/an-almost-complete-lazarus-attack-chain-new-sideloading-rewritten-blindingcan-plugins-da8de2c8f9605640) |
| SHA256 | `be47d4a009cec5f50cd4bd15fd1c2bd7c4391de9df0966b09858abc1ac44bf1d` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| SHA256 | `c0fac99816f83129c252f4388fb182f1f4cb0ca18ffc61b11826105f291881c8` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| SHA256 | `caf34f3757d27ebe8d10c934e2768dcac4d8685ba972fd694733c62037a212cb` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| SHA256 | `ed5060e7245db9030eb8758371fb096705e311aa80c16eb333785d83ef658174` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| URL | `hxxps://coolinfo[.]online/main[.]php` | [Source 15](https://radar.offseq.com/threat/an-almost-complete-lazarus-attack-chain-new-sideloading-rewritten-blindingcan-plugins-da8de2c8f9605640) |
| URL | `hxxps://directormanage[.]site/main[.]php` | [Source 15](https://radar.offseq.com/threat/an-almost-complete-lazarus-attack-chain-new-sideloading-rewritten-blindingcan-plugins-da8de2c8f9605640) |
| URL | `hxxps://kopiaiagent[.]com/install-siew-dai[.]sh` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| URL | `hxxps://kopiaiagent[.]com/kp/v1/provision` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| URL | `hxxps://teams[.]microschats[.]com/developer/sdk/fix/2/version/94qBWeRwn` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| URL | `hxxps://teams[.]microsinfos[.]com/action/707221038/Y8rWg` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| URL | `hxxps://teams[.]microsinfos[.]com/action1/707221038/Y8rWg` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| URL | `hxxps://teams[.]microsinfos[.]com/developer/sdk/update/version/749446458` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| URL | `hxxps://teams[.]microsinfos[.]com/join/707221038/Y8rWg` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| URL | `hxxps://teams[.]microsinfos[.]com/meet/749446458925` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| URL | `hxxps://teamsliva[.]com/developer/sdk/fix/2/version/qW9OzDuEb` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| URL | `hxxps://teamslivc[.]com/developer/sdk/fix/2/version/x3Ij4mooI` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| URL | `hxxps://teamslivex[.]com/developer/sdk/fix/2/version/BWRHO8CUm` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| URL | `hxxps://teanslive[.]com/devcenter/sdk/resolve/2/version/b8LMIA3yA` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| URL | `hxxps://teemsliivc[.]com/developer/sdk/fix/2/version/XMJAPv9zU` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| URL | `hxxps://teemsliivc[.]com/developer/sdk/fix/2/version/s0xdRFLQR` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| URL | `hxxps://teemslive[.]com/developer/sdk/fix/2/version/wT4xADCxr` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| URL | `hxxps://termsliva[.]com/Hvgrn/527/JY/2/677/2lHojPDIm` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| URL | `hxxps://termsliva[.]com/devcenter/sdk/resolve/2/version/r7Ze0ein8` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| URL | `hxxps://termslivz[.]com/Nz8w1/385/yJ/2/390/SRpUH6QgF` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| URL | `hxxps://termslivz[.]com/devcenter/sdk/resolve/2/version/bKnR35JJ0` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |
| URL | `hxxps://thriddata[.]com/upload` | [Source 6](https://cybersecuritynews.com/fake-teams-meetings/) |

### Abused services

- `hxxps://github[.]com/LINYIQ66/kopi-agent` [Source 6](https://cybersecuritynews.com/fake-teams-meetings/)

## Sources

1. [Lazarus Deploys Rewritten BLINDINGCAN With Tools to Decrypt Chrome and Edge Passwords](https://thehackernews.com/2026/12/lazarus-deploys-rewritten-blindingcan.html)
2. [SECURITY AFFAIRS MALWARE NEWSLETTER ROUND 128](https://securityaffairs.com/206609/breaking-news/security-affairs-malware-newsletter-round-128.html)
3. [security-affairs-newsletter-round-610-by-pierluigi-paganini-international-edition-2](https://securityaffairs.com/206578/breaking-news/security-affairs-newsletter-round-610-by-pierluigi-paganini-international-edition-2.html)
4. [Lazarus Rewrites BLINDINGCAN Backdoor After Intrusion in Japan](https://securityaffairs.com/206492/cyber-warfare-2/lazarus-rewrites-blindingcan-backdoor-after-intrusion-in-japan.html)
5. [North Korean Hackers Used US AI in $400M Crypto Theft Scheme](https://insight.tmcnet.com/insight/north-korean-hackers-used-us-ai-in-400m-crypto-theft-scheme-c5800d)
6. [North Korean Hackers Use Fake Teams Meetings to Steal Crypto Wallets From 1,900 Victims](https://cybersecuritynews.com/fake-teams-meetings/)
7. [North Korean hackers breached Binance staff in $400M FaceStealer campaign: report](https://crypto.news/binance-employees-north-korea-facestealer-crypto-hack/)
8. [Hackers Use Fake Microsoft Teams Calls to Steal Crypto Wallets and Passwords](https://gbhackers.com/fake-microsoft-teams-calls/)
9. [North Korea-linked Lazarus Group updates BLINDINGCAN backdoor](https://www.scworld.com/brief/north-korea-linked-lazarus-group-updates-blindingcan-backdoor)
10. [FaceStealer Servers Ran After FBI Takedown Using US AI Tools](https://hol.org/blog/facestealer-north-korea-ai-binance)
11. [North Korea's Lazarus Hackers Target Chrome and Edge Passwords With New BLINDINGCAN Malware](https://vuink.com/post/vogvzrf-d-dft/north-koreas-lazarus-hackers-target-chrome-edge-passwords-new-blindingcan-malware-98083)
12. [North Korea FaceStealer crew used four US AI chatbots in $400M theft](https://i10x.ai/news/north-korea-facestealer-four-us-ai-chatbots-400m-crypto-theft)
13. [FaceStealer: el robo de criptomonedas con videollamadas falsas y caras robadas que el FBI atribuye a hackers norcoreanos](https://wwwhatsnew.com/2026/12/28/facestealer-hackers-norcoreanos-videollamadas-falsas-criptomonedas-ia/)
14. [A rebuilt BLINDINGCAN that runs netstat and whoami without a process](https://dev.to/strongthium/a-rebuilt-blindingcan-that-runs-netstat-and-whoami-without-a-process-2d21)
15. [An almost complete Lazarus attack chain: new Sideloading, rewritten…](https://radar.offseq.com/threat/an-almost-complete-lazarus-attack-chain-new-sideloading-rewritten-blindingcan-plugins-da8de2c8f9605640)
16. [WSJ Uncovers Undisclosed Binance Breaches Before $6.3B Heist](https://news.bitcoin.com/security/wsj-uncovers-undisclosed-binance-breaches-before-6-3b-heist/)

## AI Note

- Articles collected: 144
- Articles kept: 16
- Model errors: 9
- Technique IDs dropped: 9
- Incomplete source coverage: Brave Search, CyberScoop, ESET WeLiveSecurity
- Search results not read because the article limit was reached: 83

[ANALYST WRITES] What did the tool get wrong?
