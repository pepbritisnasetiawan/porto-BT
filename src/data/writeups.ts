export interface Writeup {
  title: string;
  url: string | null;
  published: string;
  summary: string;
  tags: string[];
}

export const writeups: Writeup[] = [
  {
    title: 'FLARE-On 13: Complete 9/9 Technical Analysis & Master Report (CoreCLR JIT, Go WASM Pratt Cert & rusty_v8 Hooks)',
    url: '/porto-BT/cases/cf-flareon13-compendium',
    published: '2026-12',
    summary: '151 KB reverse engineering master report solving all 9 FLARE-On 13 challenges, including 6-layer polyglots, Rust Huffman PCAPs, .NET 9 CoreCLR JIT hooks, 49-prime Pratt Primality Certificates in Go WASM, and Tauri 2 rusty_v8 native hooks.',
    tags: ['Malware RE', 'FLARE-On 13', 'WASM', 'V8'],
  },
  {
    title: 'SAT-TNI Operation Invisible Tunnel: Linux Memory Forensics (LiME, Volatility 3 & Supply Chain MITM)',
    url: '/porto-BT/cases/cf-sat-invisible-tunnel',
    published: '2026-10',
    summary: 'Linux RAM forensics (Debian 5.10.0-35-amd64) uncovering root bash PID 22714, rogue dnsmasq spoofing updates.cogwork-1.net, deleted Nginx reverse proxy container jm_proxy, and intercepted credentials in kernel page cache.',
    tags: ['DFIR', 'Memory Forensics', 'Linux', 'Volatility 3'],
  },
  {
    title: 'CyberFrontier / Tugu Muda CTF 2026: 18-Challenge Writeup Compendium (Forensics, Network, RE & Web)',
    url: '/porto-BT/cases/cf-cyberfrontier-2026',
    published: '2026-10',
    summary: 'Team Deduction 18-challenge compendium covering 5 Digital/Network Forensics cases, 4 RE/Crypto solves, 3 Web exploitation chains (SQLi+IDOR, sourcemap+JWT+SSTI), and 6 OSINT/Misc solves.',
    tags: ['DFIR', 'CTF', 'Network Forensics', 'Web'],
  },
  {
    title: 'GCP Cloud Security Lab: Auto-IR Snapshot Forensics (SSRF Metadata Theft) & Checkov CSPM Hardening',
    url: '/porto-BT/cases/cf-gcp-cloud-sec-lab',
    published: '2026-10',
    summary: 'ISO/IEC 27037 disk snapshot forensics tracing IAP SSH -> SSRF Metadata OAuth theft -> Secret Manager exfil -> systemd C2, paired with Checkov Terraform hardening (-72.7% failed checks).',
    tags: ['Cloud Security', 'GCP', 'DFIR', 'CSPM'],
  },
  {
    title: 'Operation Midnight Eclipse V3 & CTRL Toolkit: 8-Layer Obfuscation Emulation to Behavioral Detection',
    url: '/porto-BT/cases/cf-maldev-midnight-eclipse',
    published: '2026-10',
    summary: 'Purple-team lab pairing an 8-layer obfuscated ransomware simulation with a consolidated Blue Team behavioral detection playbook.',
    tags: ['Detection', 'Purple Team', 'Malware RE'],
  },
  {
    title: 'HTB Sherlock Chameleon: UNC5142 ClearShort EtherHiding Smart Contracts & ClickFix Fileless Chain',
    url: '/porto-BT/cases/cf-sherlock-chameleon',
    published: '2026-12',
    summary: '9/9 DFIR walkthrough tracing a WordPress ClearShort injection querying BSC Testnet smart contracts via eth_call (0x6d4ce63c), ClickFix Win+R mshta execution, and a 4-stage PowerShell-to-Fiber shellcode chain.',
    tags: ['DFIR', 'HTB Sherlock', 'EtherHiding', 'ClickFix'],
  },
  {
    title: 'TryHards CTF 2026: 14-Solve Master Compendium (Anti-RE ELF, 10-ISA Polyglot Shellcode, LLVM Pwn & PCAP Forensics)',
    url: '/porto-BT/cases/cf-tryhards-ctf-2026',
    published: '2026-11',
    summary: 'Complete 3,402-point competition compendium (14/22 solves) covering 1,161-segment tampered-UPX RE (flagchecker), 10-architecture polyglot shellcoding (Archseng), LLVM parser exploitation (belalang), tropical semiring forgery, WASM RE, and PCAP/PDF forensics.',
    tags: ['Reverse Engineering', 'Forensics', 'CTF', 'Shellcode'],
  },
  {
    title: 'HTB Sherlock Broken Tab: CVE-2026-2441 Minidump Unwinding & Mythic C2 WebSocket Decryption',
    url: '/porto-BT/cases/cf-sherlock-broken-tab',
    published: '2026-12',
    summary: '13/13 browser forensics walkthrough tracing a Chrome 144 CSSFontFeatureValuesMap UAF crash in chrome.dll via x64 .pdata unwinding and decrypting Mythic AES-256-CBC WebSocket C2 traffic.',
    tags: ['DFIR', 'HTB Sherlock', 'Browser Forensics', 'CVE-2026-2441'],
  },
  {
    title: 'HTB Sherlock SaSync: MSSQL xp_cmdshell to Shadow Credentials, S4U2Proxy & DCSync',
    url: '/porto-BT/cases/cf-sherlock-sasync',
    published: '2026-12',
    summary: '17/17 Active Directory & PCAP correlation tracing SigmaPotato escalation, msDS-KeyCredentialLink abuse on websvc, Kerberos Constrained Delegation (S4U2Proxy), PsExec, and DCSync.',
    tags: ['DFIR', 'HTB Sherlock', 'Active Directory'],
  },
  {
    title: 'Multi-Stage Invoice Phishing to Fileless XLoader: 2-Pass Air-Gapped DFIR & xrc4 C2 Extraction',
    url: '/porto-BT/cases/cf-xloader-invoice-2026',
    published: '2026-12',
    summary: 'Full 4-stage fileless chain (VBScript → AES-256-CBC PowerShell → .NET hollower → aspnet_compiler.exe), empirical proof of broken HKCU\\Run persistence, and static extraction of 1 primary C2 vs 64 decoys with 13 Sigma + 6 YARA rules.',
    tags: ['Malware RE', 'DFIR', 'XLoader', 'Detection'],
  },
  {
    title: 'Email Security Triage: Verifying DKIM/SPF Alignment on Suspected Vendor Phishing Blasts',
    url: '/porto-BT/cases/cf-email-triage-lspp',
    published: '2026-10',
    summary: 'Forensic MAPI header reconstruction separating legitimate Alibaba Cloud DirectMail DKIM/SPF blasts from external spoofing despite risky TinyURL + WhatsApp operational hygiene.',
    tags: ['DFIR', 'Email Security', 'SOC'],
  },
  {
    title: 'HTB Sherlock Mistic: Reconstructing Quick Assist → Remote Utilities RMM & mpextms.exe DLL Sideloading',
    url: '/porto-BT/cases/cf-sherlock-mistic',
    published: '2026-07',
    summary: '17/17 KAPE triage walkthrough covering Microsoft Quick Assist social engineering, unattended RManService access, Defender exclusions, signed binary DLL sideloading, and LaZagne CREDHIST dumping.',
    tags: ['DFIR', 'HTB Sherlock', 'Windows Forensics'],
  },
  {
    title: 'Flare-On 12: Zero-Knowledge Reverse Engineering Master Playbook (Chall 01–09)',
    url: '/porto-BT/#cases',
    published: '2025-10',
    summary: 'Comprehensive walkthrough of all 9 Flare-On 12 challenges: PyInstaller AST deobfuscation, PDF 2.0 AES Rev 6 stego, twinBASIC self-modifying PE, NTFS ADS state machines, Web3 Sepolia LCG cryptanalysis, C2 session rekeying, Qt6 MBA simplification, and 10,000 embedded DLL field inversion.',
    tags: ['Reverse Engineering', 'Malware', 'Cryptography', 'DFIR'],
  },
  {
    title: 'Breaking Custom LCG & Factoring 2048-bit Multi-Prime RSA in Web3 Payloads',
    url: '/porto-BT/cases/cf-flareon12-06-chaindemands',
    published: '2025-10',
    summary: 'Exploiting LCG state leakage across 7 encrypted messages to recover the 256-bit prime modulus, reconstruct the 8-prime RSA key generator, and factor the 2048-bit modulus in under 2 seconds.',
    tags: ['Cryptography', 'Web3', 'Smart Contract'],
  },
  {
    title: 'Large-Scale Binary Triage: Inverting 10,000 Embedded DLLs in GF(2^32)',
    url: '/porto-BT/cases/cf-flareon12-09-10000',
    published: '2025-10',
    summary: 'Solving cumulative license verification across 10,000 aPLib-compressed DLLs packed in a 1.07GB binary using modular field inversion without running reflective PE loaders.',
    tags: ['Malware RE', 'Binary Analysis'],
  },
  {
    title: 'NTFS $MFT Timeline Reconstruction Without Commercial Tooling',
    url: null,
    published: '2026-05',
    summary: 'Parsing $MFT with pure Python and building defensible timelines under budget constraints.',
    tags: ['DFIR', 'Forensics'],
  },
  {
    title: 'From Sigma to Signal: Tuning Detections Against Real Noise',
    url: null,
    published: '2026-02',
    summary: 'A repeatable workflow for taking a detection idea to production without drowning the SOC.',
    tags: ['Detection', 'SIEM'],
  },
  {
    title: 'Killing Switches: Static C2 Extraction Before Detonation',
    url: null,
    published: '2025-12',
    summary: 'Why static-first malware analysis finds kill switches, sleep intervals and webhooks faster than any sandbox.',
    tags: ['Malware RE', 'CTF'],
  },
];
