export interface Writeup {
  title: string;
  url: string | null;
  published: string;
  summary: string;
  tags: string[];
}

export const writeups: Writeup[] = [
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
