export interface Writeup {
  title: string;
  url: string | null;
  published: string;
  summary: string;
  tags: string[];
}

export const writeups: Writeup[] = [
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
