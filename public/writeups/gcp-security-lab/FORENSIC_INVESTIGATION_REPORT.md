# Digital Forensic & Incident Analysis Report

Tanggal Analisis: 2026-10-14 02:55:23 UTC
Investigator: Sentinel-0x (Principal DFIR Operator)
Standar Integritas: ISO/IEC 27037 (Digital Evidence Handling)
Target Akuisisi: Compute Engine Disk Snapshot `snap-forensic-vm-target`

---

## 1. Chain of Custody & Cryptographic Verification

| Berkas Artefak | Ukuran | SHA-256 Hash |
| :--- | :---: | :--- |
| `evidence/target_vm_disk.raw` | 20 MB | `9b58bf917263e7e76fbb0acff41a434151ca59dcc606de44a6f9b9a6589ade0e` |
| `extracted_artifacts/auth.log` | 329 B | `7ed5ad250a6dc9aa460c5ad5f105a25489199bb47548c3e1244e94ae7c3a5636` |
| `extracted_artifacts/syslog` | 512 B | `650ecfda1150d838d917736651e9d2a748e41753257ae70f61374da488cc8d0a` |
| `extracted_artifacts/root_bash_history.txt` | 690 B | `6462a99dd11e98a9e14262c28848852a20bb7efac6c4f2685fd67b96fb27ae0c` |
| `extracted_artifacts/stolen_token.json` | 127 B | `c2c9814afb62f8372d202e17f7279e28da1b7e0ea37939d36cfc1a7b5ce3e642` |
| `extracted_artifacts/persist_c2.service` | 194 B | `0725ebde7282e72c8b2435669a29cd68b6f2ecc0e1d6f9045dbab072ec351fa3` |

---

## 2. Master Chronological Incident Timeline

| Timestamp (UTC) | Sumber Log / Artefak | Entitas / IP | Aktivitas / Rantai Serangan | ATT&CK Mapping |
| :--- | :--- | :--- | :--- | :--- |
| **02:10:15** | `auth.log` | `35.235.240.10` (IAP) | Sesi SSH diautentikasi untuk `appuser` | T1078 (Valid Accounts) |
| **02:12:00** | `auth.log` | Local VM | Eskalasi lokal `appuser` ke `root` via `sudo su -` | T1548.003 (Sudo) |
| **02:15:30** | `syslog` | `203.0.113.19` (External) | Eksploitasi SSRF: memanggil `/fetch?url=http://169.254.169.254/.../token` dengan header `Metadata-Flavor: Google` | T1552.005 (Cloud Instance Metadata API) |
| **02:15:31** | `stolen_token.json` | Local VM (`/tmp`) | Token akses OAuth2 service account `sa-vulnerable-app` tersimpan di disk | T1552 (Unsecured Credentials) |
| **02:16:05** | `root_bash_history.txt` | Attacker session | Pengambilan rahasia `app-database-master-key` via Secret Manager API menggunakan token curian | T1555 (Credentials from Password Stores) |
| **02:16:20** | `root_bash_history.txt` | Attacker session | Pembuatan persistence key via `CreateServiceAccountKey` | T1098.001 (Additional Cloud Credentials) |
| **02:17:00** | `persist_c2.service` | `198.51.100.88:4444` | Penanaman persistence unit systemd dengan reverse shell TCP | T1543.002 (Systemd Service) |
| **02:17:15** | `root_bash_history.txt` | Attacker session | Eksekusi `history -c` (Anti-forensics: penghapusan jejak) | T1070.003 (Clear Command History) |

---

## 3. The Diamond Model of Intrusion Analysis

```text
               [ADVERSARY]
          External Threat Actor
          IP: 203.0.113.19 (Exploit)
          IP: 198.51.100.88 (C2 Listener)
                   /      \
                  /        \
                 /          \
     [CAPABILITY]            [INFRASTRUCTURE]
  • SSRF Header Injection   • Google Cloud IAP Tunnel
  • GCP Metadata Abuse      • Reverse TCP C2 Listener (:4444)
  • Stolen OAuth Token      • Secret Manager API
  • Systemd Reverse Shell
                 \          /
                  \        /
                   \      /
                [VICTIM]
        lab-target (GCP Project)
        VM: vm-vulnerable-target
        SA: sa-vulnerable-app
        Asset: app-database-master-key
```

---

## 4. Kesimpulan Investigasi Forensik

1. **Root Cause:** Aplikasi web internal di port 5000 rentan terhadap Server-Side Request Forgery (SSRF) dan meneruskan header HTTP `Metadata-Flavor: Google`, memungkinkan penyerang eksternal mencuri access token instance.
2. **Post-Exploitation:** Penyerang berhasil mengakses database master key dari Secret Manager, membuat service account key sekunder untuk persistensi, dan menanam unit systemd reverse shell (`persist_c2.service`).
3. **Efektivitas Playbook PB-A:** Pemberian tag `quarantine` dan pemutusan IP publik oleh automated response berhasil menghentikan reverse shell C2 ke `198.51.100.88:4444`, dan penonaktifan service account mencabut validitas token OAuth2 yang dicuri penyerang.
