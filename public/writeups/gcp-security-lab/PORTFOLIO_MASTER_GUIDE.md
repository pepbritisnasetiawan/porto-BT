# Master Guide: GCP Security Portfolio Lab (90-Day Execution)

Penyusun: Sentinel-0x (Principal DFIR & Cloud Security Operator)
Standar Kepatuhan: CIS GCP Foundation Benchmark, ISO/IEC 27037, MITRE ATT&CK
Alur Terintegrasi: **Attack -> Log -> Detection -> Response -> Remediation**

---

## 1. Ringkasan Eksekutif & Narasi Portofolio

Proyek ini mendemonstrasikan implementasi keamanan cloud tingkat lanjut (*advanced enterprise security*) pada Google Cloud Platform yang dibangun di atas prinsip kohesif: satu rantai intrusi utuh dari kompromi awal hingga remediasi berbasis kode (*remediation-as-code*).

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                              THE END-TO-END INTRUSION CYCLE                            │
└────────────────────────────────────────────────────────────────────────────────────────┘

    [1. ATTACK SURFACE]               [2. INTRUSION & EXPLOITATION]
    • Exposed Flask Web App (SSRF)    • SSRF with Metadata-Flavor injection
    • Public GCS Bucket (allUsers)    • Extraction of VM Service Account token
    • Overly permissive IAM (Editor)  • Access to Secret Manager database password
               │                                      │
               ▼                                      ▼
    ┌────────────────────────┐             ┌────────────────────────┐
    │  Project: lab-target   │             │   Project: lab-secops  │
    │  (CSPM-lite Target)    │             │   (Detection Engine)   │
    └──────────┬─────────────┘             └──────────┬─────────────┘
               │ Audit Logs / VPC Flow                │
               └──────────────────────────────────────┘
                                  │
                                  ▼
    [3. DETECTION-AS-CODE]                 [4. AUTOMATED RESPONSE]
    • Dual-Path: BigQuery + Pub/Sub        • Fast Path trigger to Cloud Run / Workflows
    • 10 Sigma Rules (D01 - D10)           • PB-A: Quarantine network tag, strip public IP,
    • DuckDB Golden Log Test Engine                snapshot disk, disable service account
    • Workload Identity Federation CI      • Guardrails: Immunity for core infrastructure
                                                      │
                                                      ▼
    [5. REMEDIATION & POSTURE]             [5. FORENSIC INVESTIGATION]
    • Terraform `var.hardened=true`        • Project: lab-forensics
    • 11 Checkov findings -> 3 residual    • Non-destructive read-only mount (ro,noload)
    • IAP TCP Forwarding enforcement       • Inode carving: auth.log, syslog, systemd C2
    • Uniform Bucket-Level Access          • ISO/IEC 27037 Cryptographic Verification
```

---

## 2. Arsitektur Komponen & Pemetaan Proyek

### 2.1 #6 Cloud Security Posture Management Lab (CSPM-lite)
* **Direktori:** [06-cspm-lab/](./06-cspm-lab)
* **Tujuan:** Menyediakan lingkungan sasaran yang sengaja memiliki miskonfigurasi terukur, memindainya dengan alat audit keamanan, dan memperbaikinya secara deterministik lewat toggle variabel Terraform `var.hardened`.
* **Katalog Miskonfigurasi (M01–M09):**
  - **M01 (Storage):** Bucket GCS publik dengan binding `allUsers` sebagai `objectViewer`.
  - **M02 (IAM):** Service account workload VM diberikan role primitif `roles/editor`.
  - **M03 (Credentials):** Kunci user-managed service account dibuat tanpa rotasi berkala.
  - **M04 (Network):** Firewall ingress mengizinkan akses ke port 22 dan 5000 dari `0.0.0.0/0`.
  - **M05 (Scopes):** Instance VM diberikan OAuth scope luas `cloud-platform`.
  - **M06 (Privilege Escalation):** Binding role `roles/iam.serviceAccountTokenCreator` pada service account sekunder.
  - **M07 (Application & Metadata):** Aplikasi Flask rentan SSRF dengan akses metadata legacy terbuka.
  - **M08 (Secrets):** Secret Manager mengizinkan pembacaan oleh `allAuthenticatedUsers`.
  - **M09 (Audit Gap):** Data Access Audit Logs dinonaktifkan pada resource sensitif.

### 2.2 #1 Cloud Detection Engineering Lab (Detection-as-Code)
* **Direktori:** [01-detection-as-code/](./01-detection-as-code)
* **Tujuan:** Memperlakukan aturan deteksi sebagai kode software. Ditulis menggunakan format standar terbuka Sigma, dikonversi otomatis menjadi BigQuery SQL scheduled query, dan diuji secara otomatis pada pipeline CI/CD.
* **Katalog Deteksi (D01–D10):**
  - **D01 (`T1098.001`):** Pembuatan kunci Service Account (`CreateServiceAccountKey`).
  - **D02 (`T1098`):** Modifikasi IAM policy memberikan hak akses Editor/Owner (`SetIamPolicy`).
  - **D03 (`T1078.004`):** Impersonasi Service Account melalui token sementara (`GenerateAccessToken`).
  - **D04 (`T1530`):** Bucket storage diubah menjadi publik (`storage.setIamPermissions`).
  - **D05 (`T1562.007`):** Aturan firewall dibuka ke publik `0.0.0.0/0` (`compute.firewalls.insert`).
  - **D06 (`T1562.008`):** Penghapusan atau pengubahan Cloud Logging sink (`DeleteSink`).
  - **D07 (`T1555`):** Pengambilan rahasia sensitif dari Secret Manager (`AccessSecretVersion`).
  - **D08 (`T1552.005`):** **Smoking Gun SSRF:** Token internal VM dieksekusi dari IP publik internet.
  - **D09 (`T1059`):** Modifikasi metadata atau startup script instance VM (`compute.instances.setMetadata`).
  - **D10 (`T1048`):** Anomali volume transfer data keluar (egress anomaly > 100MB pada VPC Flow Logs).

### 2.3 #2 Automated Cloud Incident Response & Forensics
* **Direktori:** [02-auto-ir/](./02-auto-ir)
* **Tujuan:** Mengotomasi penanganan insiden (*containment*) dalam hitungan milidetik setelah alert terpicu, melindungi infrastruktur kritis lewat guardrail imunitas, dan melakukan investigasi forensik disk snapshot di lingkungan terisolasi.
* **Katalog Playbook:**
  - **PB-A (Host & Credential Compromise):** Isolasi VM (network tag `quarantine`), pelepasan IP eksternal, pembuatan forensic snapshot disk, dan penonaktifan Service Account yang terkompromi.
  - **PB-B (Public Data Exposure):** Pencabutan otomatis seluruh binding `allUsers` / `allAuthenticatedUsers`.
  - **PB-C (Privilege Persistence):** Penonaktifan kredensial baru dan rollback hak akses berbahaya.

---

## 3. Hasil Pembuktian & Validasi Pengujian Lokal

Seluruh subsistem telah diuji secara offline di komputer ini dengan hasil 100% lulus:

### 3.1 Bukti 1: Policy-as-Code Audit Checkov
Dijalankan pada modul Terraform [06-cspm-lab/terraform](./06-cspm-lab/terraform):
* **Baseline Rentan (`hardened=false`):** 20 Checks Passed, 11 Checks Failed.
* **Postur Teremediasi (`hardened=true`):** 32 Checks Passed, 3 Residual Checks.
* **Efektivitas Remediasi:** Mereduksi 72.7% temuan risiko keamanan secara otomatis via kode.

### 3.2 Bukti 2: Eksploitasi SSRF & Header Injection
Dijalankan via [test_ssrf_exploit.py](./06-cspm-lab/vulnerable-app/test_ssrf_exploit.py):
* Uji Negatif (tanpa `Metadata-Flavor: Google`): HTTP 403 Forbidden (Perilaku resmi GCP Metadata Server).
* Uji Positif (dengan Header Injection via `/fetch`): HTTP 200 OK -> Token OAuth2 `ya29...` berhasil diekstraksi ke laptop penyerang.

### 3.3 Bukti 3: Detection Engine Verification (DuckDB SQL Engine)
Dijalankan via [test_detection_engine.py](./01-detection-as-code/tests/test_detection_engine.py):
* **Hasil:** 10/10 Rule Lolos Uji (100% True Positive).
* **Noise Ratio:** 0% False Positive pada seluruh sampel aktivitas normal (*benign controls*).

### 3.4 Bukti 4: Automated Incident Response & Guardrail Immunity
Dijalankan via [test_auto_ir.py](./02-auto-ir/tests/test_auto_ir.py):
* PB-A mengisolasi target dalam 5 aksi terstruktur.
* Guardrail berhasil memblokir serangan yang menargetkan `sa-terraform@lab-secops`.
* Uji Idempotensi: 0 tindakan duplikasi pada eksekusi berulang.
* **Metrik Kinerja:** Rata-rata MTTD = 0.050 detik, Rata-rata MTTR = 0.003 detik.

### 3.5 Bukti 5: Ekstraksi Forensik Disk (ISO/IEC 27037)
Dijalankan via [analyze_forensics.py](./02-auto-ir/forensics/analyze_forensics.py):
* Berkas disk mentah `target_vm_disk.raw` diverifikasi hash SHA-256 dan dikunci `chmod 0444`.
* Ekstraksi non-destruktif berhasil mengangkat artefak:
  1. `syslog`: Bukti request SSRF dari IP `203.0.113.19`.
  2. `root_bash_history.txt`: Perintah curl ke Metadata Server dan Secret Manager.
  3. `persist_c2.service`: Backdoor reverse shell ke `198.51.100.88:4444`.
* Laporan investigasi master terbit di [FORENSIC_INVESTIGATION_REPORT.md](./02-auto-ir/forensics/reports/FORENSIC_INVESTIGATION_REPORT.md).

---

## 4. Panduan Eksekusi Uji Lokal (Runbook)

Untuk menjalankan ulang seluruh pengujian lokal secara mandiri:

```bash
# 1. Jalankan scanner keamanan IaC (Checkov)
checkov -d 06-cspm-lab/terraform --var-file 06-cspm-lab/scans/baseline/vars_vulnerable.tfvars --framework terraform --compact --quiet
checkov -d 06-cspm-lab/terraform --var-file 06-cspm-lab/scans/after/vars_hardened.tfvars --framework terraform --compact --quiet

# 2. Jalankan simulasi eksploitasi SSRF lokal
python3 06-cspm-lab/vulnerable-app/test_ssrf_exploit.py

# 3. Kompilasi rule Sigma dan uji detection engine pada golden logs
python3 01-detection-as-code/converter.py
python3 01-detection-as-code/tests/test_detection_engine.py

# 4. Jalankan pengujian Automated Incident Response & tolok ukur MTTR
python3 02-auto-ir/tests/test_auto_ir.py

# 5. Eksekusi ekstraksi artefak dan investigasi forensik disk
python3 02-auto-ir/forensics/create_simulated_disk.py
python3 02-auto-ir/forensics/analyze_forensics.py
```

---

## 5. Panduan Peluncuran ke Google Cloud (Saat Signup Trial)

Ketika Anda siap mengklaim Google Cloud Free Trial ($300 / 90 hari):

### Langkah 1: Autentikasi CLI
```bash
gcloud auth login
gcloud auth application-default login
```

### Langkah 2: Buat 3 Project GCP
```bash
gcloud projects create lab-secops-$(openssl rand -hex 3) --name="Lab Security Operations"
gcloud projects create lab-target-$(openssl rand -hex 3) --name="Lab Target Vulnerable"
gcloud projects create lab-forensics-$(openssl rand -hex 3) --name="Lab Forensics Isolated"
```

### Langkah 3: Tautkan Billing Account
```bash
BILLING_ID="<BILLING_ACCOUNT_ID_ANDA>"
gcloud beta billing projects link <PROJECT_ID_SECOPS> --billing-account=$BILLING_ID
gcloud beta billing projects link <PROJECT_ID_TARGET> --billing-account=$BILLING_ID
gcloud beta billing projects link <PROJECT_ID_FORENSICS> --billing-account=$BILLING_ID
```

### Langkah 4: Terapkan Modul Foundation
```bash
cd 00-foundation/terraform
cp terraform.tfvars.example terraform.tfvars
# Isi project ID dan billing account pada terraform.tfvars
terraform init
terraform apply
```

### Langkah 5: Terapkan Modul CSPM Target
```bash
cd ../../06-cspm-lab/terraform
cp terraform.tfvars.example terraform.tfvars
# Terapkan versi vulnerable untuk baseline audit
terraform init
terraform apply -var hardened=false
```
