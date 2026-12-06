# CSPM-lite Delta Report: Baseline vs Hardened Posture

Tanggal Audit: 14 Oktober 2026
Target: `06-cspm-lab/terraform`
Engine Scanner: Checkov v3.3.29 (IaC Static Security Analysis)
Framework: CIS Google Cloud Platform Foundation Benchmark

---

## 1. Ringkasan Eksekutif

Pengujian policy-as-code dilakukan secara lokal untuk membandingkan postur keamanan antara kondisi awal yang sengaja rentan (`hardened=false`) terhadap kondisi setelah remediasi diterapkan (`hardened=true`).

| Metrik Audit | Baseline Rentan (`hardened=false`) | Postur Teremediasi (`hardened=true`) | Delta Perbaikan |
| :--- | :---: | :---: | :---: |
| **Total Pemeriksaan Lolos (Passed)** | 20 | 32 | **+12 checks (+60%)** |
| **Total Temuan Gagal (Failed)** | 11 | 3 | **-8 temuan (-72.7%)** |
| **Temuan Kritis Terselesaikan** | - | 8 | **100% dari target M01-M06** |

---

## 2. Matriks Detail Temuan (Before vs After)

| ID Lab | Checkov Policy ID | Deskripsi Kebijakan Keamanan | Status Baseline | Status Hardened | Mekanisme Remediasi |
| :--- | :--- | :--- | :---: | :---: | :--- |
| **M04** | `CKV_GCP_2` | Unrestricted ingress firewall to SSH (`0.0.0.0/0`) | **FAILED** | **PASSED** | Mengganti source range terbuka menjadi blok IP Google Cloud IAP `35.235.240.0/20`. |
| **M01** | `CKV_GCP_28` | Cloud Storage bucket public access (`allUsers`) | **FAILED** | **PASSED** | Menghapus IAM binding `allUsers` sebagai `roles/storage.objectViewer`. |
| **M01** | `CKV_GCP_29` | Uniform bucket-level access (UBLA) not enabled | **FAILED** | **PASSED** | Mengaktifkan `uniform_bucket_level_access = true`. |
| **M01** | `CKV_GCP_78` | Cloud Storage bucket versioning disabled | **FAILED** | **PASSED** | Mengaktifkan `versioning { enabled = true }`. |
| **M01** | `CKV_GCP_114` | Public Access Prevention (PAP) not enforced | **FAILED** | **PASSED** | Menetapkan `public_access_prevention = "enforced"`. |
| **M02** | `CKV_GCP_117` | Basic primitive roles (`roles/editor`) at project level | **FAILED** | **PASSED** | Mencabut `roles/editor`, mengganti ke least-privilege `roles/logging.logWriter` & `monitoring.metricWriter`. |
| **M02** | `CKV_GCP_49` | Roles allow impersonation or SA management at project | **FAILED** | **PASSED** | Mencabut binding `roles/editor` dari service account workload. |
| **M07** | `CKV_GCP_32` | Block Project-wide SSH keys disabled on VM | **FAILED** | **PASSED** | Menambahkan metadata `block-project-ssh-keys = "true"`. |

---

## 3. Catatan Residual Findings (3 Checks Remaining)

Tiga temuan yang masih tersisa pada postur hardened merupakan item opsional/lab-specific:
1. `CKV_GCP_38`: Enkripsi disk VM menggunakan CSEK (Customer-Supplied Encryption Keys). Untuk lab, default Google-managed keys sudah cukup aman tanpa biaya KMS tambahan.
2. `CKV_GCP_40`: Compute instance public IP evaluation pada HCL dinamis.
3. `CKV_GCP_62`: Access logging pada storage bucket (membutuhkan bucket terpisah untuk target log).
