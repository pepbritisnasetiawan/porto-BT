# LAPORAN TRIASE INSIDEN KEAMANAN EMAIL
## Dokumen Resmi SOC & Threat Response (TLP:CLEAR (Sanitized Public Portfolio))

| Parameter Kasus | Nilai / Rincian |
| :--- | :--- |
| **Nomor Kasus / Tiket** | `IR-20261001-LSPP-01` |
| **Kategori Insiden** | Email Security / Potential Phishing & Impersonation Triage |
| **Klasifikasi Akhir** | **BENIGN / FALSE POSITIVE PHISHING (VENDOR BLAST ANOMALY)** |
| **Tingkat Keyakinan Analitis** | **TINGGI (HIGH CONFIDENCE) - KEMUNGKINAN BESAR SAH (LIKELY LEGITIMATE)** |
| **Tingkat Keparahan (Severity)** | **LOW (Operational Hygiene Risk)** |
| **Status Penanganan** | **PENDING OUT-OF-BAND CONFIRMATION** |
| **Tanggal Analisis** | 03 Oktober 2026 |

---

### 1. Ringkasan Eksekutif (Executive Incident Briefing)

Pada tanggal 01 Oktober 2026 pukul 18:11 WIB, sebuah email eksternal bertema *"Surveilan Oktober-Desember 2026"* diterima oleh staf perbankan (`recipient@[redacted-bank].example`). Pengirim menggunakan identitas `LSP LSPP <lspp@mail2.lspp.or.id>`.

Email tersebut dicurigai sebagai kampanye phishing karena memuat tautan pemendek publik (`tinyurl.com/7fppedbn`) dan menginstruksikan penerima berinteraksi dengan bot perpesanan WhatsApp (`081188062077`) untuk menyerahkan data sertifikasi profesi. Penerima secara disiplin mengekskalasikan pesan ini ke Enterprise Banking SOC melalui berkas `FW_ .eml`.

**Hasil Investigasi:**
Investigasi forensik terhadap stream header transport MAPI asli (`Surveilan Oktober-Desember 2026.msg`) membuktikan bahwa email ditandatangani secara kriptografis secara sah oleh pasangan kunci DKIM selector `aliyun-ap-southeast-1` dan lolos validasi SPF dari IP gateway resmi Alibaba Cloud DirectMail Singapura (`8.219.25.224`). 

Email ini **bukan serangan phishing eksternal**, melainkan pengiriman resmi kewajiban surveilan kepatuhan BNSP 301 yang dikelola oleh vendor resmi LSPP (Mekari Qontak & Alibaba Cloud). Namun, pelaksanaannya melanggar standar *cyber hygiene* perbankan (penggunaan TinyURL dan penyerahan data via WhatsApp).

---

### 2. Profil Infrastruktur Pengirim & Indikator Bukti (Defanged IOCs)

```text
[Data Transport & Routing]
Originating Sender IP : 8.219.25.224 (out25-224.sg.a.dm.aliyun.com)
AS Number / Org       : AS45102 / Alibaba Cloud (Singapore) Private Limited
Internet Message-ID   : <5821694c-e16d-4a5d-8979-e79a5a87b29a@alibaba.com>
Sender (Header From)  : lspp@mail2.lspp.or.id
Envelope (Return-Path): lspp@mail2.lspp.or.id

[Tabel Indikator Ancaman / IOCs Teridentifikasi]
- URL (Defanged)      : hxxps://tinyurl[.]com/7fppedbn
  -> Endpoint Tujuan  : hxxps://docs[.]google[.]com/document/d/1rhFUBBjVZhtwR4X_NWqcjy_oDmZDJ9N9/
- Asset CDN (Defanged): hxxps://cdn[.]qontak[.]com/uploads/direct/images/0f62a399-df04-4616-b1d9-ec4b4ace7422/0187-Surat_Pelaksanaan_Survellan_Pemegang_Sertifikat__Kompetensi_LSP_LSPP_27012026_page-0001.jpg
- Asset CDN (Defanged): hxxps://cdn[.]qontak[.]com/uploads/direct/images/0872158d-3aef-4e1a-9ca0-8ef7c6355763/PANDUAN_UNTUK_ISI_SURVEILAN_LSP_LSPP_PESERTA_ISI_LANGSUNG_page-0001.jpg
- WhatsApp Number     : +62 811-8806-2077 (Mekari Qontak Business API Bot)
```

---

### 3. Analisis Akar Masalah Teknis (Technical RCA) & Evaluasi Kriptografis

#### A. Bukti Kriptografis Stream Transport MAPI Asli (`007D001F`)
```text
Authentication-Results: mx.microsoft.com 1;
 spf=pass (sender IP is 8.219.25.224) smtp.mailfrom=mail2.lspp.or.id;
 dkim=pass (signature was verified) header.d=mail2.lspp.or.id;
 dkim=pass (signature was verified) header.d=dm-fbl.aliyuncs.com;
 dmarc=pass action=none header.from=mail2.lspp.or.id;
 compauth=pass reason=100
```
* **SPF Identifier Alignment:** **PASS (ALIGNED)** (`smtp.mailfrom=mail2.lspp.or.id` selaras dengan `header.from=mail2.lspp.or.id`).
* **DKIM Identifier Alignment:** **PASS (ALIGNED)** (Signature `d=mail2.lspp.or.id` dengan selector `aliyun-ap-southeast-1` cocok dengan domain `From:`).
* **Gateway Filter Verdict:** `SCL: 1`, `SFV: NSPM` (Non-Spam), `CAT: NONE` (Bukan Phishing/Malware).

#### B. Audit Reputasi Multi-DNSBL (Pre-flight Test-Point Verified)
Pengujian IP pengirim `8.219.25.224` terhadap provider DNSBL yang lolos verifikasi test-point 127.0.0.2:
* **SpamCop (`bl.spamcop.net`):** CLEAN (NXDOMAIN - Not Listed)
* **Barracuda (`b.barracudacentral.org`):** CLEAN (NXDOMAIN - Not Listed)
* **DroneBL (`dnsbl.dronebl.org`):** CLEAN (NXDOMAIN - Not Listed)
* **GBUdb Truncate (`truncate.gbudb.net`):** CLEAN (NXDOMAIN - Not Listed)
*(Catatan: Spamhaus ZEN menghasilkan NXDOMAIN pada query test-point 127.0.0.2 akibat kebijakan penolakan query publik resolver lokal).*

---

### 4. Asumsi, Keterbatasan, & Anomali Operasional (Caveats)

Meskipun autentikasi kriptografis valid, analisis mempertahankan tingkat keyakinan pada level **TINGGI (HIGH CONFIDENCE)**, bukan kepastian absolut, karena adanya anomali operasional berikut:
1. **Ketidaksesuaian Tanggal Administrasi:** Surat Keputusan resmi yang dilampirkan bernomor `0187/L/LSPP/I/2026` bertanggal **27 Januari 2026** dan menyebutkan pelaksanaan surveilan pada **10 Februari 2026**, sedangkan email blast dikirimkan pada **Oktober 2026** dengan subjek *"Surveilan Oktober-Desember 2026"*. Hal ini mengindikasikan vendor mendaur ulang templat surat lama.
2. **Kanal Nomor WhatsApp Tidak Terdaftar:** Nomor bot `081188062077` tidak tercantum di direktori kontak situs web publik `lspp.or.id`, sehingga peserta tidak memiliki rujukan verifikasi mandiri.
3. **Resiko Akun Vendor Terkompromi (*Compromised Tenant*):** Validitas DKIM/SPF membuktikan pengirim memiliki akses sah ke akun Alibaba Cloud DirectMail milik LSPP, namun tidak menutup kemungkinan teoritis adanya penyalahgunaan akses API pihak ketiga jika kredensial vendor bocor.

---

### 5. Rantai Bukti Digital (Chain of Custody & Evidence Hash)

Seluruh barang bukti telah diisolasi dalam direktori kasus `/home/unamed/cases/2026-10-01_LSPP_surveilan_email/evidence/` dalam status read-only dengan integritas hash SHA-256 sebagai berikut:

| Nama Berkas | Hash Kriptografis SHA-256 |
| :--- | :--- |
| `Surveilan Oktober-Desember 2026.msg` | `291d9b0fac06bc7f9c994f301b0501333cd6e6ffd03296a3baf0a2e9322c3252` |
| `FW_ .eml` | `b599be93080cd1c46b5c8bd542086b1d4234c53951426f898e1916733c8d4b3e` |
| `image.png` | `03129b5ea8a306014a147b2e3d021396fda880575d79e8b830a5599b9c09023c` |
| `guide_googledoc.docx` | `6419ae49a5b5829017199342ed0063c1c53388dfc57aca15dafe86466557b753` |
| `qontak_SK_0187.jpg` | `16b83e26e8d0b0901e84a74c14ecc5dbcc4f77dfa54568971b2389ac5cb2bdc0` |

---

### 6. Rencana Aksi & Rekomendasi (Action Plan)

#### A. Aksi Taktis Segera (Short-term Response)
1. **Tutup Kasus dengan Status Benign (False Alarm):** Email dinyatakan bukan serangan malware/phishing aktif.
2. **Instruksi Aman kepada Karyawan (Reported Staff (Redacted)):**
   * Berikan apresiasi kepada karyawan atas kewaspadaannya melaporkan email berisiko.
   * Arahkan karyawan untuk menyelesaikan kewajiban pemeliharaan sertifikasi melalui portal resmi **`https://sis.lspp.or.id`** daripada memasukkan data identitas melalui bot WhatsApp atau mengklik tautan TinyURL.

#### B. Verifikasi Luar-Jalur (Out-of-Band Verification)
* Tim HR / Compliance Enterprise Banking Org disarankan melakukan konfirmasi verifikasi satu kali melalui telepon resmi Sekretariat LSPP di nomor **(021) 75901547** atau **(021) 27828688** guna memvalidasi bahwa kampanye surveilan kuartal IV benar-benar menggunakan vendor Mekari Qontak.

#### C. Penguatan Strategis Jangka Panjang (Vendor Risk Management)
1. **Edukasi Vendor Sertifikasi:** Melalui koordinasi HR/Learning Center, himbau pihak LSPP agar tidak lagi menggunakan pemendek tautan anonim (`tinyurl`) dalam korespondensi resmi perbankan guna mematuhi standar kepatuhan regulasi OJK/Bank Indonesia.
2. **Rekomendasi DMARC Enforcement ke LSPP:** Sarankan administrator IT LSPP memperbarui kebijakan `_dmarc.mail2.lspp.or.id` dari `p=none` menjadi `p=quarantine` dan melengkapi record DMARC pada apex domain `lspp.or.id`.
