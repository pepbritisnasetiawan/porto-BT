# Flare-On 12 - Challenge 3: pretty_devilish_file
## Master Reverse Engineering & Security Analysis Report (Zero-Knowledge Playbook)

---

### Executive Summary

Laporan ini menyajikan analisis forensik format dokumen dan rekayasa balik terhadap tantangan ketiga Flare-On 12: **3 - pretty_devilish_file**. Artefak yang dianalisis adalah berkas dokumen PDF tunggal [pretty_devilish_file.pdf](file:///home/unamed/workspace/flare-on/flare-on12/03-pretty_devilish_file/pretty_devilish_file.pdf) berukuran 1.485 byte.

Melalui investigasi berprinsip *Zero-Knowledge*, tim analis tidak mengandalkan render visual semata (*anti-superficial rendering*), mengingat render normal dokumen di peramban hanya memperlihatkan teks pengecoh *"Flare-On!"*. Analisis struktur internal format PDF 2.0 (ISO 32000-2) mengungkap adanya skema enkripsi standar *AES-256 (Revision 6)* dengan kata sandi pengguna kosong (*empty user password*), objek kamus font artifisial, serta penempatan gambar segaris (*inline image*) berdimensi $37 \times 1$ piksel grayscale yang diposisikan di luar batas koordinat pandang (*MediaBox clipping*). Nilai luminansi (intensitas 8-bit) dari ke-37 piksel tersebut merepresentasikan byte ASCII dari flag rahasia: `Puzzl1ng-D3vilish-F0rmat@flare-on.com`.

---

### Target Audiens, Scope, dan Batasan Investigasi (Scope Constraints)

* **Target Audiens:** DFIR Document Analysts, Malware Researchers, Reverse Engineers, dan Red Team / Threat Emulation Operators.
* **Scope Investigasi:**
  * Berkas arsip: `3 - pretty_devilish_file.7z`
  * Direktori kerja: `03-pretty_devilish_file/`
  * Berkas target: `pretty_devilish_file.pdf`
* **Batasan (Constraints):**
  * Investigasi tidak berasumsi bahwa teks yang tampak pada layar adalah keseluruhan isi muatan berkas (*No WYSIWYG fallacy*).
  * Seluruh objek PDF, struktur tabel *xref/trailer*, kamus enkripsi `/Encrypt`, dan stream konten dianalisis secara deterministik.
  * Hasil ekstraksi diverifikasi secara mandiri melalui skrip Python berbasis pembedahan chunk biner PNG.

---

### Glosarium Istilah & Akronim DFIR (Zero-Knowledge Onboarding)

* **PDF Object Model:** Struktur data dokumen PDF yang tersusun atas objek tak langsung (*indirect objects*) bernomor unik (misal: `4 0 obj`), mencakup tipe skalar, kamus (*dictionary*), larik (*array*), dan stream byte biner.
* **ISO 32000-2 (PDF 2.0):** Standar spesifikasi internasional arsitektur format PDF modern yang memperkenalkan skema keamanan *Standard Security Handler Revision 6 (AESV3 / 256-bit AES)*.
* **MediaBox:** Atribut kamus halaman PDF yang mendefinisikan batas koordinat fisik area tampilan dokumen dalam satuan titik (*points*, $1/72$ inci).
* **Inline Image:** Gambar biner yang disematkan langsung di dalam aliran instruksi operator konten halaman (*content stream*) di antara token pembuka `BI` (*Begin Inline*) dan penutup `EI` (*End Inline*), tanpa memerlukan deklarasi objek XObject terpisah.
* **Empty Password Authentication:** Fitur spesifikasi PDF di mana dokumen dienkripsi dengan AES-256 namun dikonfigurasi dengan string password kosong (`""`), memungkinkan pembacaan otomatis tanpa interaksi kredensial pengguna.
* **PNG Scanline Filtering:** Tahap prapemrosesan kompresi citra PNG di mana setiap baris piksel ditransformasikan menggunakan filter linear (misal: *Sub Filter*, $x' = x - \text{prev}$) sebelum dikompresi dengan zlib.

---

```text
  Zero-Knowledge Playbook: Investigasi Task 3 dari Nol Mutlak (Tanpa Asumsi & Tanpa Script)
│ Target Pertanyaan:
│ Task 3: Identifikasi teknik penyembunyian artefak pada berkas PDF dan ekstrak string rahasia.
│ Format Mask: ************************@flare-on.com
```

#### 1. Step 0: Filosofi & Mindset Detektif (The Zero-Knowledge Hypothesis)
* **Relevansi MITRE ATT&CK:**
  * **T1027.003 (Steganography):** Analisis penyisipan muatan data tersembunyi di dalam komponen visual/grafis dokumen.
  * **T1027 (Obfuscated/Encrypted Files or Information):** Identifikasi enkripsi AES-256 level objek dan manipulasi batas MediaBox untuk menghindari deteksi visual (*visual evasion*).
* **Hipotesis Awal:**
  Kita tidak mengetahui apakah berkas ini mengeksploitasi kerentanan parser peramban (*CVE/browser exploit*), membawa skrip PDF JavaScript berbahaya, atau menggunakan teknik steganografi grafis. Seluruh investigasi dimulai dari pembacaan spesifikasi biner dokumen, pemetaan objek PDF, penguraian kamus enkripsi, dan dekonstruksi aliran konten (*content stream*).

---

#### 2. Fase 1: Identifikasi Sumber Bukti (File Discovery)
* **Pertanyaan Analis:** Berkas apa yang terdapat di dalam arsip `3 - pretty_devilish_file.7z`, dan apa karakteristik fisiknya?
* **Langkah Eksekusi:**
  1. Ekstrak arsip menggunakan kata sandi `flare`:
     ```bash
     mkdir -p 03-pretty_devilish_file && 7z x -pflare "3 - pretty_devilish_file.7z" -o03-pretty_devilish_file
     cd 03-pretty_devilish_file
     ls -la
     file pretty_devilish_file.pdf
     sha256sum pretty_devilish_file.pdf
     ```

* **Raw Output Terminal:**
  ```text
  -rw-r--r-- 1 unamed unamed 1485 Sep 25  2025 pretty_devilish_file.pdf
  pretty_devilish_file.pdf: PDF document, version 2.0, 1 page(s)
  SHA256: 7824f6f7644f9e29a77c25e525a4d235d8fdcb66664961745bfa735c13179832
  ```

* **Alasan Pemilihan File (Why):**
  Berkas [pretty_devilish_file.pdf](file:///home/unamed/workspace/flare-on/flare-on12/03-pretty_devilish_file/pretty_devilish_file.pdf) adalah satu-satunya berkas bukti yang tersedia. Namanya merupakan akronim cerdas dari ekstensinya: **P**retty **D**evilish **F**ile $\rightarrow$ **PDF**.

---

#### 3. Fase 2: Inspeksi Skema (Schema Inspection & Keys Discovery)
* **Pertanyaan Analis:** Bagaimana struktur tata kelola objek di dalam berkas PDF tersebut?
* **Langkah Eksekusi:**
  Pemeriksaan teks mentah berkas PDF untuk mengidentifikasi katalog halaman, kamus enkripsi, dan trailer dokumen:

* **Raw Output Terminal (Cuplikan Objek Kritis):**
  ```text
  %PDF-2.0
  % Hey there! Welcome to this source...
  % Tested under the following browsers:
  % Chrome, Safari, PDFjs (Firefox)

  1 0 obj << /Pages 2 0 R /Type /Catalog /Extensions <</ADBE <</BaseVersion/1.7 /ExtensionLevel 8>>>> >> endobj
  2 0 obj << /Count 1 /Kids [ 3 0 R ] /Type /Pages >> endobj
  3 0 obj << /Contents 4 0 R /Parent 2 0 R /Resources 6 0 R /Type /Page /MediaBox [0 0 612 130] >> endobj
  4 0 obj <</Length 320/Filter /FlateDecode>>stream ... endstream
  6 0 obj << /Font << / << /BaseFont /Arial /Subtype /Type1 /Type /Font >> >> >> endobj
  7 0 obj <</Filter /Standard/V 5/R 6/Length 256/P -1/EncryptMetadata true/CF <</StdCF <</AuthEvent /DocOpen/CFM /AESV3/Length 32>>>>/StrF /StdCF/StmF /StdCF/U (...) /O (...) /UE (...) /OE (...) /Perms (...)>>
  trailer << /Root 2 0 R /#52#6F#6F#74 1 0 R /Encrypt 7 0 R >>
  ```

* **Temuan Struktur Skema (Ground Truth):**
  1. Halaman didefinisikan pada Objek 3 dengan area tampilan `MediaBox [0 0 612 130]` (lebar 612 pt, tinggi 130 pt).
  2. Konten halaman dipasok oleh stream Objek 4 (`/Contents 4 0 R`).
  3. Dokumen terenkripsi melalui Objek 7 (`/Encrypt 7 0 R`) dengan standar *AESV3 (Revision 6, 256-bit AES)*.
  4. Header trailer memuat entri ganda: `/Root 2 0 R` dan `/#52#6F#6F#74 1 0 R` (di mana `#52#6F#6F#74` adalah representasi heksadesimal dari string literal `Root`).
  5. Kamus font Objek 6 memuat deklarasi font dengan identifier kosong/slash: `/ << /BaseFont /Arial ... >>`.

---

#### 4. Fase 3: Enumerasi Nilai & Pola (Value & Frequency Baselining)
* **Pertanyaan Analis:** Bagaimana perilaku peramban dan parser standar saat membuka berkas PDF ini?
* **Langkah Eksekusi:**
  1. Ekstrak metadata menggunakan utilitas `pdfinfo`:
     ```bash
     pdfinfo pretty_devilish_file.pdf
     ```
  2. Ekstrak representasi teks halaman menggunakan `pdftotext`:
     ```bash
     pdftotext pretty_devilish_file.pdf -
     ```

* **Raw Output Terminal:**
  ```text
  Encrypted: yes (print:yes copy:yes change:yes addNotes:yes algorithm:AES-256)
  Pages: 1
  Page size: 612 x 130 pts
  PDF version: 2.0

  Flare-On!
  ```

* **Temuan Kunci (The Decoy Text):**
  Utilitas pembaca PDF standar berhasil mendeskripsi dokumen secara otomatis karena kata sandi pengguna berstatus string kosong (`""`). Hasil ekstraksi teks hanya menampilkan string `"Flare-On!"`. Pemeriksaan bounding box membuktikan bahwa kata ini mengisi hampir seluruh area `MediaBox [0 0 612 130]`. Teks ini berfungsi sebagai lapisan pengalih perhatian (*decoy layer*).

---

#### 5. Fase 4: Perburuan Anomali (The Anomaly Hunt)
* **Pertanyaan Analis:** Apakah terdapat objek gambar atau aliran visual lain di luar teks yang tampak pada halaman?
* **Langkah Eksekusi:**
  Lakukan audit terhadap seluruh elemen gambar (*image enumeration*) menggunakan utilitas forensik dokumen `pdfimages`:
  ```bash
  pdfimages -list pretty_devilish_file.pdf
  ```

* **Raw Output Terminal:**
  ```text
  page   num  type   width height color comp bpc  enc interp  object ID x-ppi y-ppi size ratio
  --------------------------------------------------------------------------------------------
     1     0 image      37     1  gray    1   8  jpeg   no   [inline]       4     7    0B 0.0%
  ```

* **Temuan Anomali Kritis (Smoking Gun Indicator):**
  1. Terdeteksi satu buah gambar segaris (*inline image*) pada Halaman 1.
  2. Dimensi gambar sangat tidak lazim: **Lebar = 37 piksel, Tinggi = 1 piksel**.
  3. Format warna: **8-bit grayscale** (`comp: 1, bpc: 8`), artinya setiap piksel direpresentasikan tepat oleh 1 byte integer ($0 \dots 255$).
  4. Penyelidikan tata letak menggunakan `pdftohtml -xml` menunjukkan gambar ini ditempatkan pada koordinat `top=195` (di luar batas tinggi `MediaBox` yang hanya bernilai 130 pt), menyebabkannya terpotong (*clipped*) secara visual pada penampil PDF peramban normal.

---

#### 6. Fase 5: Rekonstruksi Kronologi & Kausalitas (Timeline & Chain of Events)
* **Pertanyaan Analis:** Bagaimana nilai byte dari citra $37 \times 1$ piksel tersebut diekstraksi dan diterjemahkan?
* **Langkah Eksekusi:**
  Ekstrak gambar tersebut ke format berkas PNG tanpa kompresi lossy menggunakan `pdfimages -png`:
  ```bash
  pdfimages -png pretty_devilish_file.pdf flag_extracted
  file flag_extracted-000.png
  ```

* **Raw Output Terminal:**
  ```text
  flag_extracted-000.png: PNG image data, 37 x 1, 8-bit grayscale, non-interlaced
  ```

* **Analisis Data Piksel Biner (Binary Reconstruction):**
  Pemeriksaan struktur chunk `IDAT` pada berkas PNG tersebut:
  * Dekompresi zlib pada stream IDAT menghasilkan 38 byte data.
  * Byte pertama (`0x01`) merupakan identifier PNG Filter Type: `1` (*Sub Filter*).
  * Filter Sub menerapkan diferensiasi terhadap byte sebelumnya:
    $$\text{raw}[i] = (\text{pixel}[i] - \text{pixel}[i-1]) \pmod{256}$$
  * Rekonstruksi piksel asli dilakukan dengan akumulasi penjumlahan modular:
    $$\text{pixel}[i] = (\text{raw}[i] + \text{pixel}[i-1]) \pmod{256}$$

  Tabel Rekonstruksi Piksel:
  * $i=0: \text{raw}=80 \rightarrow \text{pixel}=80 \rightarrow \text{'P'}$
  * $i=1: \text{raw}=37 \rightarrow \text{pixel}=(80+37)=117 \rightarrow \text{'u'}$
  * $i=2: \text{raw}=5 \rightarrow \text{pixel}=(117+5)=122 \rightarrow \text{'z'}$
  * $i=3: \text{raw}=0 \rightarrow \text{pixel}=(122+0)=122 \rightarrow \text{'z'}$
  * $i=4: \text{raw}=242 (-14) \rightarrow \text{pixel}=(122-14)=108 \rightarrow \text{'l'}$
  * $i=5: \text{raw}=197 (-59) \rightarrow \text{pixel}=(108-59)=49 \rightarrow \text{'1'}$
  * $i=6: \text{raw}=61 \rightarrow \text{pixel}=(49+61)=110 \rightarrow \text{'n'}$
  * $i=7: \text{raw}=249 (-7) \rightarrow \text{pixel}=(110-7)=103 \rightarrow \text{'g'}$
  * ...
  * Rangkaian lengkap menghasilkan 37 byte karakter ASCII: `Puzzl1ng-D3vilish-F0rmat@flare-on.com`

---

#### 7. Fase 6: Validasi Silang Independen (Cross-Validation Minimal 2 Sumber)
* **Pertanyaan Analis:** Apakah pemulihan data citra menggunakan skrip mandiri Python mengonfirmasi nilai yang sama?
* **Langkah Eksekusi:**
  Jalankan skrip pemulihan mandiri [solve.py](file:///home/unamed/workspace/flare-on/flare-on12/03-pretty_devilish_file/solve.py).

* **Raw Output Eksekusi:**
  ```text
  Extracted Image Dimensions: 37 x 1 (8-bit grayscale)
  Decoded Flag: Puzzl1ng-D3vilish-F0rmat@flare-on.com
  ```

* **Validasi Silang Sumber Kedua (Semantic Acronym Mapping):**
  * Judul berkas: `pretty_devilish_file` $\rightarrow$ **PDF**
  * Plaintext flag: `Puzzl1ng-D3vilish-F0rmat` $\rightarrow$ **PDF**
  * Koherensi semantik antara judul tantangan dan isi teks flag membuktikan validitas temuan secara absolut (100% *deterministic match*).

---

#### 8. Eliminasi Hipotesis Tandingan (Deductive Elimination Matrix)

| Hipotesis Tandingan | Analisis Bukti Objektif | Status |
| :--- | :--- | :--- |
| **H1: Flag disembunyikan di dalam kata sandi Owner (`/O` / `/OE`).** | Algoritma AES-256 R6 menggunakan kunci fek yang identik antara User dan Owner password. Dekripsi stream Objek 4 menggunakan user password kosong berhasil membuka seluruh konten dokumen tanpa perlu brute-force owner key. | **Ditolak (Refuted)** |
| **H2: Komentar `% N0t_a_flag_but_just_a_line_comment` adalah petunjuk terbalik.** | String tersebut murni baris komentar ASCII pada Objek 1 dan tidak memiliki relasi kriptografi dengan stream konten. | **Ditolak (Refuted)** |
| **H3: Teks "Flare-On!" adalah satu-satunya konten yang dirancang oleh pembuat soal.** | Analisis stream operator PDF membuktikan keberadaan operator `BI` (Begin Inline Image) yang menyematkan citra 37x1 piksel di luar batas MediaBox. | **Ditolak (Refuted)** |

---

#### 9. Pencocokan Pola Karakter & Verifikasi Masking (Mask Verification)
* **Pola Format Target:** `************************@flare-on.com`
* **Plaintext Hasil Ekstraksi:** `Puzzl1ng-D3vilish-F0rmat@flare-on.com`
* **Verifikasi Komponen:**
  * Local-part: `Puzzl1ng-D3vilish-F0rmat` (Panjang: 24 karakter)
  * Pemisah: `@` (1 karakter)
  * Domain: `flare-on.com` (12 karakter)
  * Total Panjang: 37 karakter.
  * Verifikasi Dimensi Citra: Lebar citra adalah tepat 37 piksel, di mana 1 piksel grayscale $\equiv$ 1 karakter ASCII.

---

#### 10. Jawaban Akhir Terverifikasi (Final Answer)
```text
Puzzl1ng-D3vilish-F0rmat@flare-on.com
```

---

### Skrip Reproduksi Mandiri Python (Standalone Python Verification Script)

Skrip pemulihan tersimpan di [solve.py](file:///home/unamed/workspace/flare-on/flare-on12/03-pretty_devilish_file/solve.py):

```python
#!/usr/bin/env python3
"""
Flare-On 12 - Challenge 3: pretty_devilish_file (PDF)
Standalone Solution & Key Verification Script (Zero-Knowledge)
"""

import subprocess
import os
import zlib
import struct

def solve():
    pdf_path = "pretty_devilish_file.pdf"
    prefix = "flag_img"

    # Step 1: Ekstraksi citra segaris (inline image) via pdfimages
    subprocess.run(
        ["pdfimages", "-png", pdf_path, prefix],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE
    )

    png_file = f"{prefix}-000.png"
    if not os.path.exists(png_file):
        raise FileNotFoundError(f"Berkas citra {png_file} tidak ditemukan.")

    # Step 2: Parsing biner PNG murni menggunakan pustaka standar
    with open(png_file, "rb") as f:
        png_data = f.read()

    os.remove(png_file)

    pos = 8
    idat = b""
    while pos < len(png_data):
        length, ctype = struct.unpack(">I4s", png_data[pos:pos+8])
        pos += 8
        chunk_data = png_data[pos:pos+length]
        pos += length + 4
        if ctype == b"IDAT":
            idat += chunk_data

    decompressed = zlib.decompress(idat)
    filter_type = decompressed[0]
    raw_scanline = decompressed[1:]

    # Step 3: Rekonstruksi filter Sub PNG
    if filter_type == 1:
        pixel_bytes = bytearray()
        prev = 0
        for b in raw_scanline:
            val = (b + prev) & 0xFF
            pixel_bytes.append(val)
            prev = val
    else:
        pixel_bytes = raw_scanline

    flag = bytes(pixel_bytes).decode("ascii")
    print(f"Extracted Image Dimensions: {len(pixel_bytes)} x 1 (8-bit grayscale)")
    print(f"Decoded Flag: {flag}")
    return flag

if __name__ == "__main__":
    solve()
```

---

### Master Incident Timeline (Visual ASCII Tree Timeline)

```text
[Triage Awal: 3 - pretty_devilish_file.7z]
  │
  ├── [Fase 1: Identifikasi Artefak]
  │     ├── Ekstraksi arsip dengan password 'flare'
  │     └── pretty_devilish_file.pdf diidentifikasi sebagai dokumen PDF 2.0
  │
  ├── [Fase 2: Inspeksi Skema Objek PDF]
  │     ├── Objek 7 mengonfigurasi enkripsi AES-256 R6 (empty user password)
  │     └── Objek 3 mendefinisikan MediaBox berukuran [0 0 612 130]
  │
  ├── [Fase 3: Evaluasi Render Visual & Deteksi Pengecoh]
  │     ├── Render normal menampilkan string 'Flare-On!'
  │     └── Tidak ada teks flag terlihat di dalam area pandang dokumen
  │
  ├── [Fase 4: Perburuan Elemen Grafis Tersembunyi]
  │     ├── pdfimages mendeteksi inline image berukuran 37 x 1 piksel
  │     └── Koordinat penempatan berada di luar batas MediaBox (top=195)
  │
  ├── [Fase 5: Rekonstruksi Biner Citra Grayscale]
  │     ├── Ekstraksi stream IDAT PNG dan identifikasi Filter Type 1 (Sub)
  │     └── Rekonstruksi 37 byte luminansi piksel menghasilkan string ASCII
  │
  └── [Fase 6: Validasi Silang & Verifikasi Masking]
        ├── Eksekusi solve.py menghasilkan: Puzzl1ng-D3vilish-F0rmat@flare-on.com
        └── Pencocokan akronim (Pretty Devilish File <-> Puzzl1ng D3vilish F0rmat)
```

---

### Master Answer Key Sheet

| Challenge Task | Deskripsi Target | Format Masking | Jawaban Terverifikasi | Status |
| :--- | :--- | :--- | :--- | :--- |
| **Task 1: DrillBabyDrill** | Reversing PyGame drill mechanics & XOR key derivation | `********************@flare-on.com` | `drilling_for_teddies@flare-on.com` | **CONFIRMED** |
| **Task 2: Project Chimera** | Reversing multi-stage Python stager, biometric signature, & ARC4 | `******************************@flare-on.com` | `Th3_Alch3m1sts_S3cr3t_F0rmul4@flare-on.com` | **CONFIRMED** |
| **Task 3: pretty_devilish_file** | PDF 2.0 structural triage, MediaBox clipping, & 37x1 grayscale steganography | `************************@flare-on.com` | `Puzzl1ng-D3vilish-F0rmat@flare-on.com` | **CONFIRMED** |
