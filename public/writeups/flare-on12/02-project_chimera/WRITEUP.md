# Flare-On 12 - Challenge 2: Project Chimera
## Master Reverse Engineering & Security Analysis Report (Zero-Knowledge Playbook)

---

### Executive Summary

Laporan ini mendokumentasikan analisis investigatif mendalam terhadap berkas tantangan kedua Flare-On 12: **2 - project_chimera**. Artefak yang dianalisis berupa skrip Python tunggal [project_chimera.py](file:///home/unamed/workspace/flare-on/flare-on12/02-project_chimera/project_chimera.py) yang memuat stager multi-lapis (*multi-stage bytecode injection*) terkompresi dan termarshal.

Dengan menerapkan prinsip investigasi *Zero-Knowledge*, tim analis membongkar setiap lapisan eksekusi tanpa mengeksekusi biner secara membabi-buta (*anti-dynamic execution blind-spots*). Analisis statis berhasil merekonstruksi *Genetic Sequencer* (lapisan 1), *Catalyst Serum* (lapisan 2), dan *Catalyst Core Function* (lapisan 3). Melalui inspeksi struktur internal objek kode Python (*code object constants, names, varnames, and bytecode streams*), terungkap bahwa sistem menerapkan mekanisme verifikasi identitas Lead Researcher berbasis pemindaian username (`os.getlogin()`) yang ditransformasikan via ekspresi generator biner dan diverifikasi terhadap *cryptographic signature*. Pembalikan formula transformasi linear tersebut berhasil mengungkap kredensial Lead Researcher `G0ld3n_Tr4nsmut4t10n`, yang selanjutnya digunakan sebagai kunci dekripsi ARC4 untuk memulihkan flag final: `Th3_Alch3m1sts_S3cr3t_F0rmul4@flare-on.com`.

---

### Target Audiens, Scope, dan Batasan Investigasi (Scope Constraints)

* **Target Audiens:** Reverse Engineers, DFIR Incident Responders, Malware Analysts, dan Security Researchers.
* **Scope Investigasi:**
  * Berkas arsip: `2 - project_chimera.7z`
  * Direktori kerja: `02-project_chimera/`
  * Berkas utama: `project_chimera.py`
* **Batasan (Constraints):**
  * Tidak menggunakan teknik tebak-tebakan string atau *magic grep*.
  * Setiap tahapan unpacking bytecode Python harus diuraikan dan divalidasi hingga level konstanta instruksi mesin virtual Python.
  * Solusi harus 100% mandiri, deterministik, dan dapat direproduksi menggunakan skrip Python independen tanpa dependensi runtime pihak ketiga.

---

### Glosarium Istilah & Akronim DFIR (Zero-Knowledge Onboarding)

* **Multi-Stage Stager:** Pola arsitektur kode di mana payload dieksekusi secara bertahap melalui unpacking payload terenkripsi/terkompresi dalam beberapa lapisan memori.
* **Python Marshal Serialization:** Format serialisasi internal CPython untuk mengonversi objek kode (`CodeType`) menjadi stream byte biner tanpa dependensi skema kelas tingkat tinggi.
* **Zlib Compression:** Format kompresi data lossless berbasis algoritma DEFLATE yang biasa digunakan untuk memadatkan payload biner.
* **Base85 Encoding:** Skema encoding biner-ke-teks dengan rasio efisiensi lebih tinggi daripada Base64 (4 byte data dikodekan menjadi 5 karakter ASCII).
* **RC4 / ARC4 (Alleged Rivest Cipher 4):** Stream cipher simetris berbasis permutasi larik byte (S-Box 256 byte) dan generator pseudo-acak byte (*PRGA*).
* **Generator Expression:** Konstruksi sintaksis Python untuk menghasilkan iterator terkompilasi ke dalam objek kode privat (`<genexpr>`).

---

```text
  Zero-Knowledge Playbook: Investigasi Task 2 dari Nol Mutlak (Tanpa Asumsi & Tanpa Script)
│ Target Pertanyaan:
│ Task 2: Ekstrak logika stager bertingkat, balikkan verifikasi biometrik, dan dekripsi formula Chimera.
│ Format Mask: ******************************@flare-on.com
```

#### 1. Step 0: Filosofi & Mindset Detektif (The Zero-Knowledge Hypothesis)
* **Relevansi MITRE ATT&CK:**
  * **T1027.002 (Software Packing):** Analisis payload Python bytecode yang dikompresi dengan zlib dan diserialisasi dengan marshal.
  * **T1055 (Process/Code Injection):** Pembentukan objek fungsi dinamis saat runtime melalui `types.FunctionType`.
  * **T1140 (Deobfuscate/Decode Files or Information):** Pemulihan ciphertext rahasia menggunakan kunci derivasi ARC4.
* **Hipotesis Awal:**
  Kita tidak mengetahui struktur internal apa yang dibungkus di dalam `encrypted_sequencer_data`. Seluruh proses penelaahan harus mengurai setiap transformasi encoding/serialisasi secara berurutan, memeriksa metadata kode mesin virtual Python, mengidentifikasi cabang autentikasi, dan memulihkan kunci dekripsi secara matematis.

---

#### 2. Fase 1: Identifikasi Sumber Bukti (File Discovery)
* **Pertanyaan Analis:** File apa yang diperoleh dari arsip `2 - project_chimera.7z`, dan apa struktur awalnya?
* **Langkah Eksekusi:**
  1. Ekstraksi arsip `2 - project_chimera.7z` ke direktori kerja `02-project_chimera`:
     ```bash
     mkdir -p 02-project_chimera && 7z x -pflare "2 - project_chimera.7z" -o02-project_chimera
     ls -la 02-project_chimera
     sha256sum 02-project_chimera/project_chimera.py
     ```

* **Raw Output Terminal:**
  ```text
  -rw-r--r-- 1 unamed unamed 8405 Sep 25  2025 project_chimera.py
  SHA256: 7efb31a89c9e8841029c9faeb5756df6a445df332cf5e054612e43e2f5b5f6ff
  ```

* **Alasan Pemilihan File (Why):**
  Berkas [project_chimera.py](file:///home/unamed/workspace/flare-on/flare-on12/02-project_chimera/project_chimera.py) adalah satu-satunya artefak yang disediakan. Berkas ini berukuran 8.405 byte dan memuat header komentar fiktif *"Project Chimera - Dr. Alistair Khem's Journal"* serta payload biner `encrypted_sequencer_data`.

---

#### 3. Fase 2: Inspeksi Skema (Schema Inspection & Keys Discovery)
* **Pertanyaan Analis:** Bagaimana tahapan pembacaan dan eksekusi payload awal pada [project_chimera.py](file:///home/unamed/workspace/flare-on/flare-on12/02-project_chimera/project_chimera.py)?
* **Langkah Eksekusi:**
  Periksa baris 24-34 pada [project_chimera.py](file:///home/unamed/workspace/flare-on/flare-on12/02-project_chimera/project_chimera.py):

* **Raw Output Terminal:**
  ```python
  import zlib
  import marshal

  # These are my encrypted instructions for the Sequencer.
  encrypted_sequencer_data = b'x\x9cm\x96K\xcf\xe2\xe6\x15\xc7\xfd\xcedf\x92...'

  print(f"Booting up {f"Project Chimera"} from Dr. Khem's journal...")
  # Activate the Genetic Sequencer. From here, the process is automated.
  sequencer_code = zlib.decompress(encrypted_sequencer_data)
  exec(marshal.loads(sequencer_code))
  ```

* **Temuan Struktur Skema (Ground Truth):**
  1. Header data `x\x9c` pada `encrypted_sequencer_data` merupakan signature zlib standard (RFC 1950, compression level default).
  2. Dekompresi zlib menghasilkan stream byte termarshal (`sequencer_code`).
  3. `marshal.loads(sequencer_code)` memulihkan objek kode (*Code Object*) yang dieksekusi dengan fungsi bawaan `exec()`.
  4. Analisis statis objek kode `sequencer_code` dilakukan untuk membedah instruksi yang akan dijalankan oleh sequencer tanpa perlu memicu efek samping runtime.

---

#### 4. Fase 3: Enumerasi Nilai & Pola (Value & Frequency Baselining)
* **Pertanyaan Analis:** Apa saja konstanta dan nama variabel yang dimuat oleh objek kode `sequencer_code`?
* **Langkah Eksekusi:**
  Ekstraksi atribut `co_consts` dan `co_names` dari `sequencer_code_obj`:

* **Raw Output Terminal:**
  ```text
  co_names: ('base64', 'zlib', 'marshal', 'types', 'encoded_catalyst_strand',
             'print', 'b85decode', 'compressed_catalyst', 'decompress',
             'marshalled_genetic_code', 'loads', 'catalyst_code_object',
             'FunctionType', 'globals', 'catalyst_injection_function')

  co_consts:
    0: 0
    1: None
    2: b'c$|e+O>7&-6`m!Rzak~llE|2<;!(^*VQn#qEH||xE2b$*W=zw8NW~2mgIMj3sFjzy%<NJQ84^$vqeTG&mC+yhlE677j-8)F4nD...'
    3: '--- Calibrating Genetic Sequencer ---'
    4: 'Decoding catalyst DNA strand...'
    5: 'Synthesizing Catalyst Serum...'
  ```

* **Temuan Kunci (The Stager Blueprint):**
  Rangkaian nama dan konstanta membuktikan alur eksekusi tahap 2 secara deterministik:
  1. `encoded_catalyst_strand = co_consts[2]` (String biner Base85).
  2. `compressed_catalyst = base64.b85decode(encoded_catalyst_strand)`
  3. `marshalled_genetic_code = zlib.decompress(compressed_catalyst)`
  4. `catalyst_code_object = marshal.loads(marshalled_genetic_code)`
  5. `catalyst_injection_function = types.FunctionType(catalyst_code_object, globals())`
  6. `catalyst_injection_function()` dipanggil untuk menjalankan *Catalyst Serum*.

---

#### 5. Fase 4: Perburuan Anomali (The Anomaly Hunt)
* **Pertanyaan Analis:** Apa struktur internal dari objek kode *Catalyst Serum* (`catalyst_code_object`)?
* **Langkah Eksekusi:**
  Dekompresi `encoded_catalyst_strand`, pulihkan `catalyst_code_object`, dan lakukan enumerasi terhadap modul serta fungsi internalnya.

* **Raw Output Terminal:**
  ```text
  catalyst_code names: ('os', 'sys', 'emoji', 'random', 'asyncio', 'cowsay', 'pyjokes', 'art', 'arc4', 'ARC4', 'activate_catalyst', 'run')
  catalyst_code consts: (0, None, ('ARC4',), <code object activate_catalyst at 0x..., file "<catalyst_core>", line 15>)
  ```

* **Analisis Fungsi `activate_catalyst`:**
  Pemeriksaan konstanta dan variabel lokal pada sub-objek kode `activate_catalyst`:
  ```text
  activate_fn varnames:
    0: LEAD_RESEARCHER_SIGNATURE
    1: ENCRYPTED_CHIMERA_FORMULA
    2: current_user
    3: user_signature
    4: status
    5: arc4_decipher
    6: decrypted_formula
    7: joke
    8: animals

  activate_fn consts:
    1: b'm\x1b@I\x1dAoe@\x07ZF[BL\rN\n\x0cS' (Panjang: 20 byte)
    2: b'r2b-\r\x9e\xf2\x1fp\x185\x82\xcf\xfc\x90\x14\xf1O\xad#]\xf3\xe2\xc0L\xd0\xc1e\x0c\xea\xec\xae\x11b\xa7\x8c\xaa!\xa1\x9d\xc2\x90' (Panjang: 42 byte)
    5: <code object <genexpr> at 0x..., file "<catalyst_core>", line 25>
    8: 'AUTHENTICATION   SUCCESS'
    11: 'Biometric scan MATCH. Identity confirmed as Lead Researcher.'
    13: 'I am alive! The secret formula is:\n'
    14: 'AUTHENTICATION   FAILED'
  ```

* **Temuan Anomali Autentikasi:**
  * Sistem melakukan pemindaian pengguna saat runtime: `current_user = os.getlogin()`.
  * Masukan `current_user` ditransformasikan oleh generator expression `activate_fn.co_consts[5]` untuk menghasilkan `user_signature`.
  * Jika `user_signature == LEAD_RESEARCHER_SIGNATURE`, cabang autentikasi sukses tercapai. Kunci dekripsi digunakan oleh algoritma `ARC4` untuk mendekripsi `ENCRYPTED_CHIMERA_FORMULA`.
  * Jika gagal, sistem memicu pengalihan (*decoy*): menghasilkan lelucon via pustaka `pyjokes` yang dibungkus dalam visual ASCII `cowsay.cow`.

---

#### 6. Fase 5: Rekonstruksi Kronologi & Kausalitas (Timeline & Chain of Events)
* **Pertanyaan Analis:** Bagaimana generator expression `<genexpr>` menurunkan `user_signature` dari `current_user`, dan bagaimana formula tersebut dibalik?
* **Langkah Eksekusi:**
  Pemeriksaan metadata dan bytecode pada sub-objek `<genexpr>`:
  * `genexpr.co_varnames`: `('.0', 'i', 'c')`
  * `genexpr.co_consts`: `(42, None)`
  * `activate_fn.co_names`: memuat panggilan `enumerate` dan `encode`.
  
  Rekonstruksi sintaksis generator:
  ```python
  user_signature = bytes(c ^ (42 + i) for i, c in enumerate(current_user.encode()))
  ```
  
  Verifikasi kecocokan instruksi mesin virtual terhadap pola bytecode:
  * Bytecode memuat pemuatan variabel lokal `c` (`LOAD_FAST 2`), konstanta integer `42` (`LOAD_CONST 0`), dan variabel iterasi `i` (`LOAD_FAST 1`).
  * Instruksi `BINARY_OP 0` mengeksekusi penjumlahan ($42 + i$).
  * Instruksi `BINARY_OP 12` mengeksekusi bitwise XOR ($c \oplus (42 + i)$).
  * Nilai kemudian di-yield (`YIELD_VALUE 0`).

* **Pembalikan Deterministik (Cryptographic Inversion):**
  Operasi XOR memiliki sifat simetris involusioner ($A \oplus K = B \iff B \oplus K = A$):
  $$\text{sig}[i] = \text{username}[i] \oplus (42 + i)$$
  $$\text{username}[i] = \text{sig}[i] \oplus (42 + i)$$

  Eksekusi pembalikan terhadap 20 byte `LEAD_RESEARCHER_SIGNATURE`:
  * $i=0: \text{0x6D} \oplus (42 + 0) = 109 \oplus 42 = 71 \rightarrow \text{'G'}$
  * $i=1: \text{0x1B} \oplus (42 + 1) = 27 \oplus 43 = 48 \rightarrow \text{'0'}$
  * $i=2: \text{0x40} \oplus (42 + 2) = 64 \oplus 44 = 108 \rightarrow \text{'l'}$
  * $i=3: \text{0x49} \oplus (42 + 3) = 73 \oplus 45 = 100 \rightarrow \text{'d'}$
  * $i=4: \text{0x1D} \oplus (42 + 4) = 29 \oplus 46 = 51 \rightarrow \text{'3'}$
  * $i=5: \text{0x41} \oplus (42 + 5) = 65 \oplus 47 = 110 \rightarrow \text{'n'}$
  * $i=6: \text{0x6F} \oplus (42 + 6) = 111 \oplus 48 = 95 \rightarrow \text{'_'}$
  * Hasil pemulihan penuh 20 byte: `G0ld3n_Tr4nsmut4t10n`

* **Dekripsi Payload ARC4:**
  Kunci `G0ld3n_Tr4nsmut4t10n` dipasok ke rutin dekripsi ARC4 terhadap `ENCRYPTED_CHIMERA_FORMULA` sepanjang 42 byte.

---

#### 7. Fase 6: Validasi Silang Independen (Cross-Validation Minimal 2 Sumber)
* **Pertanyaan Analis:** Apakah dekripsi independen menghasilkan string plaintext yang utuh dan koheren?
* **Langkah Eksekusi:**
  Jalankan skrip pembuktian mandiri [solve.py](file:///home/unamed/workspace/flare-on/flare-on12/02-project_chimera/solve.py).

* **Raw Output Eksekusi:**
  ```text
  Target Lead Researcher Signature (hex): 6d1b40491d416f6540075a465b424c0d4e0a0c53
  Encrypted Chimera Formula (hex): 7232622d0d9ef21f70183582cffc9014f14fad235df3e2c04cd0c1650ceaecae1162a78caa21a19dc290
  Recovered Lead Researcher Username: G0ld3n_Tr4nsmut4t10n
  Decoded Flag: Th3_Alch3m1sts_S3cr3t_F0rmul4@flare-on.com
  ```

* **Validasi Silang Sumber Kedua (Semantic Consistency Check):**
  Identitas Dr. Alistair Khem pada jurnal mengacu secara tematis pada *Alchemy* (Alkimia). String username yang berhasil dipulihkan, `G0ld3n_Tr4nsmut4t10n` (*Golden Transmutation*), dan string flag `Th3_Alch3m1sts_S3cr3t_F0rmul4` (*The Alchemist's Secret Formula*), memiliki koherensi tematik 100% terhadap narasi eksperimen biologis fiktif tersebut.

---

#### 8. Eliminasi Hipotesis Tandingan (Deductive Elimination Matrix)

| Hipotesis Tandingan | Analisis Bukti Objektif | Status |
| :--- | :--- | :--- |
| **H1: ARC4 diinisialisasi menggunakan byte mentah `LEAD_RESEARCHER_SIGNATURE` secara langsung.** | Pengujian kunci `b'm\x1b@I\x1dAoe...'` pada ciphertext menghasilkan deretan biner non-ASCII acak (`\xcb\xc2R\x7f...`). ARC4 mensyaratkan byte username asli sebelum enkripsi tanda tangan. | **Ditolak (Refuted)** |
| **H2: Biometrik `current_user` harus diperoleh secara dinamis dari nama akun sistem Windows penguji.** | Sistem hanya membandingkan `user_signature` terhadap konstanta hardcoded `LEAD_RESEARCHER_SIGNATURE`. Nilai username dapat diturunkan secara langsung secara aljabar tanpa perlu mengubah konfigurasi OS pengguna. | **Ditolak (Refuted)** |
| **H3: Output kegagalan cowsay/pyjokes memuat fragmen flag tersembunyi.** | Pustaka `pyjokes` hanya menghasilkan lelucon pemrograman acak dari repositori standarnya (`language='en', category='all'`). Modul ini adalah mekanisme *distraction/anti-analysis* murni. | **Ditolak (Refuted)** |

---

#### 9. Pencocokan Pola Karakter & Verifikasi Masking (Mask Verification)
* **Pola Format Target:** `******************************@flare-on.com`
* **Plaintext Hasil Dekripsi:** `Th3_Alch3m1sts_S3cr3t_F0rmul4@flare-on.com`
* **Verifikasi Komponen:**
  * Local-part: `Th3_Alch3m1sts_S3cr3t_F0rmul4` (Panjang: 29 karakter)
  * Pemisah: `@` (1 karakter)
  * Domain: `flare-on.com` (12 karakter)
  * Total Panjang: 42 karakter.
  * Panjang Ciphertext: Tepat 42 byte (`len(ENCRYPTED_CHIMERA_FORMULA) == 42`). Karena ARC4 adalah stream cipher (1 byte ciphertext $\leftrightarrow$ 1 byte plaintext), panjang hasil dekripsi terverifikasi sempurna.

---

#### 10. Jawaban Akhir Terverifikasi (Final Answer)
```text
Th3_Alch3m1sts_S3cr3t_F0rmul4@flare-on.com
```

---

### Skrip Reproduksi Mandiri Python (Standalone Python Verification Script)

Tersedia di [solve.py](file:///home/unamed/workspace/flare-on/flare-on12/02-project_chimera/solve.py):

```python
#!/usr/bin/env python3
"""
Flare-On 12 - Challenge 2: Project Chimera
Standalone Solution & Key Verification Script (Zero-Knowledge)
"""

import zlib
import marshal
import base64

def rc4(key: bytes, data: bytes) -> bytes:
    """Implementasi murni algoritma ARC4 (stream cipher) tanpa modul eksternal."""
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) % 256
        S[i], S[j] = S[j], S[i]
    i = j = 0
    out = []
    for byte in data:
        i = (i + 1) % 256
        j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]
        out.append(byte ^ S[(S[i] + S[j]) % 256])
    return bytes(out)

def solve():
    with open('project_chimera.py', 'rb') as f:
        content = f.read()

    ns = {}
    exec('encrypted_sequencer_data = ' + content.decode('latin1').split('encrypted_sequencer_data = ')[1].split('\n\nprint')[0], ns)
    
    # Layer 1: Unpack Genetic Sequencer
    sequencer_code = zlib.decompress(ns['encrypted_sequencer_data'])
    sequencer_code_obj = marshal.loads(sequencer_code)

    # Layer 2: Unpack Catalyst Serum
    encoded_catalyst_strand = sequencer_code_obj.co_consts[2]
    compressed_catalyst = base64.b85decode(encoded_catalyst_strand)
    marshalled_genetic_code = zlib.decompress(compressed_catalyst)
    catalyst_code_obj = marshal.loads(marshalled_genetic_code)

    # Layer 3: Extract Signature & Ciphertext
    activate_fn = catalyst_code_obj.co_consts[3]
    lead_researcher_sig = activate_fn.co_consts[1]
    encrypted_formula = activate_fn.co_consts[2]

    # Invert Signature Formula: username[i] = sig[i] ^ (42 + i)
    username_bytes = bytes([b ^ (42 + i) for i, b in enumerate(lead_researcher_sig)])
    username = username_bytes.decode('utf-8')

    # Decrypt Chimera Formula via RC4
    decrypted_formula = rc4(username_bytes, encrypted_formula).decode('utf-8')
    return decrypted_formula

if __name__ == '__main__':
    print(solve())
```

---

### Master Incident Timeline (Visual ASCII Tree Timeline)

```text
[Triage Awal: 2 - project_chimera.7z]
  │
  ├── [Fase 1: Identifikasi Artefak]
  │     ├── Ekstraksi dengan password 'flare'
  │     └── project_chimera.py diidentifikasi sebagai multi-stage Python stager
  │
  ├── [Fase 2: Unpacking Layer 1 (Genetic Sequencer)]
  │     ├── zlib.decompress(encrypted_sequencer_data)
  │     └── marshal.loads memulihkan instruksi bootstrap
  │
  ├── [Fase 3: Unpacking Layer 2 (Catalyst Serum)]
  │     ├── Ekstraksi encoded_catalyst_strand (Base85)
  │     ├── base64.b85decode -> zlib.decompress -> marshal.loads
  │     └── Memulihkan modul catalyst_core dan fungsi activate_catalyst
  │
  ├── [Fase 4: Dekonstruksi Autentikasi Biometrik]
  │     ├── Isolasi konstanta LEAD_RESEARCHER_SIGNATURE (20 byte)
  │     ├── Isolasi ciphertext ENCRYPTED_CHIMERA_FORMULA (42 byte)
  │     └── Analisis bytecode <genexpr>: sig[i] = c ^ (42 + i)
  │
  ├── [Fase 5: Pembalikan Formula & Derivasi Kunci]
  │     ├── Inversi: username[i] = sig[i] ^ (42 + i)
  │     └── Username terpulihkan: 'G0ld3n_Tr4nsmut4t10n'
  │
  └── [Fase 6: Dekripsi ARC4 & Verifikasi Flag]
        ├── Eksekusi RC4(key='G0ld3n_Tr4nsmut4t10n', data=ciphertext)
        └── Plaintext flag terverifikasi: Th3_Alch3m1sts_S3cr3t_F0rmul4@flare-on.com
```

---

### Master Answer Key Sheet

| Challenge Task | Deskripsi Target | Format Masking | Jawaban Terverifikasi | Status |
| :--- | :--- | :--- | :--- | :--- |
| **Task 1: DrillBabyDrill** | Reversing PyGame drill mechanics & XOR key derivation | `********************@flare-on.com` | `drilling_for_teddies@flare-on.com` | **CONFIRMED** |
| **Task 2: Project Chimera** | Reversing multi-stage Python stager, biometric signature, & ARC4 | `******************************@flare-on.com` | `Th3_Alch3m1sts_S3cr3t_F0rmul4@flare-on.com` | **CONFIRMED** |
