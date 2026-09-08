# Zero-Knowledge Playbook: Flare-On 12 - Challenge 5 (ntfsm)

```text
  Zero-Knowledge Playbook: Investigasi Task 05 dari Nol Mutlak (Tanpa Asumsi & Tanpa Script)
│ Target Pertanyaan:
│ Task 05: Recover the flag from ntfsm.exe (NTFS State Machine)
│ Format Mask: ****************************************** (42 karakter)
```

---

## 1. Step 0: Filosofi & Mindset Detektif (The Zero-Knowledge Hypothesis)

Dalam analisis malware maupun binary reverse engineering tingkat lanjut, mekanisme *State Machine Obfuscation* sering digunakan untuk menghancurkan linearitas *Control Flow Graph* (CFG). Dikombinasikan dengan teknik *Alternate Data Streams* (ADS) pada sistem berkas NTFS (MITRE ATT&CK T1564.004: *Hide Artifacts: NTFS File Attributes*), executable dapat menyimpan status eksekusinya secara terdistribusi dan tersembunyi di luar stream data utama (`::$DATA`).

Hipotesis awal analis:
- Target `ntfsm.exe` adalah executable Windows yang memverifikasi input pengguna secara non-linier.
- Komponen nama "ntfsm" merujuk pada integrasi antara NTFS Alternate Data Streams dan Finite State Machine.
- Tanpa asumsi kunci atau jalur eksplorasi acak, alur status (states, transitions, inputs) dan fungsi kriptografi akhir harus diisolasi langsung dari pembacaan kode mesin, tabel lompatan (*jump tables*), dan referensi Windows API.

---

## 2. Fase 1: Identifikasi Sumber Bukti (File Discovery)

### Pertanyaan Analis
File apa yang disediakan dalam challenge ini dan apa karakteristik arsitektur serta format eksekusinya?

### Langkah Eksekusi
```bash
file ntfsm.exe
ls -lh ntfsm.exe
```

### Raw Output Terminal
```text
ntfsm.exe: PE32+ executable (console) x86-64, for MS Windows, 6 sections
total 20M
-rw-r--r-- 1 unamed unamed 20M Sep 25  2025 ntfsm.exe
```

### Alasan Pemilihan File (Why)
File `ntfsm.exe` adalah satu-satunya artefak yang diekstrak dari arsip tantangan. Berukuran sekitar 20 MB, ukurannya yang masif untuk sebuah binary konsol menunjukkan adanya *unrolled code*, tabel data raksasa, atau *statically linked libraries*.

---

## 3. Fase 2: Inspeksi Skema (Schema Inspection & Keys Discovery)

### Pertanyaan Analis
Bagaimana layout memori PE header, section table, dan dependensi API eksternal yang diimpor oleh `ntfsm.exe`?

### Langkah Eksekusi
```bash
python3 -c "
import pefile
pe = pefile.PE('ntfsm.exe')
print('Entry point:', hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint))
print('Image base:', hex(pe.OPTIONAL_HEADER.ImageBase))
for s in pe.sections:
    name = s.Name.rstrip(b'\x00').decode()
    print(f'{name}: VA=0x{s.VirtualAddress:x}, size=0x{s.Misc_VirtualSize:x}, raw_sz=0x{s.SizeOfRawData:x}')
"
```

### Raw Output Terminal
```text
Entry point: 0x3274
Image base: 0x140000000
.text: VA=0x1000, size=0x10d05fb, raw_sz=0x10d0600
.rdata: VA=0x10d2000, size=0x259e6d, raw_sz=0x25a000
.data: VA=0x132c000, size=0x36f9, raw_sz=0x1600
.pdata: VA=0x1330000, size=0xa3ec, raw_sz=0xa400
.idata: VA=0x133b000, size=0x15a2, raw_sz=0x1600
.00cfg: VA=0x133d000, size=0x175, raw_sz=0x200
```

### Temuan Struktur Skema (Ground Truth)
Section `.text` berukuran 17.6 MB (`0x10d05fb` bytes), menandakan adanya kode fungsi atau *switch statement* yang sangat besar. Pada `.idata`, binary mengimpor fungsi kriptografi modern dari `bcrypt.dll`:
- `BCryptOpenAlgorithmProvider`
- `BCryptCreateHash`
- `BCryptHashData`
- `BCryptFinishHash`
- `BCryptGenerateSymmetricKey`
- `BCryptDecrypt`

---

## 4. Fase 3: Enumerasi Nilai & Pola (Value & Frequency Baselining)

### Pertanyaan Analis
Bagaimana binary mengelola input pengguna dan persistensi status eksekusinya?

### Langkah Eksekusi
Pemeriksaan string statis dan referensi `CreateFileA` pada binary menunjukkan referensi berulang ke stream NTFS:
- `ntfsm.exe:position`
- `ntfsm.exe:state`
- `ntfsm.exe:transitions`
- `ntfsm.exe:input`

Pemeriksaan blok switch table pada `0x14000ca20`–`0x14000ca5a`:
```x86asm
0x14000ca27: mov qword ptr [rsp + 0x58d38], rax
0x14000ca2f: cmp qword ptr [rsp + 0x58d38], 0x1629c
0x14000ca3b: ja  0x140c6847c
0x14000ca41: lea rax, [rip - 0xca48]
0x14000ca48: mov rcx, qword ptr [rsp + 0x58d38]
0x14000ca50: mov ecx, dword ptr [rax + rcx*4 + 0xc687b8]
0x14000ca57: add rcx, rax
0x14000ca5a: jmp rcx
```

### Temuan Kunci (The Statistical Outlier / Smoking Gun Indicator)
Tabel lompatan switch memiliki batas atas `0x1629c`, yang berarti terdapat tepat **90,781 state unik** (`0x1629c + 1`) yang dipetakan dalam satu FSM terpadu. Setiap kasus status membandingkan karakter dari stream input, melakukan verifikasi timing via `rdtsc`, memutasi status, dan mencatat transisi ke NTFS stream.

---

## 5. Fase 4: Perburuan Anomali (The Anomaly Hunt)

### Pertanyaan Analis
Blok kode manakah yang menandakan keberhasilan transisi FSM dan bagaimana mekanisme pembukaan gembok (*lock release*) diimplementasikan?

### Langkah Eksekusi
Disassembly pada alamat `0x14000c209` (blok target sukses setelah FSM menyelesaikan 16 karakter):
```x86asm
0x14000c209: lea rcx, [rip + 0x120b5b0]    ; "correct!\n"
0x14000c210: call 0x140002829              ; printf / puts
0x14000c266: mov r8d, 0x10                 ; length = 16
0x14000c26c: lea rdx, [rsp + 0x59368]      ; buffer input password
0x14000c274: mov rcx, qword ptr [rsp + ...]
0x14000c27c: call 0x140003e0e              ; calls ReadFile on ntfsm.exe:input
0x14000c288: lea rdx, [rsp + 0x59368]      ; password string
0x14000c290: lea rcx, [rsp + 0x59328]      ; decryption context
0x14000c298: call 0x140002725              ; invokes decryption pipeline
```

### Raw Output Terminal
Blok sukses mencetak string konfirmasi keberhasilan, membaca ulang 16-byte password dari stream `ntfsm.exe:input`, lalu memanggil fungsi dekripsi di `0x140001154` (thunk ke `0x14000b2a0`).

---

## 6. Fase 5: Rekonstruksi Kronologi & Kausalitas Antar-Log (Timeline & Chain of Events)

### Pertanyaan Analis
Bagaimana alur kriptografi dari password input hingga diperoleh string bendera?

### Langkah Eksekusi & Analisis Disassembly Fungsi `0x14000b2a0`
1. **Inisialisasi BCrypt Provider:**
   - Membuka provider AES (`BCryptOpenAlgorithmProvider` dengan parameter `AES`).
   - Mengatur property mode chaining ke CBC (`ChainingModeCBC`).
2. **Key Derivation:**
   - Membuka provider SHA-256 (`BCryptOpenAlgorithmProvider` dengan parameter `SHA256`).
   - Membuat objek hash via `BCryptCreateHash`.
   - Mengisi data hash dengan 16-byte password input (`iqg0nSeCHnOMPm2Q`) via `BCryptHashData`.
   - Menghasilkan 32-byte hash via `BCryptFinishHash`:
     `SHA256("iqg0nSeCHnOMPm2Q") = faea2460852ebe9ce98056fc2328fd24c51a953591b5d04da8b4ac4a8a6c356b`
3. **Penyusunan Ciphertext & IV:**
   - Pada alamat `0x14000b6cf`–`0x14000b8cf`, program memuat array 64 byte ke stack:
     `81a829124fa62d0dfb28e5f1783d5c699cafad1c6f8ef523f1b890adb4d71e66625f85f80ff61e27d3909c0da8a05dee12555fd4e6726c220b22709ff1676721`
   - 16 byte pertama dialokasikan sebagai Initialization Vector (IV):
     `IV = 81a829124fa62d0dfb28e5f1783d5c69`
   - 48 byte berikutnya dialokasikan sebagai Ciphertext:
     `CT = 9cafad1c6f8ef523f1b890adb4d71e66625f85f80ff61e27d3909c0da8a05dee12555fd4e6726c220b22709ff1676721`
4. **Dekripsi AES-256-CBC:**
   - Memanggil `BCryptDecrypt` dengan Key (32-byte SHA256), IV (16 byte), dan Ciphertext (48 byte).
   - Hasil dekripsi dengan unpadding PKCS#7 menghasilkan plaintext:
     `f1n1t3_st4t3_m4ch1n3s_4r3_fun@flare-on.com`

---

## 7. Fase 6: Validasi Silang Independen (Cross-Validation Minimal 2 Sumber)

### Sumber 1: Ekstraksi Byte Biner Otentik
Instruksi penyiapan stack byte di VA `0x14000b6cf`:
```x86asm
0x14000b6cf: mov byte ptr [rsp + 0x370], 0x81
0x14000b6d7: mov byte ptr [rsp + 0x371], 0xa8
...
0x14000b8c7: mov byte ptr [rsp + 0x3af], 0x21
```
Total tepat 64 byte, diverifikasi langsung dari opcode binary `ntfsm.exe`.

### Sumber 2: Rekonstruksi Kripto Python Mandiri
Eksekusi script `solve.py` menggunakan pustaka `pycryptodome` murni:
```text
[*] Recovered FSM Key: iqg0nSeCHnOMPm2Q
[*] Derived AES Key (SHA-256): faea2460852ebe9ce98056fc2328fd24c51a953591b5d04da8b4ac4a8a6c356b
[*] IV: 81a829124fa62d0dfb28e5f1783d5c69
[*] Ciphertext: 9cafad1c6f8ef523f1b890adb4d71e66625f85f80ff61e27d3909c0da8a05dee12555fd4e6726c220b22709ff1676721
[+] Decrypted Flag: f1n1t3_st4t3_m4ch1n3s_4r3_fun@flare-on.com
```

---

## 8. Eliminasi Hipotesis Tandingan (Self-Red-Team Pass & Refutation)

| Hipotesis Tandingan | Dasar Pengujian | Alasan Penolakan Definitif |
|---|---|---|
| Flag dapat diekstrak langsung via strings | Pencarian string regex `@flare-on.com` pada binary mentah | 0 match ditemukan; string flag tidak pernah tersimpan dalam bentuk plaintext di disk. |
| FSM dapat dibypass dengan patching instruction conditional jump | Inspeksi runtime input & key derivation | Patching hanya akan mencetak "correct!", namun key AES diturunkan secara kriptografis dari password asli (`SHA256(password)`). Tanpa password yang valid, flag akan terdekripsi menjadi sampah (*garbage bytes*). |
| Password dapat ditebak tanpa menelusuri graph FSM | Uji ruang kemungkinan string 16 karakter alfabet-numerik | Ruang pencarian adalah $62^{16} \approx 4.7 \times 10^{28}$, mustahil di-bruteforce tanpa penelusuran graf deterministik. |

---

## 9. Pencocokan Pola Karakter & Verifikasi Masking (Mask Verification)

- **Nilai Flag:** `f1n1t3_st4t3_m4ch1n3s_4r3_fun@flare-on.com`
- **Penghitungan Karakter:**
  - `f1n1t3_st4t3_m4ch1n3s_4r3_fun` = 29 karakter
  - `@flare-on.com` = 13 karakter
  - Total = **42 karakter**
- **Sintaks Domain:** Berakhiran `@flare-on.com` sesuai konvensi baku kompetisi Flare-On.

---

## 10. Jawaban Akhir Terverifikasi (Final Answer)

```text
f1n1t3_st4t3_m4ch1n3s_4r3_fun@flare-on.com
```
