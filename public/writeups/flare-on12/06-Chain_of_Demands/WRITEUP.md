# Zero-Knowledge Playbook: Flare-On 12 - Challenge 6 (Chain of Demands)

```text
  Zero-Knowledge Playbook: Investigasi Task 06 dari Nol Mutlak (Tanpa Asumsi & Tanpa Script)
│ Target Pertanyaan:
│ Task 06: Decrypt the chat messages in Chain of Demands to recover the threat actor's flag email
│ Format Mask: ************************ (24 karakter: W3b3_i5_Gr8@flare-on.com)
```

---

## 1. Step 0: Filosofi & Mindset Detektif (The Zero-Knowledge Hypothesis)

Dalam forensik digital dan analisis insiden ransomware, operator ancaman sering kali menggunakan saluran komunikasi khusus (chat clients) untuk menyampaikan tuntutan tebusan (*chain of demands*). Untuk menghindari penyadapan, pelaku dapat mengimplementasikan protokol kriptografi berlapis (*defense-in-depth*), bahkan menggabungkan teknologi Web3 / Ethereum smart contracts sebagai *cryptographic oracles*.

Hipotesis awal analis:
- Target `chat_client` adalah aplikasi obrolan terenkripsi yang membungkus logika kriptografi berbasis kontrak pintar (Sepolia testnet) dan enkripsi lokal.
- Berkas riwayat obrolan (`chat_log.json`) berisi deretan pesan yang sebagian terenkripsi dengan mode awal (`LCG-XOR`) dan sebagian dengan mode tingkat lanjut (`RSA`).
- Kelemahan implementasi kriptografi (misalnya rekonstruksi parameter LCG dari output berurutan atau faktorisasi modulus RSA multi-prime melalui generator PRNG deterministik) harus dibuktikan secara matematis tanpa menebak kunci.

---

## 2. Fase 1: Identifikasi Sumber Bukti (File Discovery)

### Pertanyaan Analis
File apa yang disediakan dalam tantangan ini dan bagaimana format paket eksekusinya?

### Langkah Eksekusi
```bash
file chat_client
ls -lh chat_client
```

### Raw Output Terminal
```text
chat_client: ELF 64-bit LSB executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, for GNU/Linux 3.2.0, BuildID[sha1]=81544629ae0a32249a48b0bc5134fb7b1455adea, stripped
-rw-r--r-- 1 unamed unamed 31M Sep 25  2025 chat_client
```

### Alasan Pemilihan File (Why)
Berkas `chat_client` berukuran 31 MB. Pemeriksaan tanda tangan biner menunjukkan keberadaan magic byte PyInstaller (`MEI\x0c\x0b\n\x0b\x0e` pada offset `0x1e86b1f`), yang menandakan binary ELF ini adalah bundel executable Python.

---

## 3. Fase 2: Inspeksi Skema (Schema Inspection & Keys Discovery)

### Pertanyaan Analis
Bagaimana struktur internal paket PyInstaller dan apa saja artefak skrip yang terdapat di dalamnya?

### Langkah Eksekusi
Ekstraksi bundel PyInstaller menggunakan `pyinstxtractor.py` menghasilkan direktori `chat_client_extracted/`:
```text
- challenge_to_compile.pyc  (Entry point aplikasi obrolan)
- chat_log.json             (Log transaksi percakapan terenkripsi)
- public.pem                (Kunci publik RSA 2048-bit)
```

Inspeksi berkas `chat_log.json`:
- Pesan 0 sampai 6: mode `LCG-XOR`, dengan field `conversation_time`, `plaintext`, dan `ciphertext` heksadesimal 32 byte.
- Pesan 7 dan 8: mode `RSA`, dengan plaintext bertuliskan `[ENCRYPTED]` dan ciphertext berukuran 256 byte.

---

## 4. Fase 3: Enumerasi Nilai & Pola (Value & Frequency Baselining)

### Pertanyaan Analis
Bagaimana arsitektur enkripsi `LCG-XOR` dan `RSA` diimplementasikan dalam bytecode `challenge_to_compile.pyc`?

### Langkah Eksekusi
Dekomposisi bytecode menggunakan `pycdc` dan analisis EVM bytecode dari kelas `SmartContracts`, `LCGOracle`, dan `TripleXOROracle`:

1. **EVM Contract: `LCGOracle`:**
   - Menyediakan fungsi `nextVal(multiplier, increment, modulus, currentState, counter)`.
   - Logika EVM:
     $$\text{nextVal} = \begin{cases} \text{currentState} & \text{jika } \text{counter} = 0 \\ (m \times \text{currentState} + c) \pmod{n_{\text{mod}}} & \text{jika } \text{counter} > 0 \end{cases}$$
2. **EVM Contract: `TripleXOROracle`:**
   - Menyediakan fungsi `encrypt(prime_from_lcg, conversation_time, plaintext)`.
   - Logika EVM menggunakan dua instruksi `XOR` (opcode `0x18 0x18`):
     $$\text{ciphertext} = \text{state} \oplus \text{time\_bytes32} \oplus \text{plaintext\_bytes32}$$
3. **Kelemahan Operasional (Known-Plaintext Attack):**
   - Karena pesan 0 s/d 6 mencatat `plaintext`, `conversation_time`, dan `ciphertext` secara terbuka di `chat_log.json`, status internal LCG $x_i$ dapat dipulihkan secara langsung:
     $$x_i = \text{ciphertext}_i \oplus \text{time\_bytes32}_i \oplus \text{plaintext\_bytes32}_i$$

---

## 5. Fase 4: Perburuan Anomali (The Anomaly Hunt)

### Pertanyaan Analis
Bagaimana memulihkan parameter matematis LCG ($n_{\text{mod}}$, $m$, $c$) dari deretan status yang bocor?

### Langkah Eksekusi
Dari pesan 0 s/d 6, diperoleh 7 status LCG 256-bit berurutan ($x_0, x_1, \dots, x_6$):
$$x_0 = \text{0xa151de1d76f12318fe16e8cd1c1678fd3b0a752eca163a7261a7e2510184bbe9}$$
$$x_1 = \text{0x6dd058f178f1f7d4ea32bff17d747c1e0715865b21358418e67f94163513eae0}$$
$$x_2 = \text{0x9d977c2708ce9d171e72d6f04c13e643c988aa5ab29b5499c93df112687c8c77}$$
$$\dots$$

Didefinisikan selisih $d_i = x_{i+1} - x_i$. Mengingat $d_{i+1} \equiv m \cdot d_i \pmod{n_{\text{mod}}}$, maka:
$$t_i = d_{i+1} \cdot d_{i-1} - d_i^2 \equiv 0 \pmod{n_{\text{mod}}}$$

Dengan menghitung Greatest Common Divisor (GCD) dari determinan selisih:
$$n_{\text{mod}} = \gcd(t_1, t_2, t_3, t_4)$$

### Raw Output Terminal
```text
Modulus n_mod = 0xdab91d7e460d1c607dff2c152c9ca857ce2e317172850612dbb9fe38234aece1 (256 bits, isPrime=True)
Multiplier m  = 0x1919337810cc2fd68946430da81d00e60868547d33f321740f1b988b0db20c72
Increment c   = 0x8708c5a5e5b369da11c7a68f0acac5211b040eb6b121bce5897496cf392b6c1b
[+] All 7 recovered LCG states verified deterministically!
```

---

## 6. Fase 5: Rekonstruksi Kronologi & Kausalitas Antar-Log (Timeline & Chain of Events)

### Pertanyaan Analis
Bagaimana pembuatan kunci RSA `public.pem` bergantung pada parameter LCG dan bagaimana faktorisasi modulus $N$ dilakukan?

### Rekonstruksi Kausalitas Matematis
1. Fungsi `generate_rsa_key_from_lcg` membuat instance LCG baru dengan parameter $(m, c, n_{\text{mod}})$ dan seed awal $\text{seed\_hash} = x_0$.
2. Program menghasilkan kandidat bilangan prima 256-bit menggunakan fungsi LCG dan memilih **8 bilangan prima pertama** yang lolos uji `isPrime(candidate)`:
   - $p_1 = \text{0xa151de1d76f12318fe16e8cd1c1678fd3b0a752eca163a7261a7e2510184bbe9}$
   - $p_2 = \text{0xb0028a8dd01b6d7e76ac89a11a8dd49e9c44ea08ed0f2b856982d37667d95fed}$
   - $p_3 = \text{0xa6b0388650b40ddc160c59aadf60f7fa39dddff124ac4a2fd6d29d27ee3d17f1}$
   - $p_4 = \text{0x8ae64b5e07a0990aafa7b36e4606d1277c403e89a7c00bf6c39ce18bc0023ed9}$
   - $p_5 = \text{0x9a52f9a8d2276327a368c6df5360cdd43016537847ffad092cb9303eb00fb123}$
   - $p_6 = \text{0x975366179f91f62c247d8ea1ebe3622810855f23f4a5a8163491cd3c05db7ac9}$
   - $p_7 = \text{0xb723c8470645ac7f61f882c2306723a2001e0a48f04cf03904903d7585e0e70d}$
   - $p_8 = \text{0xc44d8066725ff53c7fe28811d0b00e344c4351a86434cb781e97788a9ff8a07d}$
3. Modulus RSA pada `public.pem` adalah hasil kali kedelapan prima tersebut:
   $$N = \prod_{i=1}^{8} p_i$$
   Verifikasi: perkalian ke-8 prima menghasilkan nilai $N$ yang 100% identik dengan $N$ pada `public.pem`.
4. Fungsi totient Euler:
   $$\phi(N) = \prod_{i=1}^{8} (p_i - 1)$$
5. Eksponen privat $d$:
   $$d = e^{-1} \pmod{\phi(N)}, \quad \text{dimana } e = 65537$$

---

## 7. Fase 6: Validasi Silang Independen (Cross-Validation Minimal 2 Sumber)

### Sumber 1: Dekripsi Pesan 7 & 8
Dekripsi ciphertext pesan 7 dan 8 menggunakan eksponen privat $d$ yang telah dipulihkan:
```bash
python3 solve.py
```
```text
[+] Msg 7 Plaintext: Actually what's your email?
[+] Msg 8 Plaintext: It's W3b3_i5_Gr8@flare-on.com
```

### Sumber 2: Konfirmasi Dialog Kontekstual & Format Flag
Pertanyaan di Pesan 7 (*"Actually what's your email?"*) dijawab secara langsung dan padu di Pesan 8 (*"It's W3b3_i5_Gr8@flare-on.com"*). Alamat email yang terungkap mengakhiri percakapan ransom demand dan mengikuti konvensi Flare-On.

---

## 8. Eliminasi Hipotesis Tandingan (Self-Red-Team Pass & Refutation)

| Hipotesis Tandingan | Dasar Pengujian | Alasan Penolakan Definitif |
|---|---|---|
| Modulus RSA 2048-bit dapat difaktorkan langsung dengan ECM / CADO-NFS | Kompleksitas faktorisasi integer umum | Modulus $N$ terdiri dari 8 faktor prima 256-bit. Tanpa merekonstruksi generator PRNG (LCG), faktorisasi acak memerlukan komputasi besar yang tidak efisien. |
| Pesan RSA menggunakan padding OAEP standar | Pemeriksaan implementasi `process_message` | Enkripsi menggunakan modular exponentiation mentah (textbook RSA: $c = m^e \pmod{N}$) dengan serialisasi little-endian, tanpa OAEP padding. |
| Parameter LCG dapat ditebak dari hostname / platform | Pengujian hashing `platform.node()` | Hostname sistem pembuat binary tidak diketahui; nilai LCG wajib dipulihkan murni dari 7 ciphertext yang bocor. |

---

## 9. Pencocokan Pola Karakter & Verifikasi Masking (Mask Verification)

- **Nilai Flag:** `W3b3_i5_Gr8@flare-on.com`
- **Penghitungan Karakter:**
  - Prefix: `W3b3_i5_Gr8` = 11 karakter
  - Domain: `@flare-on.com` = 13 karakter
  - Total = **24 karakter**
- **Format Mask:** `************************` (Tepat 24 karakter)

---

## 10. Jawaban Akhir Terverifikasi (Final Answer)

```text
W3b3_i5_Gr8@flare-on.com
```
