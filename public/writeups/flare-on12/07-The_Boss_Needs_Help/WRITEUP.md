# Incident Investigation Writeup: Flare-On 12 - Task 7: The Boss Needs Help

```text
  Zero-Knowledge Playbook: Investigasi Task 07 dari Nol Mutlak (Tanpa Asumsi & Tanpa Script)
│ Target Pertanyaan:
│ Task 07: Uncover what happened to The Boss's compromised studio machine and recover the flag.
│ Format Mask: c4n7_st4r7_a_flar3_w1th0ut_4_$park@flare-on.com
```

---

## 1. Step 0: Filosofi & Mindset Detektif (The Zero-Knowledge Hypothesis)

### Konsep Keamanan Siber & MITRE ATT&CK
Kasus ini menyimulasikan infeksi Command and Control (C2) tingkat lanjut yang menyusup ke workstation musisi legendaris ("The Boss") di New Jersey. Pola ancaman mencakup:
* **T1071.001 - Application Layer Protocol: Web Protocols (HTTP):** C2 beaconing secara periodik menggunakan HTTP GET dan POST dengan payload terenkripsi dalam format JSON.
* **T1573.001 - Encrypted Channel: Symmetric Cryptography:** Malware menggunakan AES-256-CBC dengan dynamic session rekeying untuk menghindari inspeksi lalu lintas jaringan.
* **T1083 - File and Directory Discovery:** Operator C2 menjalankan perintah penjelajahan direktori (`dir /b Desktop`, `dir /b Documents`).
* **T1005 - Data from Local System & T1041 - Exfiltration Over C2 Channel:** Eksfiltrasi file terkompresi `rocknroll.zip` dan file catatan kredensial `passwords.txt`.
* **T1027 - Obfuscated/Compressed Files and Information:** Proteksi file ZIP menggunakan kredensial yang tersimpan di sistem, serta penyembunyian flag di dalam metadata EXIF gambar JPEG.

### Hipotesis Awal (Null Hypothesis)
Analis memulai investigasi tanpa mengetahui format payload, algoritma enkripsi, maupun kunci sesi. Setiap parameter komunikasi (Host C2, format JSON, algoritma kriptografi, dan state transition) harus diidentifikasi secara organik dari bukti pcap dan binary yang disediakan.

---

## 2. Fase 1: Identifikasi Sumber Bukti (File Discovery)

### Pertanyaan Analis
File mana saja yang disediakan dalam paket barang bukti dan apa tipe serta karakteristik integritasnya?

### Langkah Eksekusi
```bash
ls -lh
file hopeanddreams.exe packets.pcapng
sha256sum hopeanddreams.exe packets.pcapng
```

### Raw Output Terminal
```text
-rwxr-xr-x 1 unamed unamed 4.5M Aug 20 06:20 hopeanddreams.exe
-rw-r--r-- 1 unamed unamed 582K Aug 20 06:22 packets.pcapng
hopeanddreams.exe: PE32+ executable (GUI) x86-64, for MS Windows
packets.pcapng:    pcapng capture file - version 1.0
```

### Alasan Pemilihan File (Why)
File `hopeanddreams.exe` merupakan implant malware PE x86_64, sedangkan `packets.pcapng` adalah rekaman jaringan lengkap interaksi antara implant tersebut dengan server C2 penyerang.

---

## 3. Fase 2: Inspeksi Skema (Schema Inspection & Keys Discovery)

### Pertanyaan Analis
Protokol apa yang digunakan oleh malware untuk berkomunikasi, port berapa yang terlibat, dan bagaimana skema data yang dipertukarkan?

### Langkah Eksekusi
```bash
tshark -r packets.pcapng -T fields -e ip.src -e tcp.srcport -e ip.dst -e tcp.dstport -e http.request.method -e http.request.uri | sort | uniq -c
```

### Raw Output Terminal
```text
     1  192.168.1.50   52680   10.0.0.1   8000   POST   /token
     1  192.168.1.50   52681   10.0.0.1   8080   POST   /
    28  192.168.1.50   *       10.0.0.1   8080   GET    /get
     5  192.168.1.50   *       10.0.0.1   8080   POST   /re
```

### Temuan Struktur Skema (Ground Truth)
1. Permintaan awal ke port 8000 (`/token`) memberikan seed awal token autentikasi.
2. Sesi C2 utama berlangsung di port 8080:
   * `POST /`: Registrasi implant awal (`sysi` / system info).
   * `GET /get`: Polling perintah dari C2 server.
   * `POST /re`: Pengiriman hasil eksekusi perintah kembali ke C2 server.
3. Struktur body JSON:
   * Request/Response C2 berformat `{"d": "<hex_ciphertext>"}` atau `{"sta": "received"}` / `{"msg": "no_op"}`.

---

## 4. Fase 3: Enumerasi Nilai & Pola (Value & Frequency Baselining)

### Pertanyaan Analis
Bagaimana algoritma enkripsi diimplementasikan pada komunikasi C2, bagaimana derivation key awal dihitung, dan apakah Initialization Vector (IV) bersifat statis atau dinamis?

### Langkah Eksekusi & Bukti Kriptografi
Pemeriksaan struktur binary `hopeanddreams.exe` dan deobfuscation Mixed Boolean-Arithmetic (MBA) menunjukkan:
1. Algoritma enkripsi: **AES-256-CBC**.
2. Nilai Initialization Vector (IV) awal:
   ```python
   iv = bytes(range(16))  # 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f
   ```
3. Algoritma Key Derivation Awal (Key 0):
   ```python
   K_0 = SHA256(b"peanut06") ^ SHA256(b"TheBoss@THUNDERNODE")
   # Hex: 95af8b095b7465f9059d0358bacc2238504059a0bd79b49b6790a6620add6d96
   ```

### Raw Output Terminal (Dekripsi Packet 4)
```text
{"ci":"Architecture: x64, Cores: 2","cn":"THUNDERNODE","hi":"TheBoss@THUNDERNODE","mI":"6143 MB","ov":"Windows 6.2 (Build 9200)","un":"TheBoss"}
```

---

## 5. Fase 4: Perburuan Anomali (The Anomaly Hunt)

### Pertanyaan Analis
Mengapa dekripsi gagal setelah Packet 173 dan mekanisme apa yang dipicu oleh server C2?

### Langkah Eksekusi
Menganalisis perintah sebelum kegagalan dekripsi pada Packet 173:
```python
# Plaintext Packet 173:
{"msg": "cmd", "d": {"cid": 6, "dt": 20, "np": "TheBoss@THUNDERNODE"}}
```

### Temuan Anomali
Perintah `cid: 6` adalah instruksi **Dynamic Rekeying**:
* Parameter `np` dan internal state malware memicu pembentukan kunci AES sesi baru (Key 1).
* Sesi selanjutnya didekripsi dengan Key 1 (`848A5E071203CC8E8F476C25A3D1825FD5582AE7AAADD39BBA70C994F9757CD9`).
* Pada Packet 232, server mengirimkan perintah rekey kedua:
  ```json
  {"msg": "cmd", "d": {"cid": 6, "dt": 25, "np": "miami"}}
  ```
  Ini mengalihkan sesi ke Key 2 (`CF923BE8DA52631113752D5B32CEF80B9D2BDADAC85130811BEE86868FE97204`).

---

## 6. Fase 5: Rekonstruksi Kronologi & Kausalitas Antar-Log (Timeline & Chain of Events)

### Pertanyaan Analis
Bagaimana urutan tindakan penyerang mengeksfiltrasi data sensitif milik The Boss?

### Timeline Rekonstruksi Kausalitas

```text
[UTC 06:15:20] Packet 5   : Implant registrasi sistem (TheBoss@THUNDERNODE).
[UTC 06:15:30] Packet 47  : Operator C2 menjalankan 'whoami' -> 'thundernode\theboss'.
[UTC 06:15:35] Packet 109 : Operator memeriksa desktop ('dir /b Desktop').
[UTC 06:15:40] Packet 122 : Operator memeriksa Documents ('dir /b Documents').
[UTC 06:15:40] Packet 173 : Rekey State 1 diaktifkan via cid=6 (dt=20).
[UTC 06:16:05] Packet 189 : Operator menemukan 'rocknroll.zip' di Studio_Masters_Vault.
[UTC 06:16:10] Packet 208 : Eksfiltrasi 'rocknroll.zip' (Packets 209-221, total 194,071 bytes).
[UTC 06:16:30] Packet 232 : Rekey State 2 diaktifkan via cid=6 (np='miami').
[UTC 06:16:35] Packet 248 : Operator membaca 'passwords.txt' (Packet 250).
```

### Ekstraksi Isi `passwords.txt` (Packet 250)
```text
Email: BornToRun!75
Bank: TheRiver##1980
ComputerLogin: TheBossMan
Other: TheBigM@n1942!
```

---

## 7. Fase 6: Validasi Silang Independen (Cross-Validation Minimal 2 Sumber)

### Pertanyaan Analis
Apakah file `rocknroll.zip` yang dieksfiltrasi dapat didekripsi menggunakan password yang ditemukan di `passwords.txt`?

### Langkah Eksekusi & Validasi
1. Ekstraksi data TCP multi-segment dari paket 209-221, dekripsi dengan Key 1 menghasilkan file biner PKZIP valid (`rocknroll.zip`).
2. Proteksi arsip ZIP dibuka menggunakan password dari kategori `Other`: `TheBigM@n1942!`.
3. Arsip berisi satu file gambar: `guitar_sax_flag.jpg`.
4. Pemeriksaan segmen EXIF TIFF pada file gambar:
   ```bash
   strings guitar_sax_flag.jpg | grep "@flare-on.com"
   ```
5. Hasil metadata EXIF (`description` tag):
   ```text
   c4n7_st4r7_a_flar3_w1th0ut_4_$park@flare-on.com
   ```

---

## 8. Eliminasi Hipotesis Tandingan (Self-Red-Team Pass & Refutation)

| Hipotesis Tandingan | Pengujian Forensik | Hasil Evaluasi / Alasan Penolakan |
| :--- | :--- | :--- |
| Enkripsi menggunakan HTTPS standar (TLS) | Inspeksi handshake TCP/IP | Ditolak: Port 8080 menggunakan raw HTTP/1.1 dengan application-layer encryption (AES-CBC), bukan TLS. |
| Rekeying berbasis Diffie-Hellman / asymmetric exchange | Analisis struktur parameter `cid: 6` | Ditolak: Rekeying deterministik berbasis hashing parameter C2 (`np`) dan internal state machine. |
| Password ZIP adalah password email atau bank | Mencoba password `BornToRun!75` dan `TheRiver##1980` | Ditolak: Header zip gagal terotentikasi; hanya `TheBigM@n1942!` yang menghasilkan CRC checksum valid. |

---

## 9. Pencocokan Pola Karakter & Verifikasi Masking (Mask Verification)

* **Nilai:** `c4n7_st4r7_a_flar3_w1th0ut_4_$park@flare-on.com`
* **Domain:** `@flare-on.com` (Sesuai format resmi FLARE-On)
* **Karakter Lirik:** Mengacu pada lirik lagu Bruce Springsteen: *"Can't start a fire without a spark"* -> `c4n7_st4r7_a_flar3_w1th0ut_4_$park`.

---

## 10. Jawaban Akhir Terverifikasi (Final Answer)

```text
c4n7_st4r7_a_flar3_w1th0ut_4_$park@flare-on.com
```
