# Laporan Teknis DFIR: Kampanye Phishing "KONFIRMASI TRANSFER sisa FAKTUR" -> XLoader

**Case ID:** `CASE-2026-1205-XLOADER-01`  
**Tanggal Investigasi:** 2026-12-05 (Rev. 4 — Run 1 Live, Analisis Konfigurasi Statis, Run 3A/3B Offline Sysmon v15.22 + SACL EID 4663, Uji Reboot, Atomic Test R7, YARA Goodware Scan 8.663 File, & Sigma Live Replay via Chainsaw)  
**Klasifikasi Malware:** **XLoader** (penerus modern FormBook; ciri arsitektur selaras lini v7.5+/v8.x — lihat Bagian 4.4)  
**Navigasi Paket:** [01 Executive Brief](./01_EXECUTIVE_BRIEF.md) | **02 Technical Report** | [03 Technical Annex](./03_TECHNICAL_ANNEX.md) | [04 Detection Pack](./04_DETECTION_PACK.md)

---

## 1. Ringkasan Metodologi, Scope, & Kontrol Preservasi Bukti

### 1.1 Batasan & Pemisahan Ruang Lingkup
- **Artefak Organisasi (Produksi):** Hanya satu berkas arsip berisi email *forward* inline (`FW KONFIRMASI TRANSFER sisa FAKTUR.msg`). Oleh karena itu, dampak yang terkonfirmasi pada organisasi (`[redacted-org].example`) berhenti pada tahap **Delivery**; seluruh eksekusi malware (Stage 1 s.d. Stage 4) terjadi di **sandbox FLARE-VM (`[SANDBOX_HOST]`, Windows 10 Pro x64 Build 19045)**.
- **Dua Lingkungan Detonasi:**
  1. **Run 1 (`2026-12-05 10:55–11:04 UTC`, NAT live):** Mengambil Stage 2 aktual dari situs staging, merekam 22 resolusi DNS/IP asli dan 132 permintaan HTTP (`226 MB` `.pcapng`), `Procmon64` (`2,0 GB` CSV), dan dump memori `hollows_hunter.exe`. *Catatan zona waktu:* OS guest menggunakan `N. Central Asia Standard Time (UTC+07:00)`. Seluruh timestamp lokal Procmon (`5:55:14 PM`) dikonversi dengan pengurangan 7 jam ke UTC dan diverifikasi silang terhadap `detonation_start_utc.txt` (`2026-12-05T10:55:14.8207156Z`) serta timestamp UTC PCAP.
  2. **Run 3A / 3B & Post-Reboot (`2026-12-05 14:16–14:37 UTC`, 100% Offline Terisolasi):** Dirancang untuk menutup 6 keterbatasan telemetri Run 1:
     - **Isolasi jaringan & OPSEC:** `Ethernet0` diset statis `10.200.200.10/24` **tanpa default gateway (`0.0.0.0/0` = 0)**, DNS diarahkan ke `10.200.200.10`, IPv6 dinonaktifkan, dan Windows Firewall diset *default-block outbound* kecuali `10.200.200.10`/`127.0.0.1` (`ping 1.1.1.1 = False`). Capture `Ethernet0` (`capture_run3b_eth0_leakcheck.pcapng`, `384` byte) membuktikan **0 paket keluar** selama Run 3B (Run 3A: 8 paket broadcast/multicast lokal NetBIOS/SSDP, 0 paket internet).
     - **Telemetri kernel terstruktur:** Sysmon v15.22 (`sysmonconfig-dfir-lab.xml`, schema `4.90`, max log `256 MB`) mencakup EID 1, 2, 3, 5, 7 (selektif), 8, 10, 11, 12–14, 15, 22, 25 (`ProcessTampering`), dan 26, ditambah **Windows Security Auditing (`File System` -> EID 4663)** dengan SACL `ReadData` pada 8 file profil Chrome & Edge.
     - **Dekripsi TLS & Emulasi C2 Lokal:** Emulator Python lokal (`lab_net_emu.py`) menyajikan salinan persis body Stage 2 (`572.496` byte, SHA-256 `e738ec59...`) melalui HTTPS dengan Root CA lab sementara serta mencatat `SSLKEYLOGFILE` (`tls_keys.log`). Untuk trafik HTTP port 80, emulator merespons `200 OK` (body kosong, aman tanpa tasking) pada `www[.]thecalmdogguide[.]com` dan `404 Not Found` pada domain decoy.
     - **Data Umpan Sintetis (*Bait Data*):** Profil Chrome & Edge diisi data dummy (terenkripsi DPAPI Windows via `CryptProtectData`) untuk `hxxps://bait-erp-chrome[.]example[.]test/login`, autofill, dan cookie `SESSIONID`, plus simulasi clipboard `BAIT_CLIPBOARD_TOKEN_XLOADER_99421` / `BAIT_CLIPBOARD_TOKEN_2_77812`.
     - **Short-lived dump & Reboot test:** Polling `200 ms` menangkap `aspnet_compiler.exe` berumur `<0,4 detik` (`PID 2524`), dilanjutkan pengujian reboot penuh (`shutdown /r`) untuk memverifikasi persistensi.

### 1.2 Kontrol Preservasi Bukti (Praktik Terapan)
Kontrol yang benar-benar diterapkan pada kasus ini meliputi: (1) pemisahan berkas mentah ke direktori `evidence/` dengan izin baca-saja (`chmod a-w`), (2) pemrosesan kerja pada salinan di `extracted/`, `dynamic/`, dan `dynamic_run3/`, serta (3) pencatatan hash SHA-256 untuk 35 artefak pada `SHA256SUMS.txt` *(checksum tercantum pada Annex Bagian A)*. *Catatan:* langkah ini menerapkan praktik preservasi dasar yang terinspirasi oleh prinsip penanganan bukti digital, namun **tidak diklaim sebagai kepatuhan penuh ISO/IEC 27037** karena akuisisi asli dari server email Exchange Online, formulir *chain of custody* transfer fisik/personel, dan *write-blocker* perangkat keras berada di luar cakupan sesi ini.

### 1.3 Tingkat Keyakinan Analitis (ICD 203)
- **Rantai Eksekusi 4 Tahap, Pencurian Kredensial/Cookie/Clipboard (di Sandbox), Konfigurasi 1 Real C2 + 64 Decoy, dan Status *Broken Persistence*:** **Tinggi (High Confidence)** — diverifikasi silang antar metode independen (dekripsi statis AES/XOR/xrc4 vs telemetri dinamis PCAP/Sysmon/EID 4663/memory dump di dua run terpisah, plus uji reboot empiris).
- **Atribusi Pengirim Asli Email (`[redacted-user]@[redacted-sender-domain].example`):** **Rendah–Sedang (Low-Moderate Confidence)** — berkas `.msg` adalah *forward* inline tanpa header SMTP `Received:` asli maupun evaluasi SPF/DKIM/DMARC dari pesan masuk, sementara kebijakan DMARC domain tersebut hanya `p=none`. Bukti saat ini tidak cukup untuk membedakan *compromised Zimbra mailbox* versus *email spoofing*.

---

## 2. Phase 1: Email Forensics, Live DNS Resolution, & Passive RDAP

### 2.1 Artefak Email (`raw_headers.txt` *(tidak disertakan dalam paket publik)*)
- **Forwarder / Pelapor Internal:** `[REDACTED_REPORTER] <reporter@[redacted-org].example>` -> `[REDACTED_ORG] IT Service Desk <servicedesk@[redacted-org].example>`
- **Waktu Forward (Header Exchange Online):** `Wed, 18 Nov 2026 02:xx UTC (menit/detik diredaksi)` (`[M365_HOP_1]` -> `[M365_HOP_2]` -> `[M365_HOP_3]`, *end-to-end latency* `~2 s`).
- **Pengirim Asli Tercantum (Body Quote — *Purported Sender*):** `[REDACTED_SENDER] <[redacted-user]@[redacted-sender-domain].example>`, `Sent: Wednesday, November 18, 2026 6:46 AM` (WIB / `2026-11-17 23:46 UTC`), `Subject: KONFIRMASI TRANSFER sisa FAKTUR`.
- **Message-ID Asli (`References` / `In-Reply-To`):** `<[redacted-id].1794959136928.JavaMail.zimbra@[redacted-sender-domain].example>`.
- **Modus Rekayasa Sosial:** Email dikirim melalui **BCC** (`X-MS-Exchange-Processed-By-BccFoldering`) dengan dalih pelunasan faktur tanggal 18 Nov 2026.
- **Lampiran:** `70 % Balance Payment.rar` (`1.188` byte, RAR5 `Method = v6:128K:m3`, tanpa password), berisi `70 % Balance Payment.vbe` (`3.911` byte).

### 2.2 Live DNS Resolution & Passive RDAP Registration Audit
*Klarifikasi metodologi:* Pengecekan record `A`/`MX`/`TXT`/`NS` dilakukan melalui **resolusi DNS aktif (*live DNS lookup*)**, bukan database Passive DNS historis. Pengecekan usia registrasi domain dilakukan secara pasif melalui endpoint resmi **RDAP** (`rdap.verisign.com` dan `rdap.registro.br`) tanpa menghubungi situs target.

| Domain | Peran | Live DNS Records | Data Registrasi RDAP (Pasif) | Interpretasi |
|---|---|---|---|---|
| `[redacted-sender-domain].example` | **Purported Sender Domain** (BUKAN infrastruktur penyerang terkonfirmasi) | `A`: `[REDACTED_SENDER_WEB_IP]` (web host); `SPF`: `v=spf1 +a +mx +ip4:[REDACTED_SENDER_SPF_IP] +include:[redacted-spf-1].example +include:[redacted-spf-2].example -all`; `DMARC`: `v=DMARC1; p=none;`; `MX`: `[redacted-mx-1].example`, `[redacted-mx-2].example` | N/A (tidak diasumsikan milik penyerang) | DMARC `p=none` tanpa `rua`/`ruf` memudahkan *spoofing*; IP web `[REDACTED_SENDER_WEB_IP]` berbeda dari IP SPF `[REDACTED_SENDER_SPF_IP]` dan bukan bukti IP pengirim SMTP. |
| `valentimadvocacia[.]com[.]br` | **Stage 2 Staging Host** | `A`: `192[.]185[.]210[.]145`; `NS`: `d.sec.dns.br`, `f.sec.dns.br` | Terdaftar **`2024-03-09T18:33:13Z`**, update `2025-02-08`, kedaluwarsa `2028-03-09`, DNSSEC aktif (`registro.br`) | Domain firma hukum Brasil berumur >2,5 tahun; hosting skrip pada jalur `/wp-admin/css/colors/blue/secured_stuub.ps1` konsisten dengan **situs WordPress sah yang dikompromi**. |
| `thecalmdogguide[.]com` | **Primary Configured C2** | `A` (`www`): `172[.]67[.]138[.]130`, `104[.]21[.]70[.]183` (IP Cloudflare Anycast bersama) | Terdaftar **`2026-10-14T20:31:10Z`**, kedaluwarsa `2027-10-14`, Registrar **Cloudflare, Inc.** (IANA `1910`, `registrar-abuse@cloudflare.com`), NS `BART`/`KIA.NS.CLOUDFLARE.COM` | **Domain baru berumur 34 hari** sebelum email phishing dikirim (`2026-11-17T23:46Z`). Perlu dicek Passive DNS historis oleh SOC dan dilaporkan ke abuse registrar. |

**Korelasi Waktu Staging vs Pengiriman Email:** Header HTTP server Apache pada Run 1 mencatat `Last-Modified: Tue, 17 Nov 2026 23:29:32 GMT` untuk `secured_stuub.ps1`.
- **Berdasarkan epoch milidetik pada `Message-ID` Zimbra (`1794959136928` ms):** **`2026-11-17T23:45:36.928 UTC`** -> selisih **`16 menit 4,9 detik` (`~16m 05s`)** setelah payload Stage 2 dimodifikasi.
- **Berdasarkan kutipan `Sent:` Outlook (`18 Nov 2026 6:46 AM` WIB):** beresolusi menit (`23:46:00 UTC`, dibulatkan dari `23:45:36Z`), sehingga menghasilkan perkiraan kasar `16m 28s`.
- *Catatan forensik:* Timestamp `Message-ID` lebih presisi hingga milidetik, namun tetap dapat dipengaruhi oleh selisih jam server asal atau pemalsuan header apabila email di-*spoof*; verifikasi definitif memerlukan header `Received:` asli dari Exchange Online.

### 2.3 Passive Hash & String Threat-Intel Lookup (Tanpa Upload Sampel)
Untuk menjaga OPSEC investigasi, seluruh pengecekan dilakukan secara **pasif** (hanya hash SHA-256 / string; **0 berkas diunggah** ke platform publik):
- **Open-web exact-match lookup (2026-12-05):** `0` hasil terindeks untuk keempat hash (`05eb5973...` Stage 1 `.vbe`, `e738ec59...` Stage 2 `.ps1`, `d38b8138...` `DEVVV.dll`, `5547fa8c...` `MZER` PE), maupun untuk `thecalmdogguide[.]com`, `DEVVV.WHORE`, `DEVVV.pdb`, dan `ZZaDazKA6@@^^`.
- **String loader Stage 2 (`"PS Secure Loader v2 - Layered Engine"`):** Tercatat pada indeks hash/analisis publik sebagai *banner* wrapper PowerShell multi-lapis (`Base64 -> AES-CBC/PKCS7 -> SHA-256 verify -> GZip -> ScriptBlock`).
- **API abuse.ch (MalwareBazaar, ThreatFox, URLhaus):** Kueri REST API tanpa kredensial mengembalikan `{"error": "Unauthorized"}` karena mewajibkan header `Auth-Key` berdaftar; *lookup* ulang menggunakan *API key* organisasi (serta VirusTotal enterprise tanpa upload) disarankan dilakukan oleh tim SOC.

---

## 3. Phase 2: Rekonstruksi Rantai Serangan (4 Tahap) & Validasi Dinamis

Rantai serangan end-to-end terdiri atas **4 tahap berurutan** (Stage 1 s.d. Stage 4).

```text
[17 Nov 2026 23:29:32 UTC] Stage 2 `secured_stuub.ps1` dimodifikasi di valentimadvocacia[.]com[.]br
[17 Nov 2026 23:45:36Z]    Email phishing dikirim (epoch Message-ID `1794959136928` ms; 16m 04,9s pasca staging; quote Outlook: `06:46 WIB`)
[18 Nov 2026 02:xx UTC] Pelapor meneruskan email ke IT Service Desk (.msg) [KONFIRMASI PRODUKSI: DELIVERY]

--- EKSEKUSI SANDBOX (FLARE-VM, 05 Dec 2026) ---
[Stage 1] cscript.exe menjalankan `70 % Balance Payment.vbe` (plaintext VBScript)
    |  Run 1 (NAT):      10:55:14.925Z (Procmon 17:55:14.925 UTC+7 -> UTC) PID 2400 -> C:\Temp\YYBSMUFO.ps1
    |  Run 3A (Offline): 14:17:52.076Z (Sysmon EID 1/22/11) PID 6200 -> C:\Temp\VENSESRP.ps1 (TLS keylog verified)
    |  Run 3B (Offline): 14:25:37.824Z (Sysmon EID 1/22/11) PID 3968 -> C:\Temp\XBPNURDZ.ps1
    v
[Stage 2] powershell.exe -nop -ep bypass -file "C:\Temp\<8_HURUF>.ps1"
    |  Dekripsi AES-256-CBC/PKCS7 -> verifikasi SHA-256 -> GZip decompress (1.125.392 B)
    |  Kompilasi helper via csc.exe; audit kode mengonfirmasi TIDAK ada mekanisme persistensi di Stage 2
    |  Loop `Start-WatchLoop` setiap 5 detik memeriksa absennya `aspnet_compiler`
    v
[Stage 3] Reflective .NET Hollowing (`DEVVV.WHORE::LAUNCHER`, 59.392 B)
    |  Sysmon EID 10: powershell.exe -> aspnet_compiler.exe (GrantedAccess=0x001fffff)
    |  Sysmon EID 25: ProcessTampering `Image is replaced` (Run 3A PID 4556 @ 14:19:15.418Z)
    |  Early RAM dump (T+3,98s): PID 2524 -> 400000.aspnet_compiler.exe (286.720 B, SHA-256 5547fa8c... = stage3 PE)
    |                            + 16a0000.dll (3.457.024 B, remapped clean ntdll.dll)
    v
[Stage 4] XLoader In-Memory Execution (Split-Process Architecture)
    |  (Run 3 Sysmon EID 10 membuktikan urutan & arah injeksi tanpa EID 8 CreateRemoteThread!)
    +-- 14:20:35.394Z EID 10: aspnet_compiler.exe(6204) -> openvpn-gui.exe(7496) [0x00001438]
    +-- 14:20:36.882Z EID 1 : openvpn-gui.exe(7496) spawns SysWOW64\newdev.exe(2492, IL=Medium)
    +-- 14:20:36.886Z EID 10: openvpn-gui.exe(7496) -> newdev.exe(2492) [0x001fffff, CallTrace: ...|UNKNOWN]
    +-- 14:20:38.752Z EID 10: aspnet_compiler.exe(6204) -> newdev.exe(2492) [0x00001438], lalu [0x00001452]
    +-- 14:20:42.694Z EID 10: newdev.exe(2492) -> openvpn-gui.exe(7496) [0x00001438] (IPC dua arah)
    |
    +--> Worker Host: SysWOW64\newdev.exe (Run 1 PID 5196 | Run 3 PID 2492) — 0 koneksi jaringan keluar!
    |      - Sysmon EID 7: load wininet.dll, winsqlite3.dll, vaultcli.dll
    |      - Sysmon EID 11: buat temp DB deterministik `AppData\Local\Temp\15416Fr44` (274.432 B)
    |      - Security EID 4663 (SACL): 26 hit `ReadData (0x1)` pada 8/8 file Chrome & Edge
    |      - Headless browser spawn & inject (Run 3 temuan baru!):
    |          14:25:39.613Z newdev(2492) -> chrome.exe(2288)  [EID 10: 0x001fffff, lalu 0x00001438]
    |          14:25:54.899Z newdev(2492) -> msedge.exe(7948)  [EID 10: 0x001fffff, lalu 0x00001438]
    |      - Bait capture terbukti plaintext di IPC heap `4aa0000.shc` (login, autofill, cookie, clipboard)
    |      - Persistensi: HKCU\...\Run\ETJHY -> Action!\Oaxsl4xz.exe (Run 1)
    |                     HKCU\...\Run\N0MXCDL -> Action!\Tgt4h78sx.exe (Run 3B) [NON-FUNGSIONAL / BROKEN]
    |
    +--> Network Egress Host: openvpn-gui.exe (Run 1 PID 7344 | Run 3 PID 7496)
           - Run 1 (NAT live, 8,5 menit): 132 HTTP req ke 22 domain (1 Real C2 + 21 Decoy), semua 301/302/404/405/501
           - Run 3B (Offline emu): 36 Sysmon EID 22 DNS query (27 domain unik, 11 decoy BARU) + 41 HTTP req (10 host)
```

### 3.1 Rincian Bukti Penting Tiap Tahap
- **Stage 1 (`70 % Balance Payment.vbe`, `3.911` B):** Ekstensi `.vbe` hanya kamuflase (*masquerading*); isi seluruhnya VBScript plaintext (`Class Stager`, `MSXML2.XMLHTTP`, `MakeTag(8)` menghasilkan nama acak 8 huruf kapital: `YYBSMUFO.ps1` di Run 1, `VENSESRP.ps1` di Run 3A, `XBPNURDZ.ps1` di Run 3B). Di Run 3A, `tshark -o tls.keylog_file:tls_keys.log` memverifikasi dekripsi TLS port 443 langsung dari `capture_run3_loopback.pcapng`: `GET /wp-admin/css/colors/blue/secured_stuub.ps1` (`200 OK`, `572.496` byte, SHA-256 `e738ec59...`). *Catatan:* berkas `dynamic/stage2_secured_stuub.ps1` (`572.499` B) dari Run 1 memiliki 3-byte UTF-8 BOM (`ef bb bf`) akibat `Out-File -Encoding utf8`; 572.496 byte setelah BOM identik `100%` dengan `YYBSMUFO.ps1`.
- **Stage 2 (`PS Secure Loader v2 - Layered Engine`):** Mendekripsi blob `$P` dengan AES-256-CBC/PKCS7 (`$K`, `$V`), memverifikasi SHA-256 (`$H`), dan mendekompresi GZip menjadi `stage2_decrypted_layer.ps1` (`1.125.392` B). Audit statis mengonfirmasi **0 kode persistensi** (tidak ada `CurrentVersion\Run`, `ScheduledTask`, `Startup`, atau WMI event subscription).
- **Stage 3 (`DEVVV.WHORE::LAUNCHER` & `MZER` PE):** Assembly .NET `DEVVV.dll` (`59.392` B, PDB `DEVVV.pdb`, timestamp compiler palsu `2060-09-18 19:57:12 UTC`) dibuka dari `ConvertFrom-MaskedBlob` (XOR kunci `"ZZaDazKA6@@^^"`), lalu menyuntikkan PE `MZER` (`286.720` B, prolog `4D 5A 45 52` = `dec ebp; pop edx; inc ebp; push edx`, tanpa import table, entropi `.text` `7,99`). Pada Run 3A, polling cepat berhasil men-dump `aspnet_compiler.exe` (`PID 2524`, `T+3,98 s`) tepat saat aktif: `400000.aspnet_compiler.exe` memiliki SHA-256 `5547fa8c4fc76486cd99a98bd9e33ffedd980c848430c494322e18ad3d6284f1` — **identik bit-for-bit** dengan `stage3_hollowed_payload.exe`, disertai `16a0000.dll` (`3.457.024` B, `ntdll.dll` bersih yang di-remap untuk *unhooking*).
- **Stage 4 — Temuan Baru Run 3 (Sysmon, EID 4663, Bait Proof, & Browser Injection):**
  1. **Tanpa `CreateRemoteThread` (`Sysmon EID 8 = 0`):** XLoader tidak memicu Sysmon EID 8 pada rantai injeksi `aspnet_compiler -> openvpn-gui -> newdev`. Deteksi injeksi bergantung pada **Sysmon EID 10 (`GrantedAccess = 0x00001438` dan `0x001fffff` dengan `CallTrace` berujung `UNKNOWN`)** serta **Sysmon EID 25 (`ProcessTampering: Image is replaced`)**.
  2. **Session 0 Crash (Perilaku Operasional):** Pada Run 3A (saat `powershell.exe PID 6264` dijalankan di Session 0 non-interaktif), `aspnet_compiler.exe` berulang kali crash (`0xc0000005` di `ntdll`), sampai akhirnya berhasil menyuntik `openvpn-gui.exe` (`PID 7496`, Session 1) pada `14:20:35.394Z`.
  3. **Injeksi Headless Browser (`chrome.exe` & `msedge.exe`):** `newdev.exe (PID 2492)` menelurkan `chrome.exe (PID 2288)` pada `14:25:39.613Z` dan `msedge.exe (PID 7948)` pada `14:25:54.899Z`, masing-masing segera diakses dengan `0x001fffff` lalu `0x00001438` (pola *in-browser key extraction* / bypass Chromium App-Bound Encryption).
  4. **Validasi Empiris Pencurian Data Umpan (4aa0000.shc & EID 4663):**
     - Windows Security **EID 4663** mencatat **26 event `ReadData (0x1)`** oleh `C:\Windows\SysWOW64\newdev.exe` (`0x9bc` = PID `2492`) terhadap **8/8 file** Chrome & Edge (`Login Data`, `Web Data`, `Network\Cookies`, `Local State`).
     - Dump IPC heap `4aa0000.shc` (disimpan ringkasannya di `dynamic_run3/run3b/bait_proof_excerpt.txt`) membuktikan plaintext hasil dekripsi/ekstraksi:
       - **Clipboard (`0xbe28`):** `BAIT_CLIPBOARD_TOKEN_2_77812` (`T1115`)
       - **Chrome Login terdekripsi DPAPI (`0x73e6c`):** `URL: hxxps://bait-erp-chrome[.]example[.]test/login`, `Username: bait_user_chrome@example.test`, `Password: BAIT_PASS_CHROME_SENTINEL_2026!` (`T1555.003`)
       - **Autofill (`0xb9e60`):** `email = bait_autofill_chrome@example.test` (`T1005`)
       - **Cookies terdekripsi DPAPI (`0xc4130` & `a40000.shc:0x2f7ee`):** `SESSIONID BAIT_COOKIE_CHROME_77412` dan `SESSIONID BAIT_COOKIE_EDGE_77412` (`T1539`)
     - *Catatan keylogger:* Simulasi `SendKeys` ke Notepad sengaja dilewati oleh skrip (`Skipped SendKeys because Notepad did not hold foreground focus`), sehingga kapabilitas *keylogging* tidak diklaim teruji dinamis pada Run 3B.
  5. **Emulasi `HTTP 200 OK` & Rotasi Nama Parameter Query:**
     - Pada Run 3B, `www[.]thecalmdogguide[.]com/t2rs/` dibalas `HTTP 200 OK` (body kosong); XLoader mengirim `GET` tanpa error loop dan tidak mengeksekusi task baru (karena tidak ada perintah terenkripsi valid `KEY_C2_RESP_MASTER`). Ukuran body `POST` ke decoy awalnya **`396` byte** (`www[.]gustarelli[.]com`, sebelum *seeding* bait dipanen penuh), lalu naik menjadi 4 paket berulang berukuran **`604`, `4.144`, `6.444`, dan `33.816` byte** pasca ekstraksi data umpan (*attempted exfiltration*, `T1041`).
     - **Temuan kriptografi beacon HTTP & rotasi parameter query:**
       - Nama parameter query `GET` **berubah per eksekusi** (`?eERVYl7=` di Run 1 menjadi `?B1N=` di Run 3B), sedangkan 132 karakter Base64 payload-nya (`QtyuOPj/...`, **`97` byte** mentah) **identik 100%** antara Run 1 dan Run 3B (fingerprint mesin deterministik).
       - Semua payload HTTP terdekode memiliki panjang **`1 (mod 4)`** (`97`, `293`, `449`, `973`, `3.105`, `4.829`, `25.357` byte). Operasi XOR antar-`POST` ke domain yang sama (`www[.]zfp31[.]buzz`: `post[0] ^ post[1]`) menghasilkan 23 byte nol di awal diikuti byte nol berselang (`0x00`), membuktikan **lapis luar HTTP menggunakan *stream cipher* RC4 berulang (*reused keystream*) per-domain atas data UTF-16LE** (tanpa pass *subtraction* di lapis luar).
       - Di dalam memori proses egress `1806a400000.shc` offset `0x4b502` ditemukan identifier host plaintext ter-Base64 **`[REDACTED_B64_SANDBOX_HOST_USER]`** (`[SANDBOX_HOST]-[SANDBOX_USER]`), berdekatan dengan `KEY_REAL_C2_L2` (`0x4b5c2`). Namun derivasi kunci RC4 HTTP penuh berada pada blok *JIT-encrypted* sehingga `QtyuOPj/...` dan body `POST` belum didekripsi secara statis (`STATUS DEKRIPSI BEACON: MEMERLUKAN DEKRIPSI BLOK JIT FUNGSI JARINGAN 4e40000.shc`).

### 3.2 Verifikasi Empiris Persistensi (Hash + IPC + Uji Reboot Penuh)
Empat bukti independen memastikan persistensi `HKCU\...\Run` **diupayakan (`T1547.001`) tetapi NON-FUNGSIONAL (*broken persistence*)**:
1. **Hash identik *bit-for-bit*:** Baik `Oaxsl4xz.exe` (Run 1, `ETJHY`) maupun `Tgt4h78sx.exe` (Run 3B, `N0MXCDL`, ditulis alami menjelang shutdown) berukuran `56.368` byte dengan SHA-256 `99a2c778c9a6486639d0aff1a7d2d494c2b0dc4c7913ebcb7bfea50a2f1d0b09` — **100% identik** dengan `C:\Windows\Microsoft.NET\Framework\v4.0.30319\aspnet_compiler.exe` bersih di snapshot `fresh flare sysmon`.
2. **Mekanisme IPC (`5400000.shc` & `4aa0000.shc`):** Karena XLoader berjalan melalui *process hollowing* di dalam `aspnet_compiler.exe`, rutin persistensi XLoader membaca file PE host *on-disk* ke shared IPC heap offset `0x2dde28` (panjang `0x0000dc30` = `56.368` byte dicatat di `0x22c4`, path tujuan di `0x20c0`) lalu menyalin binary Microsoft bersih tersebut ke `C:\Program Files (x86)\Action!\`.
3. **Audit Stage 2:** `stage2_decrypted_layer.ps1` tidak memiliki persistensi sendiri.
4. **Uji Reboot OS Penuh (`14:35:11Z` -> boot `14:35:32.500Z`, `AutoAdminLogon` Session 1 offline):**
   - `14:36:03.412Z` `explorer.exe (PID 4248)` menjalankan `Tgt4h78sx.exe (PID 3384)` -> memuat `clr.dll` -> **`EID 5 ProcessTerminate` pada `14:36:04.110Z` (`698 ms`)**.
   - `14:36:04.157Z` `explorer.exe (PID 4248)` menjalankan `Oaxsl4xz.exe (PID 3648)` -> memuat `clr.dll` -> **`EID 5 ProcessTerminate` pada `14:36:04.297Z` (`140 ms`)**.
   - Selama >70 detik pasca-login: **0** event `Security EID 4663`, **0** `Sysmon EID 25`, **0** `EID 22` DNS / `EID 3` HTTP dari `openvpn-gui.exe (PID 5472)`, `hollows_hunter` pada `openvpn-gui.exe` bersih (`exit=1`), dan pada `explorer.exe (PID 4248)` terverifikasi tidak ada *implant* malware (`~FontCache-FontFace.dat` *read-only* `protection=2` + COM proxy stubs standar Windows).

---

## 4. Malware Configuration Analysis (Fase Analisis Statis Terpisah)

*Catatan konseptual:* Bagian ini adalah **fase analisis pasca-eksekusi** terhadap dump memori unpacked (`3080000.shc` x86, `4e40000.shc` x64, dan IPC heap `5400000.shc`), bukan tahap ke-5 dari rantai serangan.

### 4.1 Penjelasan Artefak Dump `process_7344` & `process_5196` (`288ade28.exe` & `50b0000.dll`)
Pada `scan_report.json` *(dump internal tidak disertakan dalam paket publik)* milik `openvpn-gui.exe` (`PID 7344`), `hollows_hunter` (`pe-sieve v0.4.1`) menghitung **3 region termodifikasi (`implanted_pe: 1`, `implanted_shc: 2`)**:
- `5d0000` (`20.639.744` B, `MEM_MAPPED`, `has_shellcode: 1`) -> `5d0000.shc`
- `1806a400000` (`823.296` B, `MEM_MAPPED`, `has_shellcode: 1`) -> `1806a400000.shc`
- `285d0000` (`40.960.000` B, `MEM_MAPPED`, **`has_pe: 1` sekaligus `has_shellcode: 1`**) -> di-dump ganda sebagai `285d0000.shc` (seluruh region IPC) **dan** `288ade28.exe` (`37.954.008` B = `0x2710000 - 0x2dde28`).

**Mengapa `288ade28.exe` berukuran 37,9 MB (`56dde28.exe` 40,5 MB)?** Di offset `0x2dde28` di dalam shared IPC section tersebut tersimpan salinan mentah `aspnet_compiler.exe` (`56.368` B, SHA-256 `99a2c778...`). `pe-sieve` mendeteksi header `MZ`/`PE` di `0x2dde28` lalu memotong dari offset tersebut hingga akhir region `MEM_MAPPED` (`97,3%` byte bernilai nol / *zero-padded heap*). Sementara itu, `50b0000.dll` (`3.457.024` B) di `process_5196` terverifikasi memiliki *export DLL name* `ntdll.dll` (salinan bersih `ntdll.dll` yang dipetakan manual untuk melewati *userland API hooking*). Daftar SHA-256 lengkap tersedia di [03_TECHNICAL_ANNEX.md](./03_TECHNICAL_ANNEX.md).

### 4.2 Cakupan Ekstraksi & Ruang Lingkup Skrip (`Sample-Specific`)
Ekstraksi dijalankan secara deterministik melalui [extract_xloader_config.py](./extract_xloader_config.py) (keluaran di `xloader_config_decrypted.txt` *(ringkasan tercantum pada Annex Bagian B–D)*):
- **Yang terverifikasi terdekripsi:** `175/175` *caller* fungsi stack-string `0x8760` (`0` kegagalan), `1/1` getter Primary C2 (`0x87f0`), `64/64` getter domain decoy (`0x2630..0x3ee0`), `110/110` string operasional (`0x8860..0xadd0`), `12` binary target injeksi, dan `8` kunci kriptografi 20-byte. Laporan ini **tidak** mengklaim telah membuktikan "100% seluruh konfigurasi internal" tanpa disasembel total seluruh cabang kode.
- **Batasan generalisasi skrip:** `extract_xloader_config.py` bersifat **sample-specific** (memakai offset hardcoded dari dump sampel ini seperti `0x2630`, `0x87f0`, `0x3cc8`, `0x20b8`). Skrip ini **belum** diuji atau digeneralisasi pada sampel XLoader publik lain (mis. MalwareBazaar).

### 4.3 Mekanisme Kriptografi & Pemisahan Real C2 vs 64 Decoy
- **Cipher `xrc4` (`0x43f0` / `0x8050` di `3080000.shc`, `0x8178` di `4e40000.shc`):** Membungkus Standard RC4 (kunci 20-byte) dengan dua pass aritmatika byte berurutan: `step_41c0` (*backward pass* sub/add) -> `step_4210` (*forward pass* sub/add) -> `RC4(key)` -> `step_41c0` -> `step_4210` (flag `0x8f` = dekripsi, `0x75` = re-enkripsi).
- **JIT Code Encryption:** `91` fungsi pada `3080000.shc` dan `31` fungsi pada `4e40000.shc` didekripsi *just-in-time* sebelum dieksekusi lalu dienkripsi ulang setelah selesai.
- **Pemisahan Mekanis Primary C2 vs Decoy:**
  - **Primary C2 terkonfigurasi (`www[.]thecalmdogguide[.]com` — tidak responsif `404`/`405` saat observasi Run 1):** Berasal dari getter khusus `0x87f0` (`3080000.shc`) / `0x8588` (`4e40000.shc`, Base64 `"3f5fD8HrCb3fd4El9HgmQYIlfXJsoEA="`), didekripsi dua lapis (`KEY_REAL_C2_L1` -> `KEY_REAL_C2_L2`), dan disimpan terpisah di `[r13+0x498]`. Pada setiap siklus batch 16 domain (`4e40000.shc` `0x68a4..0x69da`), malware memilih 1 slot acak `[r13+0x3188]` dan menukar pointer decoy ke Real C2 melalui `cmp esi, [r13+0x3188]; cmove rdi, r14`.
  - **64 Hardcoded Decoy Domains:** Diambil dari 64 getter berurutan (`0x2630..0x3ee0`, indeks `1..64`), didekripsi dua lapis (`KEY_DECOY_L1_BASE ^ idx` -> `KEY_DECOY_L2` berbasis seed IPC `0x00efb98c` di `0x20b8`), masing-masing memiliki path 4 karakter unik (mis. `/8aql/`, `/0men/`, `/t8wi/`).
- **Validasi Silang Kumulatif Statis vs Dinamis:**
  - Run 1 (PCAP live, 8,5 menit): **`22/22` domain cocok** (`1` Real C2 + `21` Decoy).
  - Run 3B (Sysmon EID 22 offline): **`27/27` domain cocok**, termasuk **`11` domain decoy BARU** yang belum sempat dihubungi pada Run 1 (`www[.]boronchaplet[.]shop`, `www[.]buncistoto-168[.]lol`, `www[.]cafepress[.]com`, `www[.]daxue699[.]cc`, `www[.]fehogr[.]garden`, `www[.]gustarelli[.]com` [URI `/t8wi/`], `www[.]lucascurves[.]co[.]uk`, `www[.]poketshift[.]online`, `www[.]prostookredycie[.]pl`, `www[.]royalhossain[.]com`, `www[.]xpitang[.]cc`).
  - **Total tervalidasi live lintas run: `33/65` (`1` Real C2 + `32` Decoy), `0` domain di luar config.**

### 4.4 Atribusi Family Malware (**XLoader**)
Label laporan dipertegas dari generik *"FormBook / XLoader"* menjadi **XLoader** (keyakinan family: **Tinggi**), berdasarkan kombinasi 5 ciri arsitektural yang membedakannya dari FormBook legacy:
1. Modifikasi RC4 dengan *dual-pass byte subtraction/addition* dan kunci 20-byte berlapis (*seed* IPC 5-DWORD XOR).
2. Enkripsi kode JIT dengan **re-enkripsi pasca-eksekusi** (dilaporkan pada lini XLoader v6+/v7+/v8+).
3. **Path URI 4-karakter unik per domain decoy** (bukan menempelkan path Real C2 `/t2rs/` ke semua decoy — perubahan yang didokumentasikan Zscaler ThreatLabz mulai **XLoader v7.5+**).
4. Pemetaan manual salinan bersih `ntdll.dll` (`50b0000.dll`, `16a0000.dll`) untuk menghindari *userland hooks*.
5. Spawning & injeksi headless `chrome.exe` & `msedge.exe` oleh proses worker (`newdev.exe`) untuk ekstraksi kredensial/cookie Chromium modern.

*Batasan versi minor (Confidence: Rendah untuk angka minor spesifik):* Ciri di atas selaras dengan **XLoader v7.5+ / v8.x**, namun **nomor versi minor persis tidak diklaim** karena belum dilakukan perbandingan langsung terhadap parser CAPE/Malpedia terbaru maupun dekripsi plaintext payload beacon `QtyuOPj/...`.

**Referensi Teknis Publik (Diverifikasi HTTP 200 pada 2026-12-05):**
- Zscaler ThreatLabz — *Technical Analysis of Xloader Versions 6 and 7 P1*: `hxxps://www[.]zscaler[.]com/blogs/security-research/technical-analysis-xloader-versions-6-and-7-part-1` (arsitektur obfuscation, RC4-subtraction, JIT code encryption, `ntdll` unhooking).
- Zscaler ThreatLabz — *Technical Analysis of Xloader Versions 6 and 7 P2*: `hxxps://www[.]zscaler[.]com/blogs/security-research/technical-analysis-xloader-versions-6-and-7-part-2` (mendokumentasikan perubahan **XLoader v7.5**: *"each decoy C2 and real C2 has its own URL path"*, serta pemisahan dekripsi domain real C2 vs decoy dengan kunci 20-byte).

---

## 5. Threat Intelligence Mapping (Diamond Model, Kill Chain, MITRE ATT&CK)

### 5.1 Diamond Model
- **Adversary:** Operator kampanye phishing faktur berbahasa Indonesia / pengguna MaaS XLoader (atribusi kelompok spesifik belum diketahui).
- **Capability:** RAR5 + plaintext `.vbe` stager -> AES-256-CBC/GZip PowerShell loader -> Reflective `.NET` hollower (`DEVVV.WHORE`) -> `MZER` PE wrapper -> XLoader (credential/cookie/autofill/clipboard theft, browser injection, `ntdll` unhooking, 64-decoy HTTP rotation).
- **Infrastructure (Dipisahkan berdasarkan Peran & Bukti):**
  - *Stage 2 Staging (Terindikasi Situs Kompromi):* `valentimadvocacia[.]com[.]br` (`192[.]185[.]210[.]145`).
  - *Primary Configured C2 (Baru Didaftarkan, Tidak Responsif saat Observasi):* `hxxp://www[.]thecalmdogguide[.]com/t2rs/` (Cloudflare Anycast `172[.]67[.]138[.]130`, `104[.]21[.]70[.]183`).
  - *Decoy Pool (Situs Pihak Ketiga / Chaff — BUKAN C2 Penyerang):* 64 domain pada [03_TECHNICAL_ANNEX.md](./03_TECHNICAL_ANNEX.md).
  - *Purported Email Sender (Belum Terkonfirmasi Kompromi vs Spoofed):* `[redacted-user]@[redacted-sender-domain].example`.
- **Victim:** Pelapor internal (`reporter@[redacted-org].example`) pada fase **Delivery**; host detonasi sandbox `[SANDBOX_HOST]\[SANDBOX_USER]` untuk fase pasca-delivery.

### 5.2 Lockheed Martin Cyber Kill Chain (Pemisahan Produksi vs Sandbox)

| Fase | Status Organisasi | Status Sandbox | Bukti Ringkas |
|---|---|---|---|
| Reconnaissance / Weaponization | Diduga terjadi eksternal | Teramati dari artefak | `secured_stuub.ps1` `Last-Modified` `17 Nov 2026 23:29:32 UTC` |
| Delivery | **Terkonfirmasi** | Terkonfirmasi | Email `.msg` masuk via BCC (`17 Nov 23:46 UTC`), diteruskan `18 Nov 02:xx UTC` |
| Exploitation (User Execution) | *Belum ada bukti* | **Terkonfirmasi** | `cscript.exe` menjalankan `70 % Balance Payment.vbe` (`T1204.002`) |
| Installation | *Belum ada bukti* | **Terkonfirmasi** *(persistensi gagal)* | Drop `C:\Temp\<8>.ps1`, hollowing `aspnet_compiler.exe`, injeksi `openvpn-gui` & `newdev`; persistensi `Action!\*.exe` terbukti *broken* |
| Command & Control | *Belum ada bukti* | **Terkonfirmasi** *(C2 404/405 live)* | 132 HTTP req ke 22 domain (Run 1) + 36 DNS / 41 HTTP req (Run 3B offline) |
| Actions on Objectives | *Belum ada bukti* | **Terkonfirmasi (data umpan)** | Security EID 4663 (26 hit) + plaintext *bait* Chrome/Edge/clipboard di `4aa0000.shc` |

### 5.3 MITRE ATT&CK Mapping
`T1566.001` (Spearphishing Attachment) | `T1204.002` (User Execution) | `T1059.005` (Visual Basic) | `T1059.001` (PowerShell) | `T1036.005` (Masquerading) | `T1027` / `T1140` (Obfuscated Files / Deobfuscate) | `T1620` (Reflective Code Loading) | `T1055.012` (Process Hollowing) | `T1055` (Process Injection ke `openvpn-gui`, `newdev`, `chrome`, `msedge`) | `T1562.001` (NTDLL Unhooking / Evasion) | `T1547.001` (Registry Run Keys — *attempted, non-functional*) | `T1555.003` (Credentials from Web Browsers) | `T1539` (Steal Web Session Cookie) | `T1115` (Clipboard Data) | `T1071.001` / `T1105` (Web Protocols / Ingress Tool Transfer) | **`T1041` (Exfiltration Over C2 Channel — *attempted in sandbox*; body `POST` naik dari `396` B ke `604`/`4.144`/`6.444`/`33.816` B pasca ekstraksi bait)**.

---

## 6. Mitigasi & Arsitektur Defensif (Terverifikasi MITRE D3FEND)

### 6.1 Containment, Eradication, & Recovery (SANS PICERL)
1. **Email & Perimeter:**
   - Lakukan *Content Search & Purge* di Exchange Online untuk email terkait dan tarik salinan asli (beserta header SMTP `Received:`) guna menentukan apakah `[redacted-sender-domain].example` di-*spoof* atau dikompromi.
   - **Blokir berbasis FQDN/URL (DNS Firewall / SWG):**
     - `www[.]thecalmdogguide[.]com` (Primary C2 terkonfigurasi)
     - `hxxps://valentimadvocacia[.]com[.]br/wp-admin/css/colors/blue/secured_stuub.ps1` (dan/atau FQDN `valentimadvocacia[.]com[.]br`)
   - **Larangan pemblokiran berisiko *collateral damage*:**
     - **JANGAN** memblokir IP Cloudflare bersama (`172[.]67[.]138[.]130`, `104[.]21[.]70[.]183`).
     - **JANGAN** memasukkan **64 domain decoy** ke firewall/DNS *blocklist* (gunakan **hanya untuk hunting & korelasi SIEM**).
     - **JANGAN** memblokir SHA-256 `99a2c778...` (hash binary Microsoft sah `aspnet_compiler.exe`).
   - Laporkan `thecalmdogguide[.]com` ke `registrar-abuse@cloudflare.com` (dan periksa Passive DNS historis); pertimbangkan notifikasi pemilik `valentimadvocacia[.]com[.]br`.
2. **Endpoint (Jika Ditemukan Eksekusi di Host Produksi):**
   - Isolasi host, hentikan proses terinjeksi (`powershell.exe`, `aspnet_compiler.exe`, `newdev.exe` atau target lain dari 12 daftar, serta proses GUI host), hapus `C:\Temp\<8>.ps1`, `C:\Program Files (x86)\Action!\*.exe`, dan value `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\<acak>`.
   - Wajib lakukan **reset password dan revokasi seluruh sesi/cookie aktif** untuk akun yang tersimpan di Chrome/Edge.

### 6.2 Pemetaan MITRE D3FEND (Diverifikasi langsung ke `d3fend.mitre.org/api/matrix.json`) & CIS Controls v8

| Prioritas | Rekomendasi Teknis | MITRE D3FEND ID & Nama Resmi | Taktik D3FEND | CIS Controls v8 |
|---|---|---|---|---|
| 1 | Terapkan allowlisting / blokir eksekusi langsung `.vbe`, `.vbs`, `.js`, `.jse`, `.hta` via WSH (`wscript.exe`/`cscript.exe`) dengan AppLocker / WDAC / ASR | `D3-EAL` (Executable Allowlisting), `D3-EDL` (Executable Denylisting) | **Isolate** (*Execution Isolation*) | CIS 2.5 / 10.5 (IG2/IG3) |
| 2 | Saring lampiran arsip berisiko (`.rar` berisi `.vbe`/`.vbs`/`.ps1`) di SEG; tegakkan autentikasi pesan (SPF/DKIM/DMARC `quarantine`/`reject` + `rua`) | `D3-EF` (Email Filtering), `D3-FFV` (File Format Verification), `D3-MAN` (Message Authentication) | **Isolate** / **Harden** | CIS 9.5 / 9.7 (IG1/IG2) |
| 3 | Blokir DNS/FQDN `www[.]thecalmdogguide[.]com` & `valentimadvocacia[.]com[.]br` tanpa memblokir IP Cloudflare bersama | `D3-DNSDL` (DNS Denylisting), `D3-OTF` (Outbound Traffic Filtering) | **Isolate** (*Network Isolation*) | CIS 9.2 / 13.4 (IG1/IG2) |
| 4 | Aktifkan PowerShell ScriptBlock Logging (EID 4104) + CLM; deteksi hollowing `aspnet_compiler.exe`, EID 25, EID 10 (`0x1438`), dan `newdev` -> `chrome`/`msedge` | `D3-SEA` (Script Execution Analysis), `D3-PSA` (Process Spawn Analysis), `D3-PLA` (Process Lineage Analysis), `D3-PSMD` (Process Self-Modification Detection) | **Detect** (*Process Analysis*) | CIS 8.5 / 10.1 (IG2) |
| 5 | Pantau akses baca file profil browser via Security EID 4663 (SACL) / EDR serta pembuatan file di `Program Files (x86)\Action!` & perubahan `Run` key | `D3-FAPA` (File Access Pattern Analysis), `D3-FCA` (File Creation Analysis), `D3-FIM` (File Integrity Monitoring) | **Detect** | CIS 8.5 / 8.11 (IG2) |
| 6 | Deteksi rotasi `>= 3` domain decoy dalam jendela singkat & User-Agent Android Nexus 7 pada host Windows | `D3-NTA` (Network Traffic Analysis), `D3-DNSTA` (DNS Traffic Analysis), `D3-NTSA` (Network Traffic Signature Analysis) | **Detect** | CIS 13.6 / 13.10 (IG2/IG3) |
| 7 | Respons insiden: purge email, hentikan proses terinjeksi, hapus artefak `Action!`/`Run`, dan revokasi cookie/kredensial | `D3-ER` (Email Removal), `D3-PT` (Process Termination), `D3-FEV` (File Eviction), `D3-RKD` (Registry Key Deletion), `D3-CR` (Credential Revocation) | **Evict** | CIS 17.6 (IG2) |
