# Executive Brief: Investigasi Phishing "KONFIRMASI TRANSFER sisa FAKTUR" (XLoader)

**Case ID:** `CASE-2026-1205-XLOADER-01`  
**Tanggal Laporan:** 2026-12-05 (Rev. 4 — Portfolio Benchmark: Sigma Live Replay via Chainsaw, YARA Goodware Scan 8.663 File, Atomic Test R7)  
**Klasifikasi Distribusi:** TLP:CLEAR / Public Portfolio Draft (Pra-sanitasi — tinjau & sesuaikan sensor manual sebelum publikasi)  
**Klasifikasi Ancaman:** Infostealer / Credential & Cookie Harvester (**XLoader**, penerus modern FormBook; ciri arsitektur konsisten dengan lini v7.5+/v8.x, versi minor persis belum terkonfirmasi)  
**Paket Dokumen:** **01 Executive Brief** | [02 Technical Report](./02_TECHNICAL_REPORT.md) | [03 Technical Annex](./03_TECHNICAL_ANNEX.md) | [04 Detection Pack](./04_DETECTION_PACK.md)

---

## 1. Status Insiden & Dampak (Organisasi vs Sandbox)

| Lingkup | Fase Terkonfirmasi | Status Saat Ini | Basis / Status Verifikasi Log |
|---|---|---|---|
| **Lingkungan Organisasi (`[redacted-org].example`)** | **Delivery saja** (email masuk via BCC ke pelapor `reporter@[redacted-org].example` pada 18 Nov 2026 dan diteruskan ke IT Service Desk) | **Belum diketahui apakah terjadi eksekusi di host produksi** (tidak ada laporan eksekusi dari pelapor; *bukan* bukti bebas infeksi) | **Keterangan & email forward pelapor saja.** Verifikasi log produksi **BELUM dijalankan** — wajib isi pasca retro-hunt: Exchange Online message trace, Proxy/SWG, DNS, & EDR (rentang `2026-11-17 23:00Z` s.d. sekarang; catat jika retensi log `< 18 hari` tidak mencapai 17 Nov). |
| **Lingkungan Sandbox (`FLARE-VM`, Run 1 & Run 3 offline)** | **Exploitation s.d. Actions on Objectives** (4 tahap rantai serangan dieksekusi di lab terisolasi) | **Terkonfirmasi berbahaya.** Malware mencuri kredensial DPAPI Chrome/Edge, autofill, cookie sesi, dan clipboard, serta berupaya mengirimkannya lewat HTTP berotasi (`T1041`, *attempted*). | **Terverifikasi penuh di lab:** Run 1 NAT PCAP (`226 MB`) + Procmon + memory dump; Run 3A/3B offline (`0` paket keluar `eth0`), Sysmon v15.22 (`9.483` event), Security EID `4663` (`26` hit), & uji reboot penuh. |

**Temuan Penting Persistensi:** Upaya persistensi `HKCU\...\Run` -> `C:\Program Files (x86)\Action!\<acak>.exe` **terbukti non-fungsional (*broken persistence*)** pada rantai *fileless hollowing* ini. File yang disalin (baik `Oaxsl4xz.exe` di Run 1 maupun `Tgt4h78sx.exe` di Run 3B) adalah salinan identik *bit-for-bit* dari binary Microsoft bersih `aspnet_compiler.exe` (`56.368` byte), yang saat uji *reboot* langsung keluar dalam `140–698 ms` tanpa menghidupkan kembali malware. Meski demikian, kemunculan folder `Action!` atau value `Run` tersebut merupakan **indikator kuat pernah terjadi eksekusi XLoader** pada endpoint.

---

## 2. Ringkasan Rantai Serangan (4 Tahap)

1. **Stage 1 — VBScript Stager (`70 % Balance Payment.vbe`):** Arsip RAR5 berisi skrip VBScript plaintext berkedok `.vbe` yang mengunduh Stage 2 via HTTPS dari `hxxps://valentimadvocacia[.]com[.]br/wp-admin/css/colors/blue/secured_stuub.ps1` (situs WordPress berumur >2,5 tahun, terindikasi dikompromi) ke `C:\Temp\<8_HURUF>.ps1`.
2. **Stage 2 — Layered PowerShell Loader:** Mendekripsi payload AES-256-CBC + GZip (`1,12 MB`) di memori dan menjalankan loop pemantau `aspnet_compiler` setiap 5 detik tanpa memasang persistensi sendiri.
3. **Stage 3 — Reflective .NET Process Hollowing (`DEVVV.WHORE`):** Memuat DLL .NET di memori dan melakukan *process hollowing* ke `aspnet_compiler.exe` dengan PE ber-stub shellcode `MZER` (`286.720` byte).
4. **Stage 4 — XLoader In-Memory Execution:** Menyuntikkan kode ke proses GUI aktif (`openvpn-gui.exe` di sandbox) untuk trafik jaringan dan menelurkan `SysWOW64\newdev.exe` untuk mencuri data Chrome/Edge (termasuk memicu injeksi headless `chrome.exe` dan `msedge.exe`), autofill, cookie, serta clipboard.

Dari analisis konfigurasi statis terpisah terhadap dump memori unpacked, berhasil diekstrak **1 Primary C2 terkonfigurasi** (`www[.]thecalmdogguide[.]com/t2rs/`, didaftarkan `2026-10-14` via Cloudflare — **34 hari sebelum email phishing**; mengembalikan `404`/`405` saat observasi Run 1) dan **64 domain decoy** (*chaff* pihak ketiga). Sebanyak **33 dari 65 domain** (`22` di Run 1 PCAP + `11` tambahan di Run 3B Sysmon DNS) telah tervalidasi muncul secara live dengan kecocokan `100%`.

---

## 3. Tindakan Prioritas untuk Tim IT & SOC

1. **Purge Email & Identifikasi Penerima BCC (Segera — Hari Ini):**
   - Jalankan *Content Search & Soft/Hard Purge* di Microsoft 365 Exchange Online untuk pengirim `[redacted-user]@[redacted-sender-domain].example`, subjek `KONFIRMASI TRANSFER sisa FAKTUR`, Message-ID `<[redacted-id].1794959136928.JavaMail.zimbra@[redacted-sender-domain].example>`, atau lampiran `70 % Balance Payment.rar` / `.vbe`.
2. **Pemblokiran Berbasis FQDN/URL — BUKAN IP CDN (Segera):**
   - **BLOKIR** via DNS Firewall / Secure Web Gateway: `www[.]thecalmdogguide[.]com` (Primary C2 terkonfigurasi) dan URL/FQDN `valentimadvocacia[.]com[.]br` (staging Stage 2).
   - **JANGAN BLOKIR** IP Cloudflare bersama (`172[.]67[.]138[.]130`, `104[.]21[.]70[.]183`) karena berisiko memutus layanan sah lain di balik Cloudflare.
   - **JANGAN MASUKKAN 64 DOMAIN DECOY KE BLOCKLIST** (mencakup situs sah pihak ketiga seperti `www[.]bestbuy[.]ca`, `www[.]cafepress[.]com`). Gunakan daftar decoy **khusus untuk hunting/korelasi**.
   - **JANGAN BLOKIR** hash `99a2c778...` (`Oaxsl4xz.exe` / `Tgt4h78sx.exe`), karena itu hash binary Microsoft sah `aspnet_compiler.exe`.
3. **Retro-Hunt DNS / Proxy & EDR (Periode 17 Nov 2026 s.d. Sekarang):**
   - Terapkan paket deteksi tervalidasi pada [04_DETECTION_PACK.md](./04_DETECTION_PACK.md). Prioritas triase:
     - **Hit tunggal ke 1 decoy** = kemungkinan besar *noise* (tidak cukup menandakan infeksi).
     - **Hit ke `www[.]thecalmdogguide[.]com`**, **atau `>= 3` domain decoy unik dari 1 host dalam jendela singkat (`POST ^/[a-z0-9]{4}/$`)** = indikasi kuat infeksi; segera isolasi endpoint dan lakukan reset kredensial + revokasi sesi/cookie browser.
4. **Pelaporan Abuse Eksternal (Opsional / Koordinasi CERT):**
   - Laporkan `thecalmdogguide[.]com` ke `registrar-abuse@cloudflare.com` (IANA ID `1910`) dan notifikasi pemilik/hoster `valentimadvocacia[.]com[.]br` terkait indikasi kompromi WordPress.
   - Verifikasi *out-of-band* dengan pihak `[redacted-sender-domain].example` (jangan langsung memblokir domain/IP web mereka sebelum status *spoofing* vs kompromi akun terkonfirmasi).

---

## 4. Yang Belum Diketahui (Open Gaps)

- **Asal SMTP Pengirim Asli (`Low-Moderate` confidence):** Berkas `.msg` merupakan *forward* inline dari pelapor, sehingga header `Received:` asli dan hasil SPF/DKIM/DMARC pesan masuk tidak tersedia. Karena DMARC `[redacted-sender-domain].example` hanya `p=none`, belum dapat dipastikan apakah akun `[redacted-user]@[redacted-sender-domain].example` dikompromi atau dipalsukan (*spoofed*). *Tindakan:* tarik *message trace* & pesan asli dari Exchange Online.
- **Cakupan Penerima Internal & Status Eksekusi Produksi:** Karena email dikirim via BCC, perlu verifikasi log Exchange Online dan *retro-hunt* proxy/EDR sejak `17 Nov 2026 23:29 UTC`.
- **Perintah Pasca-Beacon (Post-Beacon Tasking):** Primary C2 mengembalikan `404`/`405` pada Run 1 (tidak responsif / *dead* / *sinkholed* / menolak request tanpa konteks valid), sehingga potensi pengiriman payload lanjutan tidak teramati.
- **Versi Minor XLoader Persis:** Ciri kriptografi dan injeksi browser mengarah pada XLoader v7.5+/v8.x, namun kunci enkripsi HTTP *per-domain* berada di rutin *JIT-encrypted* sehingga ciphertext beacon `GET` (`QtyuOPj/...`) belum didekripsi ke tag versi plaintext.
- **Validasi Produksi Rule Deteksi:** Seluruh 13 rule Sigma sudah di-*replay* pada EVTX lab (`chainsaw 2.16.4`) dan 6 rule YARA lulus *goodware scan* (`8.663` file / `3,00 GiB` -> `0` hit), namun **belum** melewati uji *count-only* 7 hari pada telemetri SIEM produksi.
