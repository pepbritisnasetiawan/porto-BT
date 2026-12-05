# WRITEUP MASTER INVESTIGASI DFIR: HACK THE BOX SHERLOCK — Broken Tab

## 1. Header Dokumen & Executive Summary

| Atribut Kasus | Nilai Terverifikasi |
| :--- | :--- |
| **Nama Kasus / Platform** | Hack The Box Sherlock: **Broken Tab** (ID: `1966`, Kategori: `DFIR`, Tingkat: `Medium`) |
| **Metodologi Investigasi** | Zero-Knowledge Organic Playbook, ISO/IEC 27037, NIST SP 800-61 Rev. 3, SANS PICERL |
| **Target Aplikasi & Versi** | Google Chrome Portable `144.0.7559.133` (`C:\Chrome-144\App\Chrome-bin\144.0.7559.133\chrome.dll`) |
| **Kerentanan Teridentifikasi** | **CVE-2026-2441** — Blink `CSSFontFeatureValuesMap` Iterator Invalidation / Use-After-Free |
| **Rentang Waktu Insiden (UTC)** | `2026-10-23 10:04:07 UTC` s/d `2026-10-23 10:09:15 UTC` |
| **SHA-256 Arsip Bukti (`Broken-Tab.zip`)** | `a8c0bd1a9211df079dd00670f22905ee6f39e90274992a3a0fd387003ebd6e55` |
| **Status Penyelesaian** | **13 / 13 Task Terverifikasi** (`is_owned: true`, `progress: 100%`) |

### Ringkasan Eksekutif
Pada tanggal `2026-10-23` pukul `10:04:07.134 UTC`, korban mengakses tautan `http://cdn-research.lab.ru:8000/web-exploitation.html` melalui Google Chrome `144.0.7559.133`. Hanya `119 ms` kemudian (`10:04:07.253 UTC`), proses renderer Chrome mengalami *Access Violation* (`0xC0000005`) dan Crashpad menghasilkan minidump `099e48ce-0778-4b92-acb4-8754f2c18ba4.dmp`. Analisis biner terhadap minidump dan `.pdata`/disassembly `chrome.dll` membuktikan instruksi `lock inc dword ptr [rax]` pada alamat absolut `00007ffd925eb8d8` di dalam fungsi `chrome!blink::String::operator=+0x18` mencoba menulis ke alamat read-only `00007ffd9d1bc0c0`.

Penelusuran stack frame x64 secara mekanis membuktikan bahwa crash dipicu oleh `FontFeatureValuesMapIterationSource::FetchNextItem` (objek iterator native pada `00002b340040ec50`) yang dipanggil melalui V8 callback `v8_sync_iterator_css_font_feature_values_map::NextOperationCallback`, karakteristik klasik kerentanan zero-day **CVE-2026-2441** pada Chromium.

Pasca crash tab, halaman pancingan (`binary.html`) otomatis mengunduh arsip ekstensi berbahaya **`Course-Downloader.zip`** (`10:04:22 UTC`). Setelah korban memasang ekstensi (`mgalffcjmefjcdknieemjkkjdadillhh`, service worker `core_nbag.js`), agen berbasis Mythic C2 segera terhubung ke WebSocket **`192.168.1.12:8081`** (`/socket`) menggunakan enkripsi AES-256-CBC + HMAC-SHA256 (`PSK: RKO8QXxJUvBOIwdazffk0kuxaP0fU2QeDH1YGEUiVdo=`). Operator C2 mengirim perintah `inject_tab` untuk mengunduh `invoice.bat` (`10:06:45 UTC`), yang memicu `install.py` guna mendaftarkan Native Messaging Host **`util_bridge.exe`** (`com.adobe.chrome.agent.json`) demi kapabilitas tingkat sistem operasi. Selanjutnya, perintah `dump_cookies` (`Frame 413`/`416`) mengeksfiltrasi seluruh cookie browser termasuk cookie `payment_info` dari `web-exploitation.lab.ru` berisi rincian kartu kredit korban: `{"name":"Tony","card":"3782 822463 10006","expiry":"10/27"}`.

---

## 2. Scope, Sumber Bukti & Integritas (ISO/IEC 27037)

- **Profil Chrome Portable (`144.0.7559.133`):** SQLite `History`, 3 berkas Crashpad `.dmp`, biner `chrome.dll`, dan ekstensi `mgalffcjmefjcdknieemjkkjdadillhh/2.6.7_0` (`manifest.json`, `core_nbag.js`, `pyhlg7.js`, `xwrapwif12q.js`, `native_host/install.py`, `util_bridge.exe`, `chrome_agent.py`).
- **Artefak Jaringan:** `PCAP/incident.pcap` (`339 KB`, berisi traffic HTTP `:8000` dan WebSocket Mythic C2 `:8081`).
- **Artefak Event Log:** `EVTX/Incident-Sysmon.evtx` (77 event), `Incident-Security.evtx`, `Incident-Application.evtx`, `Incident-System.evtx`.

---

## 3. Pemetaan Intelijen Ancaman (Diamond Model & Cyber Kill Chain)

### The Diamond Model of Intrusion Analysis
- **Adversary:** Operator pencuri kredensial & kartu kredit menggunakan exploit crash lure + ekstensi browser Mythic C2.
- **Capability:** Trigger crash **CVE-2026-2441** (`CSSFontFeatureValuesMap` UAF), ekstensi Chrome Manifest V3 terobfuskasi (`core_nbag.js`), Native Messaging Host (`util_bridge.exe` + `chrome_agent.py`), dan C2 WebSocket AES-256-CBC.
- **Infrastructure:** Server lokal penyerang `192.168.1.12` (`cdn-research.lab.ru:8000` & WebSocket C2 `192.168.1.12:8081/socket`).
- **Victim:** Host `192.168.1.9` (user `karti`, Chrome Portable `144.0.7559.133`).

---

## 4. Ringkasan Investigasi Granular Per-Task (Task 1 s/d Task 13)

### Task 1 — URL Accessed Immediately Before the Crash
- **Bukti Silang (`History` SQLite & `Incident-Sysmon.evtx` EID `11`):**
  - `2026-10-23 10:04:07.134 UTC`: `http://cdn-research.lab.ru:8000/web-exploitation.html`
  - `2026-10-23 10:04:07.253 UTC`: Crashpad menulis `099e48ce-0778-4b92-acb4-8754f2c18ba4.dmp` (`+119 ms`).
- **Jawaban Terverifikasi:** `http://cdn-research.lab.ru:8000/web-exploitation.html`

### Task 2 — Faulting Image Module
- **Bukti Minidump (`ModuleListStream`):** `ExceptionAddress = 0x00007ffd925eb8d8` berada pada rentang modul `chrome.dll` (`base=0x00007ffd8dff0000`, `size=0x102c1000`, `RVA=0x45fb8d8`, PDB GUID+Age `A9D165F1D3A135474C4C44205044422E1`).
- **Jawaban Terverifikasi:** `chrome.dll`

### Task 3 — Faulting Instruction Virtual Address
- **Bukti (`MINIDUMP_EXCEPTION_STREAM` & `CONTEXT.Rip`):** `0x00007ffd925eb8d8` (`f0 ff 00` = `lock inc dword ptr [rax]`).
- **Jawaban Terverifikasi:** `00007ffd925eb8d8`

### Task 4 — Dereferenced Faulting Virtual Address
- **Bukti (`ExceptionInformation[0]=1` [Write AV], `ExceptionInformation[1]=0x00007ffd9d1bc0c0`, `RAX=0x00007ffd9d1bc0c0`):** Instruksi `lock inc dword ptr [rax]` mencoba menulis ke segmen `.rdata` `chrome.dll`.
- **Jawaban Terverifikasi:** `00007ffd9d1bc0c0`

### Task 5 — Fully Qualified Faulting Chromium Function
- **Bukti (`.pdata` unwind entry + disassembly):** Fungsi dimulai di `RVA 0x45fb8c0` (`0x45fb8d8 - 0x45fb8c0 = +0x18`), mengimplementasikan `StringImpl::AddRef` atomik dan swap pointer `this->impl_` milik `blink::String::operator=`.
- **Jawaban Terverifikasi:** `chrome!blink::String::operator=+0x18`

### Task 6 — Direct Caller Function
- **Bukti (Return address `[RSP+0x028] = 0x00007ffd9995e0f0`, fungsi `RVA 0xb96e0c0`):** Membaca pointer raw `aliases_` (`[rcx+0x10]`) dan iterator `[rsi+0x18]` lalu memanggil `blink::String::operator=` (`call 0x7ffd925eb8c0`).
- **Jawaban Terverifikasi:** `FontFeatureValuesMapIterationSource::FetchNextItem`

### Task 7 — V8 Callback Invoking Native Iterator Operation
- **Bukti (Return address `[RSP+0x0f8] = 0x00007ffd99e3817b`, fungsi `RVA 0xbe48100`):** Meng-unwrap objek iterator V8 (`cmp eax, 0xb70`) dan memanggil `SyncIterator::Next` (`0x7ffd92fdf3e0`).
- **Jawaban Terverifikasi:** `v8_sync_iterator_css_font_feature_values_map::NextOperationCallback`

### Task 8 — Associated CVE
- **Korelasi Versi & Root Cause:** Chrome `144.0.7559.133` + UAF pada `CSSFontFeatureValuesMap` / `FontFeatureValuesMapIterationSource::FetchNextItem` (diperbaiki pada Chrome `145.0.7632.75`).
- **Jawaban Terverifikasi:** `CVE-2026-2441`

### Task 9 — Native Iterator Object Memory Address
- **Bukti Stack Disassembly:** `FontFeatureValuesMapIterationSource::FetchNextItem` menyimpan `this` ke `RSI` (`mov rsi, rcx`), kemudian prolog `blink::String::operator=` mengeksekusi `push rsi; sub rsp, 0x20`. Nilai tersimpan pada `[RSP+0x20]` (`0x33b7dfc9f0`) adalah `0x00002b340040ec50`.
- **Jawaban Terverifikasi:** `00002b340040ec50`

### Task 10 — Automatically Downloaded File
- **Bukti (`Incident-Sysmon.evtx` EID `11` pukul `10:04:22.223 UTC`):** `C:\Users\karti\Downloads\Course-Downloader.zip:Zone.Identifier`.
- **Jawaban Terverifikasi:** `Course-Downloader.zip`

### Task 11 — Suspicious Destination IP and Port
- **Bukti (`PCAP/incident.pcap` Frame 8–10 & `core_nbag.js`):** Koneksi WebSocket C2 `ws://192.168.1.12:8081/socket` (`HTTP 101 Switching Protocols`).
- **Jawaban Terverifikasi:** `192.168.1.12:8081`

### Task 12 — OS-Level Native Messaging Executable Registered by Installer
- **Bukti (`invoice.bat`, `install.py`, & `com.adobe.chrome.agent.json`):** `invoice.bat` menjalankan `install.py`, yang mendaftarkan pre-compiled Go Native Messaging Host launcher **`util_bridge.exe`** (`"path": "C:\\Users\\karti\\Downloads\\Course-Downloader\\native_host\\util_bridge.exe"`) dan menghapus ADS `Zone.Identifier`-nya untuk meluncurkan `chrome_agent.py`.
- **Jawaban Terverifikasi:** `util_bridge.exe`

### Task 13 — Stolen Credit Card Details (Decrypted Mythic C2)
- **Bukti (Deobfuskasi `core_nbag.js` + Dekripsi PCAP Frame 416):**
  - Kunci AES-256-CBC/HMAC-SHA256 terekstrak dari `core_nbag.js`: `RKO8QXxJUvBOIwdazffk0kuxaP0fU2QeDH1YGEUiVdo=`.
  - Dekripsi respons perintah `dump_cookies` (Frame 416) mengungkap cookie `payment_info` untuk domain `web-exploitation.lab.ru`:
    `%7B%22name%22%3A%22Tony%22%2C%22card%22%3A%223782%20822463%2010006%22%2C%22expiry%22%3A%2210%2F27%22%7D`
- **Jawaban Terverifikasi:** `{"name":"Tony","card":"3782 822463 10006","expiry":"10/27"}`

---

## 5. Master Incident Timeline (UTC)

```text
2026-10-23 10:04:07.134 UTC  [Chrome]  Visited http://cdn-research.lab.ru:8000/web-exploitation.html
2026-10-23 10:04:07.253 UTC  [Sysmon]  Crashpad dump 099e48ce-0778-4b92-acb4-8754f2c18ba4.dmp (CVE-2026-2441)
2026-10-23 10:04:18.052 UTC  [Chrome]  Redirected to http://cdn-research.lab.ru:8000/binary.html
2026-10-23 10:04:22.223 UTC  [Sysmon]  Downloaded Course-Downloader.zip (Zone.Identifier created)
2026-10-23 10:05:04.349 UTC  [PCAP]    Extension C2 checkin -> ws://192.168.1.12:8081/socket
2026-10-23 10:06:45.151 UTC  [PCAP]    C2 task inject_tab -> http://cdn-research.lab.ru:8000/invoice.bat
2026-10-23 10:07:02.269 UTC  [Sysmon]  Victim executes invoice.bat -> python install.py -> registers util_bridge.exe
2026-10-23 10:07:25.149 UTC  [PCAP]    C2 task dump_tabs -> discovers Payment Form tab (web-exploitation.lab.ru)
2026-10-23 10:07:45.186 UTC  [PCAP]    C2 task dump_cookies -> exfiltrates payment_info credit card JSON
2026-10-23 10:09:15.134 UTC  [PCAP]    C2 task exit_full -> Agent uninstalling
```

---

## 6. Rekomendasi Mitigasi (MITRE D3FEND & CIS Controls v8)

| Area Pertahanan | MITRE D3FEND ID | CIS Controls v8 | Rekomendasi Teknis |
| :--- | :--- | :--- | :--- |
| Patch Browser Cepat | `D3-SU` (Software Update) | CIS 7.4 | Perbarui Chromium/Chrome minimal ke versi `145.0.7632.75` atau rilis Extended Stable terpatok untuk menutup **CVE-2026-2441**. |
| Kebijakan Ekstensi & Native Messaging | `D3-EAL` (Execution Allowlisting) | CIS 9.3 / 2.5 | Terapkan GPO `ExtensionInstallBlocklist=*`, `DeveloperToolsAvailability=2`, dan `NativeMessagingBlocklist=*` untuk memblokir sideloading ekstensi mode developer serta host native tidak sah. |
| Higiene Penyimpanan Data Pembayaran | `D3-DVE` (Data Value Encryption) | CIS 3.11 | Jangan pernah menyimpan data PAN/kartu kredit pada cookie sesi plaintext (`HttpOnly: false`, `Secure: false`). |

---

## 7. Master Answer Key Sheet

| Task | Ringkasan Pertanyaan | Jawaban Terverifikasi |
| :---: | :--- | :--- |
| 1 | URL accessed immediately before crash | `http://cdn-research.lab.ru:8000/web-exploitation.html` |
| 2 | Faulting image module | `chrome.dll` |
| 3 | Faulting instruction virtual address | `00007ffd925eb8d8` |
| 4 | Faulting dereferenced virtual address | `00007ffd9d1bc0c0` |
| 5 | Fully qualified Chromium function | `chrome!blink::String::operator=+0x18` |
| 6 | Direct caller function | `FontFeatureValuesMapIterationSource::FetchNextItem` |
| 7 | V8 callback invoking native iterator | `v8_sync_iterator_css_font_feature_values_map::NextOperationCallback` |
| 8 | Associated CVE | `CVE-2026-2441` |
| 9 | Native iterator object memory address | `00002b340040ec50` |
| 10 | Auto-downloaded filename | `Course-Downloader.zip` |
| 11 | Suspicious C2 IP:port | `192.168.1.12:8081` |
| 12 | Native host executable registered | `util_bridge.exe` |
| 13 | Stolen credit card JSON | `{"name":"Tony","card":"3782 822463 10006","expiry":"10/27"}` |
