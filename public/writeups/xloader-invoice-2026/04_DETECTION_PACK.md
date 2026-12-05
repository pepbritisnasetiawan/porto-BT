# Detection Engineering Pack (Sigma Live Replay & YARA Goodware-Tested): Phishing Faktur -> XLoader

**Case ID:** `CASE-2026-1205-XLOADER-01` (Rev. 4)  
**Sigma Rules (13 file YAML):** `./sigma/*.yml` | **Replay Script:** [replay_sigma_chainsaw.sh](./replay_sigma_chainsaw.sh) | **Log Output Asli:** [chainsaw_replay_output.txt](./chainsaw_replay_output.txt)  
**YARA (6 rules):** [detection_rules.yar](./detection_rules.yar) | **Python Verifier:** [validate_detections.py](./validate_detections.py) | **IOC CSV:** [IOCs_defanged.csv](./IOCs_defanged_public.csv)  
**Navigasi Paket:** [01 Executive Brief](./01_EXECUTIVE_BRIEF.md) | [02 Technical Report](./02_TECHNICAL_REPORT.md) | [03 Technical Annex](./03_TECHNICAL_ANNEX.md) | **04 Detection Pack**

---

## 1. Transparansi Metodologi Validasi & Batasan False-Positive

- **Yang benar-benar di-*replay* pada EVTX nyata:** **13 rule Sigma vendor-neutral** (`./sigma/*.yml`) dieksekusi langsung menggunakan **`chainsaw 2.16.4`** (`sigma-event-logs-all.yml`) terhadap berkas `.evtx` asli, dan dicocokkan silang dengan skrip Python [validate_detections.py](./validate_detections.py).
- **Status query SPL (Bagian 4):** Query SPL telah diperbaiki sintaksnya dari Rev. 3, namun **belum dieksekusi pada instance Splunk produksi**; perlakukan sebagai referensi terjemahan yang tetap wajib diuji *count-only* minimal **7 hari** pada telemetri produksi sebelum dijadikan alert pemblokiran.
- **Batasan kontrol negatif EVTX:** Dataset *Post-Reboot Strict Idle Control* hanya mencakup `~70 detik` VM idle (`1.181` event Sysmon). Oleh karena itu, laporan ini menulis **`"0 hit pada kontrol idle"`**, **bukan** klaim `"0 FP"` umum untuk seluruh lingkungan produksi.

---

## 2. Hasil Live Replay Sigma via Chainsaw (`chainsaw 2.16.4`)

Perintah reproduksi: `bash reports/replay_sigma_chainsaw.sh` (output mentah tersimpan di [chainsaw_replay_output.txt](./chainsaw_replay_output.txt)).

| Sigma File | EID / Sumber | Terinfeksi (`Run 3A+3B`, `18,1 MiB`) | Kontrol Idle Strict (`--from 14:35:32Z`, `~70s`) | Atomic Test `R7` (Benign, `1,1 MiB`) | Status & Catatan |
|---|---|---:|---:|---:|---|
| [r01_wsh_spawn_powershell_temp_bypass.yml](./sigma/r01_wsh_spawn_powershell_temp_bypass.yml) | Sysmon 1 / Sec 4688 | **2** | **0** | 0 | **Tervalidasi replay** (`VENSESRP.ps1`, `XBPNURDZ.ps1`). 0 hit pada kontrol idle. |
| [r02_powershell_spawn_aspnet_compiler_noargs.yml](./sigma/r02_powershell_spawn_aspnet_compiler_noargs.yml) | Sysmon 1 / Sec 4688 | **219** | **0** *(1 pre-shutdown)* | 0 | **Tervalidasi replay** — loop 5 detik; agregasikan `>= 2` dalam 30 detik di SIEM. |
| [r03a_sysmon_process_tampering_replaced.yml](./sigma/r03a_sysmon_process_tampering_replaced.yml) | Sysmon 25 | **1** | **0** | 0 | **Tervalidasi replay** (`PID 4556`, `Image is replaced`). |
| [r03b_xloader_cross_process_access_injection.yml](./sigma/r03b_xloader_cross_process_access_injection.yml) | Sysmon 10 | **5** | **0** | 0 | **Tervalidasi replay** (`0x00001438` antara `aspnet_compiler`, `openvpn-gui`, `newdev`). *Sysmon EID 8 = 0.* |
| [r04_xloader_12targets_outbound_network.yml](./sigma/r04_xloader_12targets_outbound_network.yml) | Sysmon 3 | **0** *(GUI host: 183)* | **0** | 0 | **Defense-in-depth (hasil negatif jujur)** — pada sampel ini egress didelegasikan ke `openvpn-gui.exe`. |
| [r05_xloader_dns_65_domain_pool.yml](./sigma/r05_xloader_dns_65_domain_pool.yml) | Sysmon 22 | **36** (`27` unik) | **0** | 0 | **Tervalidasi replay (hunting)** — eskalasi hanya untuk Real C2 atau `>= 3` domain unik/10 menit. |
| [r06_xloader_12targets_credential_dll_load.yml](./sigma/r06_xloader_12targets_credential_dll_load.yml) | Sysmon 7 | **3** | **0** | 0 | **Tervalidasi replay** (`newdev.exe` load `wininet`, `winsqlite3`, `vaultcli`). |
| [r07a_xloader_action_dir_process_create.yml](./sigma/r07a_xloader_action_dir_process_create.yml) | Sysmon 1 / Sec 4688 | 0 | **2** *(TP persistensi)* | **1** | **Tervalidasi replay** (`Tgt4h78sx.exe`, `Oaxsl4xz.exe`, & `AtomicTest.exe`). |
| [r07b_xloader_action_dir_file_create.yml](./sigma/r07b_xloader_action_dir_file_create.yml) | Sysmon 11 | 0 *(drop saat shutdown)* | **0** | **1** | **Tervalidasi via Atomic Test `R7`** (salinan bersih `aspnet_compiler.exe` ke `Action!\AtomicTest.exe`). |
| [r07c_xloader_action_dir_registry_run.yml](./sigma/r07c_xloader_action_dir_registry_run.yml) | Sysmon 13 | 0 *(drop saat shutdown)* | **0** *(1 pre-shutdown)* | **1** | **Tervalidasi via Atomic Test `R7`** (`HKCU\...\Run\ATMTST`). |
| [r08a_xloader_12targets_spawn_browser.yml](./sigma/r08a_xloader_12targets_spawn_browser.yml) | Sysmon 1 / Sec 4688 | **2** | **0** | 0 | **Tervalidasi replay** (`newdev.exe` -> `chrome.exe`, `msedge.exe`). |
| [r08b_xloader_12targets_inject_browser.yml](./sigma/r08b_xloader_12targets_inject_browser.yml) | Sysmon 10 | **4** | **0** | 0 | **Tervalidasi replay** (`0x001fffff` & `0x00001438` ke `chrome.exe` & `msedge.exe`). |
| [r09_security_4663_browser_cred_store_read.yml](./sigma/r09_security_4663_browser_cred_store_read.yml) | **Security EID 4663** | **26** (`8/8` file) | **0** | 0 | **Tervalidasi replay** — mencakup **semua profil** (`\User Data\*`), butuh SACL **per-file**. |
| **Total Deteksi Chainsaw** | — | **298** (`9` rule) | **2** (`1` rule) | **3** (`3` rule) | 13/13 rule Sigma ter-load tanpa error (`chainsaw 2.16.4`). |

*Catatan `Post-Reboot Unfiltered`:* Tanpa filter `--from 2026-12-05T14:35:32`, terdapat 2 event pra-shutdown sebelum OS reboot (`14:35:10Z` `r07c` staging `ETJHY` & `14:35:14Z` `r02` `aspnet_compiler.exe` terakhir sebelum `shutdown /r`). Setelah boot (`14:35:32Z`), **hanya** 2 event `r07a` yang muncul.

*Aturan Jaringan `R10` (Proxy / HTTP — di luar cakupan EVTX):* Diuji oleh [validate_detections.py](./validate_detections.py) terhadap `http_c2_captured.jsonl` (`41` HTTP req XLoader) -> **`9` domain unik** memicu pola `POST ^/[a-z0-9]{4}/$` (ambang `>= 3` terlampaui; `0` hit pada kontrol post-reboot).

---

## 3. Validasi YARA Rules (6 Rule: Campaign vs Family Terpisah + Goodware Scan 8.663 File)

Berkas: [detection_rules.yar](./detection_rules.yar). Pada Rev. 4, rule memori XLoader dipisah secara bersih menjadi **1 rule kampanye** (`XLoader_Campaign_TheCalmDog_RealC2`) dan **1 rule family cross-arch x86/x64** (`XLoader_Family_Unpacked_XRC4_DualPass`, independen dari domain C2/kunci).

### 3.1 Uji True Positive & Kontrol Artefak

| Artefak Uji | Rule yang Cocok | Cakupan Rule |
|---|---|---|
| `70 % Balance Payment.vbe` | `VBE_Stager_Faktur_Campaign` | Campaign-specific |
| `YYBSMUFO.ps1` (`secured_stuub.ps1`) | `PS_Secure_Loader_v2_Layered_Engine` | Loader-family + key |
| `stage3_injector_DEVVV_WHORE.dll` | `DotNet_DEVVV_WHORE_Hollower` | Crypter/loader |
| `stage3_hollowed_payload.exe` | `MZER_Shellcode_PE_Wrapper` | Packer-family |
| `400000.aspnet_compiler.exe` (Run 3A RAM dump) | `MZER_Shellcode_PE_Wrapper` | Packer-family (live RAM) |
| `3080000.shc` (x86 unpacked core) | `XLoader_Campaign_TheCalmDog_RealC2`, `XLoader_Family_Unpacked_XRC4_DualPass` | Campaign + **Family x86** |
| `4e40000.shc` (x64 unpacked core) | `XLoader_Campaign_TheCalmDog_RealC2`, `XLoader_Family_Unpacked_XRC4_DualPass` | Campaign + **Family x64** |
| `1806a400000.shc` (x64 live core `openvpn-gui`) | `XLoader_Campaign_TheCalmDog_RealC2`, `XLoader_Family_Unpacked_XRC4_DualPass` | Campaign + **Family x64** |
| `50b0000.dll` (remapped `ntdll.dll`) | `NO_MATCH` | TN |
| `stage4_Oaxsl4xz.exe` (clean `aspnet_compiler.exe`) | `NO_MATCH` | TN |

### 3.2 Uji False Positive Goodware Windows 10 (FLARE-VM Bersih)
Dipindai memakai `yara.exe -w` terhadap **`8.663` file bersih (`3.219.055.561` byte / `3,00 GiB`)** dalam `12,42 detik` (`System32` 4.509 file, `SysWOW64` 2.844 file, `WindowsPowerShell` 725 file, `Program Files\WindowsPowerShell` 148 file, `Program Files\Common Files` 437 file): **hasil `0` hit di seluruh 6 rule** (rincian per folder di [03_TECHNICAL_ANNEX.md](./03_TECHNICAL_ANNEX.md#f-rekap-benchmark-yara-goodware-false-positive-scan-windows-10-flare-vm-bersih)).

---

## 4. Referensi Terjemahan Query SPL (Sintaks Diperbaiki — Belum Dieksekusi di Splunk)

*Catatan:* Untuk keandalan lintas-SIEM, prioritaskan file **Sigma YAML** di `./sigma/` (dapat dikonversi via `sigma-cli` sesuai skema field/CIM organisasi Anda). Daftar 12 target injeksi: `newdev.exe`, `verclsid.exe`, `convert.exe`, `NETSTAT.EXE`, `dfrgui.exe`, `RmClient.exe`, `pcaui.exe`, `mfpmp.exe`, `RMActivate_isv.exe`, `PresentationHost.exe`, `chkntfs.exe`, `wextract.exe`.

### R1 — Stage 1 WSH -> PowerShell Bypass (Dipisah per Skema Field Asli!)
**Sysmon EID 1:**
```spl
index=windows sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
(ParentImage="*\\cscript.exe" OR ParentImage="*\\wscript.exe")
Image="*\\powershell.exe"
CommandLine="*\\Temp\\*.ps1*"
(CommandLine="*-ep bypass*" OR CommandLine="*-ExecutionPolicy Bypass*")
```
**Windows Security EID 4688** *(menggunakan `NewProcessName` & `ParentProcessName`)*:
```spl
index=windows sourcetype="WinEventLog:Security" EventCode=4688
(ParentProcessName="*\\cscript.exe" OR ParentProcessName="*\\wscript.exe")
NewProcessName="*\\powershell.exe"
CommandLine="*\\Temp\\*.ps1*"
(CommandLine="*-ep bypass*" OR CommandLine="*-ExecutionPolicy Bypass*")
```

### R2 — Loop Spawning `aspnet_compiler.exe` Tanpa Argumen (Sysmon EID 1)
```spl
index=windows sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
ParentImage="*\\powershell.exe"
Image="*\\aspnet_compiler.exe"
NOT (CommandLine="*-v *" OR CommandLine="*-m *" OR CommandLine="*-p *")
| bin _time span=30s
| stats count values(ProcessId) as pids by _time host ParentProcessId
| where count >= 2
```

### R3 — Process Hollowing & Cross-Process Injection (Sysmon EID 25 & EID 10)
```spl
index=windows sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
(
  (EventCode=25 Type="Image is replaced")
  OR
  (EventCode=10
   SourceImage IN ("*\\aspnet_compiler.exe","*\\newdev.exe","*\\verclsid.exe","*\\convert.exe",
                   "*\\NETSTAT.EXE","*\\dfrgui.exe","*\\RmClient.exe","*\\pcaui.exe","*\\mfpmp.exe",
                   "*\\RMActivate_isv.exe","*\\PresentationHost.exe","*\\chkntfs.exe","*\\wextract.exe")
   GrantedAccess IN ("0x00001438","0x1438","0x001fffff","0x1fffff"))
)
| where EventCode=25 OR lower(TargetImage)!=lower(SourceImage)
```

### R4 — Outbound Network dari 12 Target Injeksi (Sysmon EID 3 — *Defense-in-Depth*)
```spl
index=windows sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=3 Initiated="true"
Image IN ("*\\newdev.exe","*\\verclsid.exe","*\\convert.exe","*\\NETSTAT.EXE",
          "*\\dfrgui.exe","*\\RmClient.exe","*\\pcaui.exe","*\\mfpmp.exe",
          "*\\RMActivate_isv.exe","*\\PresentationHost.exe","*\\chkntfs.exe","*\\wextract.exe")
DestinationPort IN (80, 443, 8080, 8443)
NOT DestinationIp IN ("127.0.0.1", "::1")
```

### R5 — Korelasi DNS Pool 65 Domain XLoader (Sysmon EID 22 / DNS Log)
```spl
(index=dns) OR (index=windows sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=22)
| eval q=lower(trim(coalesce(QueryName, query), "."))
| lookup xloader_65_domains.csv domain AS q OUTPUT role
| where isnotnull(role)
| bin _time span=10m
| stats dc(q) as unique_domains values(role) as roles values(q) as domains by _time host src_ip Image
| where unique_domains >= 3 OR like(roles, "%real_c2%")
```

### R6 — Sensitive DLL Load oleh 12 Target (Sysmon EID 7)
```spl
index=windows sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=7
Image IN ("*\\newdev.exe","*\\verclsid.exe","*\\convert.exe","*\\NETSTAT.EXE",
          "*\\dfrgui.exe","*\\RmClient.exe","*\\pcaui.exe","*\\mfpmp.exe",
          "*\\RMActivate_isv.exe","*\\PresentationHost.exe","*\\chkntfs.exe","*\\wextract.exe")
ImageLoaded IN ("*\\vaultcli.dll","*\\winsqlite3.dll","*\\sqlite3.dll","*\\nss3.dll","*\\wininet.dll")
```

### R7 — Artefak Persistensi `Action!` & Registry Run (Sysmon EID 1 / 11 / 13)
*Catatan operasional:* Karena persistensi terbukti *broken*, di produksi **endpoint file sweep** keberadaan `C:\Program Files (x86)\Action!\` sama pentingnya dengan deteksi real-time untuk menemukan infeksi historis.
```spl
index=windows sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
(
  (EventCode=1 Image="*\\Program Files (x86)\\Action!\\*.exe" NOT OriginalFileName="Action.exe")
  OR (EventCode=11 TargetFilename="*\\Program Files (x86)\\Action!\\*.exe")
  OR (EventCode=13 TargetObject="*\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\*" Details="*\\Action!\\*.exe*")
)
```

### R8 — Headless Browser Spawn & Injection oleh 12 Target (Sysmon EID 1 & EID 10)
```spl
index=windows sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
(
  (EventCode=1
   ParentImage IN ("*\\newdev.exe","*\\verclsid.exe","*\\convert.exe","*\\NETSTAT.EXE",
                   "*\\dfrgui.exe","*\\RmClient.exe","*\\pcaui.exe","*\\mfpmp.exe",
                   "*\\RMActivate_isv.exe","*\\PresentationHost.exe","*\\chkntfs.exe","*\\wextract.exe")
   Image IN ("*\\chrome.exe","*\\msedge.exe"))
  OR
  (EventCode=10
   SourceImage IN ("*\\newdev.exe","*\\verclsid.exe","*\\convert.exe","*\\NETSTAT.EXE",
                   "*\\dfrgui.exe","*\\RmClient.exe","*\\pcaui.exe","*\\mfpmp.exe",
                   "*\\RMActivate_isv.exe","*\\PresentationHost.exe","*\\chkntfs.exe","*\\wextract.exe")
   TargetImage IN ("*\\chrome.exe","*\\msedge.exe")
   GrantedAccess IN ("0x001fffff","0x1fffff","0x00001438","0x1438"))
)
```

### R9 — Akses Baca File Kredensial/Cookie Multi-Profil Chromium (**Windows Security EID 4663**)
*Prasyarat & kontrol volume:* Aktifkan `auditpol /set /subcategory:"File System" /success:enable`. **Pasang SACL `ReadData (Success)` HANYA pada file target spesifik** (`Local State`, `Login Data`, `Web Data`, `Cookies`) di setiap profil (`Default`, `Profile 1`, `Profile 2`, ...), **JANGAN** pada seluruh folder `User Data`, agar volume log 4663 tetap terkendali. Tambahkan agen EDR/AV & backup bertanda tangan resmi organisasi ke daftar pengecualian setelah uji *count-only* 7 hari.
```spl
index=windows sourcetype="WinEventLog:Security" EventCode=4663
(ObjectName="*\\User Data\\*\\Login Data"
 OR ObjectName="*\\User Data\\*\\Web Data"
 OR ObjectName="*\\User Data\\Local State"
 OR ObjectName="*\\User Data\\*\\Network\\Cookies"
 OR ObjectName="*\\User Data\\*\\Cookies")
NOT ProcessName IN ("*\\chrome.exe","*\\msedge.exe","*\\brave.exe","*\\opera.exe",
                    "*\\elevation_service.exe","*\\MsMpEng.exe")
```

### R10 — Rotasi HTTP Decoy & Pola URI XLoader (Proxy / SWG — Sintaks SPL Diperbaiki)
```spl
index=proxy http_method="POST"
| regex uri_path="^/[a-z0-9]{4}/$"
| eval h=lower(http_host)
| lookup xloader_65_domains.csv domain AS h OUTPUT role
| where isnotnull(role)
| bin _time span=10m
| stats dc(h) as uniq_hosts count as reqs values(h) as hosts by _time src_ip
| where uniq_hosts >= 3
```
**Aturan pelengkap User-Agent & pola query acak** *(sesuaikan dengan lookup asset/CMDB bila ingin membatasi ke subnet workstation Windows; field `os_platform` tidak diasumsikan ada secara default di log proxy)*:
```spl
index=proxy http_method IN ("GET","POST")
http_user_agent="Mozilla/5.0 (Linux; Android 5.1.1; Nexus 7 Build/LMY47V; wv)*"
| regex uri="^/[a-z0-9]{4}/(\?[A-Za-z0-9]{2,10}=[A-Za-z0-9+/=_~-]{40,})?$"
| stats count dc(http_host) as uniq_hosts values(http_host) as hosts by src_ip
| where uniq_hosts >= 2
```

---

## 5. Playbook Retro-Hunt (17 Nov 2026 23:00 UTC s.d. Sekarang)

1. **Verifikasi Retensi Log Terlebih Dahulu:** Pastikan retensi Exchange Online, DNS, Proxy/SWG, dan EDR mencakup `2026-11-17 23:00 UTC` (catatkan pada kolom *Basis* di [01_EXECUTIVE_BRIEF.md](./01_EXECUTIVE_BRIEF.md) apabila ada sensor dengan retensi lebih pendek).
2. **Email (Exchange Online):** Cari `[redacted-user]@[redacted-sender-domain].example`, subjek `KONFIRMASI TRANSFER sisa FAKTUR`, Message-ID `<[redacted-id].1794959136928.JavaMail.zimbra@[redacted-sender-domain].example>`, atau lampiran `70 % Balance Payment.rar`/`.vbe`. Kumpulkan daftar penuh penerima BCC dan ekspor `.eml` asli (termasuk header SMTP `Received:`).
3. **Stage 2 Staging (Proxy/DNS):** Cari hit ke `valentimadvocacia[.]com[.]br` atau `*/secured_stuub.ps1`. **1 hit = eskalasi tinggi.**
4. **Pool 65 Domain XLoader (DNS/Proxy):**
   - **High Confidence (Eskalasi & Isolasi):** Hit ke `www[.]thecalmdogguide[.]com` (khususnya `/t2rs/`), **atau** 1 IP internal menyentuh **`>= 3` domain decoy unik** dalam `<= 15 menit` dengan `POST ^/[a-z0-9]{4}/$` / UA Android Nexus 7.
   - **Noise (Tutup):** Hit **tunggal** ke 1 domain decoy pihak ketiga (mis. `www[.]bestbuy[.]ca`, `www[.]cafepress[.]com`, `www[.]larepublica[.]pe`) dari trafik browser normal.
5. **Endpoint Sweep (EDR / Live Query):** Cari keberadaan folder `C:\Program Files (x86)\Action!\`, file `C:\Users\*\AppData\Local\Temp\15416Fr44`, `C:\Temp\<8_UPPERCASE>.ps1`, serta event historis `r01`–`r09`.
