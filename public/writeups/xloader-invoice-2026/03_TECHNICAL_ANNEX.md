# Technical Annex: Hash Artefak, Kunci Kriptografi, 64 Domain Decoy, & Matriks Perbandingan Run

**Case ID:** `CASE-2026-1205-XLOADER-01`  
**Berkas Pendamping:** [IOCs_defanged.csv](./IOCs_defanged_public.csv) | `SHA256SUMS.txt` *(checksum tercantum pada Annex Bagian A)* | [detection_rules.yar](./detection_rules.yar) | [extract_xloader_config.py](./extract_xloader_config.py) | [validate_detections.py](./validate_detections.py) | [replay_sigma_chainsaw.sh](./replay_sigma_chainsaw.sh) | [chainsaw_replay_output.txt](./chainsaw_replay_output.txt) | `xloader_config_decrypted.txt` *(ringkasan tercantum pada Annex Bagian B–D)*  
**Navigasi Paket:** [01 Executive Brief](./01_EXECUTIVE_BRIEF.md) | [02 Technical Report](./02_TECHNICAL_REPORT.md) | **03 Technical Annex** | [04 Detection Pack](./04_DETECTION_PACK.md)

---

## A. Daftar Lengkap Hash SHA-256 Artefak & Dump Memori (35 Berkas)

Seluruh hash di bawah dapat diverifikasi ulang dengan `sha256sum -c reports/SHA256SUMS.txt` dari direktori root kasus.

| Path Relatif | Ukuran (Byte) | SHA-256 | Keterangan |
|---|---:|---|---|
| `evidence/FW KONFIRMASI TRANSFER sisa FAKTUR.zip` | 22,618 | `786c2c28222798a8ef1bf5a4b8461a0839d0e67d1b04dfa8455a1089c2eff82f` | Evidence mentah (chmod a-w) |
| `extracted/FW KONFIRMASI TRANSFER sisa FAKTUR.msg` | 84,480 | `c0f0a1f3fff39689c1372c536b61aa83ebceebaf7d606400cf7c56f11aaf224e` | Email forward inline (.msg) |
| `extracted/70 % Balance Payment.rar` | 1,188 | `9b8a5cc125423cc51475cccba36b1ce0c4d10a310ccd53cbc876821801f15bb7` | Lampiran RAR5 tanpa password |
| `extracted/70 % Balance Payment.vbe` | 3,911 | `05eb597386b89a988ae483186e260daad23f0214a2d7e19d690177cf4bf80ed3` | Stage 1 VBScript plaintext (kamuflase .vbe) |
| `dynamic/stage2_secured_stuub.ps1` | 572,499 | `037fcdc29cb1fa9ebfcaf41c1f1b7c42ef53028e1c0e08a1fc111a64f3e36436` | Stage 2 HTTP body + 3-byte UTF-8 BOM |
| `dynamic/bundle/temp_files/YYBSMUFO.ps1` | 572,496 | `e738ec59d12caebeaae8cc1a52238f27d9b383db65ad82a7eaf86b496866a4d5` | Stage 2 exact HTTP body (dropped Run 1) |
| `dynamic/stage2_decrypted_layer.ps1` | 1,125,392 | `4524aaa4810d230c4b0022852591f515c07dfb971782cdf0b30fab06f1e2ec7a` | Stage 2 hasil dekripsi AES-256-CBC + GZip |
| `dynamic/stage3/stage3_injector_DEVVV_WHORE.dll` | 59,392 | `d38b8138d1a96127770d4d49811664ef3d1916d1277c21c3072f612657797702` | Stage 3 .NET reflective hollower (DEVVV.dll) |
| `dynamic/stage3/stage3_hollowed_payload.exe` | 286,720 | `5547fa8c4fc76486cd99a98bd9e33ffedd980c848430c494322e18ad3d6284f1` | Stage 3 shellcode-wrapped PE (MZER) |
| `dynamic/stage4_Oaxsl4xz.exe` | 56,368 | `99a2c778c9a6486639d0aff1a7d2d494c2b0dc4c7913ebcb7bfea50a2f1d0b09` | Persistensi Run 1 (= aspnet_compiler.exe bersih; JANGAN blokir) |
| `dynamic/hh_7344_5196/process_7344/288ade28.exe` | 37,954,008 | `686d68cf95760886bca7c0c4af703e10dee6725e36734411ff5df7ff4ef72b10` | pe-sieve carve dari 285d0000+0x2dde28 (97,3% zero-padded IPC) |
| `dynamic/hh_7344_5196/process_7344/285d0000.shc` | 40,960,000 | `e578c43643a5149fb41cca18df7ddb775cc989127a7b1fe0bd452632e9661ee7` | Shared IPC MEM_MAPPED (openvpn-gui PID 7344) |
| `dynamic/hh_7344_5196/process_7344/5d0000.shc` | 20,639,744 | `5cc6016e5935260bebe9652e05d8cc3e20158389274039ca4db38e7808309cc5` | Implanted shellcode/heap (openvpn-gui PID 7344) |
| `dynamic/hh_7344_5196/process_7344/1806a400000.shc` | 823,296 | `009ef8de307bce549fd61fce8e6eaf4f302fa0c92ffc1e6776f539bd80afeff4` | Implanted shellcode x64 + struct URL C2 (PID 7344) |
| `dynamic/hh_7344_5196/process_5196/3080000.shc` | 278,528 | `f4c8435366e540d201342e98e13c71376c39ff06f9503400a3a21aa404fbf4d5` | Unpacked XLoader core x86 (newdev PID 5196) |
| `dynamic/hh_7344_5196/process_5196/4e40000.shc` | 663,552 | `e37851ba560bc853484db67abdc876d625d55c7a753f7317452a930ac2bcea91` | Unpacked XLoader core x64 (newdev PID 5196) |
| `dynamic/hh_7344_5196/process_5196/5400000.shc` | 43,556,864 | `db20194a8e7b57ddf4dd91682c32924d47b4763529d2f9aede33832fa73136b8` | Shared IPC MEM_MAPPED + seed 0x00efb98c (PID 5196) |
| `dynamic/hh_7344_5196/process_5196/56dde28.exe` | 40,550,872 | `8c7f339ca3fa357364b9a351f337fcd61d1396ba5b017661c0a4c98b3306f8e6` | pe-sieve carve dari 5400000+0x2dde28 (97,4% zero-padded IPC) |
| `dynamic/hh_7344_5196/process_5196/33ea628.exe` | 887,256 | `6a7666b3a7d3bdf6312d7f4137a13b84f6120d31ee8cc46efc40fac309d6c377` | pe-sieve carve sekunder berisi aspnet_compiler.exe |
| `dynamic/hh_7344_5196/process_5196/50b0000.dll` | 3,457,024 | `effaaf132e06b2c59cafed6aec43daa98890b1acede5ecf50acad3cb7ca8ac94` | Salinan remapped ntdll.dll bersih (unhooking) |
| `dynamic_run3/hh_early_aspnet_2524/400000.aspnet_compiler.exe` | 286,720 | `5547fa8c4fc76486cd99a98bd9e33ffedd980c848430c494322e18ad3d6284f1` | Run 3A early RAM dump T+3,98s (= stage3 PE bit-for-bit!) |
| `dynamic_run3/hh_early_aspnet_2524/16a0000.dll` | 3,457,024 | `48d54afba3c719c2843da2447e8612ac5c18a3cf29c64dab0b597a2f2e034458` | Run 3A remapped ntdll.dll dalam aspnet_compiler PID 2524 |
| `dynamic_run3/capture_run3_loopback.pcapng` | 1,197,620 | `bcb54297fbed3d76d8c012c08088f200fbdf32560131d9ff7876303415f5cd6c` | Run 3A loopback PCAP (DNS/HTTPS/HTTP terisolasi) |
| `dynamic_run3/capture_run3_eth0_leakcheck.pcapng` | 1,880 | `abccfaa67be94d4c55462800d3e16047f5a8ea8e62ff8f8be5feaad897aad791` | Run 3A leakcheck eth0 (8 pkt multicast lokal, 0 internet) |
| `dynamic_run3/tls_keys.log` | 32,623 | `f0513e7be0e60c606846e3d135e07063986e2a78a264fa3ac5c93a306136d6a3` | Run 3A SSLKEYLOGFILE (dekripsi TLS Stage 2 via tshark) |
| `dynamic_run3/Sysmon_Operational_run3.evtx` | 4,263,936 | `0e2626e10ee5d0d2f0cb8a89c9efc7d593bbd946bfd83b96b906ab63b87548c6` | Run 3A Sysmon EVTX (incl. EID 25 PID 4556) |
| `dynamic_run3/Security_run3.evtx` | 1,118,208 | `8146d4f3626a103535d03ece62f2574dc00b0910d99e64665f2f91a6a735066f` | Run 3A Security EVTX |
| `dynamic_run3/run3b/capture_run3b_loopback.pcapng` | 4,463,612 | `cd8507d33fc06246aa1b60793c7d717ea8a16715a226d86ee70cde98ac5c92e7` | Run 3B loopback PCAP (offline C2/decoy + TLS) |
| `dynamic_run3/run3b/capture_run3b_eth0_leakcheck.pcapng` | 384 | `134f2057e44d621d03fdf90f958f51054e17432684830f4347d315b7e3f6d1d8` | Run 3B leakcheck eth0 (384 B = 0 paket keluar!) |
| `dynamic_run3/run3b/tls_keys.log` | 191,038 | `973e77b972aa4e9b1aa39d1a5f98cf4483b09bd78d269d7db8c04e5ae38c6563` | Run 3B SSLKEYLOGFILE |
| `dynamic_run3/run3b/Sysmon_Operational_run3b.evtx` | 13,701,120 | `7de71375dbfd0402207aea815df4083ad3b240ed885b40764282cb73b6716904` | Run 3A+3B Sysmon EVTX (9.483 event, schema 4.90) |
| `dynamic_run3/run3b/Security_run3b.evtx` | 5,312,512 | `0cb29ed5c19e111267b859e66162fbfff1da575a9c29a9db7f249fe0ee872227` | Run 3A+3B Security EVTX (26 hit EID 4663) |
| `dynamic_run3/postreboot/Sysmon_Operational_postreboot.evtx` | 2,166,784 | `fba533f872a8964376eb4f43ab9422e7dec79900b9383475875d20842d710060` | Post-reboot Sysmon EVTX (uji broken persistence) |
| `dynamic_run3/postreboot/Security_postreboot.evtx` | 1,118,208 | `667e615a72971719f4fe4172277d6c03923338d4a31c11730468a7935bf42225` | Post-reboot Security EVTX (0 hit EID 4663) |
| `dynamic_run3/atomic_r7/Sysmon_Operational_atomic_r7.evtx` | 1,118,208 | `89877a69f49051ccf99e3f8b1f4d47105b4d0753d7fcd948694048f55929f716` | Benign Atomic Test R7 (validasi EID 1, 11, & 13 tanpa malware) |

*Catatan tambahan:* Binary bersih referensi di dalam snapshot `fresh flare sysmon` — `C:\Windows\Microsoft.NET\Framework\v4.0.30319\aspnet_compiler.exe` (`56.368` B) — memiliki SHA-256 `99a2c778c9a6486639d0aff1a7d2d494c2b0dc4c7913ebcb7bfea50a2f1d0b09` (identik dengan `stage4_Oaxsl4xz.exe` di Run 1 dan `Tgt4h78sx.exe` di Run 3B). Versi 64-bit (`Framework64\...\aspnet_compiler.exe`) memiliki SHA-256 `9ed0aa0a40c864f65ff867fd6b8491467786ce1bc60fd1e55f300a0fae5a77b4`.

---

## B. Kunci Kriptografi 20-Byte Terderivasi (`xrc4` / Stack Strings)

Diekstrak menggunakan skrip *sample-specific* [extract_xloader_config.py](./extract_xloader_config.py) dari `3080000.shc`, `4e40000.shc`, dan IPC seed `0x00efb98c` (`5400000.shc` offset `0x20b8`):

| Nama Kunci | Lokasi / Derivasi | Nilai Hex (20 Byte) | Fungsi |
|---|---|---|---|
| `k_10f0` | Base code decryptor (`3080000.shc`) | `a484128e9635a137d9f41023a427fd0c19783812` | Dekripsi & re-enkripsi JIT block |
| `k_11e0` | Dipakai `0x8760` bersama byte XOR `bl` | `945e1cc1a8211a363cc938d7a6e322b190017207` | Dekripsi 175 caller stack-string |
| `k_1420` | Base beacon key | `654341e484d6fff712cc7e2ce7bd75d99ea7bb4d` | Kunci dasar beacon C2 |
| `KEY_REAL_C2_L1` | `((k_1340 ^ 0x19) ^32 0x4d3a082e) ^ 0x73` (`4e40000:0x3cc8`) | `5d218e9695102d3826043000e5b4241e38739203` | Lapis 1 dekripsi Primary C2 |
| `KEY_REAL_C2_L2` | `k_12d0 ^ 0xa4` (`4e40000:0x66fd`) | `5cd4849d823331789267acfe526a17a200d5b75b` | Lapis 2 dekripsi Primary C2 |
| `KEY_DECOY_L1_BASE` | `k_13b0 ^ 0x31` (di-XOR `idx 1..64` di `0x10d8`) | `4c3dec8a20beb58c4414b1e1aaf7042d30601749` | Lapis 1 dekripsi 64 domain decoy |
| `KEY_DECOY_L2` | 5 DWORD statis XOR seed `0x00efb98c` (`0x20b8`) | `9d39eb717e29a3f4319701230d11aa1d7ee11590` | Lapis 2 dekripsi 64 domain decoy |
| `KEY_C2_RESP_MASTER` | `xrc4(k_1260 ^ 0x58, k_12d0 ^ 0xa4)` (`3080000:0xefd8`) | `cdd34b81106deda16a9ec17a6ab2a62e16e7d5f4` | Verifikasi / dekripsi respons C2 |

### Peta Offset Shared IPC Section (`5400000.shc` Run 1 & `4aa0000.shc` Run 3B)
- `0x2020`: Nama file target persistensi UTF-16LE (`Oaxsl4xz.exe` di Run 1; `Tgt4h78sx.exe` di Run 3B)
- `0x20b8`: Seed DWORD `0x00efb98c` (derivasi `KEY_DECOY_L2`)
- `0x20c0`: Path lengkap target persistensi UTF-16LE (`C:\Program Files (x86)\Action!\<nama>.exe`)
- `0x22c4`: Ukuran DWORD salinan host `0x0000dc30` (`56.368` byte)
- `0x22cc`: Direktori dasar UTF-16LE (`C:\Program Files (x86)`)
- `0x26cc`: Subfolder persistensi UTF-16LE (`Action!`)
- `0x2dde28`: Salinan mentah `56.368` byte binary Microsoft bersih `aspnet_compiler.exe` (`SHA-256: 99a2c778...`)
- *Offset data umpan Run 3B (`4aa0000.shc`):* `0xbe28` (Clipboard), `0x73e6c` (Chrome Login plaintext), `0xb9e60` (Autofill), `0xc4130` (Chrome Cookies plaintext).

---

## C. Primary Configured C2 & 64 Hardcoded Decoy Domains (Kumulatif Run 1 + Run 3B)

### Primary Configured C2 (`1/1` — **BLOKIR BERBASIS FQDN/DNS SAJA, JANGAN BLOKIR IP CLOUDFLARE**)

| Peran | Defanged Domain / URL | IPv4 Cloudflare (Shared — JANGAN Blokir) | Base64 (`0x87f0`) | Run 1 (Live) | Run 3B (Offline Emu) | RDAP Registration |
|---|---|---|---|---|---|---|
| **Primary Configured C2** | `www[.]thecalmdogguide[.]com` (`hxxp://www[.]thecalmdogguide[.]com/t2rs/`) | `172[.]67[.]138[.]130`, `104[.]21[.]70[.]183` | `3f5fD8HrCb3fd4El9HgmQYIlfXJsoEA=` | `405`, `404` (`10:55:51Z`, `10:59:47Z`, `11:03:16Z`) | DNS EID 22 + `GET /t2rs/?B1N=...` (`200` emu) | `2026-10-14T20:31:10Z` (Cloudflare IANA `1910`) |

### 64 Hardcoded Decoy Domains (**HUNTING ONLY — JANGAN MASUKKAN BLOCKLIST**)
Status kumulatif: **`32/64` decoy tervalidasi live** (`21` di Run 1 PCAP + **`11` baru** di Run 3B Sysmon EID 22; total bersama Real C2 = **`33/65`**, `0` domain di luar config).

| Idx | Offset (`3080000`) | Defanged Domain | Run 1 PCAP | Run 3B Offline | Observed Defanged URL | Run 1 Resolved IPv4 | Run 1 HTTP | Status |
|---:|---|---|---|---|---|---|---|---|
| 1 | `0x2630` | `www[.]balticflows[.]eu` | NO | NO | - | `-` | `-` | `STATIC_ONLY` |
| 2 | `0x2690` | `www[.]kycpremium[.]com` | **YES** | NO | `hxxp://www[.]kycpremium[.]com/8aql/` | `85[.]159[.]66[.]93` | `404` | `RUN1_ONLY` |
| 3 | `0x26f0` | `www[.]endure360[.]xyz` | **YES** | **YES** (DNS+HTTP `/0men/`) | `hxxp://www[.]endure360[.]xyz/0men/` | `104[.]21[.]87[.]91` | `404` | `BOTH` |
| 4 | `0x2750` | `www[.]kddplatform[.]com` | NO | NO | - | `-` | `-` | `STATIC_ONLY` |
| 5 | `0x27b0` | `www[.]prostookredycie[.]pl` | NO | **YES** (DNS EID 22) | - | `-` | `-` | `NEW_RUN3` |
| 6 | `0x2820` | `www[.]zqcpjcjsq9[.]com[.]cn` | **YES** | NO | `hxxp://www[.]zqcpjcjsq9[.]com[.]cn/kydz/` | `156[.]250[.]199[.]147` | `404` | `RUN1_ONLY` |
| 7 | `0x2890` | `www[.]pfalzpelletgmbh[.]de` | **YES** | NO | `hxxp://www[.]pfalzpelletgmbh[.]de/4ko6/` | `34[.]163[.]168[.]175` | `404` | `RUN1_ONLY` |
| 8 | `0x2900` | `www[.]royalccb[.]org` | **YES** | **YES** (DNS+HTTP `/22bp/`) | `hxxp://www[.]royalccb[.]org/22bp/` | `23[.]153[.]104[.]17` | `404`, `302` | `BOTH` |
| 9 | `0x2960` | `www[.]acaipoint[.]eu` | **YES** | **YES** (DNS EID 22) | `hxxp://www[.]acaipoint[.]eu/41g1/` | `188[.]165[.]132[.]144` | `404` | `BOTH` |
| 10 | `0x29c0` | `www[.]findhammercoaching[.]com` | NO | NO | - | `-` | `-` | `STATIC_ONLY` |
| 11 | `0x2a30` | `www[.]poketshift[.]online` | NO | **YES** (DNS EID 22) | - | `-` | `-` | `NEW_RUN3` |
| 12 | `0x2aa0` | `www[.]verdile[.]fr` | NO | NO | - | `-` | `-` | `STATIC_ONLY` |
| 13 | `0x2b00` | `www[.]julis-inselreiten[.]com` | NO | NO | - | `-` | `-` | `STATIC_ONLY` |
| 14 | `0x2b70` | `www[.]cafepress[.]com` | NO | **YES** (DNS EID 22) | - | `-` | `-` | `NEW_RUN3` |
| 15 | `0x2bd0` | `www[.]larepublica[.]pe` | NO | NO | - | `-` | `-` | `STATIC_ONLY` |
| 16 | `0x2c30` | `www[.]73e2[.]cc` | NO | NO | - | `-` | `-` | `STATIC_ONLY` |
| 17 | `0x2c80` | `www[.]nashvilledanse83[.]com` | **YES** | **YES** (DNS+HTTP `/gp2a/`) | `hxxp://www[.]nashvilledanse83[.]com/gp2a/` | `185[.]176[.]40[.]231` | `301` | `BOTH` |
| 18 | `0x2cf0` | `www[.]houseemaj[.]com` | NO | NO | - | `-` | `-` | `STATIC_ONLY` |
| 19 | `0x2d50` | `www[.]49050217492824[.]com` | NO | NO | - | `-` | `-` | `STATIC_ONLY` |
| 20 | `0x2dc0` | `www[.]colnerat[.]top` | **YES** | **YES** (DNS EID 22) | `hxxp://www[.]colnerat[.]top/fwe8/` | `203[.]161[.]63[.]201` | `404` | `BOTH` |
| 21 | `0x2e20` | `www[.]gopalswadsadan[.]com` | NO | NO | - | `-` | `-` | `STATIC_ONLY` |
| 22 | `0x2e90` | `www[.]mt-tohoku[.]net` | **YES** | **YES** (DNS+HTTP `/nmq5/`) | `hxxp://www[.]mt-tohoku[.]net/nmq5/` | `172[.]67[.]193[.]104` | `404` | `BOTH` |
| 23 | `0x2ef0` | `www[.]jsxzxw[.]cn` | **YES** | **YES** (DNS+HTTP `/mpf0/`) | `hxxp://www[.]jsxzxw[.]cn/mpf0/` | `154[.]19[.]199[.]90` | `404` | `BOTH` |
| 24 | `0x2f40` | `www[.]shorteso[.]com` | NO | NO | - | `-` | `-` | `STATIC_ONLY` |
| 25 | `0x2fa0` | `www[.]fehogr[.]garden` | NO | **YES** (DNS EID 22) | - | `-` | `-` | `NEW_RUN3` |
| 26 | `0x3000` | `www[.]localtradesgrowth[.]com` | NO | NO | - | `-` | `-` | `STATIC_ONLY` |
| 27 | `0x3070` | `www[.]zfp31[.]buzz` | **YES** | **YES** (DNS+HTTP `/g8vj/`) | `hxxp://www[.]zfp31[.]buzz/g8vj/` | `104[.]21[.]38[.]117` | `302` | `BOTH` |
| 28 | `0x30d0` | `www[.]ded-vpn[.]biz` | NO | NO | - | `-` | `-` | `STATIC_ONLY` |
| 29 | `0x3130` | `www[.]iwantogelpelangi[.]com` | NO | NO | - | `-` | `-` | `STATIC_ONLY` |
| 30 | `0x31a0` | `www[.]ksufd[.]cn` | NO | NO | - | `-` | `-` | `STATIC_ONLY` |
| 31 | `0x31f0` | `www[.]buncistoto-168[.]lol` | NO | **YES** (DNS EID 22) | - | `-` | `-` | `NEW_RUN3` |
| 32 | `0x3260` | `www[.]risenskateboards[.]com` | NO | NO | - | `-` | `-` | `STATIC_ONLY` |
| 33 | `0x32d0` | `www[.]php7[.]in` | **YES** | **YES** (DNS EID 22) | `hxxp://www[.]php7[.]in/ttte/` | `104[.]21[.]76[.]67`, `172[.]67[.]190[.]240` | `404` | `BOTH` |
| 34 | `0x3320` | `www[.]daxue699[.]cc` | NO | **YES** (DNS EID 22) | - | `-` | `-` | `NEW_RUN3` |
| 35 | `0x3380` | `www[.]boronchaplet[.]shop` | NO | **YES** (DNS EID 22) | - | `-` | `-` | `NEW_RUN3` |
| 36 | `0x33f0` | `www[.]falcointrading[.]com` | **YES** | NO | `hxxp://www[.]falcointrading[.]com/or67/` | `136[.]143[.]189[.]12` | `404` | `RUN1_ONLY` |
| 37 | `0x3460` | `www[.]asv-global[.]ru` | NO | NO | - | `-` | `-` | `STATIC_ONLY` |
| 38 | `0x34c0` | `www[.]78882[.]my` | NO | NO | - | `-` | `-` | `STATIC_ONLY` |
| 39 | `0x3510` | `www[.]gustarelli[.]com` | NO | **YES** (DNS+HTTP `/t8wi/`) | `hxxp://www[.]gustarelli[.]com/t8wi/` | `-` | `-` | `NEW_RUN3` |
| 40 | `0x3570` | `www[.]bestbuy[.]ca` | NO | NO | - | `-` | `-` | `STATIC_ONLY` |
| 41 | `0x35d0` | `www[.]lr33[.]cc` | **YES** | **YES** (DNS+HTTP `/g60u/`) | `hxxp://www[.]lr33[.]cc/g60u/` | `162[.]211[.]180[.]39`, `18[.]162[.]47[.]41` | `404` | `BOTH` |
| 42 | `0x3620` | `www[.]civicfindings[.]com` | **YES** | **YES** (DNS EID 22) | `hxxp://www[.]civicfindings[.]com/wnq5/` | `172[.]67[.]203[.]192` | `501`, `404` | `BOTH` |
| 43 | `0x3690` | `www[.]megawatt-power[.]online` | NO | NO | - | `-` | `-` | `STATIC_ONLY` |
| 44 | `0x3700` | `www[.]yomedia[.]in` | **YES** | NO | `hxxp://www[.]yomedia[.]in/2jzo/` | `172[.]67[.]148[.]133` | `404` | `RUN1_ONLY` |
| 45 | `0x3760` | `www[.]touriwant[.]com` | NO | NO | - | `-` | `-` | `STATIC_ONLY` |
| 46 | `0x37c0` | `www[.]chargedengineering[.]com` | NO | NO | - | `-` | `-` | `STATIC_ONLY` |
| 47 | `0x3830` | `www[.]dreamrequest[.]com` | **YES** | **YES** (DNS EID 22) | `hxxp://www[.]dreamrequest[.]com/sh25/` | `52[.]22[.]175[.]219` | `405`, `404` | `BOTH` |
| 48 | `0x38a0` | `www[.]mementocheese[.]com` | **YES** | **YES** (DNS EID 22) | `hxxp://www[.]mementocheese[.]com/en2a/` | `104[.]219[.]250[.]36` | `301` | `BOTH` |
| 49 | `0x3910` | `www[.]4kmao[.]com` | NO | NO | - | `-` | `-` | `STATIC_ONLY` |
| 50 | `0x3960` | `www[.]agely[.]si` | NO | NO | - | `-` | `-` | `STATIC_ONLY` |
| 51 | `0x39b0` | `www[.]lucascurves[.]co[.]uk` | NO | **YES** (DNS EID 22) | - | `-` | `-` | `NEW_RUN3` |
| 52 | `0x3a20` | `www[.]oubichen[.]com` | NO | NO | - | `-` | `-` | `STATIC_ONLY` |
| 53 | `0x3a80` | `www[.]goodinsumall[.]com` | NO | NO | - | `-` | `-` | `STATIC_ONLY` |
| 54 | `0x3af0` | `www[.]xpitang[.]cc` | NO | **YES** (DNS EID 22) | - | `-` | `-` | `NEW_RUN3` |
| 55 | `0x3b50` | `www[.]linfa[.]si` | NO | NO | - | `-` | `-` | `STATIC_ONLY` |
| 56 | `0x3ba0` | `www[.]ishratvahmed[.]cfd` | NO | NO | - | `-` | `-` | `STATIC_ONLY` |
| 57 | `0x3c10` | `www[.]royalhossain[.]com` | NO | **YES** (DNS EID 22) | - | `-` | `-` | `NEW_RUN3` |
| 58 | `0x3c80` | `www[.]wdbyyyg[.]net[.]cn` | NO | NO | - | `-` | `-` | `STATIC_ONLY` |
| 59 | `0x3ce0` | `www[.]easyimplant[.]net` | NO | NO | - | `-` | `-` | `STATIC_ONLY` |
| 60 | `0x3d40` | `www[.]reservolt[.]ru` | **YES** | **YES** (DNS+HTTP `/9jql/`) | `hxxp://www[.]reservolt[.]ru/9jql/` | `95[.]163[.]244[.]138` | `302` | `BOTH` |
| 61 | `0x3da0` | `www[.]predictionaire[.]com` | **YES** | **YES** (DNS EID 22) | `hxxp://www[.]predictionaire[.]com/0tsy/` | `15[.]197[.]225[.]128` | `405`, `404` | `BOTH` |
| 62 | `0x3e10` | `www[.]wowfoundry[.]com` | **YES** | NO | `hxxp://www[.]wowfoundry[.]com/wi01/` | `172[.]67[.]133[.]45` | `301`, `405` | `RUN1_ONLY` |
| 63 | `0x3e70` | `www[.]pc-qichachatool[.]com[.]cn` | NO | NO | - | `-` | `-` | `STATIC_ONLY` |
| 64 | `0x3ee0` | `www[.]park66corp[.]com` | NO | NO | - | `-` | `-` | `STATIC_ONLY` |

---

## D. 12 Hardcoded Process Injection Targets (`3080000.shc`)

| Offset | `bl` XOR | Binary Target |
|---|---:|---|
| `0x8860` | `0xee` | `newdev.exe` *(teramati dipilih pada Run 1 PID 5196 & Run 3 PID 2492)* |
| `0x88b0` | `0xe8` | `verclsid.exe` |
| `0x8900` | `0x67` | `convert.exe` |
| `0x8950` | `0x11` | `NETSTAT.EXE` |
| `0x89a0` | `0x4e` | `dfrgui.exe` |
| `0x89f0` | `0xd7` | `RmClient.exe` |
| `0x8a40` | `0xac` | `pcaui.exe` |
| `0x8a90` | `0x52` | `mfpmp.exe` |
| `0x8ae0` | `0xa2` | `RMActivate_isv.exe` |
| `0x8b40` | `0xde` | `PresentationHost.exe` |
| `0x8ba0` | `0xd4` | `chkntfs.exe` |
| `0x8bf0` | `0x62` | `wextract.exe` |

---

## E. Matriks Penutupan 6 Keterbatasan Dynamic Analysis (Run 1 vs Run 3)

| # | Keterbatasan Run 1 | Implementasi Run 3A / 3B & Post-Reboot | Bukti Verifikasi |
|---|---|---|---|
| 1 | Tanpa Sysmon (korelasi manual Procmon 2 GB + PCAP) | Sysmon v15.22 (`schema 4.90`, `256 MB`) + Windows Security SACL EID 4663 | `9.483` event Sysmon (EID 1/3/5/7/10/11/13/22/25/26) + `26` hit EID 4663 (`8/8` file Chrome/Edge) |
| 2 | Persistensi pasca-reboot belum diuji | Cek SHA-256 + IPC `0x22c4`/`0x2dde28` + full reboot `AutoAdminLogon` offline | `Tgt4h78sx.exe` keluar `698 ms`, `Oaxsl4xz.exe` keluar `140 ms`; `0` aktivitas berbahaya pasca-reboot |
| 3 | Tanpa data umpan (*bait*) & interaksi pengguna | Seeding DPAPI Chrome/Edge (`Login Data`, `Web Data`, `Cookies`) + clipboard tokens | Plaintext login, autofill, cookie, & clipboard tertangkap di `4aa0000.shc` *(keystroke SendKeys dilewati karena fokus jendela)* |
| 4 | Tanpa dekripsi TLS & emulasi C2 | Lab Root CA + `lab_net_emu.py` (`SSLKEYLOGFILE`) + `200 OK` emulasi Real C2 | `tshark` mendekripsi `GET secured_stuub.ps1` port 443; terungkap rotasi param `eERVYl7` -> `B1N` |
| 5 | Proses berumur pendek terlewat saat dump | Polling `200 ms` + `hollows_hunter` pada `T+3,98 s` | `400000.aspnet_compiler.exe` (`PID 2524`, SHA-256 `5547fa8c...` identik `stage3_hollowed_payload.exe`) + `ntdll.dll` remapped |
| 6 | NAT live ke internet (eksposur IP analis) | `Ethernet0=10.200.200.10/24`, `0` default gateway, firewall default-block outbound | `capture_run3b_eth0_leakcheck.pcapng` = `384` byte (**0 paket keluar**) |

---

## F. Rekap Benchmark YARA Goodware False-Positive Scan (Windows 10 FLARE-VM Bersih)

Enam rule YARA pada [detection_rules.yar](./detection_rules.yar) dijalankan menggunakan `C:\ProgramData\chocolatey\bin\yara.exe -w` terhadap korpus *goodware* OS Windows 10 Pro x64 Build 19045 (`fresh flare sysmon`):

| Direktori Target | Mode | Jumlah File | Total Ukuran (Byte) | Hit (FP) |
|---|---|---:|---:|---:|
| `C:\Windows\System32` | Top-level | 4,509 | 1,854,880,015 | **0** |
| `C:\Windows\SysWOW64` | Top-level | 2,844 | 1,016,294,375 | **0** |
| `C:\Windows\System32\WindowsPowerShell` | Rekursif | 725 | 12,149,478 | **0** |
| `C:\Program Files\WindowsPowerShell` | Rekursif | 148 | 2,538,871 | **0** |
| `C:\Program Files\Common Files` | Rekursif | 437 | 333,192,822 | **0** |
| **TOTAL** | — | **8,663** | **3,219,055,561 (`3,00 GiB`)** | **0** *(durasi `12,42 s`)* |
