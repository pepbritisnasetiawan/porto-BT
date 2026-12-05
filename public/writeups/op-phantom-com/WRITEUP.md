op phantom COM

Mission Briefing

Sebagai anggota Digital Forensics & Incident Response (DFIR) Team, Anda ditugaskan menganalisis sampel malware yang telah diamankan untuk mengungkap logika program, mekanisme persistensi, serta teknik yang digunakan penyerang melalui COM/.NET dan Windows Registry.
 
Misi

1. Mengidentifikasi fungsi utama malware.
2. Menganalisis mekanisme COM/.NET dan GUID.
3. Menemukan teknik Persistence.
4.	Mengidentifikasi Indicators of Compromise (IoC).
5.	Merekonstruksi alur kerja malware.
6.	Menjawab seluruh pertanyaan investigasi berdasarkan bukti digital.

1. Selama proses eksekusi, malware menginisialisasi COM Library pada thread utama. Berdasarkan fungsi-fungsi yang diimpor (imported functions), DLL manakah yang menyediakan fungsi tersebut?
ole32.dll

2. GUID manakah yang digunakan oleh biner untuk membuat (instantiate) objek yang berisi data dan kode yang akan dieksekusi?
dabcd999-1234-4567-89ab-1234567890ff

3. Fitur .NET Framework apa yang digunakan penyerang untuk menjembatani (bridge) pemanggilan antara kelas .NET (managed code) dan biner native (unmanaged code)?
COM Interop

4. Opcode manakah pada hasil disassembly yang bertanggung jawab memanggil fungsi pertama dari managed code?
FF 50 68

5. Identifikasi konstanta perkalian (multiplication constant) dan konstanta penjumlahan (addition constant) yang digunakan oleh algoritma pembangkitan kunci (key generation algorithm) untuk proses dekripsi.
7, 42h

6. Opcode manakah pada hasil disassembly yang bertanggung jawab memanggil logika dekripsi dari managed code?
ff 50 58

7. Win32 API apa yang digunakan oleh biner untuk melakukan resolusi nama domain killswitch?
getaddrinfo

8. API jaringan (network-related API) apa yang digunakan oleh biner untuk memperoleh informasi mengenai setiap shared resource pada sebuah server?
NetShareEnum

9. Opcode manakah yang bertanggung jawab menjalankan payload yang telah didekripsi?
ff 50 60

10. Apa nama domain killswitch yang dicoba diakses (di-resolve) oleh malware?
k1v7-echosim.net
