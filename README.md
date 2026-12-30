# SaringAman v2.0

Sistem *triage* keamanan konten hibrida berbasis kolaborasi manusia–AI dan kriptografi bukti, diimplementasikan berdasarkan *PROPOSAL TEKNIS SOFTWARE DEVELOPMENT* (Tech League 2026/2027 — GDGoC IPB University).

SaringAman menempatkan AI sebagai asisten penyortir konteks awal, sementara keputusan akhir (`human_flag`) dan eskalasi bukti ke kanal resmi (Guru BK, Aduan Konten Komdigi, atau Patroli Siber) tetap dikendalikan sepenuhnya oleh moderator manusia dengan perlindungan kriptografi berlapis.

## Arsitektur & Fitur Utama

1. **Redaksi PII & Privasi Data (`saringaman/privacy.py`)**
   - Menyamarkan email, nomor telepon Indonesia/internasional (termasuk spasi/tanda hubung), NIK 16 digit, alamat IPv4, *query string* URL, dan `@mention` sesuai prinsip UU PDP No. 27 Tahun 2022.
   - Redaksi diterapkan pada **pesan utama maupun baris konteks** sebelum dikirim ke API AI atau ditampilkan di respons API.
   - `sanitize_case_for_response()` memastikan *endpoint* daftar dan ingest tidak pernah membocorkan identitas asli, *ciphertext*, maupun hasil OSINT.

2. **Mesin Deteksi Aho-Corasick Ternormalisasi (`saringaman/detection.py`)**
   - Menormalisasi karakter *zero-width*, *leetspeak* (contoh: `l3d4k1n`, `b0m`, `g4bung grup`), pemisah tersamar (`b.o.m`), huruf berulang (`booom`), dan spasi antar huruf tunggal.
   - Menggunakan pemeriksaan batas kata (*word boundary*) untuk menekan *false positive* (contoh: kata `bom` tidak lagi cocok dengan `abominasi`).
   - Pesan bersih (*zero hits* dan tanpa sinyal *override*) langsung melewati jalur cepat (`UNFLAGGED`) tanpa memanggil API AI.
   - Melacak pola pengirim berulang (`RepeatSenderTracker`) menggunakan *hash* SHA-256.

3. **Klasifikasi Konteks AI Nyata (`saringaman/ai_classifier.py`)**
   - Integrasi HTTP langsung melalui `httpx` untuk API **OpenAI-compatible** dan **Google Gemini REST API**, lengkap dengan *timeout*, *retry*, validasi skema JSON ketat, serta *few-shot feedback* dari koreksi `FALSE_FLAG` moderator sebelumnya.
   - Skor keyakinan `< 0.70` otomatis diturunkan menjadi `AMBIGUOUS_CONTEXT`.
   - Tidak ada skor keyakinan palsu: bila kunci API belum dikonfigurasi atau layanan AI gagal, sistem otomatis *fail-safe* ke `AMBIGUOUS_CONTEXT` (`confidence=0.0`) agar ditinjau manusia.

4. **Antrean Moderasi & Audit Acak (`saringaman/queue_manager.py`)**
   - **Override Rekrutmen Tersamar:** Pesan berkategori `GAMING_OR_EDU` atau `EDGY_JOKE_OR_MEME` yang membawa tautan undangan eksternal, tag berkode (`#tcc`, `#nsbm`, `#lonewolf`), atau pola pengirim berulang otomatis dinaikkan ke `AMBIGUOUS_CONTEXT` (`SPOTCHECK`).
   - **Max-Heap Priority Queue:** Seluruh item `SUPPORT_OR_RECRUITMENT` masuk ke antrean `URGENT` dan diurutkan berdasarkan skor keparahan (*severity score* 0–100) menggunakan `heapq`.
   - **Audit Acak 5–10%:** Item `GAMING_OR_EDU` berkeyakinan tinggi tanpa sinyal *override* masuk ke `ARCHIVE`, dengan pengambilan sampel acak 5–10% (bawaan `7.5%`) ke `SPOTCHECK`.

5. **Brankas Kriptografi & Audit Berantai (`saringaman/crypto.py`, `saringaman/owner_signer.py`)**
   - **AES-256-GCM Keyring:** *Nonce* acak 96-bit unik per catatan, pengikatan AAD (`saringaman:v2.0:<item_id>:<key_id>`) untuk mencegah pemindahan *ciphertext* antar kasus, serta rotasi kunci berversi dengan opsi enkripsi ulang.
   - **Tanda Tangan Ed25519 di Luar Server:** Server **hanya menyimpan kunci publik**. Kunci privat asli pemilik tetap disimpan luring di perangkat *owner* dan digunakan lewat CLI `saringaman.owner_signer`.
   - **Decoy Honeytoken Tripwire:** Tanda tangan menggunakan kunci umpan yang terdaftar langsung ditolak dengan status `COMPROMISED_DECOY_USED` dan mencatat peringatan kritis ke log audit.
   - **Hash-Chained Audit Log:** Setiap peristiwa keamanan dan moderasi dirantai dengan SHA-256 (`prev_hash` + JSON kanonik) sehingga manipulasi satu entri pun dapat terdeteksi.

6. **OSINT Pasif Aman dari SSRF (`saringaman/osint.py`)**
   - Hanya dijalankan setelah verifikasi manusia `TRUE_FLAG`.
   - Memblokir alamat *loopback*, privat, *link-local*, *reserved*, *multicast*, *unspecified*, CGNAT (`100.64.0.0/10`), IPv4-mapped IPv6 (`::ffff:127.0.0.1`), `localhost`/`.local`/`.internal`/metadata *cloud*, skema non-HTTP(S), kredensial pada URL, dan *port* non-standar.
   - Mematikan *redirect* HTTP, membatasi ukuran respons, meminimalkan data yang dikumpulkan (hanya menyimpan domain email, tanpa MD5 Gravatar atau perintah CLI enumerasi), dan menonaktifkan *lookup* eksternal secara bawaan (`SARINGAMAN_ENABLE_EXTERNAL_OSINT=false`).

7. **Basis Data Persisten (`saringaman/db.py`, `migrations/`)**
   - Mendukung **PostgreSQL / Supabase** (`postgresql://...` melalui `psycopg`) untuk produksi dan **SQLite** (`sqlite:///...`) untuk pengembangan lokal maupun pengujian otomatis.
   - Dilengkapi migrasi SQL berversi, transaksi atomik untuk keputusan moderasi (`moderation_decisions`), dan penulisan log audit berantai.

8. **Keamanan API (`saringaman/security.py`, `saringaman/app.py`)**
   - *Hashing* kata sandi `scrypt` (*salt* acak 16-byte, perbandingan *constant-time*).
   - Token *bearer* bertanda tangan HMAC-SHA256 dengan masa berlaku (`exp`).
   - RBAC dengan peran: `viewer`, `ingestor`, `moderator`, `admin`, dan `owner`.
   - *Rate limiting* berbasis *sliding window* (`HTTP 429`), validasi input Pydantic ketat, dan *header* keamanan HTTP (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, serta `Cache-Control: no-store` pada `/api/*`).

## Struktur Proyek

```text
saringaman/
├── __init__.py
├── config.py           # Konfigurasi berbasis environment variable
├── security.py         # Autentikasi, scrypt, token HMAC, RBAC, rate limiter
├── privacy.py          # Redaksi PII (UU PDP) & sanitasi respons per peran
├── detection.py        # Aho-Corasick ternormalisasi & pelacak pengirim berulang
├── ai_classifier.py    # Klien HTTP API AI nyata (OpenAI-compatible & Gemini)
├── queue_manager.py    # Override, Max-Heap priority queue, audit acak 5–10%
├── crypto.py           # AES-256-GCM keyring, SHA-256 kanonik, Ed25519, tripwire, audit chain
├── osint.py            # OSINT pasif dengan proteksi SSRF & minimisasi data
├── db.py               # Repositori PostgreSQL & SQLite + migrasi + transaksi
├── schemas.py          # Skema validasi Pydantic
├── app.py              # Aplikasi FastAPI & wiring seluruh modul
└── owner_signer.py     # CLI penandatanganan Ed25519 di luar server
migrations/
├── postgres/001_initial_schema.sql
└── sqlite/001_initial_schema.sql
static/index.html       # Dasbor statis dasar (login & daftar kasus teredaksi)
tests/test_saringaman.py
app.py                  # Entrypoint ASGI (uvicorn app:app)
proof_of_concept.py     # Demo end-to-end berbasis modul asli
requirements.txt
.env.example
