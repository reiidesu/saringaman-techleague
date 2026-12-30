# SaringAman v2.0

Sistem *triage* keamanan konten hibrida berbasis kolaborasi manusia–AI dan kriptografi bukti, diimplementasikan berdasarkan *PROPOSAL TEKNIS SOFTWARE DEVELOPMENT* (Tech League 2026/2027 — GDGoC IPB University).

SaringAman menempatkan AI sebagai asisten penyortir konteks awal, sementara keputusan akhir (`human_flag`) dan eskalasi bukti ke kanal resmi (Guru BK, Aduan Konten Komdigi, atau Patroli Siber) tetap dikendalikan sepenuhnya oleh moderator manusia dengan perlindungan kriptografi berlapis.

## Arsitektur & Fitur Utama

1. **Redaksi PII & Privasi Data (`saringaman/privacy.py`)**

   * Menyamarkan email, nomor telepon Indonesia/internasional (termasuk spasi/tanda hubung), NIK 16 digit, alamat IPv4, *query string* URL, dan `@mention` sesuai prinsip UU PDP No. 27 Tahun 2022.
   * Redaksi diterapkan pada **pesan utama maupun baris konteks** sebelum dikirim ke API AI atau ditampilkan di respons API.
   * `sanitize_case_for_response()` memastikan *endpoint* daftar dan ingest tidak pernah membocorkan identitas asli, *ciphertext*, maupun hasil OSINT.

2. **Mesin Deteksi Aho-Corasick Ternormalisasi (`saringaman/detection.py`)**

   * Menormalisasi karakter *zero-width*, *leetspeak* (contoh: `l3d4k1n`, `b0m`, `g4bung grup`), pemisah tersamar (`b.o.m`), huruf berulang (`booom`), dan spasi antar huruf tunggal.
   * Menggunakan pemeriksaan batas kata (*word boundary*) untuk menekan *false positive* (contoh: kata `bom` tidak lagi cocok dengan `abominasi`).
   * Pesan bersih (*zero hits* dan tanpa sinyal *override*) langsung melewati jalur cepat (`UNFLAGGED`) tanpa memanggil API AI.
   * Melacak pola pengirim berulang (`RepeatSenderTracker`) menggunakan *hash* SHA-256.

3. **Klasifikasi Konteks AI Nyata (`saringaman/ai_classifier.py`)**

   * Integrasi HTTP langsung melalui `httpx` untuk API **OpenAI-compatible** dan **Google Gemini REST API**, lengkap dengan *timeout*, *retry*, validasi skema JSON ketat, serta *few-shot feedback* dari koreksi `FALSE_FLAG` moderator sebelumnya.
   * Skor keyakinan `< 0.70` otomatis diturunkan menjadi `AMBIGUOUS_CONTEXT`.
   * Tidak ada skor keyakinan palsu: bila kunci API belum dikonfigurasi atau layanan AI gagal, sistem otomatis *fail-safe* ke `AMBIGUOUS_CONTEXT` (`confidence=0.0`) agar ditinjau manusia.

4. **Antrean Moderasi & Audit Acak (`saringaman/queue_manager.py`)**

   * **Override Rekrutmen Tersamar:** Pesan berkategori `GAMING_OR_EDU` atau `EDGY_JOKE_OR_MEME` yang membawa tautan undangan eksternal, tag berkode (`#tcc`, `#nsbm`, `#lonewolf`), atau pola pengirim berulang otomatis dinaikkan ke `AMBIGUOUS_CONTEXT` (`SPOTCHECK`).
   * **Max-Heap Priority Queue:** Seluruh item `SUPPORT_OR_RECRUITMENT` masuk ke antrean `URGENT` dan diurutkan berdasarkan skor keparahan (*severity score* 0–100) menggunakan `heapq`.
   * **Audit Acak 5–10%:** Item `GAMING_OR_EDU` berkeyakinan tinggi tanpa sinyal *override* masuk ke `ARCHIVE`, dengan pengambilan sampel acak 5–10% (bawaan `7.5%`) ke `SPOTCHECK`.

5. **Brankas Kriptografi & Audit Berantai (`saringaman/crypto.py`, `saringaman/owner_signer.py`)**

   * **AES-256-GCM Keyring:** *Nonce* acak 96-bit unik per catatan, pengikatan AAD (`saringaman:v2.0:<item_id>:<key_id>`) untuk mencegah pemindahan *ciphertext* antar kasus, serta rotasi kunci berversi dengan opsi enkripsi ulang.
   * **Tanda Tangan Ed25519 di Luar Server:** Server **hanya menyimpan kunci publik**. Kunci privat asli pemilik tetap disimpan luring di perangkat *owner* dan digunakan lewat CLI `saringaman.owner_signer`.
   * **Decoy Honeytoken Tripwire:** Tanda tangan menggunakan kunci umpan yang terdaftar langsung ditolak dengan status `COMPROMISED_DECOY_USED` dan mencatat peringatan kritis ke log audit.
   * **Hash-Chained Audit Log:** Setiap peristiwa keamanan dan moderasi dirantai dengan SHA-256 (`prev_hash` + JSON kanonik) sehingga manipulasi satu entri pun dapat terdeteksi.

6. **OSINT Pasif Aman dari SSRF (`saringaman/osint.py`)**

   * Hanya dijalankan setelah verifikasi manusia `TRUE_FLAG`.
   * Memblokir alamat *loopback*, privat, *link-local*, *reserved*, *multicast*, *unspecified*, CGNAT (`100.64.0.0/10`), IPv4-mapped IPv6 (`::ffff:127.0.0.1`), `localhost`/`.local`/`.internal`/metadata *cloud*, skema non-HTTP(S), kredensial pada URL, dan *port* non-standar.
   * Mematikan *redirect* HTTP, membatasi ukuran respons, meminimalkan data yang dikumpulkan (hanya menyimpan domain email, tanpa MD5 Gravatar atau perintah CLI enumerasi), dan menonaktifkan *lookup* eksternal secara bawaan (`SARINGAMAN_ENABLE_EXTERNAL_OSINT=false`).

7. **Basis Data Persisten (`saringaman/db.py`, `migrations/`)**

   * Mendukung **PostgreSQL / Supabase** (`postgresql://...` melalui `psycopg`) untuk produksi dan **SQLite** (`sqlite:///...`) untuk pengembangan lokal maupun pengujian otomatis.
   * Dilengkapi migrasi SQL berversi, transaksi atomik untuk keputusan moderasi (`moderation_decisions`), dan penulisan log audit berantai.

8. **Keamanan API (`saringaman/security.py`, `saringaman/app.py`)**

   * *Hashing* kata sandi `scrypt` (*salt* acak 16-byte, perbandingan *constant-time*).
   * Token *bearer* bertanda tangan HMAC-SHA256 dengan masa berlaku (`exp`).
   * RBAC dengan peran: `viewer`, `ingestor`, `moderator`, `admin`, dan `owner`.
   * *Rate limiting* berbasis *sliding window* (`HTTP 429`), validasi input Pydantic ketat, dan *header* keamanan HTTP (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, serta `Cache-Control: no-store` pada `/api/*`).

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
```

## Cara Memulai

### 1. Instalasi

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

> Untuk produksi dengan PostgreSQL/Supabase, instal juga driver opsional:
>
> ```bash
> pip install "psycopg[binary]>=3.1.0"
> ```

### 2. Buat Pasangan Kunci Ed25519 Pemilik (Di Luar Server)

Jalankan perintah ini **hanya di perangkat lokal/luring pemilik**. Jangan pernah menyalin `owner_ed25519.pem` ke server web maupun repositori Git.

```bash
python3 -m saringaman.owner_signer keygen --out-dir ./owner_keys
```

Masukkan nilai kunci publik (*base64*) yang dicetak ke variabel `SARINGAMAN_TRUSTED_OWNER_PUBKEYS` pada `.env` (format: `owner-v1:<base64_pubkey>`).

### 3. Jalankan Pengujian & Proof of Concept

```bash
# Jalankan seluruh automated test suite (22 pengujian)
python3 -m unittest discover -s tests -v

# Jalankan demonstrasi end-to-end & skenario kriptografi (Kasus A, B, C)
python3 proof_of_concept.py
```

### 4. Jalankan Server FastAPI

```bash
uvicorn app:app --reload
```

Dokumentasi API interaktif tersedia di `http://127.0.0.1:8000/docs` dan dasbor dasar di `http://127.0.0.1:8000/`.

## Alur Penandatanganan Bukti di Luar Server

1. Moderator mengonfirmasi kasus sebagai `TRUE_FLAG` melalui `POST /api/cases/{item_id}/verdict`.
2. Sistem mengenkripsi identitas (AES-256-GCM), menjalankan OSINT pasif teredaksi, dan menghasilkan paket bukti berstatus `AWAITING_OWNER_SIGNATURE` beserta nilai `sha256_digest`.
3. Pemilik menandatangani *digest* tersebut secara lokal di perangkat pribadinya:

   ```bash
   python3 -m saringaman.owner_signer sign \
     --key ./owner_keys/owner_ed25519.pem \
     --digest <64_karakter_sha256_hex>
   ```
4. Kirimkan tanda tangan *base64* yang dihasilkan ke `POST /api/cases/{item_id}/signature`.

## Ringkasan Endpoint API

| Method & Path | Peran Minimum | Fungsi |
| --- | --- | --- |
| `GET /api/health` | Publik | Cek liveness layanan & backend database |
| `POST /api/auth/login` | Publik | Login & penerbitan token bearer |
| `POST /api/ingest` | `ingestor` | Ingest pesan, redaksi PII, deteksi, AI, routing, enkripsi |
| `GET /api/cases` | `viewer` | Metrik & daftar kasus teredaksi sesuai peran |
| `GET /api/cases/urgent/next` | `moderator` | Ambil kasus `URGENT` prioritas tertinggi (*Max-Heap*) |
| `GET /api/cases/{item_id}` | `viewer` | Detail kasus teredaksi |
| `POST /api/cases/{item_id}/verdict` | `moderator` | Keputusan manusia (`TRUE_FLAG` / `FALSE_FLAG`) |
| `GET /api/cases/{item_id}/identity` | `admin` | Dekripsi identitas (hanya setelah `TRUE_FLAG`, tercatat di audit) |
| `GET /api/cases/{item_id}/osint` | `moderator` | Ringkasan OSINT pasif teredaksi (hanya setelah `TRUE_FLAG`) |
| `POST /api/cases/{item_id}/signature` | `admin` | Terima & verifikasi tanda tangan Ed25519 *off-server* |
| `POST /api/cases/{item_id}/verify` | `viewer` | Verifikasi integritas *hash* & tanda tangan (mendukung uji *tamper*) |
| `GET /api/decisions` | `moderator` | Riwayat keputusan & selisih `ai_flag != human_flag` |
| `GET /api/audit/logs` | `admin` | Lihat log audit berantai |
| `GET /api/audit/verify` | `admin` | Verifikasi keutuhan rantai SHA-256 log audit |
| `POST /api/admin/keys/rotate` | `admin` | Rotasi kunci aktif AES-256-GCM & enkripsi ulang opsional |

## Batasan Sistem (*Honest Limitations*)

* **Batas Integritas Pasca-Tangkapan:** SHA-256 dan Ed25519 menjamin data tidak diubah *setelah* masuk ke SaringAman, namun tidak dapat membuktikan keaslian tangkapan layar yang telah dimanipulasi sebelum diunggah.
* **Horison Kuantum:** Dalam jangka panjang, algoritma Grover mengurangi kekuatan pencarian simetris menjadi \~2¹²⁸ (AES-256 tetap memadai), sedangkan algoritma Shor akan memerlukan migrasi tanda tangan digital dari Ed25519 ke standar *post-quantum* (misalnya ML-DSA).
* **Status Pengujian Lingkungan:** Pada lingkungan pengembangan awal tanpa server PostgreSQL aktif atau kunci API AI langsung, pengujian otomatis dijalankan menggunakan SQLite (`migrations/sqlite/001_initial_schema.sql`) dan *mock transport* HTTP untuk OpenAI/Gemini. Skema produksi PostgreSQL tersedia di `migrations/postgres/001_initial_schema.sql`.
* **Skala Antarmuka & Rate Limiter:** `static/index.html` adalah dasbor statis minimal (belum berupa aplikasi Next.js/React penuh dengan ekspor PDF/modal eskalasi). *Rate limiter* dan *repeat-sender tracker* masih berjalan di memori per proses; untuk *deployment* multi-worker disarankan menggunakan Redis atau PostgreSQL.