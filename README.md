# VulnRadar

Platform aggregator feed kerentanan untuk tim Blue Team. Mengumpulkan RSS/Atom
dari vendor, CERT, peneliti, dan media keamanan, menormalkannya, menandai CVE
dan entri **CISA KEV**, lalu menyajikannya dalam dashboard yang bisa dicari
dan diekspor. Semuanya berjalan self-hosted lewat Docker Compose.

- **Ingest terjadwal** — 17 sumber bawaan, interval per feed, conditional GET
  (ETag/Last-Modified), backoff saat gagal, dan jitter agar tidak menyerbu server.
- **Normalisasi** — HTML dibersihkan, CVE diekstrak, severity/CVSS diinferensi,
  duplikat dibuang (SHA-256 per feed).
- **Enrichment CISA KEV** — katalog Known Exploited Vulnerabilities disinkronkan
  otomatis; item yang menyebut CVE di katalog ditandai dan severity-nya minimal
  `high`.
- **Dashboard** — stream item dengan filter severity/sumber/waktu/pencarian,
  halaman katalog KEV, status kesehatan sumber, ekspor CSV.
- **Label fleksibel** — beri label per item atau massal ke seluruh hasil
  pencarian; label bisa dipakai sebagai filter stream, ekspor CSV, dan syarat
  pengiriman notifikasi.
- **Notifikasi multi-channel** — email (SMTP), webhook JSON + HMAC, Slack
  Incoming Webhook, dan Telegram Bot API. Setiap channel punya filter severity,
  KEV, label, ukuran batch, riwayat kirim, dan backoff mandiri.
- **Operasional aman** — container read-only non-root, DB tanpa akses internet,
  port web hanya loopback, proteksi SSRF, security header/CSP, retensi otomatis.

## Arsitektur

```
                    host 127.0.0.1:8090
                            |
                        [ web ]  FastAPI + Jinja + SPA
                        /     \
        edge (outbound)       core (internal)
             |                    |
        internet feeds        [ db ] postgres:16
             |                    |
        [ worker ]  ingest + KEV sync + retensi
```

| Service  | Peran | Jaringan |
|----------|-------|----------|
| `web`    | API JSON, dashboard, ekspor CSV | `core` + `edge`, publish `127.0.0.1:8090` |
| `worker` | Polling feed, sinkron KEV, retensi, pengiriman notifikasi | `core` + `edge` |
| `db`     | PostgreSQL 16, volume `db-data` | `core` (internal, tanpa publikasi) |

`web` dan `worker` memakai image yang sama (`vuln-radar:1.0.0`); worker hanya
menjalankan `python -m app.worker`.

## Quickstart

Prasyarat: Docker Engine + Docker Compose v2 (atau Podman + podman-compose).

```bash
cp .env.example .env
# edit .env: ganti POSTGRES_PASSWORD dengan nilai acak yang aman-untuk-URL
docker compose up -d --build
```

Buka <http://127.0.0.1:8090>. Saat pertama kali jalan, worker langsung
menyinkronkan katalog KEV dan mulai menarik feed sesuai jadwal (30–120 detik
pertama). Progresnya bisa dilihat di halaman **Sources** dan **Overview**.

Di workspace ini `.env` sudah dibuat dengan password acak (mode `600`) dan
`.env` diabaikan oleh git.

Perintah harian:

```bash
docker compose ps                # status container
docker compose logs -f worker    # log ingest
docker compose logs -f web       # log API
docker compose down              # stop (data tetap)
docker compose down -v           # stop + hapus database (destruktif)
```

## Konfigurasi

Semua pengaturan dibaca dari `.env` dan diteruskan ke kedua container aplikasi.

| Variabel | Default | Keterangan |
|----------|---------|------------|
| `POSTGRES_DB` | `vulnradar` | Nama database |
| `POSTGRES_USER` | `vulnradar` | User database |
| `POSTGRES_PASSWORD` | — | **Wajib**. Rangkai ke `DATABASE_URL`, gunakan hex/base64url |
| `BIND_ADDR` | `127.0.0.1` | Alamat host untuk port web |
| `WEB_PORT` | `8090` | Port web di host |
| `LOG_LEVEL` | `INFO` | Level log web & worker |
| `KEV_ENABLED` | `true` | Sinkronisasi katalog CISA KEV |
| `KEV_SYNC_HOURS` | `6` | Interval sinkron KEV |
| `SEED_DEFAULT_FEEDS` | `true` | Isi 17 feed bawaan pada DB kosong |
| `DEFAULT_POLL_MINUTES` | `30` | Interval default feed baru |
| `WORKER_TICK_SECONDS` | `15` | Seberapa sering worker memeriksa jadwal |
| `RETENTION_DAYS` | `180` | Hapus item lebih tua dari N hari; `0` = nonaktif |
| `FETCH_CONCURRENCY` | `3` | Feed yang diambil paralel |
| `REQUEST_TIMEOUT_SECONDS` | `45` | Timeout HTTP per feed |
| `MAX_FEED_BYTES` | `26214400` | Batas ukuran respons (25 MB) |
| `MAX_ENTRIES_PER_FETCH` | `500` | Batas entri yang diproses per fetch |
| `ALLOW_PRIVATE_FEEDS` | `false` | Izinkan URL privat/loopback (matikan proteksi SSRF) |
| `FEED_USER_AGENT` | `VulnRadar/1.0 ...` | User-Agent saat mengambil feed |
| `NOTIFY_ENABLED` | `true` | Aktifkan pengiriman notifikasi dari worker |
| `PUBLIC_BASE_URL` | — | URL cadangan bila item tidak punya tautan; kosong = tanpa tautan |
| `SMTP_HOST` | — | Default SMTP untuk channel email |
| `SMTP_PORT` | `587` | Port SMTP |
| `SMTP_USER` | — | User SMTP (opsional) |
| `SMTP_PASSWORD` | — | Password SMTP (opsional) |
| `SMTP_FROM` | — | Alamat pengirim default |
| `SMTP_STARTTLS` | `true` | Aktifkan STARTTLS |
| `SMTP_SSL` | `false` | Gunakan SMTPS langsung |

## Sumber bawaan

Daftar lengkap ada di [`config/feeds.yaml`](config/feeds.yaml). Seeding hanya
dilakukan sekali saat database masih kosong; setelah itu sumber dikelola dari UI.

| Sumber | Kategori | Interval |
|--------|----------|----------|
| CISA Advisories | government | 45 mnt |
| CISA News | government | 120 mnt |
| NCSC UK Reports | government | 90 mnt |
| CERT-EU Threat Intelligence | government | 90 mnt |
| Microsoft MSRC Update Guide | vendor | 60 mnt |
| Ubuntu Security Notices | vendor | 45 mnt |
| Palo Alto Networks Security | vendor | 60 mnt |
| Jenkins Security Advisories | vendor | 120 mnt |
| Drupal Security Advisories | vendor | 120 mnt |
| WordPress Security | vendor | 120 mnt |
| Chrome Releases | vendor | 90 mnt |
| Zero Day Initiative Advisories | research | 120 mnt |
| GitHub Security Blog | research | 60 mnt |
| Exploit-DB | exploit | 60 mnt |
| SANS Internet Storm Center | research | 30 mnt |
| The Hacker News | news | 20 mnt |
| BleepingComputer | news | 20 mnt |

Menambah sumber dari terminal:

```bash
curl -sS -X POST http://127.0.0.1:8090/api/feeds \
  -H 'Content-Type: application/json' \
  -d '{"name":"Vendor X Security","url":"https://vendor.example/security/rss.xml","category":"vendor","interval_minutes":60}'
```

Uji dulu sebuah URL tanpa menyimpannya:

```bash
curl -sS -X POST http://127.0.0.1:8090/api/feeds/preview \
  -H 'Content-Type: application/json' \
  -d '{"url":"https://vendor.example/security/rss.xml"}'
```

## API

| Method | Path | Fungsi |
|--------|------|--------|
| GET | `/` | Dashboard |
| GET | `/healthz` | Health check (dipakai healthcheck container) |
| GET | `/api/overview` | Statistik agregat, status worker, sync KEV |
| GET | `/api/items` | Cari item: `q`, `severity`, `feed_id`, `kev`, `tag`, `since_hours`, `sort`, `page`, `per_page` |
| GET | `/api/items/{id}` | Detail satu item |
| GET | `/api/export.csv` | Ekspor CSV dengan filter yang sama seperti `/api/items` |
| GET | `/api/tags` | Daftar label + jumlah item/channel |
| PUT | `/api/items/{id}/tags` | Ganti seluruh label satu item |
| POST | `/api/tags/bulk` | Tambah/hapus/bersihkan label massal pada hasil filter atau `ids` |
| GET | `/api/feeds` | Daftar sumber + kesehatan |
| POST | `/api/feeds` | Tambah sumber |
| PATCH | `/api/feeds/{id}` | Ubah nama/URL/kategori/interval/aktif |
| DELETE | `/api/feeds/{id}` | Hapus sumber beserta itemnya |
| POST | `/api/feeds/{id}/fetch` | Minta worker mengambil ulang sekarang |
| POST | `/api/feeds/fetch-all` | Ambil ulang semua sumber aktif |
| POST | `/api/feeds/preview` | Validasi + pratinjau feed |
| GET | `/api/kev` | Katalog KEV: `q`, `ransomware`, `recent` (30 hari), `page` |
| POST | `/api/kev/sync` | Sinkron KEV manual |
| GET | `/api/channels` | Daftar channel + statistik antrean/terkirim/error |
| POST | `/api/channels` | Tambah channel (`email`, `webhook`, `slack`, `telegram`) |
| PATCH | `/api/channels/{id}` | Ubah channel; secret kosong/masked dipertahankan |
| DELETE | `/api/channels/{id}` | Hapus channel beserta riwayat |
| POST | `/api/channels/{id}/test` | Kirim pesan tes (tidak menggeser cursor) |
| GET | `/api/channels/{id}/logs` | Riwayat pengiriman channel |

Contoh:

```bash
curl -sS 'http://127.0.0.1:8090/api/items?severity=critical,high&since_hours=72&per_page=10'
curl -sS 'http://127.0.0.1:8090/api/export.csv?q=ransomware' -o vuln.csv
curl -sS -X POST http://127.0.0.1:8090/api/kev/sync
```

## Cara kerja ingest

1. Worker setiap `WORKER_TICK_SECONDS` memilih feed yang `next_fetch_at`-nya
   sudah lewat (atau diminta refresh manual), maksimal 25 per tick, dengan
   `FETCH_CONCURRENCY` paralel.
2. URL divalidasi anti-SSRF: hanya `http`/`https`, tanpa kredensial, host harus
   resolve ke IP publik (kecuali `ALLOW_PRIVATE_FEEDS=true`).
3. Request memakai header `If-None-Match`/`If-Modified-Since`; respons `304`
   tidak diproses ulang. Ukuran respons dibatasi dan redirect maksimal 4.
4. Entri dinormalkan: HTML/script dibuang, link relatif diperbaiki, tanggal
   diparse ke UTC, CVE diekstrak dari judul + ringkasan.
5. Kunci unik `SHA-256(guid|link|published|title)` mencegah duplikat per feed.
6. Severity ditentukan dari skor CVSS bila ada, lalu label severity, lalu
   kata kunci; item yang menyebut CVE di katalog KEV dipaksa minimal `high`.
7. Jika gagal, feed diberi backoff eksponensial (maksimum satu interval) dan
   pesan error tampil di UI. Keberhasilan menjadwalkan fetch berikutnya dengan
   jitter ±8%.

Catatan severity: inferensi berbasis teks bersifat heuristik. Skor CVSS dari
judul/ringkasan feed dipakai bila tersedia; untuk data autoritatif tetap
rujuk NVD/vendor.

## Label & notifikasi

**Label.** Label dinormalisasi otomatis: huruf kecil, spasi menjadi `-`, dan
hanya `a-z0-9._:-` yang dipertahankan (maksimal 48 karakter, 12 label per item).
Format namespace seperti `vendor:fortinet` didukung. Label dikelola dari
tombol **Label** di stream (berlaku untuk seluruh hasil filter, termasuk filter
severity/sumber/waktu/pencarian) atau per item lewat tombol `label`. API
membatasi operasi massal pada 2.000 item agar tetap ringan; persempit filter
bila melebihi batas. Aksi **Bersihkan** tanpa filter atau daftar `ids` ditolak
untuk mencegah penghapusan label massal yang tidak disengaja.

**Channel.** Buat channel di halaman **Notifications**:

| Tipe | Konfigurasi wajib | Catatan |
|------|-------------------|---------|
| `email` | `to`, `from_address`/`SMTP_FROM`, host SMTP | STARTTLS/SSL didukung |
| `webhook` | `url` publik | POST JSON; bila `secret` diisi, body ditandatangani `X-VulnRadar-Signature: sha256=…` |
| `slack` | `webhook_url` Incoming Webhook | Opsional override `channel` dan `username` |
| `telegram` | `bot_token`, `chat_id` | Opsional `message_thread_id` untuk topik grup |

Setiap channel dapat dibatasi `min_severity`, `kev_only`, dan daftar label
(OR — item cukup memiliki salah satu). `backfill_hours` saat pembuatan
menentukan titik mulai: `0` hanya item baru, atau isi beberapa jam terakhir.
Worker mengirim paling banyak `batch_size` item per tick, mencatat riwayat,
dan memberi backoff eksponensial bila pengiriman gagal tanpa menghentikan
channel lain. Tombol **Tes** mengirim contoh tanpa menggeser cursor, sehingga
item yang sama tetap dikirim pada siklus berikutnya. Secret disamarkan di API;
mengirim kembali nilai `••••••` atau string kosong saat PATCH berarti
mempertahankan secret lama.

Contoh channel webhook dengan filter label:

```bash
curl -sS -X POST http://127.0.0.1:8090/api/channels \
  -H 'Content-Type: application/json' \
  -d '{
    "name": "SOC webhook",
    "kind": "webhook",
    "min_severity": "high",
    "tags": ["prioritas-1", "vendor:fortinet"],
    "config": {"url": "https://soc.example.org/hooks/vulnradar", "secret": "ganti-ini"}
  }'
```

## Keamanan

- **Tanpa autentikasi bawaan** — bind default `127.0.0.1`. Untuk akses tim,
  pasang reverse proxy dengan TLS + autentikasi (mis. Caddy/nginx + OIDC/basic
  auth), jangan langsung membuka `WEB_PORT` ke internet.
- **SSRF** — URL feed yang mengarah ke loopback, IP privat, link-local
  (termasuk `169.254.169.254`), atau hostname `.internal/.local` ditolak.
  Validasi yang sama dipakai untuk URL webhook/Slack channel notifikasi.
- **Klien HTTP terisolasi** — `trust_env=False`: permintaan keluar tidak mewarisi
  `HTTP_PROXY`/`NO_PROXY` maupun `.netrc` dari environment host. Selain mencegah
  kredensial netrc ikut terkirim ke host feed, ini menghindari httpx gagal
  membangun client saat `NO_PROXY` memakai notasi `[::1]` atau CIDR.
- **Secret channel** — password SMTP, HMAC secret, URL Slack, dan bot token
  Telegram disimpan di database tetapi selalu disamarkan saat dibaca API.
  Database tetap harus dilindungi seperti kredensial lainnya.
- **Container** — proses jalan sebagai UID 10001, root filesystem read-only,
  `cap_drop: ALL`, `no-new-privileges`, `/tmp` berupa tmpfs.
- **Database** — hanya di jaringan `core` yang `internal: true`, tanpa port
  publikasi. Hanya `web`/`worker` yang punya jalur keluar lewat `edge`.
- **Header** — CSP ketat (`default-src 'self'`, tanpa script inline), X-Frame-Options
  `DENY`, nosniff, no-referrer. UI memakai JS/CSS lokal tanpa CDN.

## Operasional

**Backup** (data dan katalog):

```bash
docker compose exec -T db pg_dump -U vulnradar vulnradar | gzip > backup-$(date +%F).sql.gz
```

**Restore** (database harus kosong/sudah dibuat):

```bash
gunzip -c backup-2026-11-14.sql.gz | docker compose exec -T db psql -U vulnradar -d vulnradar
```

**Retensi**: worker menghapus item yang `fetched_at`-nya lebih tua dari
`RETENTION_DAYS` sekali sehari; katalog KEV tidak ikut dihapus. Set `0` untuk
menyimpan selamanya.

**Upgrade**:

```bash
docker compose build --pull
docker compose up -d
```

**Health**: `GET /healthz` mengembalikan `{"status":"ok"}`. Dashboard juga
menampilkan indikator worker; heartbeat lebih dari 2 menit dianggap offline.

**Reset total** (menghapus semua item, sumber, dan katalog KEV):

```bash
docker compose down -v
docker compose up -d
```

## Pengembangan & tes

Aplikasi juga bisa dijalankan tanpa container memakai SQLite:

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
export DATABASE_URL="sqlite:///$(pwd)/data/dev.db"
.venv/bin/uvicorn app.main:app --port 8095
.venv/bin/python -m app.worker          # terminal terpisah
```

Menjalankan tes (SQLite sementara, tanpa jaringan):

```bash
.venv/bin/python -m pytest -q
```

Cakupan tes: normalisasi teks/CVE/severity/tag, validasi URL anti-SSRF, parsing
RSS/Atom, dedupe & cross-reference KEV, penanganan 304/oversize/HTTP error,
endpoint API (feed CRUD, item, CSV, KEV, overview), CRUD channel notifikasi,
penyamaran secret, pengiriman tes, penggeseran cursor, dan backoff kegagalan.
Saat ini 73 tes lulus.

Struktur proyek:

```
app/            config, db, models, ingest, kev, notify, seeds, worker, API, static, templates
config/         feeds.yaml (daftar sumber awal)
tests/          pytest
data/           SQLite dev (tidak dipakai saat Postgres)
Dockerfile      image bersama web/worker
compose.yaml    db + web + worker
.env.example    templat konfigurasi
```

## Batasan & verifikasi

- File Compose mengikuti Compose Spec dan sudah divalidasi dengan
  `podman-compose config`; image berhasil dibangun dan seluruh stack
  (Postgres + web + worker) dijalankan dengan Podman rootless, termasuk ingest
  feed sungguhan dan sinkron KEV. Docker Engine tidak tersedia di mesin
  pengembangan ini, jadi jalur `docker compose` belum dieksekusi di sini.
- Tidak ada sistem login/role. Dashboard dirancang untuk diakses lewat
  loopback atau reverse proxy internal.
- Inferensi severity berbasis teks bukan pengganti penilaian vendor/NVD.
- Pengiriman notifikasi diuji lewat sender palsu di pytest dan alur UI; koneksi
  nyata ke SMTP/Slack/Telegram memerlukan kredensial operator dan belum
  diverifikasi dari mesin pengembangan ini.
- Katalog KEV bergantung pada endpoint publik CISA; bila CISA tidak dapat
  dijangkau, katalog terakhir tetap dipakai dan error tampil di halaman KEV.
