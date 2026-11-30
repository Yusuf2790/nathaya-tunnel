# Gerbang rilis SSH transport v1.1

Belum valid untuk produksi sampai fixture Linux dan uji VM lulus. Penyebab
kegagalan aplikasi tertentu belum dikonfirmasi. Gateway memberi `101` lalu
mengirim SSH mentah tanpa frame (gaya ID1, bukan WebSocket RFC 6455); sukses
HTTP `101` atau terbacanya `SSH-2.0` juga bukan bukti login maupun forwarding
berhasil. Gunakan klien yang mengirim upgrade WS lalu SSH mentah; jangan
gunakan Host pihak ketiga.

## Arsitektur dan handshake raw

HAProxy hanya memproses TCP/TLS: identifikasi awal SSH di port bersama,
ClientHello/SNI, ALPN, dan PROXY v2. TCP 80 HTTP masuk ke `clear.sock`; TCP
8080 ke `redirect.sock`. HTTP dari TLS memakai `secure.sock`, `h2.sock`, atau
`alias.sock`. Nginx memvalidasi HTTP, Host dan authority; lalu memilih SSH WS
`/`, Xray WS, atau gRPC. Socket dibatasi oleh direktori mode 0750 dengan grup
HAProxy. Alamat bersumber dari PROXY protocol, bukan header klien. Kredensial
relay (`NATHAYA1`) hanya dipakai relay raw 18091 dan disediakan systemd ke
`nathaya-ws`; Nginx dan jalur WS tidak memuat token relay, sehingga tidak ada
secret di template Nginx atau konfigurasi HAProxy baru.

**Handshake raw bukan protokol publik baru.** Klien mengirim identifikasi SSH
standar `SSH-2.0-...
` langsung atau di dalam TLS. Pada port bersama, mode
ketat menunggu identifikasi klien; direct 109/143 atau SNI SSH khusus tetap
mendukung klien server-first. Mode silent kompatibilitas tetap opt-in.

1. HAProxy mengirim PROXY v2 ke `/run/nathaya-ws/raw.sock`. Gateway memeriksa
   UID HAProxy via `SO_PEERCRED` sebelum membaca header. Hanya perintah PROXY
   TCP/IPv4 atau TCP/IPv6 dengan panjang valid (maks. 512 byte payload) yang
   diterima; batas baca 5 detik.
2. Gateway hanya membuka relay `127.0.0.1:18091`. Ia mengirim
   `NATHAYA1 <token-internal> <IP-sumber>
` dan menunggu `OK
`. Respons itu
   mengautentikasi metadata relay, bukan akun SSH.
3. Setelah ACK, Asyncio memompa byte SSH dua arah tanpa framing tambahan.
   Batas chunk 32 KiB, timeout drain/half-close 15 detik, idle baca per arah
   900 detik, dan maksimum 64 sesi raw/TLS.
4. Jalur WS/WSS memakai handshake `101` statis lalu SSH mentah tanpa frame
   (gaya ID1) tetapi tidak lewat relay `NATHAYA1`: gateway memercayai proksi
   lokal dan membuka backend SSH loopback langsung. Backend dipilih via
   `X-Real-Host: <host>:<port>` (hanya loopback); tanpa header, default
   `127.0.0.1:109`. `X-Split` diterima tetapi tidak mengubah routing.

## Update dan rollback

- **Fresh install:** ikuti bagian persiapan domain, Xray, dan OpenVPN di README.
  Jalankan `sudo bash install-dashboard.sh --check`, lalu
  `sudo bash install-dashboard.sh` pada VM uji. Jangan mengubah akses admin.
- **VPS lama, tanpa instal ulang OS:** simpan snapshot VM, periksa branch/path
  checkout dan pastikan ada akses admin alternatif. Baca bagian kompatibilitas
  port 80/443 di README. Jika klien lama menunggu banner, gunakan 109/143,
  SNI SSH khusus yang tercakup sertifikat, atau aktifkan konfigurasi kompatibilitas
  sebelum update. Jalankan `--check` lalu installer dari checkout yang sama.
  Jangan salin hanya file Python: template, kredensial, unit dan proxy perlu
  diganti bersama. Jadwalkan maintenance window: gateway yang restarting akan
  memutus tunnel. Daftar port direct pilihan admin dipertahankan. Untuk legacy
  109-only, cek TCP 143 bebas sebelum menambahkan `143` pada `ssh-ports.conf`
  dan simpan salinan konfigurasi admin sebelum mengubahnya.
- Migrasi otomatis menghentikan dan menghapus unit dan symlink transport
  lama yang dikenali. Listener yang tidak terkait tidak dihentikan dan
  dapat menghentikan pembaruan melalui pemeriksaan konflik. Kredensial lama
  tidak dibaca atau diubah; hapus secara manual setelah masa rollback jika
  tidak lagi dibutuhkan.
- Rollback otomatis menggunakan file dan status unit dari transaksi tersebut;
  periksa log root di `/var/backups/nathaya-install.*`. Snapshot VM adalah
  rollback untuk update yang sudah sukses atau proses yang terhenti paksa.
  Sertifikat yang diterbitkan, paket sistem, dan data runtime bukan objek
  rollback unit/file. Simpan cadangan secara terbatas karena memuat kunci.
- Rotasi relay internal: `sudo bash install-dashboard.sh --rotate-relay-key`
  dalam maintenance window. Penggantian file dan restart terkoordinasi oleh
  transaksi installer. Token ini hanya dipakai relay raw 18091, bukan jalur
  WS/WSS. Rotasi tidak mengganti akun SSH. Jangan mengedit `managed-ws/relay.key` atau HAProxy secara terpisah.

## Fixture Linux (tidak memodifikasi VPS)

Simpan buffer di editor dahulu; dari root checkout jalankan:

```sh
git status --short
git diff --check
git diff
bash -n install-dashboard.sh
python3 -m py_compile deployment/render-stack.py modules/ssh/{ws_gateway,raw_gateway,transport,nginx_credentials,backend}.py
for f in deployment/*-installer.sh deployment/tests/*.sh; do bash -n "$f" || exit; done
python3 -B deployment/tests/stack-render-test.py
python3 -B deployment/tests/ssh-backend-test.py
python3 -B deployment/tests/raw-gateway-test.py
timeout 90s python3 -B deployment/tests/ws-proxy-test.py
NATHAYA_TEST_STRICT=1 timeout 90s python3 -B deployment/tests/ws-proxy-test.py
bash deployment/tests/domain-tls-test.sh
bash deployment/tests/installer-smoke.sh
```

Fixture HAProxy/Nginx butuh paket `haproxy`, `nginx` (HTTP/2), `openssl`,
`python3-aiohttp` dan `python3-h2`; `aiohttp` hanya untuk fixture WS, bukan
dependensi runtime gateway. Jalankan non-root. Fixture installer memalsukan
systemd; fixture relay bukan login Dropbear. Sertakan file untracked dalam
review Git. Jangan tampilkan isi konfigurasi/backup yang menyimpan rahasia.

## VM13775 atau VM systemd yang disetujui

1. Setelah fresh install dan setelah upgrade, buat minimal satu akun uji lalu
   jalankan `sudo bash deployment/tests/transport-live-check.sh`. Ulangi setelah
   reboot dan setelah renewal sertifikat (`certbot renew --dry-run` bila sesuai).
   Periksa TCP/UDP dan IPv4/IPv6 dari mesin lain yang berizin; jalur Unix dan
   loopback tidak boleh diakses dari luar. Periksa firewall yang sudah ada;
   jangan buka 18080/18091/10001–10008; 1010/1013 tidak dibutuhkan.
2. Login melalui direct 109 dan 143, TCP 80, SSH TLS 443, WS/WSS `/`, dan
   WSS menggunakan alias jika dikonfigurasi. Gunakan target forwarding uji yang
   diizinkan. Uji password salah, shell/PTY, Host yang tidak terdaftar, auth relay
   salah pada jalur raw, routing WS `X-Real-Host` ke backend loopback, dan
   pencatatan alamat sumber IPv4/IPv6. Uji putus sambung agar slot dilepas.
3. Uji Create, Trial, Renew, Delete, expiry, Lock/Unlock; uji data tetap ada
   setelah upgrade/reinstall. Uji sesi paralel dan IP berbeda; **Limit IP dan
   batas sesi per akun belum ditegakkan oleh backend saat ini**, jadi jangan
   menandai keduanya atau auto-lock berbasis pelanggaran sebagai lulus.
   Cek banner login dan bandingkan `/etc/issue.net` sebelum/sesudah reinstall.
4. Uji login dan transfer VMess, VLESS, Trojan, dan Shadowsocks lewat WS dan
   gRPC (termasuk upload lebih dari 1 MiB), serta OpenVPN TCP dan UDP. Uji
   restart gateway, refresh sertifikat, dan rollback dengan kesalahan terkontrol
   pada VM terpisah. Catat status layanan dan cek kembali akses admin.
5. Uji NetMod, HTTP Custom, dan HTTP Injector per versi aplikasi; catat apakah
   klien memulai SSH atau menunggu banner, transport yang dipilih, dan fase gagal.
   Bandingkan RSS, CPU, FD, throughput dan waktu handshake sebelum/sesudah pada
   512 MB dan 1 GB. Belum ada hasil benchmark.

Troubleshooting: `sudo journalctl -u nathaya-ws -u nathaya-nginx -u nathaya-haproxy --since '-15 min'`.
HAProxy mencatat koneksi TCP, bukan request line, query, atau header. Access
log Nginx dikirim ke socket syslog journald di `/run/systemd/journal/dev-log`,
tanpa `/dev/stdout` atau file log runtime yang tumbuh sendiri. Cek hasilnya di
`sudo journalctl -u nathaya-nginx.service -t nathaya_nginx_access`. Log memuat
`method`, `version`, `status`, `upstream_status`, `reason`, dan `duration_s` —
tanpa path, query, Host, alamat, atau header sensitif. Untuk WS, log ditulis
setelah koneksi berakhir. `reason` menandai kategori penolakan Nginx:
`untrusted_proxy`, `connect_disabled`, `authority_mismatch`,
`invalid_request_uri`, `invalid_host`, `bad_alias`, `not_websocket`,
`not_upgrade`, `invalid_path`, `redirect_upgrade_denied`, `no_route`,
`forbidden`, `grpc_upgrade_denied`, `grpc_method`, dan `grpc_content_type`;
nilai `accepted` atau `redirect` untuk yang diteruskan/dialihkan. Verifikasi
pengiriman di VM setelah restart. Syslog/journald adalah best-effort.

Untuk NetMod, HTTP Custom, atau HTTP Injector gunakan profil SSH langsung,
SSH TLS, atau WS/WSS. Pilih WS/WSS bila aplikasi membuat GET Upgrade lalu
mengirim SSH mentah; balasan `101` statis dan relay byte mentah kini didukung
(gaya ID1). Payload lama ID1 yang mengirim `Connection: Keep-Alive` dengan
`Upgrade: websocket` (tanpa token `upgrade` di header Connection) juga diterima,
tetap wajib header `Upgrade: websocket`. Metode `GET-RAY` tetap tidak didukung.
Proxy resmi dapat digunakan hanya jika mendukung transport standar tersebut;
Nathaya bukan forward proxy dan tidak menyediakan CONNECT.
 HTTP 400
sekarang ditentukan parser/kebijakan Nginx atau handshake WS. Nginx menolak
duplikasi Host termasuk nilai identik; ini lebih ketat dari HAProxy HTTP lama.
Saat jalur alias dipakai, uji WSS HTTP/1.1 dengan SNI/Host alias yang sesuai
dan verifikasi TLS. Jangan bagikan log mentah atau menaruh rahasia di URI.

Cari `invalid_http_request`, `invalid_host`, `invalid_backend`,
`untrusted_proxy`, `invalid_proxy_metadata`, `relay_authentication_failed`,
`backend_unavailable`, `upstream_timeout`, dan `resource_limit_reached`.
Jangan unggah cadangan konfigurasi lama atau include kredensial runtime.
`502` pada WS/WSS bisa berarti backend langsung penuh/tidak tersedia
(`backend_unavailable`) atau worker SSH tidak siap (misalnya tidak ada akun aktif).
