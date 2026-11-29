#!/usr/bin/env bash
# Fixture tanpa root, APT nyata, systemd nyata, atau penulisan di luar direktori sementara.
set -euo pipefail
umask 077
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
python=$(command -v python3) || { printf 'Tes memerlukan python3.\n' >&2; exit 1; }

fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
expect_failure() {
    local case_path="$1" expected="$2" pid
    shift 2
    # Uji exit status tanpa meletakkan fungsi installer dalam kondisi if (yang menonaktifkan errexit).
    run_installer "$case_path" "$@" > "$work/output" 2>&1 &
    pid=$!
    if wait "$pid"; then
        fail "installer seharusnya gagal: $expected"
    fi
    grep -Fq -- "$expected" "$work/output" || fail "pesan gagal tidak ditemukan: $expected"
}

fixture() {
    local root="$work/$1"
    mkdir -p "$root"/{etc/systemd/system,etc/profile.d,run/systemd/system,usr/local/bin,var/backups,state}
    printf 'ID=debian\nVERSION_ID=12\n' > "$root/etc/os-release"
    printf '%s\n' "$root"
}

run_installer() (
    local root="$1"
    shift
    # shellcheck source=../../install-dashboard.sh
    source "$repo/install-dashboard.sh"
    set_paths "$root"
    local_uid=$EUID
    python_bin=$python
    check_ws_tls() {
        [[ ! -e "$root/state/no-tls" ]] || die 'TLS belum lengkap'
        ws_domain=tunnel.example.test
    }
    check_listener() {
        [[ ! -e "$root/state/conflict-$1" ]] || die "Benturan TCP $1"
        if [[ "${3:-0}" == 1 ]]; then
            [[ $(cat "$root/state/$2") == active ]] || die "TCP $1 tidak aktif"
        fi
    }
    verified_stack_binary() { :; }
    check_stack_host() { :; }
    stage_stack() {
        mkdir "$stage/stack"
        local f
        for f in xray-credentials.json ca.key ca.crt server.key server.crt client.key client.crt tls-crypt.key \
            xray.json nginx.conf openvpn-{tcp,udp}.conf client-{tcp,udp}.ovpn xray; do
            printf 'fixture\n' > "$stage/stack/$f"
        done
        chmod 0644 "$stage/stack/nginx.conf"
    }
    verify_relay() { :; }
    verify_transport_frontend() { :; }
    check_nginx_sockets() { :; }
    check_raw_gateway_socket() { :; }
    ss() {
        [[ "$*" == '-H -ltn sport = :8443' ]] || return 1
        if [[ -e "$root/state/retired-still-open" ]]; then printf 'mock old listener\n'; fi
    }
    issue_ws_certificate() { :; }
    stage_ws_config() {
        [[ ! -e "$root/state/bad-proxy-config" ]] || die 'konfigurasi HAProxy tidak valid'
        mkdir "$stage/ws"
        printf 'fixture\n' > "$stage/ws/domain"
        : > "$stage/ws/aliases"
        printf 'fixture\n' > "$stage/ws/tls.pem"
        printf 'fixture certificate\n' > "$stage/ws/fullchain.pem"
        printf 'fixture key\n' > "$stage/ws/privkey.pem"
        printf '%064d\n' 1 > "$stage/ws/relay.key"
        printf '# Managed by Nathaya Tunnel (WS frontend v1)\n' > "$stage/ws/haproxy.cfg"
    }
    uname() { printf 'x86_64\n'; }
    dpkg() { printf 'amd64\n'; }
    dpkg-query() {
        [[ -f "$root/state/banner-stock-md5" ]] || return 1
        printf ' /etc/issue.net %s\n' "$(cat "$root/state/banner-stock-md5")"
    }
    missing_dependencies() {
        packages=()
        if [[ -e "$root/state/want-package" && ! -e "$root/state/package-installed" ]]; then packages+=(curl); fi
    }
    apt-get() {
        printf '%s\n' "$*" >> "$root/state/apt"
        if [[ "$1" == install ]]; then touch "$root/state/package-installed"; fi
    }
    systemd-analyze() {
        [[ $1 == --system ]] || return 1
        case "$2" in
            unit-paths) printf '%s\n' "$unit_dir" "$root/lib/systemd/system" ;;
            verify) [[ -f "$3" && -f "$4" && ! -e "$root/state/fail-verify" ]] ;;
            *) return 1 ;;
        esac
    }
    systemctl() {
        [[ $1 == --system ]] || return 1
        shift
        local unit name
        case "$1" in
            show)
                unit=${5:-}
                case "$2" in
                    --property=Version) printf 'mock\n' ;;
                    --property=FragmentPath)
                        if [[ -f "$unit_dir/$unit" ]]; then printf '%s\n' "$unit_dir/$unit"; fi ;;
                    --property=DropInPaths) : ;;
                    --property=Names) printf '%s\n' "$unit" ;;
                    --property=ActiveState)
                        if [[ -f "$root/state/$unit" ]]; then cat "$root/state/$unit"; else printf 'inactive\n'; fi ;;
                    --property=UnitFileState)
                        if [[ "$unit" == "$timer" && -e "$timer_link" ]]; then printf 'enabled\n'
                        elif [[ -e "$unit_dir/multi-user.target.wants/$unit" ]]; then printf 'enabled\n'
                        elif [[ "$unit" == "$service" && -f "$unit_dir/$unit" ]]; then printf 'static\n'
                        elif [[ -f "$unit_dir/$unit" ]]; then printf 'disabled\n'; fi ;;
                    *) return 1 ;;
                esac
                ;;
            daemon-reload) printf '%s\n' "$1" >> "$root/state/actions" ;;
            start|stop|reset-failed)
                name=$1 unit=$2
                printf '%s %s\n' "$name" "$unit" >> "$root/state/actions"
                if [[ "$name" == start ]]; then
                    if [[ "$unit" == "$timer" && -e "$root/state/fail-start" ]]; then
                        rm -- "$root/state/fail-start"
                        printf 'failed\n' > "$root/state/$unit"
                        return 1
                    fi
                    if [[ -e "$root/state/fail-$unit" ]]; then
                        rm -- "$root/state/fail-$unit"
                        printf 'failed\n' > "$root/state/$unit"
                        return 1
                    fi
                    printf 'active\n' > "$root/state/$unit"
                else
                    printf 'inactive\n' > "$root/state/$unit"
                fi
                ;;
            *) return 1 ;;
        esac
    }
    main "$@"
)

host=$(fixture fresh)
touch "$host/state/want-package"
run_installer "$host" --help > "$work/help"
grep -Fq -- '--enable-login-menu' "$work/help" || fail 'bantuan tidak memuat opsi login'
run_installer "$host" --check > "$work/check"
grep -Fq 'curl' "$work/check" || fail 'preflight tidak melaporkan paket kurang'
[[ ! -e "$host/state/apt" && ! -e "$host/state/actions" && ! -e "$host/run/nathaya-install.lock" &&
   ! -e "$host/opt/nathaya" && -z $(ls -A "$host/var/backups") ]] || fail 'preflight menulis fixture'
printf 'aplikasi lain\n' > "$host/usr/local/bin/menu"
expect_failure "$host" "$host/usr/local/bin/menu"
[[ ! -e "$host/state/apt" && $(cat "$host/usr/local/bin/menu") == 'aplikasi lain' ]] || fail 'benturan ditimpa atau APT berjalan'
rm -- "$host/usr/local/bin/menu"
for conflict in etc/profile.d/nathaya-login.sh etc/systemd/system/nathaya-traffic.timer; do
    printf 'aplikasi lain\n' > "$host/$conflict"
    expect_failure "$host" "$host/$conflict"
    [[ ! -e "$host/state/apt" ]] || fail 'APT berjalan sebelum pemeriksaan benturan selesai'
    rm -- "$host/$conflict"
done
(
    exec 9>> "$host/run/nathaya-install.lock"
    flock -n 9
    expect_failure "$host" 'installer lain sedang berjalan'
)
run_installer "$host" > "$work/install"
[[ -x "$host/usr/local/bin/menu" && ! -e "$host/etc/profile.d/nathaya-login.sh" &&
   -L "$host/etc/systemd/system/timers.target.wants/nathaya-traffic.timer" &&
   $(cat "$host/state/nathaya-traffic.timer") == active ]] || fail 'instalasi fresh'
cmp -s "$repo/deployment/ssh-banner.html" "$host/etc/issue.net" || fail 'banner fresh tidak terpasang'
[[ $(stat -c '%a' "$host/etc/issue.net") == 644 ]] || fail 'mode banner fresh bukan 0644'
if (( EUID == 0 )); then
    [[ $(stat -c '%u:%g' "$host/etc/issue.net") == 0:0 ]] || fail 'pemilik banner fresh bukan root:root'
fi
printf 'Banner khusus admin\n' > "$host/etc/issue.net"
chmod 0600 "$host/etc/issue.net"
[[ $(cat "$host/etc/nathaya-tunnel/ssh-ports.conf") == "109 143" ]] || fail 'port SSH fresh bukan 109/143'
for unit in nathaya-dropbear.service nathaya-ws.service nathaya-haproxy.service \
    nathaya-nginx.service nathaya-xray.service nathaya-openvpn-tcp.service nathaya-openvpn-udp.service; do
    [[ $(cat "$host/state/$unit") == active ]] || fail "layanan wajib tidak aktif: $unit"
done
grep -Fxq 'update' "$host/state/apt" || fail 'APT update tidak dipanggil'
grep -Fxq 'install -y --no-install-recommends curl' "$host/state/apt" || fail 'APT memasang paket yang salah'
mkdir -p "$host"/{etc/nathaya-tunnel,var/lib/nathaya-tunnel,etc,opt/nathaya/logs}
persist=(etc/nathaya-tunnel/config.conf etc/nathaya-tunnel/traffic-interface var/lib/nathaya-tunnel/traffic.json etc/passwd opt/nathaya/logs/telegram.log)
for f in "${persist[@]}"; do printf 'fixture %s\n' "$f" > "$host/$f"; done
apt_before=$(cat "$host/state/apt")
run_installer "$host" --enable-login-menu > "$work/reinstall"
[[ $(cat "$host/etc/issue.net") == "Banner khusus admin" && $(stat -c '%a' "$host/etc/issue.net") == 600 ]] ||
    fail 'instal ulang mengubah isi atau izin banner admin'
[[ ! -e "$host/etc/profile.d/nathaya-login.sh" && $(cat "$host/state/apt") == "$apt_before" ]] || fail 'instal ulang mengubah pilihan login atau mengulang APT'
for f in "${persist[@]}"; do [[ $(cat "$host/$f") == "fixture $f" ]] || fail "data berubah: $f"; done

# Upgrade dari wrapper symlink yang diterima installer lama. Gagal start sekali,
# lalu rollback harus memulihkan berkas lama dan timer yang tadinya aktif.
rm -- "$host/usr/local/bin/menu"
ln -s "$host/opt/nathaya/menu.sh" "$host/usr/local/bin/menu"
printf '# versi terpasang\n' > "$host/opt/nathaya/modules/dashboard/traffic.sh"
touch "$host/state/fail-start"
expect_failure "$host" 'Rollback deployment selesai'
[[ -L "$host/usr/local/bin/menu" && $(cat "$host/opt/nathaya/modules/dashboard/traffic.sh") == '# versi terpasang' &&
   $(cat "$host/state/nathaya-traffic.timer") == active ]] || fail 'rollback upgrade tidak memulihkan berkas/timer'
for f in "${persist[@]}"; do [[ $(cat "$host/$f") == "fixture $f" ]] || fail "data berubah sesudah rollback: $f"; done

# Upgrade from the former HTTP ingress units; verify a failed cutover restores them.
for old_unit in nathaya-nginx nathaya-haproxy; do
    cp "$repo/deployment/legacy/$old_unit-pre-tcp-ingress.service" "$host/etc/systemd/system/$old_unit.service"
done
printf '# former ingress fixture\n' >> "$host/etc/nathaya-tunnel/managed-ws/haproxy.cfg"
cp "$host/etc/nathaya-tunnel/managed-ws/haproxy.cfg" "$work/former-ingress.cfg"
# HAProxy failure during an upgrade must not restart a still-working TCP 109 service.
: > "$host/state/actions"
touch "$host/state/fail-nathaya-haproxy.service"
expect_failure "$host" 'Rollback deployment selesai'
if grep -Fxq 'stop nathaya-dropbear.service' "$host/state/actions"; then fail 'TCP 109 ikut dihentikan'; fi
[[ $(cat "$host/state/nathaya-dropbear.service") == active && $(cat "$host/state/nathaya-haproxy.service") == active ]] ||
    fail 'rollback frontend gagal memulihkan layanan'
for old_unit in nathaya-nginx nathaya-haproxy; do
    cmp -s "$repo/deployment/legacy/$old_unit-pre-tcp-ingress.service" "$host/etc/systemd/system/$old_unit.service" ||
        fail 'rollback ingress tidak memulihkan unit lama'
done
cmp -s "$work/former-ingress.cfg" "$host/etc/nathaya-tunnel/managed-ws/haproxy.cfg" || fail 'rollback ingress tidak memulihkan konfigurasi lama'
run_installer "$host" > "$work/ingress-upgraded.out"

# Upgrade dari unit Nginx ber-kredensial relay (pendahulu 6605c5c). Unit lama yang
# sah harus dikenali, dan kegagalan cutover harus memulihkannya — bukan dianggap benturan.
cp "$repo/deployment/legacy/nathaya-nginx-pre-relay-removal.service" "$host/etc/systemd/system/nathaya-nginx.service"
: > "$host/state/actions"
touch "$host/state/fail-nathaya-nginx.service"
expect_failure "$host" 'Rollback deployment selesai'
cmp -s "$repo/deployment/legacy/nathaya-nginx-pre-relay-removal.service" "$host/etc/systemd/system/nathaya-nginx.service" ||
    fail 'rollback tidak memulihkan unit nginx relay-credential'
[[ $(cat "$host/state/nathaya-nginx.service") == active ]] || fail 'rollback tidak memulihkan nginx aktif'
run_installer "$host" > "$work/nginx-relay-removal-upgraded.out"
cmp -s "$repo/deployment/nathaya-nginx.service" "$host/etc/systemd/system/nathaya-nginx.service" ||
    fail 'migrasi unit nginx relay-credential tidak mengganti template lama'

# --check harus mengenali unit nginx lama tanpa konflik dan tanpa menulis apa pun.
host=$(fixture nginx-relay-removal-check)
cp "$repo/deployment/legacy/nathaya-nginx-pre-relay-removal.service" "$host/etc/systemd/system/nathaya-nginx.service"
run_installer "$host" --check > "$work/nginx-relay-removal-check.out"
grep -Fq 'Preflight OK' "$work/nginx-relay-removal-check.out" || fail '--check menolak unit nginx lama'
cmp -s "$repo/deployment/legacy/nathaya-nginx-pre-relay-removal.service" "$host/etc/systemd/system/nathaya-nginx.service" ||
    fail '--check mengubah unit nginx'
[[ ! -e "$host/state/apt" && ! -e "$host/state/actions" && ! -e "$host/opt/nathaya" &&
   -z $(ls -A "$host/var/backups") ]] || fail '--check menulis fixture'

# Unit asing atau yang dimodifikasi tanpa izin tetap ditolak dan tidak ditimpa.
host=$(fixture tampered-nginx)
printf 'foreign nginx unit\n' > "$host/etc/systemd/system/nathaya-nginx.service"
expect_failure "$host" 'Benturan'
[[ $(cat "$host/etc/systemd/system/nathaya-nginx.service") == 'foreign nginx unit' ]] || fail 'unit nginx asing diubah'
sed 's/^Restart=on-failure$/Restart=always/' "$repo/deployment/legacy/nathaya-nginx-pre-relay-removal.service" > "$host/etc/systemd/system/nathaya-nginx.service"
expect_failure "$host" 'Benturan'
if cmp -s "$host/etc/systemd/system/nathaya-nginx.service" "$repo/deployment/legacy/nathaya-nginx-pre-relay-removal.service"; then
    fail 'unit nginx termodifikasi justru dikenali sebagai template'
fi

host=$(fixture ws-preflight)
touch "$host/state/want-package" "$host/state/conflict-80"
expect_failure "$host" 'Benturan TCP 80'
rm "$host/state/conflict-80"
for port in 8080 10005 1194 2200; do
    touch "$host/state/conflict-$port"
    expect_failure "$host" "Benturan TCP $port"
    rm "$host/state/conflict-$port"
done
touch "$host/state/conflict-143"
expect_failure "$host" 'Benturan TCP 143'
rm "$host/state/conflict-143"
touch "$host/state/no-tls"
expect_failure "$host" 'TLS belum lengkap'
[[ ! -e "$host/state/apt" && ! -e "$host/state/actions" ]] || fail 'preflight melakukan perubahan'
rm "$host/state/no-tls"
touch "$host/state/bad-proxy-config"
expect_failure "$host" 'konfigurasi HAProxy tidak valid'
[[ ! -e "$host/state/actions" ]] || fail 'HAProxy diaktifkan sebelum validasi'

host=$(fixture invalid-unit)
touch "$host/state/fail-verify"
expect_failure "$host" 'validasi unit gagal'
[[ ! -e "$host/state/actions" && ! -e "$host/opt/nathaya" ]] || fail 'deployment dimulai sebelum validasi unit'

host=$(fixture fresh-failure)
touch "$host/state/fail-start" "$host/state/want-package"
expect_failure "$host" 'Rollback deployment selesai' --enable-login-menu
[[ ! -e "$host/usr/local/bin/menu" && ! -e "$host/etc/profile.d/nathaya-login.sh" && ! -e "$host/opt/nathaya" &&
   ! -e "$host/etc/systemd/system/nathaya-traffic.timer" && ! -e "$host/etc/systemd/system/timers.target.wants" &&
   ! -e "$host/etc/issue.net" && -e "$host/state/package-installed" ]] || fail 'rollback fresh menghapus paket atau menyisakan deployment'

host=$(fixture banner-stock)
printf 'Stock distro banner fixture\n' > "$host/etc/issue.net"
chmod 0644 "$host/etc/issue.net"
stock=$(md5sum -- "$host/etc/issue.net")
printf '%s\n' "${stock%% *}" > "$host/state/banner-stock-md5"
touch "$host/state/fail-start"
expect_failure "$host" 'Rollback deployment selesai'
[[ $(cat "$host/etc/issue.net") == 'Stock distro banner fixture' ]] || fail 'rollback tidak memulihkan banner distro'
grep -Fq "$host/etc/issue.net" "$host"/var/backups/nathaya-install.*/original-files || fail 'banner distro tidak dibackup'
run_installer "$host" > "$work/banner-stock.out"
cmp -s "$repo/deployment/ssh-banner.html" "$host/etc/issue.net" || fail 'banner distro fresh tidak diganti'
# On upgrade even a stock file is an existing admin choice.
printf 'Stock distro banner fixture\n' > "$host/etc/issue.net"
run_installer "$host" > "$work/banner-upgrade.out"
[[ $(cat "$host/etc/issue.net") == 'Stock distro banner fixture' ]] || fail 'upgrade menimpa banner yang sudah ada'

host=$(fixture banner-custom-fresh)
printf 'Banner admin pada host baru\n' > "$host/etc/issue.net"
printf '%032d\n' 0 > "$host/state/banner-stock-md5"
run_installer "$host" > "$work/banner-custom-fresh.out"
[[ $(cat "$host/etc/issue.net") == 'Banner admin pada host baru' ]] || fail 'fresh install menimpa banner custom'

host=$(fixture explicit-ports)
mkdir -p "$host/etc/nathaya-tunnel"
printf '109\n' > "$host/etc/nathaya-tunnel/ssh-ports.conf"
run_installer "$host" > "$work/explicit-ports.out"
[[ $(cat "$host/etc/nathaya-tunnel/ssh-ports.conf") == 109 ]] || fail 'port admin tertimpa'
legacy_unit=nathaya-connect.service
legacy_link="$host/etc/systemd/system/multi-user.target.wants/$legacy_unit"
legacy_file="$host/etc/systemd/system/$legacy_unit"
legacy_app="$host/opt/nathaya/modules/ssh/connect_gateway.py"
legacy_key="$host/etc/nathaya-tunnel/connect.key"
printf 'do not read or replace\n' > "$legacy_key"
for variant in '' -pre-redesign -pre-retirement; do
    cp "$repo/deployment/legacy/nathaya-connect$variant.service" "$legacy_file"
    ln -s "../$legacy_unit" "$legacy_link"
    printf 'old gateway fixture\n' > "$legacy_app"
    printf 'active\n' > "$host/state/$legacy_unit"
    legacy_proxy="$host/etc/nathaya-tunnel/managed-ws/haproxy.cfg"
    ws_installed="$host/etc/systemd/system/nathaya-ws.service"
    printf '# old proxy fixture\n' >> "$legacy_proxy"
    cp "$legacy_proxy" "$work/legacy-proxy"
    cp "$repo/deployment/legacy/nathaya-ws-pre-retirement.service" "$ws_installed"
    : > "$host/state/actions"
    touch "$host/state/retired-still-open"
    expect_failure "$host" 'TCP 8443 masih listening'
    rm "$host/state/retired-still-open"
    cmp -s "$legacy_file" "$repo/deployment/legacy/nathaya-connect$variant.service" || fail 'unit lama tidak dipulihkan'
    [[ -L "$legacy_link" && -f "$legacy_app" && $(cat "$host/state/$legacy_unit") == active ]] || fail 'rollback migrasi tidak lengkap'
    cmp -s "$legacy_proxy" "$work/legacy-proxy" || fail 'rollback tidak memulihkan proxy lama'
    cmp -s "$ws_installed" "$repo/deployment/legacy/nathaya-ws-pre-retirement.service" || fail 'rollback tidak memulihkan WS lama'
    restored_order=$(grep -E '^start nathaya-(connect|haproxy)\.service$' "$host/state/actions" | tail -n 2)
    [[ "$restored_order" == $'start nathaya-connect.service\nstart nathaya-haproxy.service' ]] || fail 'urutan rollback proxy salah'
    run_installer "$host" > "$work/retirement.out"
    [[ ! -e "$legacy_file" && ! -L "$legacy_link" && ! -e "$legacy_app" ]] || fail 'artefak lama belum dihapus'
    [[ $(cat "$host/state/$legacy_unit") == inactive ]] || fail 'unit lama masih aktif'
    [[ $(cat "$legacy_key") == 'do not read or replace' ]] || fail 'kunci lama diubah'
done
printf 'custom unit\n' > "$legacy_file"
expect_failure "$host" 'Benturan'
[[ $(cat "$legacy_file") == 'custom unit' ]] || fail 'unit kustom diubah'
rm -- "$legacy_file"
touch "$host/state/conflict-8443"
expect_failure "$host" 'Benturan TCP 8443'
rm -- "$host/state/conflict-8443"
run_installer "$host" > "$work/retirement-repeat.out"
printf 'OK: help, check, konflik, lock, validasi unit, fresh, reinstall, rollback, versi unit lama/asing, dan hook noninteraktif (mock).\n'
