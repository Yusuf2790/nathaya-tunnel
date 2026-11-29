#!/usr/bin/env bash
# Helpers inside the dashboard installer transaction; not an entry point.

select_ssh_module() {
    managed_units=("$service" "$timer")
    staged_deployment=("${deploy_files[@]}")
    check_parent_dirs "$unit_dir/$ssh_service"
    check_parent_dirs "$ssh_link"
    if exists "$unit_dir/$ssh_service"; then
        [[ -f "$unit_dir/$ssh_service" && ! -L "$unit_dir/$ssh_service" ]] && owned "$unit_dir/$ssh_service" &&
            cmp -s -- "$unit_dir/$ssh_service" "$source_dir/deployment/$ssh_service" || conflict "$unit_dir/$ssh_service"
    fi
    if exists "$ssh_link"; then
        [[ -L "$ssh_link" && -f "$unit_dir/$ssh_service" ]] && owned "$ssh_link" &&
            [[ $(readlink -f -- "$ssh_link") == "$unit_dir/$ssh_service" ]] || conflict "$ssh_link"
    fi
    managed_units+=("$ssh_service")
    staged_deployment+=("deployment/$ssh_service")
}

read_ssh_ports() {
    local -a fields=()
    ssh_ports=(109); fresh_ports=0
    check_parent_dirs "$ssh_ports_file"
    if exists "$ssh_ports_file"; then
        [[ -f "$ssh_ports_file" && ! -L "$ssh_ports_file" ]] && owned "$ssh_ports_file" || conflict "$ssh_ports_file"
        ssh_ports=()
        while read -ra fields || (( ${#fields[@]} )); do ssh_ports+=("${fields[@]}"); done < "$ssh_ports_file"
    elif [[ ! -f "$unit_dir/$ssh_service" && ! -f "$target/menu.sh" ]] && ! exists "$wrapper"; then
        ssh_ports=(109 143); fresh_ports=1
    fi
    case "${ssh_ports[*]}" in 109|'109 143'|'143 109') ;; *) die "port tidak valid: $ssh_ports_file (gunakan 109 atau 109 143)" ;; esac
    ssh_ports_display=${ssh_ports[*]}
}

check_ssh_ports() {
    local port
    read_ssh_ports
    for port in "${ssh_ports[@]}"; do check_listener "$port" "$ssh_service" "${1:-0}"; done
}

ssh_dependencies() {
    if [[ ! -x /usr/sbin/dropbear || ! -x /usr/bin/dropbearkey ]]; then packages+=(dropbear-bin); fi
    [[ -x /usr/bin/bwrap ]] || packages+=(bubblewrap)
    [[ -x /usr/bin/openssl ]] || packages+=(openssl)
    "$python_bin" -IB -c 'from cryptography.hazmat.primitives.ciphers.aead import AESGCM' >/dev/null 2>&1 ||
        packages+=(python3-cryptography)
    return 0
}

ssh_banner_needs_install() {
    if ! exists "$ssh_banner_file"; then return 0; fi
    # A fresh Debian/Ubuntu host can have the stock base-files conffile.
    # Preserve existing banners on upgrades and anything not known to be stock.
    if exists "$target/menu.sh" || exists "$wrapper" || exists "$unit_dir/$ssh_service"; then return 1; fi
    [[ -f "$ssh_banner_file" && ! -L "$ssh_banner_file" ]] && owned "$ssh_banner_file" || return 1
    [[ $(stat -c '%a' -- "$ssh_banner_file") == 644 ]] || return 1
    if (( local_uid == 0 )); then [[ $(stat -c '%g' -- "$ssh_banner_file") == 0 ]] || return 1; fi
    local conffiles path hash extra current
    conffiles=$(dpkg-query -W -f='${Conffiles}\n' base-files 2>/dev/null) || return 1
    while read -r path hash extra; do
        [[ "$path" == /etc/issue.net && "$hash" =~ ^[a-f0-9]{32}$ && -z "$extra" ]] || continue
        current=$(md5sum -- "$ssh_banner_file") || return 1
        [[ "${current%% *}" == "$hash" ]]
        return $?
    done <<< "$conffiles"
    return 1
}

stage_ssh_outputs() {
    if ssh_banner_needs_install; then
        check_parent_dirs "$ssh_banner_file"
        local -a banner_owner=()
        if (( local_uid == 0 )); then banner_owner=(-o 0 -g 0); fi
        install -m 0644 "${banner_owner[@]}" -- "$source_dir/deployment/ssh-banner.html" "$stage/issue.net" ||
            die 'gagal menyiapkan banner SSH'
        inputs+=("$stage/issue.net"); outputs+=("$ssh_banner_file")
    fi
    if (( fresh_ports )); then
        printf '109 143\n' > "$stage/ssh-ports.conf"
        inputs+=("$stage/ssh-ports.conf"); outputs+=("$ssh_ports_file")
    fi
    inputs+=("$stage/deployment/$ssh_service")
    outputs+=("$unit_dir/$ssh_service")
    if ! exists "$ssh_link"; then
        ln -s -- "../$ssh_service" "$stage/ssh-link" || die 'tidak dapat menyiapkan symlink Dropbear'
        inputs+=("$stage/ssh-link")
        outputs+=("$ssh_link")
    fi
}

activate_ssh_unit() {
    unit_action start "$ssh_service" || die "gagal memulai $ssh_service"
    [[ $(unit_property "$ssh_service" UnitFileState) == enabled &&
        $(unit_property "$ssh_service" ActiveState) == active ]] || die "$ssh_service belum enabled/active"
}
