# Example shop

- **Kind:** system `33333333-3333-4333-8333-333333333333` with 2 host(s)
- **Role:** Web shop of the example company
- **Area:** web
- **State as of 2026-12-08.** Read from the system by the application's read-only collectors over its guarded terminal channel: 24 collector run(s) on db-example-1, web-example-1 between 2026-12-07 and 2026-12-08; each value names its source (`S1`, `S2`, …, listed under "Sources" with the exact command).
- Values marked "to be confirmed" were read but could not be checked.

## Nodes

| Host | Identifier | Operating system | Kernel release | Processors | Memory | Last collection |
|---|---|---|---|---|---|---|
| db-example-1 | `22222222` | Rocky Linux 9.9 (Blue Onyx) | 6.12.0-1-example | 4 | 7.8 GiB | 2026-12-07 |
| web-example-1 | `11111111` | Debian GNU/Linux 12 (bookworm) | 6.1.0-99-amd64 | 2 | 3.8 GiB | 2026-12-08 |

## Identification

### db-example-1

| Item | Value | Source |
|---|---|---|
| Host name | partnerit-kb-live | S5 |
| Operating system | Rocky Linux 9.9 (Blue Onyx) | S5 |
| OS name | Rocky Linux | S5 |
| OS version | 9.9 | S5 |
| OS version (full) | 9.9 (Blue Onyx) | S5 |
| OS identifier | rocky | S5 |
| Related distributions | rhel centos fedora | S5 |
| Platform | platform:el9 | S5 |
| Kernel | Linux | S5 |
| Kernel release | 6.12.0-1-example | S5 |
| Architecture | x86_64 | S5 |
| Virtualisation | docker | S5 |
| Boot time (UTC) | 2026-11-30T00:53:20Z | S5 |
| Time zone | Etc/UTC | S5 |

### web-example-1

| Item | Value | Source |
|---|---|---|
| Host name | web-example-1 | S17 |
| FQDN | web-example-1.example.net | S17 |
| Operating system | Debian GNU/Linux 12 (bookworm) | S17 |
| OS name | Debian GNU/Linux | S17 |
| OS version | 12 | S17 |
| OS version (full) | 12 (bookworm) | S17 |
| Code name | bookworm | S17 |
| OS identifier | debian | S17 |
| Kernel | Linux | S17 |
| Kernel release | 6.1.0-99-amd64 | S17 |
| Architecture | x86_64 | S17 |
| Virtualisation | kvm | S17 |
| Boot time (UTC) | 2026-11-30T00:53:20Z | S17 |
| Time zone | Europe/Example | S17 |

## Resources

### db-example-1

| Item | Value | Source |
|---|---|---|
| Hardware vendor | QEMU | S5 |
| Hardware model | Standard PC (Q35 + ICH9, 2009) | S5 |
| Processors | 4 | S10 |
| Processor model | Example Virtual CPU @ 2.00GHz | S10 |
| Memory | 7.8 GiB | S10 |
| Swap | 2.0 GiB | S10 |

### web-example-1

| Item | Value | Source |
|---|---|---|
| Hardware vendor | QEMU | S17 |
| Hardware model | Standard PC (i440FX + PIIX, 1996) | S17 |
| Processors | 2 | S22 |
| Processor model | Example Virtual CPU @ 2.00GHz | S22 |
| Memory | 3.8 GiB | S22 |
| Swap | 1024.0 MiB | S22 |

## Storage

### db-example-1

**File systems**

| Mount point | Device | Type | Size | Used | Source |
|---|---|---|---|---|---|
| / | overlay | overlay | 39.2 GiB | 24 % | S10 |
| /etc/hosts | /dev/vda1 | ext4 | 39.2 GiB | 24 % | S10 |

**Disks**

| Disk | Size | Source |
|---|---|---|
| vda | 40.0 GiB | S10 |
| vdb | 10.0 GiB | S10 |

### web-example-1

**File systems**

| Mount point | Device | Type | Size | Used | Source |
|---|---|---|---|---|---|
| / | /dev/vda1 | ext4 | 19.6 GiB | 32 % | S22 |
| /backup | tank/backup | zfs | 96.0 GiB | 2 % | S22 |
| /srv/data | /dev/vdb1 | xfs | 50.0 GiB | 19 % | S22 |

**Disks**

| Disk | Size | Source |
|---|---|---|
| vda | 20.0 GiB | S22 |
| vdb | 50.0 GiB | S22 |

**ZFS pools**

| Pool | Size | Used | Health | Source |
|---|---|---|---|---|
| tank | 100.0 GiB | 1 % | ONLINE | S22 |

**LVM volume groups**

| Volume group | Size | Free | Source |
|---|---|---|---|
| vg0 | 50.0 GiB | 10.0 GiB | S19 |

**LVM logical volumes**

| Volume | Size | Source |
|---|---|---|
| vg0/data | 40.0 GiB | S19 |

## Network and addresses

### db-example-1

| Item | Value | Source |
|---|---|---|
| Interfaces | eth0 | S8 |
| IPv4 addresses (interface not read) | 172.17.0.2 | S8 |
| Default route (IPv4) | 172.17.0.1 (eth0) | S8 |
| DNS servers | 172.17.0.1 | S8 |
| DNS search domains | example.test | S8 |

### web-example-1

| Item | Value | Source |
|---|---|---|
| Interfaces | ens3, ens4 | S20 |
| Default route (IPv4) | 192.0.2.1 (ens3) | S20 |
| DNS servers | 192.0.2.53, 2001:db8::53 | S20 |
| DNS search domains | example.net | S20 |

**Addresses per interface**

| Interface | IPv4 | IPv6 | Source |
|---|---|---|---|
| ens3 | 192.0.2.10/24 | 2001:db8:10::10/64 | S20 |
| ens4 | 198.51.100.10/24 |  | S20 |

## Listening ports

### web-example-1

| Port | Addresses | Program | Source |
|---|---|---|---|
| tcp/22 | 0.0.0.0, :: | sshd | S18 |
| tcp/80 | 0.0.0.0 | nginx | S18 |
| tcp/443 | 0.0.0.0 | nginx | S18 |
| tcp/5432 | 127.0.0.1 |  | S18 |
| udp/53 | 192.0.2.10 |  | S18 |

## Software

### db-example-1

| Item | Value | Source |
|---|---|---|
| Package manager | rpm | S9 |
| Installed packages | 120 | S9 |

**Notable packages**

| Package | Version | Source |
|---|---|---|
| bash | 5.1.8-9.el9 | S9 |
| glibc | 2.34-290.el9_9 | S9 |
| openssl | 3.5.9-1.el9_9 | S9 |

### web-example-1

| Item | Value | Source |
|---|---|---|
| Package manager | dpkg | S21 |
| Installed packages | 612 | S21 |

**Notable packages**

| Package | Version | Source |
|---|---|---|
| bash | 5.2.15-2+b7 | S21 |
| libc6 | 2.36-9+deb12u9 | S21 |
| nginx | 1.22.1-9+deb12u1 | S21 |
| openssh-server | 1:9.2p1-2+deb12u4 | S21 |
| postgresql-15 | 15.10-0+deb12u1 | S21 |

## Services

### web-example-1

| Service | State | Enabled at boot | Source |
|---|---|---|---|
| cron.service | running | yes | S23 |
| nginx.service | running | yes | S23 |
| postgresql@15-main.service | running |  | S23 |
| ssh.service | running | yes | S23 |
| unattended-upgrades.service |  | yes | S23 |

## Containers

### web-example-1

| Item | Value | Source |
|---|---|---|
| Container tools | docker | S14 |
| `container.docker.image_count` | 7 | S14 |

| Container | Image | State | Tool | Source |
|---|---|---|---|---|
| nightly-report | example/report:2.1 | exited | docker | S14 |
| web-proxy | nginx:1.27 | running | docker | S14 |

## Access and identity

### db-example-1

| Item | Value | Source |
|---|---|---|
| Accounts with a login shell | 1 | S1 |

**Administrator groups**

| Group | Members | Source |
|---|---|---|
| wheel | 0 | S1 |

### web-example-1

| Item | Value | Source |
|---|---|---|
| Accounts with a login shell | 3 | S13 |

**Administrator groups**

| Group | Members | Source |
|---|---|---|
| sudo | 2 | S13 |

## Updates

### web-example-1

| Item | Value | Source |
|---|---|---|
| Pending updates | 4 (to be confirmed) | S24 |
| Counted from | apt cache | S24 |

## Firewall

### db-example-1

| Item | Value | Source |
|---|---|---|
| Firewall tools installed | none | S3 |

### web-example-1

| Item | Value | Source |
|---|---|---|
| Firewall tools installed | nft, iptables | S15 |
| Active firewall services | nftables | S15 |
| nftables rules | 12 (to be confirmed) | S16 |
| iptables rules | 0 | S16 |

## To be confirmed

Read, but the meaning could not be checked (an unknown output format, a cache that may be old, an inference from indirect signs):

- web-example-1: `firewall.nft_rule_count` = 12 (S16)
- web-example-1: `updates.pending_count` = 4 (S24)

## Sources

The date is the collector's last run; a run that was cut or failed is not complete and marks nothing gone.

- **S1** `linux.accounts` on db-example-1, last run 2026-12-07: `echo '== login-shells'; awk -F: '$7 ~ /(sh|fish)$/ {n++} END {print n+0}' /etc/passwd; echo '== admin-groups'; getent group sudo wheel admin 2>/dev/null | awk -F: '{print $1, ($4 == "" ? 0 : split($4, m, ","))}'; echo '== end'`
- **S2** `linux.containers` on db-example-1, last run 2026-12-07: `if command -v docker >/dev/null 2>&1; then echo '== docker'; docker ps -a --format '{{.Names}}\t{{.Image}}\t{{.State}}' 2>&1 | head -n 500; echo '== docker-images'; docker images -q 2>&1 | head -n 5000 | wc -l; fi; if command -v podman >/dev/null 2>&1; then echo '== podman'; podman ps -a --format '{{.Names}}\t{{.Image}}\t{{.State}}' 2>&1 | head -n 500; echo '== podman-images'; podman images -q 2>&1 | head -n 5000 | wc -l; fi; echo '== end'`
- **S3** `linux.firewall` on db-example-1, last run 2026-12-07: `echo '== tools'; for t in firewall-cmd ufw nft iptables; do command -v $t >/dev/null 2>&1 && echo $t; done; echo '== active'; test -d /run/systemd/system && systemctl is-active firewalld ufw nftables iptables 2>/dev/null; echo '== end'`
- **S4** `linux.firewall-rules` on db-example-1, last run 2026-12-07: `echo '== nft'; command -v nft >/dev/null 2>&1 && nft list ruleset 2>/dev/null | grep -c -E '(accept|drop|reject|jump|goto|return)$'; echo '== iptables'; command -v iptables >/dev/null 2>&1 && iptables -S 2>/dev/null | grep -c '^-A'; echo '== end'`
- **S5** `linux.identity` on db-example-1, last run 2026-12-07: `echo '== os-release'; cat /etc/os-release 2>/dev/null; echo '== uname'; uname -s -r -m; echo '== hostname'; uname -n; echo '== fqdn'; hostname -f 2>/dev/null; echo '== virt'; systemd-detect-virt 2>/dev/null; echo '== dmi'; cat /sys/class/dmi/id/sys_vendor /sys/class/dmi/id/product_name 2>/dev/null; echo '== container'; test -e /.dockerenv && echo docker; test -e /run/.containerenv && echo podman; echo '== btime'; grep '^btime' /proc/stat; echo '== timezone'; cat /etc/timezone 2>/dev/null || readlink /etc/localtime; echo '== end'`
- **S6** `linux.listening` on db-example-1, last run 2026-12-07: `echo '== tcp'; awk '$4 == "0A"' /proc/net/tcp /proc/net/tcp6 2>/dev/null; echo '== udp'; awk '$4 == "07"' /proc/net/udp /proc/net/udp6 2>/dev/null; echo '== sockets'; find /proc/[0-9]*/fd -lname 'socket:*' -printf '%h %l\n' 2>/dev/null; echo '== comm'; grep -H '' /proc/[0-9]*/comm 2>/dev/null; echo '== end'`
- **S7** `linux.lvm` on db-example-1, last run 2026-12-07: `echo '== vgs'; vgs --noheadings --units b --nosuffix --separator '|' -o vg_name,vg_size,vg_free 2>/dev/null; echo '== lvs'; lvs --noheadings --units b --nosuffix --separator '|' -o lv_name,vg_name,lv_size 2>/dev/null; echo '== end'`
- **S8** `linux.network` on db-example-1, last run 2026-12-07: `echo '== ip-addr'; ip -o addr show 2>/dev/null; echo '== interfaces'; ls /sys/class/net; echo '== fib'; command -v ip >/dev/null 2>&1 || cat /proc/net/fib_trie 2>/dev/null; echo '== inet6'; cat /proc/net/if_inet6 2>/dev/null; echo '== route'; awk '$2 == "00000000"' /proc/net/route 2>/dev/null; echo '== resolv'; grep -E '^(nameserver|search|domain)[[:space:]]' /etc/resolv.conf 2>/dev/null; echo '== end'`
- **S9** `linux.packages` on db-example-1, last run 2026-12-07: `re='^(nginx|nginx-core|nginx-full|apache2|httpd|apache24|haproxy|varnish|lighttpd|caddy|tomcat[0-9]*|postgresql|postgresql-[0-9.]+|postgresql[0-9]+|postgresql[0-9]+-server|postgresql-server|mysql-server|mysql-community-server|mysql[0-9]+-server|mariadb-server|mariadb[0-9]+-server|redis|redis-server|valkey|mongodb-org-server|memcached|rabbitmq-server|elasticsearch|opensearch|docker-ce|docker[.]io|docker|containerd|containerd[.]io|podman|cri-o|kubelet|k3s|openssh-server|openssh|openssh-portable|bind9|bind|bind9[0-9]*|unbound|dnsmasq|postfix|exim4-daemon-heavy|exim4-daemon-light|exim|dovecot-core|dovecot|php[0-9.]*-fpm|php-fpm|php[0-9]+|nodejs|node|samba|samba4[0-9]*|nfs-kernel-server|nfs-utils|zabbix-agent|zabbix-agent2|zabbix[0-9]*-agent|prometheus-node-exporter|node_exporter|openvpn|wireguard-tools|keepalived|pacemaker|corosync|squid|openssl|systemd|libc6|glibc|bash|sudo|coreutils)$'; echo '== dpkg'; command -v dpkg-query >/dev/null 2>&1 && dpkg-query -W -f='${db:Status-Abbrev}\t${Package}\t${Version}\n' 2>/dev/null | awk -F'\t' -v re="$re" '$1 ~ /^ii/ {n++; if ($2 ~ re) print "pkg\t" $2 "\t" $3} END {print "count\t" n+0}'; echo '== rpm'; command -v rpm >/dev/null 2>&1 && rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\n' 2>/dev/null | awk -F'\t' -v re="$re" '$1 != "gpg-pubkey" {n++; if ($1 ~ re) print "pkg\t" $1 "\t" $2} END {print "count\t" n+0}'; echo '== apk'; command -v apk >/dev/null 2>&1 && apk info 2>/dev/null | awk 'END {print "count\t" NR}'; echo '== pacman'; command -v pacman >/dev/null 2>&1 && pacman -Q 2>/dev/null | awk -v re="$re" '{n++; if ($1 ~ re) print "pkg\t" $1 "\t" $2} END {print "count\t" n+0}'; echo '== end'`
- **S10** `linux.resources` on db-example-1, last run 2026-12-07: `echo '== nproc'; nproc; echo '== meminfo'; grep -E '^(MemTotal|SwapTotal):' /proc/meminfo; echo '== cpu'; grep -m1 '^model name' /proc/cpuinfo; echo '== df'; df -P -T -k 2>/dev/null; echo '== lsblk'; lsblk -b -d -n -o NAME,SIZE,TYPE 2>/dev/null; echo '== zpool'; zpool list -H -p -o name,size,alloc,free,health 2>/dev/null; echo '== end'`
- **S11** `linux.services` on db-example-1, last run 2026-12-07: `if test -d /run/systemd/system; then echo '== running'; systemctl list-units --type=service --state=running --no-legend --no-pager --plain 2>/dev/null; echo '== enabled'; systemctl list-unit-files --type=service --state=enabled --no-legend --no-pager 2>/dev/null; else echo '== no-systemd'; fi; echo '== end'`
- **S12** `linux.updates` on db-example-1, last run 2026-12-07: `if command -v apt >/dev/null 2>&1; then echo '== apt'; LC_ALL=C apt list --upgradable 2>/dev/null | grep -c upgradable; elif command -v dnf >/dev/null 2>&1; then echo '== dnf'; LC_ALL=C dnf -q -C check-update 2>/dev/null | grep -c -E '^[[:alnum:]]'; fi; echo '== end'`
- **S13** `linux.accounts` on web-example-1, last run 2026-12-08: `echo '== login-shells'; awk -F: '$7 ~ /(sh|fish)$/ {n++} END {print n+0}' /etc/passwd; echo '== admin-groups'; getent group sudo wheel admin 2>/dev/null | awk -F: '{print $1, ($4 == "" ? 0 : split($4, m, ","))}'; echo '== end'`
- **S14** `linux.containers` on web-example-1, last run 2026-12-08: `if command -v docker >/dev/null 2>&1; then echo '== docker'; docker ps -a --format '{{.Names}}\t{{.Image}}\t{{.State}}' 2>&1 | head -n 500; echo '== docker-images'; docker images -q 2>&1 | head -n 5000 | wc -l; fi; if command -v podman >/dev/null 2>&1; then echo '== podman'; podman ps -a --format '{{.Names}}\t{{.Image}}\t{{.State}}' 2>&1 | head -n 500; echo '== podman-images'; podman images -q 2>&1 | head -n 5000 | wc -l; fi; echo '== end'`
- **S15** `linux.firewall` on web-example-1, last run 2026-12-08: `echo '== tools'; for t in firewall-cmd ufw nft iptables; do command -v $t >/dev/null 2>&1 && echo $t; done; echo '== active'; test -d /run/systemd/system && systemctl is-active firewalld ufw nftables iptables 2>/dev/null; echo '== end'`
- **S16** `linux.firewall-rules` on web-example-1, last run 2026-12-08: `echo '== nft'; command -v nft >/dev/null 2>&1 && nft list ruleset 2>/dev/null | grep -c -E '(accept|drop|reject|jump|goto|return)$'; echo '== iptables'; command -v iptables >/dev/null 2>&1 && iptables -S 2>/dev/null | grep -c '^-A'; echo '== end'`
- **S17** `linux.identity` on web-example-1, last run 2026-12-08: `echo '== os-release'; cat /etc/os-release 2>/dev/null; echo '== uname'; uname -s -r -m; echo '== hostname'; uname -n; echo '== fqdn'; hostname -f 2>/dev/null; echo '== virt'; systemd-detect-virt 2>/dev/null; echo '== dmi'; cat /sys/class/dmi/id/sys_vendor /sys/class/dmi/id/product_name 2>/dev/null; echo '== container'; test -e /.dockerenv && echo docker; test -e /run/.containerenv && echo podman; echo '== btime'; grep '^btime' /proc/stat; echo '== timezone'; cat /etc/timezone 2>/dev/null || readlink /etc/localtime; echo '== end'`
- **S18** `linux.listening` on web-example-1, last run 2026-12-08: `echo '== tcp'; awk '$4 == "0A"' /proc/net/tcp /proc/net/tcp6 2>/dev/null; echo '== udp'; awk '$4 == "07"' /proc/net/udp /proc/net/udp6 2>/dev/null; echo '== sockets'; find /proc/[0-9]*/fd -lname 'socket:*' -printf '%h %l\n' 2>/dev/null; echo '== comm'; grep -H '' /proc/[0-9]*/comm 2>/dev/null; echo '== end'`
- **S19** `linux.lvm` on web-example-1, last run 2026-12-08: `echo '== vgs'; vgs --noheadings --units b --nosuffix --separator '|' -o vg_name,vg_size,vg_free 2>/dev/null; echo '== lvs'; lvs --noheadings --units b --nosuffix --separator '|' -o lv_name,vg_name,lv_size 2>/dev/null; echo '== end'`
- **S20** `linux.network` on web-example-1, last run 2026-12-08: `echo '== ip-addr'; ip -o addr show 2>/dev/null; echo '== interfaces'; ls /sys/class/net; echo '== fib'; command -v ip >/dev/null 2>&1 || cat /proc/net/fib_trie 2>/dev/null; echo '== inet6'; cat /proc/net/if_inet6 2>/dev/null; echo '== route'; awk '$2 == "00000000"' /proc/net/route 2>/dev/null; echo '== resolv'; grep -E '^(nameserver|search|domain)[[:space:]]' /etc/resolv.conf 2>/dev/null; echo '== end'`
- **S21** `linux.packages` on web-example-1, last run 2026-12-08: `re='^(nginx|nginx-core|nginx-full|apache2|httpd|apache24|haproxy|varnish|lighttpd|caddy|tomcat[0-9]*|postgresql|postgresql-[0-9.]+|postgresql[0-9]+|postgresql[0-9]+-server|postgresql-server|mysql-server|mysql-community-server|mysql[0-9]+-server|mariadb-server|mariadb[0-9]+-server|redis|redis-server|valkey|mongodb-org-server|memcached|rabbitmq-server|elasticsearch|opensearch|docker-ce|docker[.]io|docker|containerd|containerd[.]io|podman|cri-o|kubelet|k3s|openssh-server|openssh|openssh-portable|bind9|bind|bind9[0-9]*|unbound|dnsmasq|postfix|exim4-daemon-heavy|exim4-daemon-light|exim|dovecot-core|dovecot|php[0-9.]*-fpm|php-fpm|php[0-9]+|nodejs|node|samba|samba4[0-9]*|nfs-kernel-server|nfs-utils|zabbix-agent|zabbix-agent2|zabbix[0-9]*-agent|prometheus-node-exporter|node_exporter|openvpn|wireguard-tools|keepalived|pacemaker|corosync|squid|openssl|systemd|libc6|glibc|bash|sudo|coreutils)$'; echo '== dpkg'; command -v dpkg-query >/dev/null 2>&1 && dpkg-query -W -f='${db:Status-Abbrev}\t${Package}\t${Version}\n' 2>/dev/null | awk -F'\t' -v re="$re" '$1 ~ /^ii/ {n++; if ($2 ~ re) print "pkg\t" $2 "\t" $3} END {print "count\t" n+0}'; echo '== rpm'; command -v rpm >/dev/null 2>&1 && rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\n' 2>/dev/null | awk -F'\t' -v re="$re" '$1 != "gpg-pubkey" {n++; if ($1 ~ re) print "pkg\t" $1 "\t" $2} END {print "count\t" n+0}'; echo '== apk'; command -v apk >/dev/null 2>&1 && apk info 2>/dev/null | awk 'END {print "count\t" NR}'; echo '== pacman'; command -v pacman >/dev/null 2>&1 && pacman -Q 2>/dev/null | awk -v re="$re" '{n++; if ($1 ~ re) print "pkg\t" $1 "\t" $2} END {print "count\t" n+0}'; echo '== end'`
- **S22** `linux.resources` on web-example-1, last run 2026-12-08: `echo '== nproc'; nproc; echo '== meminfo'; grep -E '^(MemTotal|SwapTotal):' /proc/meminfo; echo '== cpu'; grep -m1 '^model name' /proc/cpuinfo; echo '== df'; df -P -T -k 2>/dev/null; echo '== lsblk'; lsblk -b -d -n -o NAME,SIZE,TYPE 2>/dev/null; echo '== zpool'; zpool list -H -p -o name,size,alloc,free,health 2>/dev/null; echo '== end'`
- **S23** `linux.services` on web-example-1, last run 2026-12-08: `if test -d /run/systemd/system; then echo '== running'; systemctl list-units --type=service --state=running --no-legend --no-pager --plain 2>/dev/null; echo '== enabled'; systemctl list-unit-files --type=service --state=enabled --no-legend --no-pager 2>/dev/null; else echo '== no-systemd'; fi; echo '== end'`
- **S24** `linux.updates` on web-example-1, last run 2026-12-08: `if command -v apt >/dev/null 2>&1; then echo '== apt'; LC_ALL=C apt list --upgradable 2>/dev/null | grep -c upgradable; elif command -v dnf >/dev/null 2>&1; then echo '== dnf'; LC_ALL=C dnf -q -C check-update 2>/dev/null | grep -c -E '^[[:alnum:]]'; fi; echo '== end'`

<!-- partnerit-kb:notes - the facts above are regenerated from the fact store; the notes below are rendered from the notes record (notes.jsonl), which keeps every note; add notes with kb_note, text typed here by hand is not kept -->

## Notes

Observations and conclusions recorded by people and agents, kept apart from the facts above.

- 2026-12-08 · observation · `claude:conv-example` — Both hosts are backed up nightly.  
  Seen: the backup tool's job list. Note `<note>`.

### Notes on web-example-1

- 2026-12-08 · observation · `claude:conv-example` — The shop's checkout answers on port 443 behind nginx.  
  Seen: opened the checkout page from the office network. Facts: `net.listen[tcp/443].process`. Note `<note>`.
- 2026-12-08 · conclusion · `claude:conv-example` — PostgreSQL serves only this host.  
  Rests on: it listens on 127.0.0.1 only. Facts: `net.listen[tcp/5432].addresses`. Note `<note>`.
