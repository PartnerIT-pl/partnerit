# PartnerIT built from source: the window (partnerit) and the core (partnerit-core), for Fedora COPR and the openSUSE Build
# Service.
#
# This file is a template: scripts/srpm.sh <version> fills in the words between @ signs and makes the sources next to it.
# The build needs no network. The .rpm files of the project's own DNF repository are not made from this file
# (scripts/release.sh, partnerit-core/Cargo.toml); both have the same names, paths and scripts, so that either upgrades the
# other. Change both together.

%global bd_version @BD_VERSION@
%global bd_commit  @BD_COMMIT@
%global triple     %{_arch}-unknown-linux-gnu

# The core runs only the bd whose checksum is compiled into it (partnerit-app/crates/beads/src/locate.rs), so nothing may
# change a program after the build. The programs are stripped in %%build; rpm's own stripping and its debug packages,
# which would be empty (the release profile makes no debug information), are off.
%global debug_package %{nil}
%global __strip       /bin/true
# Objects for the link-time optimisation of gcc are of no use to rustc's linker run.
%global _lto_cflags   %{nil}

Name:           partnerit
Version:        @VERSION@
Release:        1%{?dist}
Summary:        Terminals, remote desktops and a knowledge base for IT administrators
# PartnerIT itself is AGPL-3.0-only; the rest is what the crates and the page's libraries inside the program ask for (cargo metadata;
# for "A OR B" one of them is chosen).
License:        AGPL-3.0-only AND Apache-2.0 AND BSD-2-Clause AND BSD-3-Clause AND IJG AND ISC AND MIT AND MPL-2.0 AND Unicode-3.0 AND Zlib
URL:            https://github.com/PartnerIT-pl/partnerit
Source0:        %{url}/archive/v%{version}/%{name}-%{version}.tar.gz
Source1:        %{name}-%{version}-crates.tar.zst
Source2:        %{name}-%{version}-npm.tar.zst
Source3:        https://github.com/gastownhall/beads/archive/v%{bd_version}/beads-%{bd_version}.tar.gz
Source4:        beads-%{bd_version}-modules.tar.zst
ExclusiveArch:  x86_64 aarch64

BuildRequires:  binutils
BuildRequires:  cargo
BuildRequires:  cmake
BuildRequires:  desktop-file-utils
BuildRequires:  gcc
BuildRequires:  gcc-c++
BuildRequires:  hicolor-icon-theme
BuildRequires:  make
BuildRequires:  python3
BuildRequires:  rust
BuildRequires:  systemd-rpm-macros
BuildRequires:  zstd
BuildRequires:  pkgconfig(dbus-1)
BuildRequires:  pkgconfig(gtk+-3.0)
BuildRequires:  pkgconfig(javascriptcoregtk-4.1)
BuildRequires:  pkgconfig(libsoup-3.0)
BuildRequires:  pkgconfig(webkit2gtk-4.1)
BuildRequires:  pkgconfig(zlib)
%if 0%{?suse_version}
BuildRequires:  go >= 1.26.5
BuildRequires:  npm-default
%else
BuildRequires:  golang >= 1.26.5
BuildRequires:  /usr/bin/npm
%endif
Requires:       hicolor-icon-theme
# The core can be on another computer (a jumphost), so the window only recommends it.
Recommends:     partnerit-core
# Notes in the desktop database which program takes the end of a Microsoft sign-in (partnerit-entra.desktop).
Recommends:     desktop-file-utils

%description
PartnerIT is a desktop application for IT administrators and DevOps engineers: terminals and SSH sessions, remote desktops
(RDP, VNC), a knowledge base about the systems, and AI agents that work in sessions the person sees, with an approval gate
and an audit log.

This package is the window. Its core, which runs the sessions, is the package partnerit-core, on this computer or on
another one.

%package -n partnerit-core
Summary:        The PartnerIT core: pseudo-terminals, the services and the link to a window
# With the Go modules inside bd (dolthub/fslock is LGPL-3.0 with an exception for linking).
License:        AGPL-3.0-only AND Apache-2.0 AND BSD-2-Clause AND BSD-3-Clause AND IJG AND ISC AND MIT AND MPL-2.0 AND LGPL-3.0-only WITH LGPL-3.0-linking-exception AND Unicode-3.0 AND Unlicense AND WTFPL AND Zlib
# The account phase of PAM for the cores the front listener starts (PAMName= in the units).
Requires:       pam
%if 0%{?suse_version}
# systemd-sysusers makes the user of the front listener; Fedora's rpm makes it itself.
Requires(post): systemd
%endif
# Display sessions for programs with a graphical interface run TigerVNC's Xvnc; without it they are refused with the
# reason.
%if 0%{?suse_version}
Recommends:     xorg-x11-Xvnc
%else
Recommends:     tigervnc-server
%endif
# Sizes a display to its programs.
Recommends:     xrandr
Provides:       bundled(beads) = %{bd_version}

%description -n partnerit-core
The PartnerIT core owns pseudo-terminals, runs the services (SSH, RDP, VNC and web sessions, agents, the approval gate, the
audit log) and serves the link to a PartnerIT window. Install it next to the window, or alone on a jump host, where windows
start it over SSH. It enables no service.

%prep
%setup -q -b 1 -b 2 -b 3 -b 4
mkdir -p .cargo
cat >.cargo/config.toml <<'EOF'
[source.crates-io]
replace-with = "vendored"
[source.vendored]
directory = "vendor/crates"
[net]
offline = true
EOF

%build
export CARGO_HOME="$PWD/.build/cargo" npm_config_cache="$PWD/.build/npm" GOCACHE="$PWD/.build/go"
export GOTOOLCHAIN=local GOPROXY=off GOFLAGS="-mod=vendor -trimpath -buildvcs=false" CGO_ENABLED=1
export CFLAGS="%{optflags}" CXXFLAGS="%{optflags}"
# The release profile of the project, as its own packages are built: Fedora's flags ask for full debug information and one
# code unit, which takes more memory than a builder has.
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
# Compiled into both programs as their version.
export PARTNERIT_VERSION=%{version}
jobs=%{_smp_build_ncpus}

# bd, the issue tracker the core runs, with the flags of its own releases.
pushd ../beads-%{bd_version}
commit=%{bd_commit}
go build -p "$jobs" -tags gms_pure_go -o ../partnerit-%{version}/.build/bd \
  -ldflags "-s -w -X main.Version=%{bd_version} -X main.Build=${commit:0:9} -X main.Commit=$commit -X main.Branch=HEAD" ./cmd/bd
popd
# The manifest has the checksum of the vendor's compiled bd. This package has its own, so the core must be built with that one.
python3 - .build/bd partnerit-app/sidecars/manifest.json %{triple} <<'EOF'
import hashlib, json, sys
program, manifest, triple = sys.argv[1:]
m = json.load(open(manifest))
[entry] = [e for e in m["platforms"][triple] if e["name"] == "bd"]
assert entry["version"] == "%{bd_version}", entry["version"]
entry["binary_sha256"] = hashlib.sha256(open(program, "rb").read()).hexdigest()
json.dump(m, open(manifest, "w"), indent=2)
EOF

cargo_build() { cargo build --release --locked --offline -j "$jobs" --manifest-path partnerit-app/Cargo.toml --target-dir .build/target "$@"; }
cargo_build -p partnerit-core --bin partnerit-core
# The build script of the window wants the core in the place its development builds take it from; no package has that copy.
install -D .build/target/release/partnerit-core partnerit-app/sidecars/bin/partnerit-core-%{triple}

# The page. npm finds each package in its cache by the lock file's integrity value.
npm cache add vendor/npm/*.tgz >/dev/null
npm ci --prefix partnerit-app/ui --offline --ignore-scripts --no-audit --no-fund
npm run build --prefix partnerit-app/ui

# What `tauri build` does with the program. Its bundler also adds a GStreamer plugin, for sound and films among a page's
# own files; the window's page has none.
export TAURI_CONFIG='{"version":"%{version}","bundle":{"externalBin":[]}}'
cargo_build -p partnerit-app --bin partnerit-app --features custom-protocol
strip -s .build/target/release/partnerit-core .build/target/release/partnerit-app

%install
b=%{buildroot}
rel=.build/target/release
install -Dpm755 "$rel/partnerit-app" "$b%{_bindir}/partnerit-app"
install -d "$b%{_datadir}/applications"
sed -e 's/{{exec}}/partnerit-app/' -e 's/{{icon}}/partnerit-app/' packaging/desktop/partnerit.desktop.template >"$b%{_datadir}/applications/partnerit.desktop"
install -pm644 packaging/desktop/partnerit-entra.desktop "$b%{_datadir}/applications/"
icons=partnerit-app/src-tauri/icons
install -Dpm644 "$icons/32x32.png" "$b%{_datadir}/icons/hicolor/32x32/apps/partnerit-app.png"
install -Dpm644 "$icons/128x128.png" "$b%{_datadir}/icons/hicolor/128x128/apps/partnerit-app.png"
install -Dpm644 "$icons/128x128@2x.png" "$b%{_datadir}/icons/hicolor/256x256@2/apps/partnerit-app.png"

p=partnerit-core/packaging
priv="$b%{_prefix}/lib/partnerit-core"
install -Dpm755 "$rel/partnerit-core" "$b%{_bindir}/partnerit-core"
install -Dpm755 .build/bd "$priv/sidecars/bin/%{triple}/bd"
install -Dpm755 $p/restart-cores.sh "$priv/restart-cores"
install -Dpm644 $p/core.toml "$b%{_sysconfdir}/partnerit-core/core.toml"
# The file names the documentation folder, which is another one on openSUSE.
sed -i 's|/usr/share/doc/partnerit-core/|%{_docdir}/partnerit-core/|' "$b%{_sysconfdir}/partnerit-core/core.toml"
install -Dpm644 $p/needrestart.conf "$b%{_sysconfdir}/needrestart/conf.d/partnerit-core.conf"
install -d "$b%{_unitdir}"
install -pm644 $p/partnerit-core-front.service $p/partnerit-core@.service $p/partnerit-core-account@.service "$b%{_unitdir}/"
install -Dpm644 $p/partnerit-core-front.rules "$b%{_datadir}/polkit-1/rules.d/50-partnerit-core-front.rules"
install -Dpm644 $p/partnerit-core-front.sysusers "$b%{_sysusersdir}/partnerit-core-front.conf"
install -Dpm644 $p/pam/fedora "$b%{_prefix}/lib/pam.d/partnerit-core"
%if 0%{?suse_version}
# openSUSE's account stack in place of Fedora's.
sed -i 's/^account  include   password-auth$/account  include   common-account/' "$b%{_prefix}/lib/pam.d/partnerit-core"
grep -q '^account  include   common-account$' "$b%{_prefix}/lib/pam.d/partnerit-core"
%endif
install -d .build/licenses/beads
cp -p ../beads-%{bd_version}/LICENSE ../beads-%{bd_version}/THIRD_PARTY_LICENSES .build/licenses/beads/
# The licences of the Go modules inside bd, which ask for their text in every copy.
( cd ../beads-%{bd_version}/vendor
  find . -type f \( -iname 'LICENSE*' -o -iname 'LICENCE*' -o -iname 'COPYING*' -o -iname 'UNLICENSE*' -o -iname 'NOTICE*' \) ! -name '*.go' | LC_ALL=C sort |
    while read -r f; do printf '\n==== %%s\n\n' "${f#./}"; cat "$f"; echo; done ) >.build/licenses/beads/MODULE_LICENSES

%check
b=%{buildroot}
desktop-file-validate "$b%{_datadir}"/applications/*.desktop
[ "$("$b%{_bindir}/partnerit-core" --version)" = "partnerit-core %{version}" ]
# The packaged bd is the one the packaged core accepts, whatever rpm did to the files after they were installed.
bd="$b%{_prefix}/lib/partnerit-core/sidecars/bin/%{triple}/bd"
grep -qaF "$(sha256sum "$bd" | cut -d' ' -f1)" "$b%{_bindir}/partnerit-core"
"$bd" version | grep -F 'bd version %{bd_version} '

%post -n partnerit-core
# The user of the front listener, whose units stay disabled. On an upgrade ($1 is 2 or more) the running cores are
# restarted once the package manager has ended; see restart-cores.
systemd-sysusers partnerit-core-front.conf || :
[ -d /run/systemd/system ] && systemctl daemon-reload || :
if [ "$1" -ge 2 ] 2>/dev/null && [ -x %{_prefix}/lib/partnerit-core/restart-cores ]; then %{_prefix}/lib/partnerit-core/restart-cores || :; fi

%files
%license LICENSE
%doc THIRD_PARTY_NOTICES
%{_bindir}/partnerit-app
%{_datadir}/applications/partnerit.desktop
%{_datadir}/applications/partnerit-entra.desktop
%{_datadir}/icons/hicolor/*/apps/partnerit-app.png

%files -n partnerit-core
%license LICENSE .build/licenses/beads
%doc THIRD_PARTY_NOTICES partnerit-core/packaging/jumphost.md
%{_bindir}/partnerit-core
%{_prefix}/lib/partnerit-core
%dir %{_sysconfdir}/partnerit-core
%config(noreplace) %{_sysconfdir}/partnerit-core/core.toml
%dir %{_sysconfdir}/needrestart
%dir %{_sysconfdir}/needrestart/conf.d
%config(noreplace) %{_sysconfdir}/needrestart/conf.d/partnerit-core.conf
%{_unitdir}/partnerit-core-front.service
%{_unitdir}/partnerit-core@.service
%{_unitdir}/partnerit-core-account@.service
# Fedora's pam reads this folder but does not own it.
%dir %{_prefix}/lib/pam.d
%{_prefix}/lib/pam.d/partnerit-core
%{_sysusersdir}/partnerit-core-front.conf
%dir %{_datadir}/polkit-1
%dir %{_datadir}/polkit-1/rules.d
%{_datadir}/polkit-1/rules.d/50-partnerit-core-front.rules

%changelog
* @CHANGELOG_DATE@ PartnerIT - @VERSION@-1
- Release @VERSION@, see https://github.com/PartnerIT-pl/partnerit/releases/tag/v@VERSION@
