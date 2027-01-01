#!/usr/bin/env bash
# Sends the sources of a PartnerIT version to the openSUSE Build Service, which builds the packages for openSUSE.
#
# Usage: packaging/rpm/obs.sh X.Y.Z <folder that scripts/srpm.sh made>
#
# With a private SSH key in OBS_SSH_KEY, whose public half the account knows, it asks nothing. Otherwise run it in your own terminal: osc asks for the openSUSE account's password. The password stays in the memory of a container that is
# deleted at the end; it is not saved. Set OBS_USER when the account is not "partnerit".
# The first run creates the project home:<account>:partnerit with openSUSE Tumbleweed and Leap 16.1; every run replaces the sources.
# The state of the builds: https://build.opensuse.org/package/show/home:<account>:partnerit/partnerit
# People install with (Tumbleweed):
#   sudo zypper addrepo https://download.opensuse.org/repositories/home:/<account>:/partnerit/openSUSE_Tumbleweed/home:<account>:partnerit.repo
#   sudo zypper refresh && sudo zypper install partnerit partnerit-core
set -euo pipefail

v="${1:?usage: obs.sh X.Y.Z <folder>}"; v="${v#v}"
dir="$(cd "${2:?usage: obs.sh X.Y.Z <folder>}" && pwd)"
user="${OBS_USER:-partnerit}"
grep -q "^Version: *$v\$" "$dir/sources/partnerit.spec" || { echo "$dir/sources is not version $v. Make it first in the repository: scripts/srpm.sh v$v --out $dir" >&2; exit 1; }
( cd "$dir" && grep ' sources/' SHA256SUMS | sha256sum -c --quiet - )
if [ -n "${OBS_SSH_KEY:-}" ]; then export OBS_SSH_KEY; else
[ -t 0 ] || { echo "Run this in your own terminal: it asks for a password." >&2; exit 2; }
read -rsp "Password of the openSUSE account $user: " OSC_PASSWORD; echo
[ -n "$OSC_PASSWORD" ] || { echo "No password given." >&2; exit 2; }
export OSC_PASSWORD
fi
docker run --rm --name partnerit-obs --tmpfs /root -v "$dir/sources:/in:ro" -e V="$v" -e OSC_USERNAME="$user" -e OSC_PASSWORD -e OBS_SSH_KEY \
  -e OSC_APIURL=https://api.opensuse.org opensuse/tumbleweed:latest bash -euo pipefail -c '
zypper -q --non-interactive install --no-recommends osc git-core openssh-common openssh-clients findutils diffutils >/dev/null
if [ -n "${OBS_SSH_KEY:-}" ]; then
  # osc reads the key from a file (/root is in memory), and asks for a password unless the file has an empty one.
  ( umask 077; mkdir -p /root/.ssh /root/.config/osc; printf "%s\n" "$OBS_SSH_KEY" >/root/.ssh/obs
    printf "[general]\napiurl = %s\n[%s]\nuser = %s\nsshkey = /root/.ssh/obs\npass =\n" "$OSC_APIURL" "$OSC_APIURL" "$OSC_USERNAME" >/root/.config/osc/oscrc )
  unset OBS_SSH_KEY OSC_PASSWORD
fi
prj="home:$OSC_USERNAME:partnerit"
cd /root
osc whois >/dev/null || { echo "The account or the password was refused." >&2; exit 1; }
if ! osc api "/source/$prj/_meta" >/dev/null 2>&1; then
  cat >prj.xml <<EOF
<project name="$prj">
  <title>PartnerIT</title>
  <description>PartnerIT: terminals, remote desktops and a knowledge base for IT administrators and DevOps engineers. https://github.com/PartnerIT-pl/partnerit</description>
  <person userid="$OSC_USERNAME" role="maintainer"/>
  <repository name="openSUSE_Tumbleweed">
    <path project="openSUSE:Factory" repository="snapshot"/>
    <arch>x86_64</arch>
  </repository>
  <repository name="openSUSE_Leap_16.1">
    <path project="openSUSE:Leap:16.1" repository="standard"/>
    <arch>x86_64</arch>
    <arch>aarch64</arch>
  </repository>
</project>
EOF
  osc api -X PUT -T prj.xml "/source/$prj/_meta" >/dev/null
  echo "created the project $prj"
fi
if ! osc api "/source/$prj/partnerit/_meta" >/dev/null 2>&1; then
  echo "<package name=\"partnerit\" project=\"$prj\"><title>PartnerIT</title><description>PartnerIT, the window and the core, built from source.</description></package>" >pkg.xml
  osc api -X PUT -T pkg.xml "/source/$prj/partnerit/_meta" >/dev/null
fi
osc checkout "$prj" partnerit >/dev/null
cd "$prj/partnerit"
find . -maxdepth 1 -type f -delete
cp /in/* .
osc addremove
osc commit -m "PartnerIT $V"
echo "sent; the builds start by themselves: https://build.opensuse.org/package/show/$prj/partnerit"'
