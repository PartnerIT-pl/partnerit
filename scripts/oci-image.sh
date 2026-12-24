#!/usr/bin/env bash
# The container image of the release workflow between the job that builds it and the job that pushes it (release.yml): an
# OCI archive with one image, named by its digest.
#
# Usage:
#   scripts/oci-image.sh digest <archive>
#       Prints the digest of the image (sha256:<64 hex digits>), the one a registry gives it.
#   scripts/oci-image.sh push <archive> <repository>@<digest>
#       Pushes the image by that digest, without a tag. Refuses an archive whose image has another digest. The login is the
#       one of `docker login`.
# Needs skopeo (the runners ubuntu-24.04 have it).
# Exit codes: 0 done, 1 failed or refused, 2 bad usage.
set -euo pipefail

die() { echo "oci-image.sh: $*" >&2; exit 1; }
usage() { echo "usage: scripts/oci-image.sh digest <archive> | push <archive> <repository>@sha256:<digest>" >&2; exit 2; }
command -v skopeo >/dev/null || die "skopeo is missing"

digest_of() { # <archive>
  local d
  [ -s "$1" ] || die "no such archive: $1"
  # The digest of an image is the checksum of its manifest. pipefail: an unreadable archive is an error, not an empty manifest.
  d="$(skopeo inspect --raw "oci-archive:$1" | sha256sum | cut -d' ' -f1)" || die "${1##*/} is not a readable OCI archive"
  echo "sha256:$d"
}

case "${1:-}" in
  digest) [ $# -eq 2 ] || usage; digest_of "$2" ;;
  push)
    [ $# -eq 3 ] && [[ "$3" =~ ^[^@]+@sha256:[0-9a-f]{64}$ ]] || usage
    have="$(digest_of "$2")"
    [ "$have" = "${3#*@}" ] || die "${2##*/} has the digest $have, not ${3#*@}: it is not the image that was built, and it is not pushed"
    # shellcheck disable=SC2086 # PARTNERIT_SKOPEO_OPTIONS is for the test, whose registry has no TLS
    skopeo copy --quiet --preserve-digests ${PARTNERIT_SKOPEO_OPTIONS:-} "oci-archive:$2" "docker://$3" || die "could not push ${3}"
    echo "  pushed $3" ;;
  *) usage ;;
esac
