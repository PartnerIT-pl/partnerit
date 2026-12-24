# shellcheck shell=bash
# Sourced by scripts/repos.sh, scripts/arch.sh and scripts/aur.sh: the container image their tools run in.
#
# The Dockerfiles name their base image by digest, so a build starts from the bytes that were reviewed. The packages in the
# image are upgraded and installed when it is built, from the distribution's signed repositories, so their security updates
# do not wait for a new digest. A GitHub Actions runner has no image and builds it in every run; a workstation keeps the
# image, so it is rebuilt here when the Dockerfile changed and once a month.
#
# Renewing a base image (when the distribution publishes a new one, or when a build fails because the old one is too old
# for its repositories): read the digest of the new dated tag and write tag and digest into the Dockerfile, for example
#   docker buildx imagetools inspect debian:trixie-20261218-slim --format '{{.Manifest.Digest}}'
#   docker buildx imagetools inspect archlinux:base-20261220.0.641360 --format '{{.Manifest.Digest}}'
# then run scripts/test-signing.sh, scripts/e2e-repos.sh and scripts/e2e-arch.sh. The digest decides; the tag is for people.

tool_image() { # <image> <directory of the Dockerfile>
  local image="$1" dir="$2" want have
  want="$(sha256sum "$dir/Dockerfile" | cut -d' ' -f1)-$(date -u +%Y-%m)" || return 1
  have="$(docker image inspect --format '{{index .Config.Labels "partnerit.tool-image"}}' "$image" 2>/dev/null)" || have=""
  [ "$have" != "$want" ] || return 0
  echo "${0##*/}: building the tool image $image" >&2
  # --no-cache: a cached layer would hold the packages of the day it was made.
  docker build --quiet --no-cache --label "partnerit.tool-image=$want" -t "$image" "$dir" >/dev/null
}
