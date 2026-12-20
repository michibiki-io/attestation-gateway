#!/usr/bin/env bash
set -euo pipefail
dir=${1:?artifact directory}
sha=${2:?commit SHA}
version=${3:?version}
arch=${4:?platform}
(cd "$dir" && sha256sum --strict -c SHA256SUMS) >&2
test "$(cat "$dir/sha")" = "$sha"
test "$(cat "$dir/version")" = "$version"
test "$(cat "$dir/arch")" = "$arch"
image=$(cat "$dir/name")
docker load -i "$dir/image.tar" >&2
test "$(docker inspect "$image" --format '{{.Id}}')" = "$(cat "$dir/id")"
test "$(docker inspect "$image" --format '{{.Os}}/{{.Architecture}}')" = "linux/$arch"
printf '%s\n' "$image"
