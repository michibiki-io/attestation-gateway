#!/usr/bin/env bash
set -euo pipefail
test "$(git rev-parse HEAD)" = "$TARGET_SHA"
image="ghcr.io/${GITHUB_REPOSITORY,,}"
suffix="${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}"
declare -a descriptors=()
for arch in amd64 arm64; do
  dir="release-artifacts/image-$arch"
  tested="release-artifacts/tested-$arch"
  for file in id sha arch version SHA256SUMS; do cmp "$dir/$file" "$tested/$file"; done
  local_image=$(scripts/release/load-image.sh "$dir" "$TARGET_SHA" "$VERSION" "$arch")
  remote="$image:staged-$suffix-$arch"
  docker tag "$local_image" "$remote"
  docker push "$remote" | tee "$RUNNER_TEMP/attestation-push-$arch.log"
  manifest=$(docker buildx imagetools inspect --raw "$remote")
  test "$(jq -er '.config.digest' <<<"$manifest")" = "$(cat "$dir/id")"
  digest=$(awk '$2 == "digest:" && $3 ~ /^sha256:/ {print $3}' "$RUNNER_TEMP/attestation-push-$arch.log" | tail -n 1)
  [[ $digest =~ ^sha256:[0-9a-f]{64}$ ]]
  descriptor="$image@$digest"
  test "$(docker buildx imagetools inspect --raw "$descriptor" | jq -er '.config.digest')" = "$(cat "$dir/id")"
  descriptors+=("$descriptor")
done
candidate="$image:staged-$suffix"
docker buildx imagetools create --metadata-file "$RUNNER_TEMP/attestation-index-meta.json" -t "$candidate" "${descriptors[@]}"
index=$(docker buildx imagetools inspect --raw "$candidate")
jq -e '[.manifests[] | .platform | .os + "/" + .architecture] | sort == ["linux/amd64","linux/arm64"]' <<<"$index" >/dev/null
digest=$(jq -er '."containerimage.descriptor".digest | select(test("^sha256:[0-9a-f]{64}$"))' "$RUNNER_TEMP/attestation-index-meta.json")
published="$image@$digest"
docker buildx imagetools inspect --raw "$published" >/dev/null
for tag in "$VERSION" "$TAG"; do
  if prior=$(docker buildx imagetools inspect --raw "$image:$tag" 2>"$RUNNER_TEMP/attestation-registry-error"); then
    test "$prior" = "$index"
  else
    grep -Eqi 'not found|manifest unknown' "$RUNNER_TEMP/attestation-registry-error"
    docker buildx imagetools create -t "$image:$tag" "$published"
  fi
done
docker buildx imagetools create -t "$image:latest" "$published"
if git show-ref --verify --quiet "refs/tags/$TAG"; then
  test "$(git rev-parse "$TAG^{commit}")" = "$TARGET_SHA"
else
  git config user.name 'github-actions[bot]'
  git config user.email '41898282+github-actions[bot]@users.noreply.github.com'
  git tag -a "$TAG" "$TARGET_SHA" -m "Release $TAG"
  git push origin "refs/tags/$TAG"
fi
helm lint deploy/chart --set existingSecret=fixture
helm package deploy/chart --version "$VERSION" --app-version "$VERSION" --destination "$RUNNER_TEMP"
printf '%s' "$GH_TOKEN" | helm registry login ghcr.io --username "$GITHUB_ACTOR" --password-stdin
helm push "$RUNNER_TEMP/attestation-gateway-$VERSION.tgz" "oci://ghcr.io/${GITHUB_REPOSITORY_OWNER,,}/charts"
python3 scripts/release/generate_release_notes.py --repo "$GITHUB_REPOSITORY" --previous-tag "$PREVIOUS_TAG" --target "$TARGET_SHA" --output "$RUNNER_TEMP/attestation-release-notes.md"
jq -n --arg image "$published" --arg digest "$digest" --arg commit "$TARGET_SHA" --arg tag "$TAG" \
  '{image:$image,digest:$digest,commit:$commit,tag:$tag}' > "$RUNNER_TEMP/attestation-image.json"
if gh release view "$TAG" >/dev/null 2>&1; then
  gh release download "$TAG" --pattern attestation-image.json --dir "$RUNNER_TEMP/existing-attestation-release"
  cmp "$RUNNER_TEMP/attestation-image.json" "$RUNNER_TEMP/existing-attestation-release/attestation-image.json"
else
  gh release create "$TAG" "$RUNNER_TEMP/attestation-image.json" --verify-tag --notes-file "$RUNNER_TEMP/attestation-release-notes.md"
fi
