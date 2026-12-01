#!/usr/bin/env bash

set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="${CODEBUILD_BUILD_NUMBER:=0}.$(echo "${CODEBUILD_RESOLVED_SOURCE_VERSION:=$(date +%Y%m%d%H%M%S)}" | cut -c1-7)"
TARGET="${ROOT}/target"
S3_BUCKET="${S3_BUCKET:=codebuild-artifacts-us-east-2-113073460856}"
S3_PREFIX="sundae-v3-revenue-pipeline"
S3_PREFIX_LAYER="sundae-v3-revenue-pipeline-layer"

rm -rf "${TARGET}"
mkdir -p "${TARGET}"

echo "building layer"
git clone --filter=blob:none --sparse https://github.com/oven-sh/bun.git "${TARGET}/bun"
git -C "${TARGET}/bun" sparse-checkout set packages/bun-lambda
(
  cd "${TARGET}/bun/packages/bun-lambda"
  bun install
  bun run build-layer -- --arch aarch64 --release latest --output "${TARGET}/layer.zip"
)

echo "building lambda"
cd "${ROOT}"
bun build ./lambda.ts --outfile "${TARGET}/dist/lambda.js" --target bun
(cd "${TARGET}/dist" && zip -qr "${TARGET}/server.zip" .)

# resources.template reads both objects as <prefix>/<version>/server.zip.
if [ "${SKIP_UPLOAD:-}" != "1" ]; then
  echo "uploading layer and lambda"
  aws s3 cp "${TARGET}/layer.zip" "s3://${S3_BUCKET}/${S3_PREFIX_LAYER}/${VERSION}/server.zip"
  aws s3 cp "${TARGET}/server.zip" "s3://${S3_BUCKET}/${S3_PREFIX}/${VERSION}/server.zip"
fi

# Match only the quoted "latest" of the Version parameter default. An unquoted
# substitution also rewrites the WsLatestTable name ("...--ws-latest"), which
# renames the table on every build and makes CloudFormation replace it.
sed "s/\"latest\"/\"${VERSION}\"/g" "${ROOT}/resources.template" > "${TARGET}/resources.template"
echo "packaged ${VERSION}"
