#!/usr/bin/env bash

set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="${CODEBUILD_BUILD_NUMBER:=0}.$(echo "${CODEBUILD_RESOLVED_SOURCE_VERSION:=$(date +%Y%m%d%H%M%S)}" | cut -c1-7)"
ENV="${ENV:=dev}"
TARGET="${ROOT}/target"
S3_BUCKET="${S3_BUCKET:=codebuild-artifacts-us-east-2-113073460856}"
S3_PREFIX="sundae-v3-revenue-pipeline"
S3_PREFIX_LAYER="sundae-v3-revenue-pipeline-layer"
COMMIT_HASH="${CODEBUILD_SOURCE_VERSION}"
if [ -z "${COMMIT_HASH}" ]; then
  COMMIT_HASH="$(git rev-parse HEAD)"
fi

echo "building layer"
git clone --filter=blob:none --sparse https://github.com/oven-sh/bun.git
git -C bun sparse-checkout set packages/bun-lambda
cd bun/packages/bun-lambda
bun install
bun run build-layer -- --arch aarch64 --release latest --output ./bun-lambda-layer.zip
echo "uploading layer"
aws s3 cp "bun-lambda-layer.zip" "s3://${S3_BUCKET}/${S3_PREFIX_LAYER}/${VERSION}/${lambda}.zip"

echo "building lambda"
bun build ./lambda.ts --outfile ./dist/lambda.js --target bun
cd dist
zip -r ../function.zip .
cd "${ROOT}"
echo "uploading lambda"
aws s3 cp "function.zip" "s3://${S3_BUCKET}/${S3_PREFIX}/${VERSION}/${lambda}.zip"

mkdir -p "${TARGET}"
# Match only the quoted "latest" of the Version parameter default. An unquoted
# substitution also rewrites the WsLatestTable name ("...--ws-latest"), which
# renames the table on every build and makes CloudFormation replace it.
sed "s/\"latest\"/\"${VERSION}\"/g" "${ROOT}/resources.template" > "${TARGET}/resources.template"
