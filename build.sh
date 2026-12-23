#!/bin/sh
set -eu
version=${1:-dev}
mkdir -p dist
for arch in amd64 arm64; do
  CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -buildvcs=false -trimpath -ldflags="-s -w -X main.version=$version" -o "dist/ali-tun-linux-$arch" .
done
(cd dist && sha256sum ali-tun-linux-amd64 ali-tun-linux-arm64 > SHA256SUMS)
