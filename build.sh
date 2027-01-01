#!/bin/sh
# Builds "PC Check.exe" on Linux. Needs Go, Node.js and mingw-w64 (for the icon).
set -e
(cd ui && npm ci && npm run build)
x86_64-w64-mingw32-windres app.rc -O coff -o rsrc_windows_amd64.syso
export GOOS=windows GOARCH=amd64 CGO_ENABLED=0
mkdir -p out
go build -trimpath -ldflags "-H windowsgui" -o "out/PC Check.exe" .
