#!/bin/sh
set -eu

repo='AliJafari-tech/Ali-tun'
case "$(uname -s)" in Linux) ;; *) echo "Linux only" >&2; exit 1 ;; esac
case "$(uname -m)" in
  x86_64|amd64) arch=amd64 ;;
  arm64|aarch64) arch=arm64 ;;
  *) echo "Supported architectures: amd64, arm64" >&2; exit 1 ;;
esac
if [ "$(id -u)" != 0 ]; then echo "Run the installer as root" >&2; exit 1; fi
if ! command -v ip >/dev/null || ! command -v iperf3 >/dev/null || ! command -v ping >/dev/null || ! command -v wg >/dev/null; then
  if command -v apt-get >/dev/null; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update
    apt-get install -y --no-install-recommends iproute2 iputils-ping iperf3 wireguard-tools ca-certificates
  elif command -v dnf >/dev/null; then
    dnf install -y iproute iputils iperf3 wireguard-tools ca-certificates
  elif command -v pacman >/dev/null; then
    pacman -S --needed --noconfirm iproute2 iputils iperf3 wireguard-tools ca-certificates
  else
    echo "Install iproute2, ping, iperf3 and wireguard-tools first." >&2; exit 1
  fi
fi
dest=/usr/local/bin
mkdir -p "$dest"
temp=$(mktemp -d "$dest/.ali-tun.XXXXXXXX")
trap 'rm -f "$temp/$file" "$temp/SHA256SUMS"; rmdir "$temp"' EXIT
file="ali-tun-linux-$arch"
base="https://github.com/$repo/releases/latest/download"
cd "$temp"
for item in "$file" SHA256SUMS; do
  curl -fsSL --proto '=https' --proto-redir '=https' --retry 3 "$base/$item" -o "$item"
done
awk -v name="$file" '$2 == name {print $1 "  " name}' SHA256SUMS | sha256sum -c -
chmod 755 "$file"
"./$file" version
mv -f "$file" "$dest/ali-tun"
echo "Installed. Run: sudo ali-tun"
