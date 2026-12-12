#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/../.."

echo "[1/3] Derleniyor (CLI + egui GUI)..."
cargo build --release -p byedpi -p byedpi-gui

echo "[2/3] Kuruluyor (~/.local/bin)..."
mkdir -p "$HOME/.local/bin" "$HOME/.config/systemd/user" "$HOME/.local/share/applications"
cp target/release/byedpi "$HOME/.local/bin/byedpi"
cp target/release/byedpi-gui "$HOME/.local/bin/byedpi-gui"
chmod +x "$HOME/.local/bin/byedpi" "$HOME/.local/bin/byedpi-gui"

echo "[3/3] Masaüstü başlatıcı ve systemd user servisi kopyalanıyor..."
cp packaging/linux/byedpi.desktop "$HOME/.local/share/applications/byedpi.desktop"
cp packaging/linux/byedpi.service "$HOME/.config/systemd/user/byedpi.service"
systemctl --user daemon-reload || true

echo ""
echo "Kurulum tamamlandı!"
echo "  GUI başlatmak için     : ~/.local/bin/byedpi-gui"
echo "  Servisi aktif etmek    : systemctl --user enable --now byedpi.service"
