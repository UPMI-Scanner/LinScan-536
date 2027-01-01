#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_DIR="$HOME/.local/share/linscan-536"
BIN_DIR="$HOME/.local/bin"
DESKTOP_DIR="$HOME/.local/share/applications"

sudo apt update && sudo apt install -y python3 python3-tk python3-serial ffmpeg xdg-utils

# Scope udev permissions strictly to Uniden USB Vendor ID (0x1965):
# - Grant dialout/uaccess access, prevent ModemManager probing, and disable USB autosuspend
cat <<'RULES' | sudo tee /etc/udev/rules.d/99-uniden-scanner.rules >/dev/null
ACTION=="add|change", SUBSYSTEM=="usb", ATTR{idVendor}=="1965", MODE="0660", GROUP="dialout", TAG+="uaccess", ENV{ID_MM_DEVICE_IGNORE}="1", TEST=="power/control", ATTR{power/control}="on"
ACTION=="add|change", SUBSYSTEM=="tty", ATTRS{idVendor}=="1965", MODE="0660", GROUP="dialout", TAG+="uaccess", ENV{ID_MM_DEVICE_IGNORE}="1"
RULES
sudo udevadm control --reload-rules && sudo udevadm trigger

mkdir -p "$APP_DIR" "$BIN_DIR" "$HOME/LinScan_Audio" "$DESKTOP_DIR"
cp "$PROJECT_DIR/linscan_536.py" "$PROJECT_DIR/linscan_pro.py" "$APP_DIR/"
chmod +x "$APP_DIR/linscan_536.py"

cat > "$BIN_DIR/linscan-536" <<EOF
#!/usr/bin/env bash
exec python3 "$APP_DIR/linscan_536.py" "\$@"
EOF
chmod +x "$BIN_DIR/linscan-536"

cat > "$DESKTOP_DIR/linscan-536.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=LinScan-536 Pro
Comment=Uniden BCD536HP Control, Activity Logger & Audio Recorder
Exec=python3 $APP_DIR/linscan_536.py
Terminal=false
Categories=AudioVideo;Utility;HamRadio;
EOF

echo "Installed LinScan-536 to $APP_DIR (launcher: $BIN_DIR/linscan-536)."
