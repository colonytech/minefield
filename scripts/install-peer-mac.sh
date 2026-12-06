#!/bin/sh
set -eu

# MineField + ParticleAccelerator Apple Silicon Peer Installer
# Compiles native Metal engines:
#   - pa_unified_cavity (SSTen-MCT21 native Softspace ~348-532 PH/s burst, paced at --duty)
#   - minefield_softspace_nodes_metal (4,194,304 backwards-compatible soft-fork full nodes)
#   - minefield_mainnet_metal (real Bitcoin mainnet Stratum V1 bridge)
# Optionally enables macOS Remote Login + authorizes a peer SSH key (works through App Store Tailscale sandbox).
# Installs supervised macOS LaunchAgent and opens the live OLED CRT phosphor visualizer window.

ADDR=""
NODES="4194304"
DUTY="0.60"
PORT="18660"
WORKER="$(hostname -s | tr '[:upper:]' '[:lower:]')"
INSTALL_DIR="$HOME/minefield-peer"
SSH_KEY=""

while [ $# -gt 0 ]; do
  case "$1" in
    --address) ADDR="$2"; shift 2 ;;
    --nodes)   NODES="$2"; shift 2 ;;
    --duty)    DUTY="$2"; shift 2 ;;
    --port)    PORT="$2"; shift 2 ;;
    --worker)  WORKER="$2"; shift 2 ;;
    --dir)     INSTALL_DIR="$2"; shift 2 ;;
    --ssh-key) SSH_KEY="$2"; shift 2 ;;
    *) echo "Unknown arg: $1" >&2; exit 2 ;;
  esac
done

if [ -z "$ADDR" ]; then
  echo "Usage: install-peer-mac.sh --address <your_btc_address> [--nodes 4194304] [--duty 0.60]" >&2
  exit 2
fi

if [ -n "$SSH_KEY" ]; then
  echo "[minefield] Enabling macOS Remote Login (SSH over Tailscale) & authorizing peer key..."
  mkdir -p "$HOME/.ssh"
  chmod 700 "$HOME/.ssh"
  touch "$HOME/.ssh/authorized_keys"
  chmod 600 "$HOME/.ssh/authorized_keys"
  KEY_BODY="$(printf '%s' "$SSH_KEY" | awk '{print $2}')"
  if [ -n "$KEY_BODY" ] && ! grep -Fq "$KEY_BODY" "$HOME/.ssh/authorized_keys"; then
    printf '%s\n' "$SSH_KEY" >> "$HOME/.ssh/authorized_keys"
  fi
  sudo systemsetup -setremotelogin on >/dev/null 2>&1 || sudo launchctl load -w /System/Library/LaunchDaemons/ssh.plist >/dev/null 2>&1 || true
fi

if ! xcode-select -p >/dev/null 2>&1; then
  echo "[minefield] Installing Apple Xcode Command Line Tools..."
  xcode-select --install || true
  echo "[minefield] Finish the Command Line Tools prompt, then re-run this command."
  exit 1
fi

echo "[minefield] Installing MineField + ParticleAccelerator into $INSTALL_DIR..."
mkdir -p "$INSTALL_DIR"
if [ -d "$INSTALL_DIR/minefield/.git" ]; then
  git -C "$INSTALL_DIR/minefield" pull --rebase origin main
else
  git clone --depth 1 "https://github.com/colony-technology/minefield.git" "$INSTALL_DIR/minefield"
fi
if [ -d "$INSTALL_DIR/particleaccelerator/.git" ]; then
  git -C "$INSTALL_DIR/particleaccelerator" pull --rebase origin main
else
  git clone --depth 1 "https://github.com/colony-technology/particleaccelerator.git" "$INSTALL_DIR/particleaccelerator"
fi

make -C "$INSTALL_DIR/minefield/engines" all
mkdir -p "$INSTALL_DIR/minefield/bin"
clang++ -std=c++17 -O3 -ObjC++ -fobjc-arc -framework Metal -framework Foundation   "$INSTALL_DIR/particleaccelerator/src/pa_unified_cavity.mm"   -o "$INSTALL_DIR/minefield/bin/pa_unified_cavity"
chmod +x "$INSTALL_DIR/minefield/firmware/minefield_peer_live.py"

STATE_DIR="$HOME/.local/state/minefield-peer"
mkdir -p "$STATE_DIR" "$HOME/Library/LaunchAgents"
PLIST="$HOME/Library/LaunchAgents/technology.colony.minefield-peer.plist"
PY_BIN="$(command -v python3)"
UID_NUM="$(id -u)"

cat > "$PLIST" << EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>technology.colony.minefield-peer</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/bin/caffeinate</string>
    <string>-ims</string>
    <string>$PY_BIN</string>
    <string>-u</string>
    <string>$INSTALL_DIR/minefield/firmware/minefield_peer_live.py</string>
    <string>--address</string>
    <string>$ADDR</string>
    <string>--worker</string>
    <string>$WORKER</string>
    <string>--nodes</string>
    <string>$NODES</string>
    <string>--duty</string>
    <string>$DUTY</string>
    <string>--port</string>
    <string>$PORT</string>
  </array>
  <key>WorkingDirectory</key>
  <string>$INSTALL_DIR/minefield</string>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>ProcessType</key>
  <string>Standard</string>
  <key>ThrottleInterval</key>
  <integer>5</integer>
  <key>StandardOutPath</key>
  <string>$STATE_DIR/peer.log</string>
  <key>StandardErrorPath</key>
  <string>$STATE_DIR/peer.log</string>
</dict>
</plist>
EOF

launchctl bootout "gui/$UID_NUM/technology.colony.minefield-peer" 2>/dev/null || true
sleep 1
launchctl bootstrap "gui/$UID_NUM" "$PLIST"
launchctl kickstart -k "gui/$UID_NUM/technology.colony.minefield-peer"
sleep 3

echo "[minefield] LIVE: $NODES native Softspace soft-fork nodes + SSTen-MCT21 & Bitcoin Mainnet ($DUTY GPU duty -> $ADDR)"
echo "[minefield] Remote SSH ready at: $(whoami)@$(tailscale ip -4 2>/dev/null | head -n 1 || hostname)"

# Create clickable Desktop shortcut to the live visualizer
WEBLOC="$HOME/Desktop/MineField Visualizer.webloc"
cat > "$WEBLOC" << WEOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>URL</key>
  <string>http://127.0.0.1:$PORT</string>
</dict>
</plist>
WEOF

open "http://127.0.0.1:$PORT"
