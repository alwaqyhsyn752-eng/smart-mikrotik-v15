#!/data/data/com.termux/files/usr/bin/bash
set -e

REPO="https://github.com/alwaqyhsyn752-eng/smart-mikrotik-v15.git"
PROJECT_DIR="$HOME/smart-mikrotik-v15"
BIN_DIR="$PREFIX/bin"

echo "================================"
echo " Smart MikroTik V15 Installer"
echo "================================"

pkg update -y
pkg install python git -y

if [ ! -d "$PROJECT_DIR/.git" ]; then
    if [ -e "$PROJECT_DIR" ]; then
        echo "ERROR: Project directory exists but is not a Git repository."
        exit 1
    fi
    git clone "$REPO" "$PROJECT_DIR"
fi

cd "$PROJECT_DIR"

python -m pip install -r requirements.txt

cat > "$BIN_DIR/mikrotik" <<'RUN'
#!/data/data/com.termux/files/usr/bin/bash
PROJECT_DIR="$HOME/smart-mikrotik-v15"

if [ ! -f "$PROJECT_DIR/v15.py" ]; then
    echo "ERROR: Project files not found."
    exit 1
fi

cd "$PROJECT_DIR"
exec python v15.py "$@"
RUN

chmod +x "$BIN_DIR/mikrotik"

echo "Installation completed."
echo "Run: mikrotik"
