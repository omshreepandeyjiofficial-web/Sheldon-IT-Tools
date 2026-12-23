#!/usr/bin/env bash
set -euo pipefail

APP_NAME="sheldon-it-tools"
VERSION="1.0.0"
ARCH="amd64"
PKG_DIR="../../build_deb/${APP_NAME}_${VERSION}_${ARCH}"
RELEASE_DIR="../../release"

mkdir -p "$RELEASE_DIR"
rm -rf "../../build_deb"

python3 -c "from mac_vendor_lookup import MacLookup; MacLookup().update_vendors()" || true
(cd .. && pyinstaller --clean --noconfirm SheldonITTools.spec)

mkdir -p "$PKG_DIR/DEBIAN" "$PKG_DIR/opt/$APP_NAME" "$PKG_DIR/usr/local/bin" "$PKG_DIR/usr/share/applications"
cp -r ../dist/SheldonITTools/* "$PKG_DIR/opt/$APP_NAME/"

cat << 'EOF' > "$PKG_DIR/usr/local/bin/sheldon-it-tools"
#!/usr/bin/env bash
if [ "$EUID" -ne 0 ] && command -v pkexec >/dev/null 2>&1 && [ -n "${DISPLAY:-}" ]; then
    exec pkexec env DISPLAY="$DISPLAY" XAUTHORITY="${XAUTHORITY:-$HOME/.Xauthority}" QT_QPA_PLATFORM=xcb /opt/sheldon-it-tools/SheldonITTools "$@"
else
    exec /opt/sheldon-it-tools/SheldonITTools "$@"
fi
EOF
chmod 755 "$PKG_DIR/usr/local/bin/sheldon-it-tools"

cat << 'EOF' > "$PKG_DIR/usr/share/applications/sheldon-it-tools.desktop"
[Desktop Entry]
Name=Sheldon IT Tools
Comment=All-in-One IT Admin Suite
Exec=/usr/local/bin/sheldon-it-tools
Terminal=false
Type=Application
Categories=System;Network;Security;
EOF

cat << EOF > "$PKG_DIR/DEBIAN/control"
Package: $APP_NAME
Version: $VERSION
Section: net
Priority: optional
Architecture: $ARCH
Maintainer: Sheldon IT <admin@example.local>
Depends: nmap, iproute2, libpcap0.8 | libpcap0.8t64, libxcb-cursor0, libgl1, libxkbcommon-x11-0, iputils-ping
Description: Sheldon IT Tools All-in-One Admin Suite
EOF

cat << 'EOF' > "$PKG_DIR/DEBIAN/postinst"
#!/bin/sh
set -e
chmod +x /opt/sheldon-it-tools/SheldonITTools
if command -v update-desktop-database >/dev/null 2>&1; then update-desktop-database -q || true; fi
EOF
chmod 755 "$PKG_DIR/DEBIAN/postinst"

dpkg-deb --build --root-owner-group "$PKG_DIR" "$RELEASE_DIR/${APP_NAME}_${VERSION}_${ARCH}.deb"

OFFLINE_APT_DIR="../../build_deb/offline_apt"
mkdir -p "$OFFLINE_APT_DIR"
(
    cd "$OFFLINE_APT_DIR"
    for pkg in nmap nmap-common libpcap0.8t64 libpcap0.8 libxcb-cursor0 libgl1 libxkbcommon-x11-0 iputils-ping; do
        apt-get download "$pkg" 2>/dev/null || true
    done
    cp "../../release/${APP_NAME}_${VERSION}_${ARCH}.deb" .
    cat << 'EOS' > install-offline.sh
#!/usr/bin/env bash
set -e
sudo dpkg -i *.deb || sudo apt-get install -f -y --no-download
EOS
    chmod +x install-offline.sh
)
tar -czf "$RELEASE_DIR/sheldon-linux-offline-bundle.tar.gz" -C "../../build_deb" offline_apt
echo "[SUCCESS] Built .deb and offline APT bundle in $RELEASE_DIR"
