#!/bin/sh
# 生成 localhost/127.0.0.1 自签证书到 deploy/linux/certs/（私钥 600）。
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
CERTS="$SCRIPT_DIR/certs"
mkdir -p "$CERTS"
chmod 700 "$CERTS" 2>/dev/null || true
umask 077

command -v openssl >/dev/null 2>&1 || { echo "ERROR: openssl not found" >&2; exit 1; }
openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
  -keyout "$CERTS/tls.key" -out "$CERTS/tls.crt" \
  -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" >/dev/null 2>&1 || {
    # 老版本 openssl 不支持 -addext 时退回配置方式
    cat > "$CERTS/openssl.cnf" <<'EOF'
[req]
distinguished_name = dn
x509_extensions = ext
prompt = no
[dn]
CN = localhost
[ext]
subjectAltName = DNS:localhost,IP:127.0.0.1
EOF
    openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
      -keyout "$CERTS/tls.key" -out "$CERTS/tls.crt" \
      -config "$CERTS/openssl.cnf" >/dev/null 2>&1
    rm -f "$CERTS/openssl.cnf"
  }

[ -f "$CERTS/tls.crt" ] && [ -f "$CERTS/tls.key" ] || { echo "ERROR: openssl failed to generate certificate" >&2; exit 1; }
chmod 600 "$CERTS/tls.key"
chmod 644 "$CERTS/tls.crt"
echo "self-signed certificate generated: $CERTS/tls.crt"
