#!/usr/bin/env bash
# Gera certificados e arquivos temporários do laboratório. Nada aqui é segredo real.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p certs
if [ ! -f certs/ca.crt ] || ! openssl x509 -checkend 2592000 -noout -in certs/limpo.crt >/dev/null 2>&1; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj "/CN=CA do laboratorio" -keyout certs/ca.key -out certs/ca.crt 2>/dev/null
  openssl req -newkey rsa:2048 -nodes -subj "/CN=lab.test" -keyout certs/limpo.key -out certs/limpo.csr 2>/dev/null
  printf 'subjectAltName=DNS:lab.test,DNS:*.lab.test\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' > certs/ext
  openssl x509 -req -in certs/limpo.csr -CA certs/ca.crt -CAkey certs/ca.key -CAcreateserial -days 300 -extfile certs/ext -out certs/limpo.crt 2>/dev/null
  openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj "/CN=errado.invalid" -keyout certs/ruim.key -out certs/ruim.crt 2>/dev/null
  chmod 644 certs/*.key
fi
printf 'var chave = "%s%s";\n' 'sk_li' 've_a1B2c3D4e5F6g7H8i9J0k1L2' > certs/app.js
