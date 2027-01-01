#!/bin/bash
# Erzeugt kuenstliche Zertifikate fuer die simulierte Karte.
set -e; mkdir -p "$1"; cd "$1"; openssl genrsa -out key.pem 3072 2>/dev/null
for x in "4:CA DATEV BT 09" "2:CA DATEV BT 33" "5:CA DATEV DV 9"; do n=${x%%:*}
  openssl req -x509 -newkey rsa:2048 -nodes -keyout ca$n.key -out ca$n.pem -days 2 -subj "/C=DE/O=Test/CN=${x#*:}" 2>/dev/null
  openssl req -new -key key.pem -subj "/C=DE/CN=Test Person" 2>/dev/null | openssl x509 -req -CA ca$n.pem -CAkey ca$n.key -CAcreateserial -days 2 -outform der -out C002_$n.der -extfile <(printf 'keyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n') 2>/dev/null
done
