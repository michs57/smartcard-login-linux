# Technische Notizen

## Prinzip
`login.datev.de` leitet bei „SmartCard / mIDentity" auf `secure4.datev.de` bzw. `secure18.datev.de`. Dort wird ein normales **TLS-Client-Zertifikat** verlangt (TLS 1.2 und 1.3). Ein lokaler Dienst oder eine Browser-Erweiterung ist nicht nötig. Es fehlte nur ein PKCS#11-Modul für diese Karte; `libsmartcard-login.so` ist dieses Modul.

## Karte (gemessen, Januar 2027)
- Leser: KOBIL „Smart Token", USB `0d46:3014`, CCID, läuft mit `pcscd` + `libccid`.
- ATR: `3B BF 96 00 81 31 FE 5D 00 64 04 11 14 0F 31 C0 73 F7 01 D0 00 90 00 64`. Das Modul prüft die ersten 12 Byte.
- Anwendung `DF01`, AID `D27600007706`. `MF/0001`: Zuordnung Schlüsselreferenz → Zertifikat (Tag `14` = Schlüssel, `19` = DF/EF/Record, `1E` = belegt).
- Zertifikate als Records in `DF01/C0xx`, ohne PIN lesbar; Fortsetzung mit READ RECORD `B3` und Offset-DO `54`.
- Anmeldeschlüssel `A2` (CA DATEV BT 09), `B2` (BT 33), `C2` (DV 9), je RSA 3072. **Anmeldung erprobt mit BT 09.**
- PIN-Referenz `03` (global).
- Signatur: `MSE SET 41 B6` mit `80 01 <Alg> 84 01 <Key>`, dann `PSO 2A 9E 9A`. Alg `02` = PKCS#1 v1.5 (Eingabe DigestInfo). Alg `28` = RSA-PSS mit SHA-256, MGF1-SHA-256, Salt 32 (Eingabe Hash), nötig für TLS 1.3.

## Stolperfallen
- Antworten über 586 Byte nicht anfordern: Der Stick verschwand dabei vom USB-Bus (neu einstecken hilft).
- `SELECT DF01` aus `DF01` heraus ergibt `6A82`. Immer zuerst das MF wählen.
- Die leere PIN-Statusabfrage `00 20 00 03` liefert `63Cx` auch nach richtiger PIN. Sie zeigt nur die Restversuche.
- OpenSC und das TeleSec-Modul kennen diese Kartenanwendung nicht.

## Schutz im Modul
Je Anmeldung genau ein PIN-Versuch; unter 3 Restversuchen wird keine PIN gesendet. Die PIN wird nicht gespeichert oder protokolliert. Das Modul schreibt nichts auf die Karte. Es kann nur signieren, nicht entschlüsseln.

## PIN-Abfrage und Zertifikatsauswahl
- Liegt `pin-fenster` neben dem Modul, meldet das Modul kein `CKF_LOGIN_REQUIRED` und fragt die PIN beim ersten Signieren selbst ab (eigener Prozess, PIN über eine Pipe, keine Speicherung). Fehlt es oder ist `SCL_KEIN_FENSTER` gesetzt, fragt der Browser wie üblich.
- Die Abfrage läuft während des TLS-Handshakes. Browser brechen diesen typischerweise nach etwa 30 Sekunden ab; die Karte bleibt danach freigeschaltet, neu laden genügt.
- Angeboten wird nur Schlüsselgruppe `A` (erprobt), ersatzweise `B` und `C`. Mit `SCL_ALLE_ZERTIFIKATE=1` erscheinen alle. Dass Gruppe `A` auf jedem Stick die richtige ist, ist eine Annahme aus einem einzigen Stick.
- `stick-pruefen` prüft ATR und Zertifikate ohne PIN.

## Eintrag in den Browsern
Block `library=…` / `name=SmartCard-Login` in `pkcs11.txt`:
- Firefox: im Profilordner unter `~/.mozilla/firefox/`
- Chromium: `~/.pki/nssdb/` oder `~/.local/share/pki/nssdb/`

Sicherung jeweils als `pkcs11.txt.vor-smartcard-login`.

## Bauen und testen
- `make -C modul` baut das Modul. Das Einrichtungsskript macht das beim ersten Mal selbst.
- `make -C modul test` prüft es mit einer simulierten Karte (braucht `openssl` und `libcrypto.so.3`). Dabei wird keine echte Karte angesprochen.
- `python3 -I test/test_ohne_pin.py modul/libsmartcard-login.so` liest eine echte Karte, ohne eine PIN zu senden.

## Herkunft
Der Code ist neu geschrieben. Die Kartenstruktur wurde durch Lesen einer eigenen Karte mit Standardbefehlen (ISO 7816) ermittelt. Zum Verständnis der TCOS-Befehle dienten die quelloffenen Programme OpenSC und GnuPG. Software von DATEV wurde nicht zerlegt und ist nicht enthalten.

## Stand
Erprobt mit Linux Mint 22.3, Firefox 162 und Chromium 159, mit einem einzigen Stick.
