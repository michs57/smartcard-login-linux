#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# SmartCard-Login unter Linux (inoffiziell): Anmeldung in Firefox und Chromium einrichten.
#   bash einrichten.sh             einrichten
#   bash einrichten.sh pruefen     nur nachsehen, nichts aendern
#   bash einrichten.sh entfernen   wieder rueckgaengig machen
# Braucht keine Administratorrechte, fragt nie nach der PIN und liest vom Stick nur die oeffentlichen Zertifikate.
set -u
HIER=$(cd "$(dirname "$0")" && pwd); ZIEL="$HOME/.local/lib/smartcard-login-linux"; SO="$ZIEL/libsmartcard-login.so"; NAME=SmartCard-Login; MODUS=${1:-einrichten}
ok(){ echo "  [ok]  $*"; }; warn(){ echo "  [!]   $*"; }; ende(){ echo; echo "ABBRUCH: $*"; exit 1; }
case "$MODUS" in einrichten|pruefen|entfernen) ;; *) ende "Unbekannt: $MODUS. Erlaubt: einrichten, pruefen, entfernen." ;; esac
[ "$(id -u)" != 0 ] || ende "Bitte ohne sudo starten, als normaler Benutzer."
case "$HOME" in *[!A-Za-z0-9/._-]*) ende "Dein Benutzerordner enthält Leer- oder Sonderzeichen. Das kann dieses Skript nicht sicher eintragen." ;; esac

laeuft(){ local r=1; pgrep -u "$(id -u)" -x 'firefox|firefox-bin|firefox-esr' >/dev/null && { warn "Firefox läuft noch."; r=0; }
  pgrep -u "$(id -u)" -x 'chromium|chromium-browse|chrome|brave' >/dev/null && { warn "Chromium (oder Chrome/Brave) läuft noch."; r=0; }; return $r; }
# Alle Ablagen, in denen die Browser ihre Kryptographie-Module verzeichnen
dateien(){ local d; for d in "$HOME"/.mozilla/firefox/*/ "$HOME"/.config/mozilla/firefox/*/ "$HOME"/.pki/nssdb/ "$HOME"/.local/share/pki/nssdb/; do [ -f "$d/pkcs11.txt" ] && echo "${d%/}/pkcs11.txt"; done; }
art(){ case "$1" in */nssdb/*) echo "Chromium";; *) echo "Firefox-Profil $(basename "$(dirname "$1")")";; esac; }
drin(){ grep -qx "name=$NAME" "$1"; }
ohne_block(){ awk -v n="name=$NAME" 'BEGIN{RS="";FS="\n"}{w=0;for(i=1;i<=NF;i++)if($i==n)w=1;if(!w)printf "%s\n\n",$0}' "$1"; }
schreibe(){ local t; t=$(mktemp "$1.XXXXXX") && cat > "$t" && [ -s "$t" ] && cat "$t" > "$1"; local r=$?; rm -f "$t"; return $r; }

if [ "$MODUS" = entfernen ]; then
  echo "SmartCard-Login entfernen"; laeuft && ende "Bitte alle Browserfenster schließen und noch einmal starten."
  while IFS= read -r f; do drin "$f" || continue; ohne_block "$f" | schreibe "$f" && ok "ausgetragen: $(art "$f")" || ende "Konnte $f nicht ändern."; done < <(dateien)
  for f in libsmartcard-login.so pin-fenster; do rm -f "$ZIEL/$f"; done; rmdir "$ZIEL" 2>/dev/null
  echo; echo "Fertig. Der Stick und die Karte wurden nicht verändert."; exit 0; fi

echo "1. Voraussetzungen"; fehlt=()
[ "$(uname -m)" = x86_64 ] && ok "64-Bit-PC" || ende "Das Modul ist nur für normale 64-Bit-PCs (x86_64) gebaut."
ldconfig=$(command -v ldconfig || echo /sbin/ldconfig)
"$ldconfig" -p 2>/dev/null | grep -q 'libpcsclite\.so\.1 ' && ok "SmartCard-Bibliothek" || { warn "SmartCard-Bibliothek fehlt"; fehlt+=(libpcsclite1); }
if command -v pcscd >/dev/null || [ -x /usr/sbin/pcscd ]; then ok "SmartCard-Dienst (pcscd)"; else warn "SmartCard-Dienst fehlt"; fehlt+=(pcscd); fi
ls -d /usr/lib/pcsc/drivers/ifd-ccid.bundle /usr/lib*/pcsc/drivers/ifd-ccid.bundle >/dev/null 2>&1 && ok "Kartenleser-Treiber (ccid)" || { warn "Kartenleser-Treiber fehlt"; fehlt+=(libccid); }
if [ ${#fehlt[@]} -gt 0 ]; then echo; echo "Bitte zuerst nachinstallieren (Linux Mint, Ubuntu, Debian):"; echo; echo "    sudo apt install ${fehlt[*]}"; [ "$MODUS" = pruefen ] || ende "Danach dieses Skript noch einmal starten."; fi
[ -S /run/pcscd/pcscd.comm ] && ok "Dienst ist bereit" || warn "Dienst ist nicht gestartet. Falls der Stick nicht erkannt wird: PC neu starten."
if [ ! -f "$HIER/modul/libsmartcard-login.so" ] && [ ${#fehlt[@]} -eq 0 ]; then
  command -v make >/dev/null && command -v gcc >/dev/null && [ -f /usr/include/stdlib.h ] || ende "Zum Bauen des Moduls fehlen Werkzeuge. Bitte nachinstallieren: sudo apt install gcc make libc6-dev"
  make -C "$HIER/modul" >/dev/null && ok "Modul gebaut" || ende "Das Modul ließ sich nicht bauen."; fi
if ldd "$HIER/modul/libsmartcard-login.so" 2>&1 | grep -qE 'not found|nicht gefunden'; then
  [ ${#fehlt[@]} -gt 0 ] || ende "Das fertige Modul passt nicht zu diesem (älteren) System. Bitte modul/libsmartcard-login.so löschen und dieses Skript neu starten, dann wird es neu gebaut."
else ok "Modul passt zu diesem System"; fi
if /usr/bin/python3 -I -c 'import gi; gi.require_version("Gtk","3.0"); from gi.repository import Gtk' 2>/dev/null; then FENSTER=1; ok "Eigenes PIN-Fenster möglich"; else FENSTER=0; warn "Das eigene PIN-Fenster geht hier nicht, dann fragt der Browser selbst nach der PIN. Nachrüsten: sudo apt install python3-gi gir1.2-gtk-3.0"; fi

echo; echo "2. Stick"; KARTE=0
if [ ${#fehlt[@]} -eq 0 ] && [ -x /usr/bin/python3 ]; then timeout 40 /usr/bin/python3 -I "$HIER/modul/stick-pruefen" "$HIER/modul/libsmartcard-login.so"; KARTE=$?
else warn "Stick kann noch nicht geprüft werden."; fi
if [ $KARTE -eq 3 ] && [ "$MODUS" = einrichten ]; then ende "Mit diesem Stick funktioniert die Anmeldung nicht. Es wurde nichts geändert."; fi

echo; echo "3. Browser"
for p in "$HOME/snap/firefox" "$HOME/snap/chromium" "$HOME/.var/app/org.mozilla.firefox" "$HOME/.var/app/org.chromium.Chromium"; do [ -d "$p" ] && warn "Snap-/Flatpak-Browser gefunden ($p). Dort funktioniert der Stick voraussichtlich nicht, bitte das normale Paket des Browsers verwenden."; done
mapfile -t F < <(dateien)
if [ ${#F[@]} -eq 0 ]; then warn "Noch keine Browser-Ablage gefunden."; [ "$MODUS" = pruefen ] || ende "Bitte Firefox oder Chromium einmal starten, eine https-Seite öffnen, wieder schließen und dann dieses Skript noch einmal starten."; fi
if [ "$MODUS" = pruefen ]; then for f in "${F[@]}"; do drin "$f" && ok "eingerichtet: $(art "$f")" || warn "nicht eingerichtet: $(art "$f")"; done
  [ -f "$SO" ] && ok "Modul liegt in $ZIEL" || warn "Modul ist noch nicht installiert"; echo; echo "Nur nachgesehen, nichts geändert."; exit 0; fi
laeuft && ende "Bitte alle Browserfenster schließen und noch einmal starten. Es wurde noch nichts geändert."

mkdir -p "$ZIEL" && install -m 755 "$HIER/modul/libsmartcard-login.so" "$SO.neu" && mv -f "$SO.neu" "$SO" || ende "Konnte das Modul nicht nach $ZIEL kopieren."
if [ $FENSTER = 1 ]; then install -m 755 "$HIER/modul/pin-fenster" "$ZIEL/pin-fenster" || ende "Konnte das PIN-Fenster nicht kopieren."; else rm -f "$ZIEL/pin-fenster"; fi
ok "Modul nach $ZIEL kopiert"
for f in "${F[@]}"; do
  if drin "$f" && grep -qx "library=$SO" "$f"; then ok "war schon eingerichtet: $(art "$f")"; continue; fi
  [ -e "$f.vor-smartcard-login" ] || cp -p "$f" "$f.vor-smartcard-login" || ende "Konnte $f nicht sichern."
  { ohne_block "$f"; printf 'library=%s\nname=%s\n\n\n' "$SO" "$NAME"; } | schreibe "$f" && ok "eingetragen: $(art "$f")" || ende "Konnte $f nicht ändern. Sicherung: $f.vor-smartcard-login"
done
echo; echo "Fertig. Stick einstecken, Browser starten und bei DATEV \"SmartCard / mIDentity\" wählen."
echo "Private Bastelei ohne Gewähr, kein Produkt der DATEV eG. Nutzung auf eigene Gefahr."
