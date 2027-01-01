# SmartCard-Login für Linux

Ein kleines PKCS#11-Modul, mit dem sich Inhaber einer DATEV SmartCard oder eines DATEV mIDentity-Sticks unter Linux in Firefox und Chromium anmelden können, mit der eigenen Karte und der eigenen PIN.

> **Inoffizielles Projekt.** Es stammt nicht von der DATEV eG, wird von ihr nicht unterstützt und wurde von ihr nicht geprüft. „DATEV" und „mIDentity" sind Kennzeichen ihrer Inhaber und stehen hier nur, um zu beschreiben, wofür das Modul gedacht ist. Nutzung auf eigene Verantwortung, ohne Gewährleistung.

![PIN-Fenster](bilder/pin-fenster.png)

## Stand
Erprobt mit **einem einzigen Stick** (KOBIL, USB `0d46:3014`, TCOS 3) unter Linux Mint 22.3 mit Firefox und Chromium. Ob andere Karten funktionieren, ist offen. Das Skript prüft das vorab ohne PIN.

## Einrichten
Voraussetzung: 64-Bit-PC mit Linux Mint ab 21, Ubuntu ab 22.04 oder Debian ab 12. Firefox und Chromium als normales Paket, nicht als Snap oder Flatpak.

```bash
sudo apt install pcscd libccid libpcsclite1 gcc make libc6-dev python3-gi gir1.2-gtk-3.0
```

Firefox oder Chromium einmal starten und wieder ganz schließen, den Stick einstecken, dann im Projektordner:

```bash
bash einrichten.sh
```

Danach auf der Anmeldeseite „SmartCard / mIDentity" wählen, das Zertifikat bestätigen und die PIN zügig eingeben (am besten innerhalb von 30 Sekunden).

Nur prüfen: `bash einrichten.sh pruefen`. Rückgängig machen: `bash einrichten.sh entfernen`.

## Sicherheit
- Die PIN wird nicht gespeichert und nicht protokolliert. Je Eingabe gibt es genau einen Versuch.
- Bei weniger als 3 verbleibenden Versuchen sendet das Modul keine PIN mehr.
- Auf die Karte wird nichts geschrieben. Private Schlüssel verlassen die Karte nicht.
- Nach der Anmeldung bleibt die Karte freigeschaltet, bis sie abgezogen wird. Stick beim Verlassen des Platzes abziehen.

Bitte **niemals PIN, Zertifikate oder Seriennummern** in ein Issue schreiben. Für Rückmeldungen zu anderen Karten genügt die Ausgabe von `einrichten.sh pruefen` ohne persönliche Angaben.

## Technik und Lizenz
Einzelheiten stehen in [TECHNIK.md](TECHNIK.md). Lizenz: GPL-3.0-or-later, siehe [LICENSE](LICENSE).
