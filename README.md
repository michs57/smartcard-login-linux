# DATEV SmartCard und mIDentity-Stick unter Linux: Anmeldung in Firefox und Chromium (inoffiziell)

Mit DATEV SmartCard oder mIDentity-Stick unter Linux anmelden, zum Beispiel bei DATEV Unternehmen online, ohne Windows und ohne virtuelle Maschine: Dieses kleine PKCS#11-Modul macht die Karte in Firefox und Chromium nutzbar, unter Linux Mint, Ubuntu und Debian. Man braucht nur die eigene Karte und die eigene PIN.

> **Private Bastelei, kein Produkt.** Dieses Projekt ist in der Freizeit entstanden. Es stammt nicht von der DATEV eG, wird von ihr nicht unterstützt und wurde von ihr nicht geprüft. Nutzung auf eigene Gefahr, siehe [Haftungsausschluss](#haftungsausschluss).

*English: Unofficial PKCS#11 module to log in to DATEV with a DATEV SmartCard or KOBIL mIDentity USB token (TCOS 3) on Linux, using Firefox or Chromium. Hobby project, no warranty, not affiliated with DATEV eG.*

![PIN-Fenster](bilder/pin-fenster.png)

## Stand
Erprobt mit **einem einzigen Stick** (KOBIL, USB `0d46:3014`, TCOS 3) unter Linux Mint 22.3 mit Firefox und Chromium. Ob andere Karten funktionieren, ist offen. Das Skript prüft das vorab ohne PIN.

## Einrichten
Voraussetzung: 64-Bit-PC mit Linux Mint ab 21, Ubuntu ab 22.04 oder Debian ab 12. Firefox und Chromium als normales Paket, nicht als Snap oder Flatpak.

```bash
sudo apt install pcscd libccid libpcsclite1 gcc make libc6-dev python3-gi gir1.2-gtk-3.0
```

Firefox oder Chromium einmal starten und wieder ganz schließen, den Stick einstecken, dann:

```bash
git clone https://github.com/michs57/smartcard-login-linux.git
cd smartcard-login-linux
bash einrichten.sh
```

Ohne `git` geht es auch: oben auf „Code", dann „Download ZIP", entpacken und im Ordner `bash einrichten.sh` starten.

Danach auf der Anmeldeseite „SmartCard / mIDentity" wählen, das Zertifikat bestätigen und die PIN zügig eingeben (am besten innerhalb von 30 Sekunden).

Nur prüfen: `bash einrichten.sh pruefen`. Rückgängig machen: `bash einrichten.sh entfernen`.

## Häufige Fragen
**Der DATEV-Stick wird unter Linux nicht erkannt.** Läuft der SmartCard-Dienst `pcscd`, und steckt der Stick? `bash einrichten.sh pruefen` zeigt, woran es liegt.

**Firefox oder Chromium bietet kein Zertifikat an.** Den Browser ganz schließen, den Stick einstecken, den Browser neu starten. In Firefox außerdem unter „Zertifikate anzeigen" die gespeicherten Authentifizierungsentscheidungen für datev.de löschen. Firefox merkt sich auch eine Ablehnung.

**Funktioniert es mit OpenSC?** Mit dem erprobten Stick nicht, OpenSC kannte dessen Kartenanwendung nicht. Deshalb gibt es dieses Modul.

**Laufen damit DATEV-Programme unter Linux?** Nein. Es geht nur um die Anmeldung im Browser. Der DATEV Arbeitsplatz, das Signieren von Dokumenten und das Entschlüsseln sind nicht enthalten.

**Geht es ohne Stick?** DATEV bietet mit SmartLogin auch ein Anmeldeverfahren per Smartphone an.

## Sicherheit
- Die PIN wird nicht gespeichert und nicht protokolliert. Je Eingabe gibt es genau einen Versuch.
- Bei weniger als 3 verbleibenden Versuchen sendet das Modul keine PIN mehr.
- Auf die Karte wird nichts geschrieben. Private Schlüssel verlassen die Karte nicht.
- Nach der Anmeldung bleibt die Karte freigeschaltet, bis sie abgezogen wird. Stick beim Verlassen des Platzes abziehen.

Bitte **niemals PIN, Zertifikate oder Seriennummern** in ein Issue schreiben. Für Rückmeldungen zu anderen Karten genügt die Ausgabe von `einrichten.sh pruefen` ohne persönliche Angaben.

## Haftungsausschluss
Dies ist eine private Bastelei. Sie wird unentgeltlich und ohne jede Zusage bereitgestellt: keine Garantie, keine Gewährleistung, kein Support, keine Zusage, dass sie funktioniert oder weiter funktionieren wird. Jede Haftung ist ausgeschlossen, soweit das gesetzlich zulässig ist. Das gilt insbesondere für gesperrte oder beschädigte Karten, entgangene Fristen, Datenverlust und Ausfälle. Ergänzend gelten die Abschnitte 15 bis 17 der [Lizenz](LICENSE).

Jeder prüft selbst, ob der Einsatz zu seinen Verträgen, Berufspflichten und IT-Vorgaben passt. Für wichtige Fristen sollte immer ein zweiter Anmeldeweg bereitstehen.

„DATEV", „mIDentity", „KOBIL", „Firefox" und „Chromium" sind Kennzeichen ihrer jeweiligen Inhaber. Sie stehen hier nur, um zu beschreiben, wofür das Modul gedacht ist. Eine Verbindung zu diesen Unternehmen besteht nicht.

## Technik und Lizenz
Einzelheiten stehen in [TECHNIK.md](TECHNIK.md). Lizenz: GPL-3.0-or-later, siehe [LICENSE](LICENSE).
