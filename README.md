# Git Backup für Home Assistant

Eine HACS-Custom-Integration, die ein normales Git-Remote als Ziel in
Home Assistants integrierter Backup-Verwaltung bereitstellt. Backup-Archive und
ihre Metadaten werden vor dem Upload lokal mit AES-256-GCM verschlüsselt.

Das Ziel kann GitHub, GitLab, Gitea, Forgejo, ein eigener Git-Server oder ein
lokales Bare-Repository sein, solange die Home-Assistant-Laufzeit die
`git`-Executable ausführen und das Remote ohne interaktive Eingabe erreichen
kann.

## Funktionen

- erscheint als Speicherort unter **Einstellungen > System > Backups**
- Git-Remote statt provider-spezifischer Cloud-API
- HTTPS-Remotes mit optionalem Benutzer/Token
- SSH-Remotes über die SSH-Konfiguration von Home Assistant
- Auflisten, Herunterladen, Wiederherstellen und Löschen über Home Assistant
- AES-256-GCM für Archiv und Backup-Metadaten
- Scrypt-basierte Schlüsselableitung mit individuellem Salt pro Archiv
- idempotente Uploads pro Backup-ID
- mehrere Remotes durch mehrere Integrationseinträge
- deutsche und englische Oberfläche

## Voraussetzungen

- Home Assistant 2026.4.0 oder neuer
- HACS
- eine in der Home-Assistant-Laufzeit verfügbare `git`-Executable
- ein Git-Remote mit Lese- und Schreibzugriff
- ein Verschlüsselungskennwort mit mindestens 16 Zeichen

Empfohlen ist ein privates Repository, auch wenn die Backup-Inhalte zusätzlich
verschlüsselt werden. Öffentliche Repositories verraten weiterhin Zeitpunkt,
Anzahl und Größe der Backups.

## Installation

1. In HACS **Integrationen > Benutzerdefinierte Repositorys** öffnen.
2. `https://github.com/tonybruser/ha-hacs-git-backup` als Typ
   **Integration** hinzufügen.
3. **Git Backup** installieren und Home Assistant neu starten.
4. Unter **Einstellungen > Geräte & Dienste > Integration hinzufügen** nach
   **Git Backup** suchen.
5. Git-Remote-URL, optionale Zugangsdaten und ein Verschlüsselungskennwort
   eingeben.

Beispiele für Remote-URLs:

```text
https://github.com/owner/ha-backups.git
https://gitlab.com/owner/ha-backups.git
ssh://git@example.org/owner/ha-backups.git
git@example.org:owner/ha-backups.git
/backup/repos/home-assistant.git
```

Das Verschlüsselungskennwort außerhalb von Home Assistant in einem
Passwortmanager sichern. Ohne dieses Kennwort ist eine Wiederherstellung
technisch nicht möglich.

## HTTPS und SSH

Für HTTPS-Remotes können Benutzername und Token/Kennwort im Config Flow
eingetragen werden. Die Zugangsdaten werden nicht in die Remote-URL geschrieben,
sondern bei Git-Operationen über einen `GIT_ASKPASS`-Helper übergeben.

Für SSH-Remotes müssen Schlüssel, Known Hosts und Berechtigungen bereits so
eingerichtet sein, dass `git fetch` und `git push` ohne interaktive Eingabe
funktionieren. Die Integration startet SSH mit `BatchMode=yes`.

## Backup verwenden

Nach erfolgreicher Einrichtung steht **Git Backup (<remote>)** in der
Backup-Konfiguration als Speicherort zur Verfügung. Home Assistant übernimmt
Zeitplan und Aufbewahrungsregeln.

Die Integration speichert Archivdaten nicht in einer normalen linearen Branch-
Historie. Stattdessen bekommt jedes Backup einen eigenen Git-Ref
`refs/heads/ha-backups/<hash>`. Ein kleiner separater Index-Ref
`refs/heads/ha-backup-index` enthält nur verschlüsselte Metadaten. Dadurch kann
Home Assistant Backups listen, ohne alle großen Archiv-Blobs herunterzuladen.

## Wiederherstellung nach Totalausfall

1. Home Assistant und HACS neu installieren.
2. Git Backup erneut installieren.
3. Dasselbe Git-Remote mit gültigem Zugriff verknüpfen.
4. Exakt dasselbe Verschlüsselungskennwort eingeben.
5. Das gewünschte Backup in Home Assistants Backup-Verwaltung auswählen und
   wiederherstellen.

Der Metadaten-Schlüssel ist aus Remote-Identität und Kennwort reproduzierbar.
Es wird deshalb keine zusätzliche, nur in der alten Installation vorhandene
Schlüsseldatei benötigt.

## Sicherheit

- Token und Kennwort werden von Home Assistant im Config Entry gespeichert und
  in Diagnosedaten geschwärzt.
- Das Verschlüsselungskennwort wird niemals an das Git-Remote übertragen.
- Ref-Namen und Metadaten-Dateinamen enthalten weder Backup-ID noch Backup-Name.
- Archiv und Metadaten sind mit AES-256-GCM authentifiziert verschlüsselt.
- Die Verschlüsselung dieser Integration ist eine zusätzliche Schicht zur
  nativen Backup-Verschlüsselung von Home Assistant.

## Grenzen

- `git` muss in der Home-Assistant-Laufzeit verfügbar sein.
- SSH-Zugriff muss außerhalb der Integration vorbereitet werden.
- Git ist kein Object Storage. Gelöschte Backup-Refs werden auf dem Remote erst
  endgültig frei, wenn der Git-Server Garbage Collection ausführt.
- Große Backups zählen gegen die Speicherlimits des jeweiligen Git-Anbieters.
- Verlorene Verschlüsselungskennwörter können nicht zurückgesetzt werden.

Weitere Implementierungsdetails stehen in
[TECHNISCHE_BESCHREIBUNG.md](TECHNISCHE_BESCHREIBUNG.md).

## Entwicklung

```bash
pytest -q
ruff check custom_components tests
ruff format --check custom_components tests
```

## Lizenz

MIT
