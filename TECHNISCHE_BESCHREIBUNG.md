# Technische Beschreibung der Anpassungen

## Architektur

Die Custom-Integration `git_backup` implementiert Home Assistants
`BackupAgent`-Schnittstelle. Home Assistant entdeckt für jeden geladenen Config
Entry einen Agenten. Der Agent bildet die Backup-Operationen auf ein normales
Git-Remote ab:

| Home-Assistant-Operation | Git-Abbildung |
| --- | --- |
| `async_upload_backup` | Archiv lokal streamend verschlüsseln, Backup-Ref pushen, Metadaten-Index aktualisieren |
| `async_list_backups` | kleinen Metadaten-Index fetchen und Metadaten entschlüsseln |
| `async_get_backup` | verschlüsselte Metadatendatei anhand der Backup-ID lesen |
| `async_download_backup` | Backup-Ref fetchen, Blob streamen, authentifizieren und entschlüsseln |
| `async_delete_backup` | Backup-Ref löschen und Metadaten-Index aktualisieren |

Der Transport ist provider-neutral. Unterstützt werden Git-Remotes, die der
lokale `git`-Client erreichen kann, zum Beispiel HTTPS, SSH im Format
`ssh://git@host/owner/repo.git`, SCP-Style `git@host:owner/repo.git`,
`file://` und lokale Pfade. GitHub, GitLab, Gitea, Forgejo oder ein eigener
Git-Server sind damit keine separaten Adapter, sondern normale Remote-Ziele.

## Git-Speichermodell

Große Home-Assistant-Backups sind komprimierte Binärarchive. Sie als fortlaufende
Dateien in einer normalen Branch-Historie zu committen, würde das Repository
dauerhaft aufblasen, weil gelöschte Backups in der Historie erhalten bleiben.
Die Integration verwendet deshalb zwei Ref-Typen:

- `refs/heads/ha-backups/<hash>` speichert je Backup genau einen Commit mit
  `backup.tar.enc`.
- `refs/heads/ha-backup-index` enthält nur kleine verschlüsselte
  Metadatendateien `metadata-<hash>.json.enc`.

`<hash>` ist die ersten 128 Bit von `SHA-256(backup_id)`. Dadurch tauchen
Backup-ID und Backup-Name nicht in Ref-Namen, Dateinamen oder Commit Messages
auf. Listen und Anzeigen benötigen nur den kleinen Index-Ref und laden keine
Archiv-Blobs herunter. Erst beim Restore wird der konkrete Backup-Ref gefetcht.

Nach Uploads und Downloads entfernt die Integration temporäre lokale Refs und
führt best-effort `git gc --prune=now` aus, damit der lokale Cache im
Home-Assistant-Config-Verzeichnis nicht unnötig wächst. Auf dem Remote hängt die
tatsächliche Speicherfreigabe davon ab, wann der jeweilige Git-Server gelöschte
Refs garbage-collectet.

## Konfigurationsfluss

Der UI-basierte Config Flow erfasst:

- Git-Remote-URL
- optionalen Benutzernamen
- optionales Token oder Kennwort für HTTPS-Remotes
- Verschlüsselungskennwort und Bestätigung

Vor dem Speichern normalisiert die Integration die Remote-URL, prüft die
Passwortregeln und führt über ein temporäres Bare-Repository `git ls-remote`
aus. Zusätzlich wird der kleine Metadaten-Index angelegt, falls er noch nicht
existiert. Dadurch wird nicht nur Lesbarkeit, sondern auch Schreibzugriff auf
das Remote geprüft.

Zugangsdaten werden nicht in die Remote-URL geschrieben. Für HTTPS verwendet der
Client einen temporären `GIT_ASKPASS`-Helper mit Umgebungsvariablen. SSH-Remotes
nutzen die SSH-Konfiguration, die der Home-Assistant-Laufzeit zur Verfügung
steht, und laufen mit `BatchMode=yes`, damit keine interaktiven Prompts hängen
bleiben.

## Upload-Transaktion

Ein Upload läuft in vier Phasen:

1. Falls Backup-Ref und Metadaten bereits existieren, gilt der Upload als
   abgeschlossen und wird idempotent beendet.
2. Der von Home Assistant gelieferte Stream wird blockweise mit AES-256-GCM
   verschlüsselt und in eine temporäre Datei geschrieben. Der
   Fortschritts-Callback meldet verarbeitete Klartextbytes.
3. Aus der verschlüsselten Datei erzeugt der Client einen Git-Blob, einen
   Ein-Datei-Tree und einen Commit ohne Parent. Dieser Commit wird direkt nach
   `refs/heads/ha-backups/<hash>` gepusht.
4. Erst danach wird der Metadaten-Index mit der verschlüsselten
   Home-Assistant-Metadatenstruktur aktualisiert und gepusht.

Wenn der Metadaten-Push nach erfolgreichem Archiv-Push scheitert, versucht die
Integration, den gerade angelegten Backup-Ref wieder zu löschen. Dadurch bleibt
ein unvollständiger Upload möglichst unsichtbar. Bei Wiederholung wird derselbe
Backup-Hash erneut verwendet.

## Verschlüsselung des Archivs

Das Archivformat ist binär und versioniert:

```text
8 Byte  Magic: HAGBKP01
16 Byte zufälliges Scrypt-Salt
12 Byte zufällige GCM-Nonce
n Byte  AES-256-GCM-Ciphertext
16 Byte GCM-Authentifizierungstag
```

Schlüsselableitung:

- KDF: Scrypt
- Parameter: `N=32768`, `r=8`, `p=1`
- Schlüssellänge: 32 Byte
- Chiffre: AES-256-GCM
- Additional Authenticated Data: vollständiger Format-Header

Verschlüsselung und Entschlüsselung arbeiten als asynchrone Iteratoren. Im
Arbeitsspeicher liegen nur aktuelle Chunks sowie beim Download die letzten 16
Byte für den GCM-Tag. Die Scrypt-Berechnung läuft über Home Assistants Executor
und blockiert nicht den Event Loop.

## Verschlüsselung der Metadaten

Home Assistant benötigt Metadaten, bevor ein Archiv heruntergeladen wird. Sie
werden deshalb separat im Index-Ref gespeichert, aber ebenfalls mit
AES-256-GCM verschlüsselt. Das Format besitzt die Magic `HAGMETA1` und je Datei
eine neue zufällige 12-Byte-Nonce.

Der Metadaten-Schlüssel wird beim Laden des Config Entry per Scrypt abgeleitet.
Das Salt ist deterministisch und remote-spezifisch:

```text
SHA-256("git-backup-metadata-v1:" + remote_identity)[0:16]
```

`remote_identity` entfernt Protokollunterschiede und SSH-Benutzer, damit
`https://github.com/owner/repo.git` und `git@github.com:owner/repo.git` für
dasselbe Repository denselben Metadaten-Schlüssel ergeben. Das ist wichtig für
Disaster Recovery: dieselbe Remote-Identität und dasselbe Kennwort reichen aus,
um Metadaten nach einer Neuinstallation wieder zu entschlüsseln.

## Fehlerbehandlung

Der Client übersetzt Git-Fehler in integrationsspezifische Exceptions:

- Authentifizierungsfehler starten den Reauth-Flow.
- fehlende Backup-Refs oder Metadaten werden als `BackupNotFound` gemeldet.
- Schreibschutz, Branch-Protection oder fehlende Push-Rechte werden als
  `BackupAgentError` an Home Assistant weitergegeben.
- falsche Kennwörter, manipulierte Daten und abgeschnittene Archive führen beim
  Entschlüsseln zu `BackupAgentError`.

Alle Git-Kommandos laufen ohne interaktive Prompts und mit Timeout. Temporäre
Dateien werden nach Uploads gelöscht, auch wenn ein Fehler auftritt.

## Dateien

- `custom_components/git_backup/backup.py`: Home-Assistant-Backup-Agent
- `custom_components/git_backup/client.py`: provider-neutraler Git-Transport,
  Ref-Layout und Metadaten
- `custom_components/git_backup/crypto.py`: KDF und Streaming-AES-GCM
- `custom_components/git_backup/config_flow.py`: Einrichtung und Reauth
- `custom_components/git_backup/diagnostics.py`: redigierte Diagnosedaten
- `custom_components/git_backup/translations/de.json`: deutsche Übersetzung
- `tests/`: Tests für URL-Normalisierung, Git-Roundtrip und Kryptografie

## Kompatibilität und Grenzen

Die minimale Home-Assistant-Version ist 2026.4.0, da der Agent den in dieser
Version verfügbaren Upload-Fortschritts-Callback implementiert.

Die Integration benötigt eine verfügbare `git`-Executable in der
Home-Assistant-Laufzeit. Für HTTPS-Remotes werden Benutzername und Token über
`GIT_ASKPASS` übergeben. Für SSH müssen Schlüssel, Known Hosts und Zugriff so
eingerichtet sein, dass `git` ohne interaktive Eingabe pushen und fetchen kann.

Git ist kein spezialisiertes Object-Storage-System. Die Verschlüsselung schützt
Inhalte und Metadaten, aber Remote-Betreiber sehen weiterhin Anzahl, Zeitpunkt
und Größe der Backup-Refs. Gelöschte Refs verschwinden erst endgültig, wenn der
jeweilige Server seine Git-Objekte bereinigt.
