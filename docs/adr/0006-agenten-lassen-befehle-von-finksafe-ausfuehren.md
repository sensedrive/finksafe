---
status: accepted
---

# Agenten lassen Befehle von Finksafe ausführen

Manche Zugänge brauchen ein Kommandozeilenwerkzeug statt HTTP (`psql`, `docker login`, `doctl`, `mysql`, `ssh` …). Der
Agent darf das Geheimnis trotzdem nicht sehen (ADR 0001). Deshalb gibt der Agent Finksafe einen Befehl, und Finksafe
führt ihn aus: als Argumentliste ohne Shell, mit dem Geheimnis über stdin, eine Umgebungsvariable oder eine kurzlebige
Datei (0600, danach gelöscht), **nie** als Argument. Der Agent bekommt Exit-Code und die bereinigte Ausgabe (Scrubber,
ADR 0002), nie das Geheimnis.

Weil ein frei formulierter Befehl das Geheimnis ausgeben oder wegschreiben kann (`base64 {{datei}}`, `sh -c …`),
bestätigt der Mensch jeden neuen Befehl genau so, wie er laufen wird – auf dem Mac (Touch ID), in der iPhone-App oder auf
der Passkey-Seite – „einmal“ oder „für diesen Eintrag merken“. Gemerkte Befehle laufen danach ohne Rückfrage, aber nur,
solange der Eintrag freigegeben ist (höchstens 60 Minuten, wie bisher). Die Bestätigung warnt bei Shells, Interpretern
und Werkzeugen, die Daten ausgeben oder verschicken.

## Considered Options

- **Geheimnis in die Zwischenablage für `pbpaste`:** verworfen – jeder Prozess und damit jeder Agent liest die
  Zwischenablage; sie wandert per Universal Clipboard auf andere Geräte; nicht nachvollziehbar, wer sie gelesen hat.
- **Nur fest hinterlegte Befehlsvorlagen:** sicher, aber jeder neue Befehl müsste erst von Hand angelegt werden; das
  Bestätigen des konkreten Befehls bietet dieselbe Kontrolle mit weniger Aufwand.

## Consequences

- Der Schutz hängt am Menschen, der den Befehl liest. Die Bestätigung zeigt den Befehl vollständig und markiert Risiken.
- Werkzeuge, die sich die Anmeldung selbst merken (`~/.docker/config.json`, `doctl`-Kontext), legen den Zugang dort
  ab, wo der Agent ihn lesen kann. Die Bestätigung weist darauf hin; ein Plugin ist dann die bessere Wahl.
- Auf Linux laufen die Befehle als Dienstbenutzer `finksafe` in dessen Sandbox, nicht als Benutzer des Agenten.
