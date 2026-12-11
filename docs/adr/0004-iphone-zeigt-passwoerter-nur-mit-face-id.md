---
status: accepted
---

# Die iPhone-App hält den Tresor – lesbar nur mit Face ID

Bisher galt: Auf dem iPhone liegen keine Passwörter, nur Schlüssel zum Freigeben. Gewünscht ist, Zugangsdaten auch
unterwegs kopieren zu können. Die iPhone-App wird deshalb ein **lesendes** Mitglied des synchronisierten Tresors
(ADR 0003): Sie liest die Gerätedateien aus dem Sync-Ordner (vom Nutzer in der Dateien-App gewählt). Der
Tresorschlüssel liegt im Schlüsselbund des iPhones, an Face ID gebunden (`biometryCurrentSet`, nur dieses Gerät);
jeder Zugriff auf einen Wert verlangt Face ID, Werte werden nie angezeigt, nur kopiert (lokale Zwischenablage,
60 Sekunden). Bearbeitet wird weiter am Rechner.

## Consequences

- Ein verlorenes iPhone ist ohne Face ID wertlos; trotzdem gehört es entfernt (Schlüsselwechsel, ADR 0003).
- Der Agentenschutz bleibt unberührt: Agenten laufen nie auf dem iPhone.
