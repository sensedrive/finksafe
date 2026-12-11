---
status: accepted
---

# Synchronisation über verschlüsselte Gerätedateien in einem Sync-Ordner

Finksafe soll auf mehreren Macs, Linux-Rechnern und in der iPhone-App denselben Tresor haben. Gewählt ist ein
gemeinsamer Ordner, den ein beliebiger Dienst synchronisiert (iCloud Drive, Syncthing, Dropbox …), mit **einer Datei
pro Gerät**: Jedes Gerät schreibt nur seine eigene Datei `devices/<id>.fsync` (vollständiger Stand, mit dem
Tresorschlüssel AEAD-verschlüsselt) und liest die der anderen. Weil nie zwei Geräte dieselbe Datei schreiben, entstehen
keine Konfliktkopien des Sync-Dienstes. Zusammengeführt wird pro Datensatz (Eintrag, Agentenschlüssel, gekoppeltes
iPhone, Fernfreigabe-Einstellung): die höchste Lamport-Version gewinnt, Löschungen sind Grabsteine. Der Sync-Dienst
sieht nur Chiffrat, Geräte-IDs, Dateigrößen und Zeitstempel.

Den Tresorschlüssel bekommt ein neues Gerät nur über eine Einladung: Es legt `members/<id>.json` mit seinem
öffentlichen P-256-Schlüssel ab, ein vorhandenes Gerät zeigt den Prüfcode, der Mensch vergleicht ihn mit dem Code auf dem
neuen Gerät und bestätigt (Touch ID, Face ID bzw. macOS-/Linux-Admin). Dann liegt der Schlüssel als ECDH-Umschlag nur
für dieses Gerät unter `keys/<schlüssel-id>/<id>.key`. Wird ein Gerät entfernt, erzeugt ein verbleibendes Gerät einen
neuen Tresorschlüssel und Umschläge für alle anderen.

## Considered Options

- **iCloud-Schlüsselbund:** einfachste Variante, aber nur Apple-Geräte; Linux war Anforderung.
- **Direkter Abgleich der Broker über Tailscale:** ohne fremden Dienst, aber Änderungen kommen nur an, wenn zwei Geräte
  gleichzeitig online sind, und das iPhone hätte offline keinen Stand.
- **Eine gemeinsame Tresordatei:** jeder Sync-Dienst erzeugt bei gleichzeitigen Änderungen Konfliktkopien; die
  Gerätedateien vermeiden das grundsätzlich.

## Consequences

- Gleichzeitige Änderungen desselben Eintrags: die spätere Version gewinnt, die andere geht verloren (Audit-Vermerk).
- Freigaben, Protokoll und die Passkeys der Fernfreigabe-Seite (an die Adresse je Mac gebunden) werden nicht
  synchronisiert; Freigaben gelten pro Rechner.
- Ein entferntes Gerät hatte bis dahin alle Daten. Den Schlüssel zu wechseln schützt nur künftige Änderungen;
  betroffene Zugangsdaten müssen beim jeweiligen Dienst geändert werden.
- iCloud Drive gibt es auf Linux nicht: Mit Linux im Verbund braucht es einen Dienst für alle Geräte (z. B. Syncthing,
  auf dem iPhone über eine Datei-App wie Möbius Sync, oder Dropbox).
