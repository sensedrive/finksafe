---
status: accepted
---

# Schwärzung zentral im Broker, über alle Plugins, im Zweifel mehr

Um ADR 0001 durchzusetzen, läuft jede Antwort jedes Plugins im Broker durch einen gemeinsamen Scrubber
(`Sources/FinksafeCore/Scrubber.swift`), bevor sie einen Agenten erreicht. Er arbeitet in drei Schichten, jede für
sich ausreichend für ihren Fall: (1) bekannte Geheimnisse des Eintrags und der Sitzung, auch base64-, base64url- und
URL-kodiert; (2) Zugangsdaten-Schlüssel in strukturierten Antworten (`password`, `*_password`, `secret`, `*_token`,
`auth`, `credentials`, `private_key`, `api_key`, …) – jeder Text darunter wird ersetzt; (3) Zugangsdaten-Formen in
jedem Text: Passwörter in URLs, private Schlüssel, JWTs, bekannte Token-Formate, `password=…`,
`Authorization: Bearer …`. Antworten, die wie JSON aussehen, werden auch bei falschem Content-Type als JSON geprüft.
Binärdaten, deren Inhalt sich nicht prüfen lässt (Archive, PDFs, `application/octet-stream`), werden nicht
ausgeliefert; Bilder, Audio, Video und Schriften schon.

Bewusst so, weil ein Leck nicht rückgängig zu machen ist, eine zu viel geschwärzte Zeile aber schon: Falsch positive
Treffer (ein Datum unter `password_updated_at`, ein Feld `pin`) werden in Kauf genommen. Plugins können über
`redact_keys` weitere Schlüssel hinzufügen, die eingebauten Regeln aber nicht abschalten. Die Anzahl der Ersetzungen
steht in der Antwort (`redacted`) und im Audit-Log, damit Agent und Mensch sehen, dass etwas fehlt.

## Considered Options

- **Pro Plugin eine Liste geheimer Antwortfelder:** verworfen – das Leck vom 2026-12-11 kam aus einem Plugin
  („DigitalOcean API v2“, `allow: /**`), dessen Autor die Datenbank-Endpunkte nicht im Blick hatte. Schutz, der
  vom Mitdenken jedes Plugin-Autors abhängt, versagt genau dann.
- **Endpunkte sperren (z. B. `/databases/*`):** verworfen als alleinige Maßnahme – der Agent braucht Host, Port,
  Status und Nutzernamen aus genau diesen Antworten; außerdem tauchen Zugangsdaten in unerwarteten Endpunkten auf.
- **Nur Schlüssel prüfen, keine Werte:** verworfen – die Verbindungs-URI (`postgresql://doadmin:…@host`) steht
  unter `uri`, einem harmlosen Namen.

## Consequences

- Grenze: Ein Passwort ohne erkennbaren Schlüssel und ohne bekanntes Format mitten in Fließtext erkennt der
  Scrubber nicht. Neue Formen werden als Regel plus Test mit der echten Antwort ergänzt.
- Die Prüfung kostet Rechenzeit pro Antwort (reguläre Ausdrücke, Dekodierversuche langer base64-Folgen); bei den
  Antwortgrößen der APIs (höchstens 8 MB, typisch < 1 MB) ist das vertretbar.
