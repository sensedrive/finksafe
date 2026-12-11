---
status: accepted
---

# Agenten sehen keine Zugangsdaten – auch nicht die, die eine API ausliefert

Finksafe soll einem Agenten Zugriff geben, ohne ihm Zugangsdaten in die Hand zu geben. Bisher galt dafür nur:
Die Zugangsdaten des Eintrags (Passwort, Token, OTP-Geheimnis, Sitzung) werden geschwärzt; alles andere, was eine
API antwortet, ging unverändert durch, und „was erlaubt ist, entscheidet der Zugang“. Am 2026-12-11 hat das zweimal
versagt: `GET /v2/registry/docker-credentials` lieferte einem Agenten eine Registry-Anmeldung, und
`GET /v2/databases/<prod>` lieferte das Root-Passwort der Produktionsdatenbank (`doadmin`) dreimal – im Feld
`password`, in der Verbindungs-URI und in der Benutzerliste. Ein Lese-Token reicht dafür; Token-Rechte sind zu grob,
um das zu verhindern.

Entscheidung: **Ein Agent bekommt über Finksafe nie einen Zugangsdatenwert zu sehen**, egal ob er zum Eintrag gehört
oder von der API über ein anderes System ausgeliefert wird (Datenbank-Passwörter, Verbindungs-URIs mit Passwort,
Registry- und Basic-Auths, Root-Passwörter, API-Schlüssel, Tokens, private Schlüssel). Der Zugang entscheidet
weiterhin, was der Agent *tun* darf; Finksafe entscheidet, was er davon *sieht*. Das ersetzt den früheren Grundsatz,
Antworten bis auf die Eintragsgeheimnisse unverändert durchzureichen (auch Hetzners `root_password` wird jetzt
geschwärzt).

## Consequences

- Abläufe, in denen ein Agent ein erzeugtes Passwort weiterverwenden müsste (Datenbanknutzer anlegen und in eine
  App eintragen), gehen nicht mehr über rohe API-Antworten. Dafür braucht es eigene Plugins bzw. Plugin-Abläufe, in
  denen der Broker den Wert selbst weiterträgt, oder einen Menschen.
- Agenten sollen geschwärzte Werte nicht auf anderem Weg beschaffen; das steht in der Beschreibung des MCP-Werkzeugs.
- Ein Leck ist ein Fehler in Finksafe, kein Fehler des Agenten: jeder neue Fall wird als Test mit der echten
  Antwortform aufgenommen (siehe `ScrubberTests`, `plugins/tests/digitalocean.test.json`).
- Der am 2026-12-11 durchgereichte `doadmin`-Wert muss rotiert werden; Schwärzung wirkt nicht rückwirkend.
