---
status: accepted
---

# Der Not-Aus gilt im ganzen Verbund und hält, bis ein Mensch ihn aufhebt

Für den Ernstfall („ein Agent macht Unsinn“, „Gerät verloren“) soll ein Knopf in der iPhone-App und in der Mac-App jeden
Zugriff auf allen Finksafe-Instanzen sperren (#9). „Jetzt sperren“ reicht dafür nicht: Es beendet nur die Freigaben
eines Brokers im Speicher, und danach gibt sich ein Agent mit seinem Agentenschlüssel sofort wieder frei. Freigaben
gelten nach ADR 0003 bewusst pro Rechner; der Not-Aus ist die Ausnahme davon. Die Entscheidung fiel im automatischen
Grill von #9 und ist von niemandem bestätigt; die Abwägung steht im
[Grill-Kommentar an #9](https://github.com/sensedrive/finksafe/issues/9#issuecomment-7623355040).

Entscheidung: **Der Not-Aus ist ein Zustand des ganzen Verbunds**, gespeichert als Sync-Datensatz `notaus` (Schlüssel
`verbund`) mit Lamport-Version wie jeder andere Datensatz, und im Tresor jeder Instanz, damit er einen Neustart
übersteht. Er enthält, ob er aktiv ist, die Zeit, das auslösende Gerät und den Weg (App, iPhone, Terminal). Eine
Instanz ohne Verbund hat denselben Zustand nur für sich.

- **Auslösen** dürfen nur Menschen: die Mac-App, das gekoppelte iPhone (Geräteschlüssel, ohne Face ID) und
  `finksafe-cli` auf Linux (Admin-Socket). Ein Bestätigungsdialog genügt. Agenten können ihn nicht auslösen; `lock`
  bleibt, wie es ist.
- **Beim Übernehmen** endet auf der Instanz alles, was `lock` beendet (Freigaben, zwischengespeicherte Sitzungen,
  laufende Anfragen). Dazu werden offene Freigabe-Anfragen abgelehnt, laufende Befehle (ADR 0006) samt Prozessgruppe
  beendet und offene oder einmalig bestätigte Befehle verworfen.
- **Solange er aktiv ist**, weist die Instanz jeden Weg ab, der Zugriff öffnet: `unlock`, `request_access`, das
  Freigeben einer Anfrage (Mac, iPhone, Passkey-Seite, `finksafe-cli approve`), die direkte Freigabe per Touch ID oder
  iPhone, `exec` und das Bestätigen eines Befehls. Agenten bekommen den Status `emergency_stop` mit einem erklärenden
  Satz statt `locked`, damit sie nicht `unlock` versuchen.
- **Aufheben** gilt für den ganzen Verbund: derselbe Datensatz mit „nicht aktiv“ und höherer Version. Aufheben dürfen
  die Mac-App mit Touch ID, das iPhone mit Face ID (Freigabeschlüssel) und `finksafe-cli` auf Linux. Aufheben öffnet
  nichts; danach ist jede Instanz gesperrt wie nach einem Neustart.
- **Gleichstand** (gleiche Version von zwei Geräten): „aktiv“ gewinnt.
- **Bestätigung je Instanz:** Wer einen Stand übernommen hat, schreibt in seine eigene Gerätedatei den Datensatz
  `notaus_ack` (Schlüssel: die eigene Gerätekennung; Inhalt: übernommene Version und Zeit). Daraus zeigen Apps und
  Terminal je Instanz „gesperrt bestätigt“ oder „noch nicht erreicht“. Das iPhone zählt nicht mit; auf ihm laufen
  keine Freigaben.
- **Protokoll:** Jede Instanz schreibt Auslösen, Übernehmen und Aufheben mit Gerät und Zeit in ihr eigenes Protokoll
  (Aktionen `notaus` und `notaus_lift`), abgewiesene Aufrufe mit dem Ergebnis `emergency_stop`.

## Considered Options

- **Ein Schalter je Instanz, gleichzeitig umgelegt:** Es gäbe keinen gemeinsamen Stand, und eine Instanz, die beim
  Auslösen aus war, erführe nie davon.
- **Aufheben je Instanz:** Nach einem Fehlalarm müsste jeder Linux-Rechner einzeln aufgehoben werden, und „Not-Aus
  aktiv“ hätte viele halbe Zustände. Wer eine Instanz länger gesperrt halten will, widerruft dort die
  Agentenschlüssel oder entfernt das Gerät.
- **Ein Mensch am Mac darf trotz Not-Aus freigeben:** Dann hieße „Not-Aus aktiv“ nicht mehr „nichts geht“; wer am Mac
  sitzt, hebt mit derselben Touch ID auf.
- **Agenten dürfen auslösen (wie `lock`):** Ein Agent könnte den ganzen Verbund sperren, bis jemand zum Mac geht.

## Consequences

- Eine Instanz, die beim Auslösen offline war, sperrt beim ersten Abgleich nach dem Start (2 Sekunden danach, dann
  alle 15 Sekunden), sobald der Sync-Dienst ihr den Datensatz geliefert hat. Bis dahin gilt ihr gespeicherter Stand.
- Instanzen mit einer Version ohne Not-Aus reichen den Datensatz weiter, befolgen ihn aber nicht; sie erscheinen als
  „noch nicht erreicht“. Alle Instanzen eines Verbunds müssen aktualisiert werden.
- `notaus` und `notaus_ack` sind nach dem ersten Release Teil des Formats im Sync-Ordner; eine Änderung braucht eine
  Übergangsregel für alte Datensätze und ältere Versionen.
- Ein entferntes Gerät kann weder auslösen noch aufheben, weil seine Gerätedatei nicht mehr gelesen wird; ein neues
  Gerät übernimmt den Not-Aus beim ersten Abgleich.
- Wer den Not-Aus ausgelöst hat, steht im Datensatz als Angabe des schreibenden Geräts (ADR 0010); das Protokoll sagt
  deshalb „ausgelöst laut <Gerät>“.
