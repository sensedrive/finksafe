---
status: accepted
---

# Hinweise auf Anfragen gehen nur per Apple-Push an die Finksafe-App

Bittet ein Agent mit `request_access` um Freigabe, meldete Finksafe das bisher auf zwei Wegen ans iPhone: per Apple-Push
an die Finksafe-App, dort freigeben mit Face ID, und per ntfy (Standard `https://ntfy.sh`) mit einem Link auf die
Freigabeseite im Tailnet, dort freigeben mit Passkey. Seit es die iPhone-App gibt, braucht niemand mehr ntfy, und ntfy
ist ein fremder Dienst: Er bekam Agentenname und Anzahl der Einträge, und sein Thema musste man wie ein Passwort hüten.
Martin hat entschieden, ntfy ganz aus Finksafe zu entfernen (#19). Die Einzelheiten fielen im automatischen Grill von #19
und sind von niemandem bestätigt; die Abwägung steht im
[Grill-Kommentar an #19](https://github.com/sensedrive/finksafe/issues/19#issuecomment-7624433931).

Entscheidung: **Finksafe meldet Anfragen nur noch per Apple-Push an gekoppelte Finksafe-Apps.** Es gibt keinen
zweiten Benachrichtigungsweg und keinen fremden Dienst, der Daten über Freigaben bekommt.

- **Ohne gekoppeltes iPhone** bekommt niemand eine Nachricht. Offene Anfragen stehen in der Mac-App (Freigabe mit
  Touch ID) und auf Linux in `finksafe-cli requests` (Freigabe mit `finksafe-cli approve`).
- **Die Freigabeseite mit Passkey** im Tailnet bleibt, wie sie ist; Finksafe verschickt aber keinen Link mehr dorthin.
- **Alte Tresore** laden weiter: Die Felder `ntfyServer`, `ntfyTopic` und `ntfyToken` der Fernfreigabe werden beim Lesen
  überlesen und beim nächsten Speichern nicht mehr geschrieben.
- **Sync-Datensätze der Art `ntfy`**, die ältere Instanzen schreiben, behandelt die neue Version wie jede unbekannte
  Art im Sync (ADR 0003): Sie reicht sie unverändert weiter, wendet sie nicht an und wertet sie nicht als Fehler; so
  hält es der Abgleich schon heute für Arten, die eine Version nicht kennt.

## Considered Options

- **ntfy als optionalen Weg behalten:** Für Menschen ohne iPhone-App bliebe ein Hinweis, aber auch der fremde Dienst,
  das geheim zu haltende Thema und ein zweiter Weg, den jeder Umbau mitpflegen muss.
- **Als Ersatz eine macOS-Mitteilung bei jeder Anfrage:** Eine neue Fähigkeit mit eigener Berechtigungsabfrage, die
  #19 nicht verlangt. Sie lässt sich später ergänzen, ohne dass diese Entscheidung etwas verbaut.
- **Den ntfy-Datensatz im Sync löschen oder leeren:** Ein Löschvermerk spränge zwischen alter und neuer Version hin und
  her, weil eine ältere Instanz ihre ntfy-Einstellungen danach neu veröffentlicht. Ein geleerter Datensatz schaltete ntfy
  auf noch nicht aktualisierten Instanzen über einen Weg ab, den niemand erwartet.
- **Für eine Übergangszeit leere ntfy-Felder weiterschreiben,** damit eine ältere Version den Tresor noch öffnet:
  ntfy bliebe als Platzhalter im Kern, und Finksafe aktualisiert sich ohnehin nur vorwärts.

## Consequences

- Nach dem ersten Speichern durch die neue Version öffnet eine ältere Finksafe-Version einen Tresor mit eingerichteter
  Fernfreigabe nicht mehr, weil sie `ntfyServer` und `ntfyTopic` als Pflichtfelder liest. Daten gehen nicht verloren;
  die neue Version öffnet ihn wieder.
- Thema und Token von ntfy sind nach dem ersten Speichern aus dem Tresor gelöscht. Ein einmal synchronisierter
  ntfy-Datensatz samt Token bleibt aber, verschlüsselt mit dem Tresorschlüssel, im Sync-Ordner stehen; der Token sollte
  bei ntfy widerrufen werden.
- Bis jede Instanz eines Verbunds aktualisiert ist, schicken ältere Instanzen weiter Hinweise an ntfy.
- Die Passkey-Freigabeseite erreicht man ohne ntfy nur noch, wenn man ihre Adresse kennt; ob sie ganz entfällt, ist
  eine eigene Entscheidung.
