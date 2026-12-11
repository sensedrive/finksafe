---
status: accepted
---

# Der Not-Aus geht zusätzlich direkt über das Tailnet, beglaubigt mit dem Tresorschlüssel

Der Not-Aus (ADR 0009) verteilt sich über den Sync-Ordner. Das dauert: Jeder Broker liest ihn alle 15 Sekunden, und
der Sync-Dienst braucht bei Syncthing Sekunden bis eine halbe Minute, bei iCloud Drive auch Minuten. #9 verlangt
deshalb, den Not-Aus zusätzlich direkt an jede erreichbare Instanz zu schicken, und dass nur ein Verbundgerät ihn
auslösen kann. Heute gibt es keinen Weg von Broker zu Broker; ADR 0003 hat den direkten Abgleich über Tailscale als
Sync-Weg verworfen. Die Entscheidung fiel im automatischen Grill von #9 und ist von niemandem bestätigt; die Abwägung
steht im [Grill-Kommentar an #9](https://github.com/sensedrive/finksafe/issues/9#issuecomment-7623355040).

Entscheidung:

- **Der Broker, bei dem ein Stand des Not-Aus ankommt** (Auslösen oder Aufheben, aus App, iPhone oder Terminal), schickt
  den Datensatz `notaus` sofort an jede andere Instanz, deren Adresse in einer Gerätedatei des Sync-Ordners steht
  (`device.origin`, die Freigabeseite im Tailnet). Ziel ist ein neuer Endpunkt der Freigabeseite, `POST /api/notaus`.
  Alle Instanzen gleichzeitig, je höchstens 5 Sekunden, kein Wiederholen; wer nicht antwortet, bekommt den Stand über
  den Sync-Ordner. Instanzen ohne eingerichtete Fernfreigabe haben keine Adresse und erreicht nur der Sync.
- **Beglaubigt wird mit dem Tresorschlüssel, nicht mit einer Signatur je Gerät.** Die Nachricht ist der Datensatz,
  verschlüsselt mit dem aktuellen Tresorschlüssel des Verbunds (ChaChaPoly mit eigenem Zweck in den zusätzlichen Daten,
  wie die Gerätedateien in ADR 0003). Nur wer den Tresorschlüssel hat, ist ein Verbundgerät; ein Agent kommt weder auf
  dem Mac (Schlüsselbund nur für den signierten Broker) noch auf Linux (Dienstbenutzer `finksafe`) an ihn heran. Der
  Empfänger führt den Datensatz zusammen wie einen aus dem Sync-Ordner, übernimmt ihn, bestätigt (`notaus_ack`) und
  gleicht ab. Ein abgefangenes und wiederholtes Paket richtet nichts an: Ein älterer Stand verliert nach Version.
- **Das iPhone braucht seinen Mac nicht.** Es merkt sich bei jedem Statusabruf die Instanzen samt Adressen, die ihm sein
  gekoppelter Mac nennt. Antwortet der Mac beim Auslösen nicht, ruft es die Aktion `notaus` direkt bei jeder anderen
  Instanz auf, signiert mit seinem Geräteschlüssel; diese Instanzen kennen es über den Sync-Datensatz `remote_device`.
  Aufheben (`notaus_lift`) signiert der Freigabeschlüssel, also nur mit Face ID.

## Considered Options

- **Nur der Sync-Ordner:** einfacher, aber im Ernstfall zu langsam, und abhängig davon, dass der Sync-Dienst läuft.
- **Nur das iPhone schickt direkt:** Ein Not-Aus aus der Mac-App oder von Linux bliebe beim Sync-Tempo.
- **Ein eigener Signaturschlüssel je Gerät:** würde zusätzlich beweisen, welches Gerät ausgelöst hat. Dafür bräuchte
  jedes Gerät einen neuen Schlüssel samt Verteilung und Widerruf. Die Bedingung „nur ein Verbundgerät“ erfüllt schon
  der Tresorschlüssel.

## Consequences

- Wer ausgelöst hat, ist die Angabe des schreibenden Geräts, nicht bewiesen; Protokoll und Anzeige sagen „laut
  <Gerät>“. Eine Signatur je Gerät lässt sich später zusätzlich verlangen.
- Die Freigabeseite jeder Instanz nimmt im Tailnet einen weiteren Aufruf an. Was sich nicht mit einem Tresorschlüssel
  des Verbunds öffnen lässt, wird mit 403 abgewiesen und nicht protokolliert, damit Fremde das Protokoll nicht füllen.
- Der direkte Weg trägt nur den Not-Aus. Für alle übrigen Daten bleibt es bei ADR 0003.
