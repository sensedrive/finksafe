---
status: accepted
---

# Himbeere ist der Akzent, Statusfarben bleiben

Finksafe bekommt mit dem Icon-Paar 09 eine Hausfarbe (Issue #1). Sie wird der Akzent der Mac- und der iPhone-App, also
die Farbe von Standardknöpfen, Auswahl, Schaltern, Links und eigenen Hinweisen: im hellen Erscheinungsbild `#A73058`,
im dunklen `#EF5F7F`. Das Himbeer-Rot des Icons, `#CF4A6E`, bleibt dem Icon vorbehalten, weil es für Text zu hell ist
(4,32:1 auf Weiß, 3,86:1 auf dem dunklen Fenstergrund; WCAG AA verlangt 4,5:1). macOS und iOS kennen je
Erscheinungsbild nur einen Akzent, der Flächen und Text zugleich färbt; deshalb gilt die dunklere Stufe für den ganzen
Akzent. Gemessene Werte stehen in `design/brand/README.md`.

Grün (frei, in Ordnung), Rot (Fehler) und Orange (Warnung) bleiben die Systemfarben und tragen weiter allein den
Status. Kein Status zeigt den Akzent und kein Akzent einen Status; wo die iPhone-App heute „frei“ über den grünen Akzent
zeigt (`EntryIcon`), wird Grün ausdrücklich gesetzt.

Die Farbwerte stehen nur in `design/brand/README.md` und als `AccentColor` in den Asset-Katalogen beider Apps; der
Swift-Code benutzt `Color.accentColor` und führt keine eigenen Werte. Auf dem Mac gilt der App-Akzent nur bei der
Systemeinstellung „Mehrfarbig“ (Standard); wer eine eigene Akzentfarbe gewählt hat, behält sie.

Diese Entscheidung fiel im automatischen Grill von Issue #1 und ist von niemandem bestätigt; die Abwägung steht im
[Grill-Kommentar an #1](https://github.com/sensedrive/finksafe/issues/1#issuecomment-7622792631).

## Considered Options

- **`#CF4A6E` als Akzent, Text einzeln dunkler setzen:** verworfen – der Akzent färbt Links, Textknöpfe und
  Auswahlschrift selbst, eine Trennung ginge nur mit eigenen Stilen an jeder Stelle; weiße Schrift auf `#CF4A6E`
  erreicht nur 4,32:1.
- **Die Plakettenfarbe `#C13D65` als Akzent:** verworfen – 4,31:1 auf dem hellen Fenstergrund `#ECECEC`.
- **Dunkel `#E05476` aus dem Flügel:** verworfen – 4,52:1 auf dem dunklen Fenstergrund liegt an der Grenze, und bei
  Blau-Blindheit rückt der Ton nah ans Systemrot (Farbabstand 4,5 statt 6,1).
- **Himbeere per `.tint` am Fenster erzwingen:** verworfen – erreicht die Elemente nicht, die AppKit zeichnet
  (Standardknopf, Seitenleisten-Auswahl, Zählerplaketten), überstimmt die Systemwahl des Nutzers und bräuchte Farbwerte
  im Code.
- **Eine Swift-Farbdatei mit Hex-Werten:** verworfen – `AGENTS.md` verlangt neue Farben nur in `design/brand/` und den
  daraus abgeleiteten Assets.

## Consequences

- Weiße Schrift auf einer Akzentfläche erreicht im Dunkelmodus 3,18:1 (Standardknopf, gewählte Zeile, Update-Kapsel).
  Das genügt für Bedienelemente und entspricht Apples eigenen Systemfarben (Systemblau dunkel 3,65:1). Ein Ton, der auf
  dunklem Grund als Text lesbar ist und zugleich weiße Schrift mit 4,5:1 trägt, ist rechnerisch nicht möglich.
- Im Dunkelmodus liegt der Akzent näher am Systemrot (Farbabstand 8,0, schlechtester Fall 6,1) als im hellen (18,9).
  Rot steht deshalb nur für Fehler und nie auf einem Element, das den Akzent trägt.
- Neue Ansichten bekommen Himbeere ohne eigenes Zutun, solange sie `Color.accentColor` oder Systemelemente benutzen.
