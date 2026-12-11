# Marke: FinkSafe · Himbeere

Icon und Farben von Finksafe kommen aus dem Icon-Paar 09 „Himbeere + Ultramarin“ des Entwurfs „FinkSmart App-Icons“,
FinkSafe-Hälfte: ein Origami-Fink in Himbeere in einer abgerundeten Kachel auf hellem Rosé, unten rechts eine runde
Plakette mit Schloss. Das Schwesterprodukt UptimeFink trägt dieselbe Form in Pflaume mit einem Puls in der Plakette.

Die beiden SVGs in diesem Ordner sind die einzige Quelle für jedes Icon und jede Farbe der Apps. Sie bleiben unverändert;
jede Bilddatei in den Apps wird daraus erzeugt, nicht von Hand gezeichnet (ADR 0008).

## Dateien

| Datei | Inhalt | Verwendung |
| --- | --- | --- |
| `finksafe-offen.svg` | Fink mit offenem Schloss, 1024 × 1024 | App-Icon auf dem Mac und dem iPhone |
| `finksafe-geschlossen.svg` | Fink mit geschlossenem Schloss | heute nirgends eingebaut; bereit für eine spätere Anzeige des gesperrten Tresors |

Die beiden Dateien unterscheiden sich nur im Bügel des Schlosses und in den Kennungen ihrer Elemente.

Aufbau der Quelle: Die Kachel liegt bei 48 bis 976 Einheiten mit Eckradius 212, darum ist der Rand transparent. Für den
Mac wird die Kachel auf das Apple-Raster von 824 Pixeln mit 100 Pixeln Rand verkleinert, für das iPhone auf die volle
Fläche gezogen und die Ecken in Kachelfarbe gefüllt, weil iOS ein deckendes Quadrat verlangt und selbst rundet.

## Palette

Die Akzentfarbe ist das, was Standardknöpfe, Auswahl, Schalter, Links und eigene Hinweise der App färbt. Sie steht als
`AccentColor` in den Asset-Katalogen der Mac- und der iPhone-App; der Swift-Code benutzt nur `Color.accentColor` und
führt keine eigenen Farbwerte (ADR 0007).

| Rolle | Hell | Dunkel | Wo |
| --- | --- | --- | --- |
| Akzent der Oberfläche | `#A73058` | `#EF5F7F` | `AccentColor` in beiden Asset-Katalogen |
| Himbeere des Icons | `#CF4A6E` | `#CF4A6E` | nur im Icon und in Markendarstellungen, nie für Text |
| Kachel | `#FFE8E8` | `#FFE8E8` | Grund des Icons, Füllung der Ecken im iPhone-Icon |
| Innenkante | `#FFD1D2` | `#FFD1D2` | Linie in der Kachel |
| Plakette | `#C13D65` | `#C13D65` | Kreis hinter dem Schloss |
| Schloss | `#FFF5F5` | `#FFF5F5` | Schloss in der Plakette |

Gemessene Kontraste nach WCAG (Text braucht 4,5:1, Bedienelemente 3:1):

| Paar | Verhältnis |
| --- | --- |
| `#A73058` auf Weiß | 6,55:1 |
| `#A73058` auf hellem Fenstergrund `#ECECEC` | 5,54:1 |
| `#A73058` auf iOS-Grund `#F2F2F7` | 5,87:1 |
| Weiß auf `#A73058` | 6,55:1 |
| `#EF5F7F` auf dunklem Fenstergrund `#1E1E1E` | 5,25:1 |
| `#EF5F7F` auf dunklem iOS-Grund `#1C1C1E` | 5,36:1 |
| `#EF5F7F` auf dunkler Bedienfläche `#323232` | 4,04:1 |
| Weiß auf `#EF5F7F` | 3,18:1 (genügt für Bedienelemente, nicht für kleinen Text) |
| `#CF4A6E` auf Weiß | 4,32:1 (darum nicht der Akzent) |

## Statusfarben

Grün heißt frei oder in Ordnung, Rot heißt Fehler, Orange heißt Warnung. Diese Farben bleiben die Systemfarben und
werden nie durch den Akzent ersetzt; umgekehrt trägt kein Status den Akzent. Der Farbabstand im OKLab-Raum (×100; ab
etwa 2 sichtbar, ab etwa 10 deutlich), auch mit simulierter Rot-, Grün- und Blau-Blindheit nach Machado 2009:

| Paar | normal | schlechtester Fall |
| --- | --- | --- |
| `#A73058` gegen Systemrot hell `#FF3B30` | 18,9 | 14,6 |
| `#A73058` gegen Systemorange hell `#FF9500` | 31,1 | 23,6 |
| `#A73058` gegen Systemgrün hell `#34C759` | 40,5 | 23,3 |
| `#EF5F7F` gegen Systemrot dunkel `#FF453A` | 8,0 | 6,1 |
| `#EF5F7F` gegen Systemorange dunkel `#FF9F0A` | 19,9 | 10,9 |
| `#EF5F7F` gegen Systemgrün dunkel `#30D158` | 36,9 | 9,0 |
| `#CF4A6E` gegen UptimeFink-Pflaume `#622D61` | 23,7 | 17,0 |
