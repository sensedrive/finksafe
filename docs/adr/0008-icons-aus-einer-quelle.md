---
status: accepted
---

# Icons aus einer Quelle, der Mac bekommt einen Asset-Katalog

Die beiden SVGs unter `design/brand/` sind die einzige Quelle für jedes Icon der Apps. Ein Skript
`scripts/brand-icons.sh` rendert daraus mit `rsvg-convert` alle Bildgrößen, und die erzeugten Bilder werden
eingecheckt. Das Skript schneidet nur zu (sichtbarer Ausschnitt und Füllung der Ecken), Form und Farben der Quelle
ändert es nicht. Läuft es ein zweites Mal, ändert sich keine Datei.

Die Mac-App wird mit SwiftPM gebaut und hatte bisher keinen Asset-Katalog. Sie bekommt `Resources/Assets.xcassets` mit
`AppIcon` und `AccentColor`; `scripts/build-app.sh` übersetzt ihn mit `xcrun actool` in `AppIcon.icns` und `Assets.car`
im Bundle, und `Resources/Info.plist` zeigt mit `CFBundleIconFile`, `CFBundleIconName` und `NSAccentColorName` darauf.
Die iPhone-App hat ihren Katalog schon. Weil die Sandbox (Linux) `actool` nicht ausführen kann, baut der Mac-Job der CI
das App-Bundle mit `scripts/build-app.sh` und prüft, dass Icon und Katalog darin liegen.

Diese Entscheidung fiel im automatischen Grill von Issue #1 und ist von niemandem bestätigt; die Abwägung steht im
[Grill-Kommentar an #1](https://github.com/sensedrive/finksafe/issues/1#issuecomment-7622792631).

## Considered Options

- **Jede Größe von Hand exportieren:** verworfen – die Größen laufen auseinander, und eine Farbänderung müsste an jeder
  Datei nachgezogen werden.
- **Erst beim Bauen rendern:** verworfen – jeder Build und die CI bräuchten `librsvg`; so braucht es nur, wer das Icon
  ändert. In der Sandbox ist `rsvg-convert` installiert (Image-Extra `librsvg2-bin`).
- **`.icns` mit `iconutil` oder einem eigenen Schreiber erzeugen und einchecken, Akzent per `.tint`:** verworfen – ohne
  Asset-Katalog gibt es auf dem Mac keinen App-Akzent für die Elemente, die AppKit zeichnet (ADR 0007), und `actool`
  liefert Icon und Akzent in einem Schritt.

## Consequences

- `make build` und `make release` brauchen Xcode (`actool`), nicht nur die Command Line Tools. Das gilt für `make ios`
  und die Notarisierung schon heute.
- Wer das Icon ändert, ändert das SVG unter `design/brand/` und ruft `scripts/brand-icons.sh` auf; dafür braucht es
  `rsvg-convert` (`brew install librsvg`).
- Die CI braucht auf dem Mac einen Release-Build mehr; ohne Zertifikat signiert `build-app.sh` ad hoc.
