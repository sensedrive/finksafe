# Finksafe in Recto

Oberflächen von Finksafe entstehen ab jetzt zuerst hier, als Recto-Projekt, und werden danach in der Mac-App
(`Sources/Finksafe`) und der iPhone-App (`ios/`) gebaut. Die Apps folgen dem Entwurf; Texte stehen hier so, wie die
Apps sie zeigen.

## Aufbau

| Datei | Inhalt |
| --- | --- |
| `theme.css` | die Tokens als CSS-Variablen, hell und dunkel (`prefers-color-scheme`) |
| `components.css` | Bausteine der Seiten (Listen, Knöpfe, Dialoge, Fensterrahmen), nur mit Tokens |
| `pages/<seite>.html` | eine Seite im Grundzustand |
| `pages/<seite>.frames/<zustand>.html` | ein Zustand der Seite; Wurzel `<html data-recto-frame="pages/<seite>.html">` |
| `bilder/` | jede Seite und jeder Zustand als Bild, hell und `--dunkel` |

Farben stehen nur in `theme.css`, nie als Einzelwerte in einer Seite oder in `components.css`; `DesignRectoTests`
prüft das. Eine neue Farbe kommt zuerst nach `design/brand/` (`AGENTS.md`), dann hierher.

## Farben

Herkunft: das Icon-Paar 09 „FinkSafe · Himbeere“ unter `design/brand/`, gemessene Werte in
`design/brand/README.md`, die Entscheidung in ADR 0007 (`docs/adr/0007-himbeere-ist-der-akzent.md`).

| Token | Hell | Dunkel | Bedeutung |
| --- | --- | --- | --- |
| `--fs-accent` | `#A73058` | `#EF5F7F` | Himbeere, der Akzent: Standardknöpfe, Auswahl, Schalter, Links, eigene Hinweise. In den Apps `AccentColor` bzw. `Color.accentColor`. |
| `--fs-on-accent` | `#FFFFFF` | `#FFFFFF` | Schrift auf einer Akzentfläche |
| `--fs-status-ok` | `#34C759` | `#30D158` | Grün: frei, in Ordnung, „bestätigt“ |
| `--fs-status-error` | `#FF3B30` | `#FF453A` | Rot: Fehler und der Not-Aus |
| `--fs-status-warning` | `#FF9500` | `#FF9F0A` | Orange: Warnung, „noch nicht erreicht“ |
| `--fs-on-status` | `#FFFFFF` | `#FFFFFF` | Schrift auf einer roten Fläche |
| `--fs-brand-raspberry` | `#CF4A6E` | – | Himbeere des Icons; nur im Icon und in Markendarstellungen, nie für Text |
| `--fs-brand-tile`, `--fs-brand-inner-edge`, `--fs-brand-badge`, `--fs-brand-lock` | | | Kachel, Innenkante, Plakette und Schloss des Icons |

Die Statusfarben Grün, Rot und Orange sind die Systemfarben von iOS und macOS. Sie werden nie durch den Akzent ersetzt,
und kein Status trägt den Akzent. Weil der Akzent im Dunkelmodus nah am Systemrot liegt, steht Rot nie auf einem
Element, das den Akzent trägt: Die Not-Aus-Karte hat einen roten Kopf, „Aufheben“ steht darunter auf neutralem Grund.

Flächen, Text, Trennlinien und Abdunklung (`--fs-label*`, `--fs-separator`, `--fs-fill`, `--fs-scrim`,
`--fs-ios-*`, `--fs-mac-*`) sind die Systemwerte der Plattformen, keine Markenfarben; die Apps nehmen dafür die
Systemfarben (`.secondary`, `systemGroupedBackground` …). Ihre Werte stehen in `design/brand/README.md`, Abschnitt
„Systemfarben im Entwurf“.

## Schrift und Form

Systemschrift (`--fs-font`, SF Pro auf Apple-Geräten). Gruppierte Listen mit Radius 10 auf dem iPhone, große Knöpfe
mit Radius 14, Bedienelemente auf dem Mac mit Radius 6. Die Bilder unter `bilder/` sind unter Linux gerendert und
zeigen deshalb eine Ersatzschrift.

## Not-Aus (#9, Story #11)

Grundlage: Spec in #11, Abschnitt „Oberflächen“, ADR 0009 und 0010.

### iPhone – `pages/notaus-iphone.html` (390 × 844)

Tab „Freigaben“, ganz oben der rote Knopf „Not-Aus“ (volle Breite, über „Verbunden mit …“), darunter der Hinweis
„Sperrt sofort jede Finksafe-Instanz. Aufheben nur mit Face ID, Touch ID oder als Admin auf Linux.“ „Alles sperren“
bleibt unverändert.

| Zustand | Datei | Was zu sehen ist |
| --- | --- | --- |
| Bestätigen | `bestaetigen.html` | Bestätigungsdialog „Not-Aus auslösen?“ mit „Not-Aus auslösen“ (rot) und „Abbrechen“; keine Face ID |
| Aktiv | `aktiv.html` | an Stelle des Knopfs die Karte „Not-Aus aktiv“: seit wann, ausgelöst laut welchem Gerät, die Instanzen mit Plattform und „bestätigt 14:32“ (grün) oder „noch nicht erreicht“ (orange, mit „zuletzt abgeglichen“), darunter „Aufheben“ |
| Aufheben | `aufheben.html` | Rückfrage „Not-Aus aufheben?“ mit „Mit Face ID aufheben“ |
| Face ID | `aufheben-face-id.html` | Face-ID-Anzeige des Systems, „Aufheben“ wartet |
| Mac nicht erreichbar | `mac-nicht-erreichbar.html` | der Not-Aus-Knopf über „Mac nicht erreichbar“; Hinweis, dass der Not-Aus dann direkt an die anderen Instanzen geht |
| Ohne Kopplung | `ohne-kopplung.html` | Kopplungsseite mit ausgegrautem Knopf und dem Hinweis „Mit Mac koppeln“ |

### Mac – `pages/notaus-mac.html` (Fenster 1180 × 760)

Unten in der Seitenleiste neben „Jetzt sperren“ der rote Knopf „Not-Aus“, immer bedienbar. „Jetzt sperren“ bleibt,
wie es ist.

| Zustand | Datei | Was zu sehen ist |
| --- | --- | --- |
| Bestätigen | `bestaetigen.html` | Hinweisfenster „Not-Aus auslösen?“ mit „Not-Aus auslösen“ und „Abbrechen“ (Standard); keine Touch ID |
| Aktiv | `aktiv.html` | roter Balken über der Detailspalte (wie `VaultBanner`): „Not-Aus aktiv seit 14:32, ausgelöst laut Martins iPhone“, die Instanzen als Kapseln mit ihrem Stand (bei „noch nicht erreicht“ mit „zuletzt abgeglichen“), „Aufheben …“; in der Seitenleiste „Not-Aus aktiv“ statt der Freigaben |
| Touch ID | `aufheben-touch-id.html` | Touch-ID-Abfrage des Systems mit dem Grund „den Not-Aus auf allen Instanzen aufheben“ |
| App-Menü | `menue.html` | Menüpunkt „Not-Aus …“ im App-Menü, öffnet denselben Bestätigungsdialog |

### Texte

| Wo | Text |
| --- | --- |
| Knopf | Not-Aus |
| Dialog, Titel | Not-Aus auslösen? |
| Dialog, iPhone | Jede Finksafe-Instanz sperrt sofort: Freigaben enden, laufende Anfragen und Befehle brechen ab, offene Anfragen werden abgelehnt. Aufheben geht nur mit Face ID, Touch ID oder als Admin auf Linux. |
| Dialog, Mac | wie iPhone, mit „Touch ID, Face ID“ |
| Aktiv, iPhone | Not-Aus aktiv · seit 14:32 · ausgelöst laut <Gerät> |
| Aktiv, Mac | Not-Aus aktiv seit 14:32, ausgelöst laut <Gerät> |
| Instanz | bestätigt <Zeit> · noch nicht erreicht · zuletzt abgeglichen <Zeit> |
| Aufheben, Rückfrage | Not-Aus aufheben? – Der Not-Aus endet auf allen Instanzen. Danach ist alles gesperrt wie nach einem Neustart; Agenten brauchen eine neue Freigabe. |
| Ohne Kopplung | Mit Mac koppeln |
| Protokoll | Not-Aus · Not-Aus aufgehoben |
