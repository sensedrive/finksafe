# finksafe – Arbeitsweise für Agenten

Was finksafe ist und wie es gebaut ist, steht in `README.md`; Sicherheitsentscheidungen stehen in `docs/adr/`.
Diese Datei beschreibt nur, wie hier gearbeitet wird.

## Tickets: nur GitHub

Es gibt kein JIRA. Jede Arbeit ist ein GitHub-Issue in `sensedrive/finksafe`. Der Weg läuft über hollr und die
Sandcastle-Schleife (`.lul-workr.json`, Paket lul-workr):

1. **Issue** anlegen, Etikett `to-grill`.
2. **Auto-Grill** über hollr (`grill_start`, Modus auto). Er hält Entscheidungen am Issue fest, schreibt bei Bedarf
   ein ADR unter `docs/adr/` und schneidet eine Story (`story`) mit Kind-Issues (`ready-for-agent`).
3. **Sandcastle**: Kind-Issues bekommen `Sandcastle` und laufen ohne Eingriff bis zum PR.
4. **Abnahme**: CI grün (macOS, Linux, Linux-Smoke) plus Sichtprüfung der App auf dem Mac (`make app`,
   bei iPhone-Änderungen `make ios`). Danach Merge nach `main`.
5. **Live**: macOS per `make release VERSION=x.y.z NOTES="…"` (signiert, notarisiert, GitHub-Release, laufende Apps
   bieten das Update an); iPhone per `make testflight`.

Etiketten: `to-grill`, `story`, `ready-for-agent`, `Sandcastle`, `ci-failed`.

## Grenzen der Sandbox

Die Sandcastle-Sandbox ist Linux mit Swift 6.1. Dort laufen `swift build`, `swift test` und
`.build/debug/finksafe-plugin-test plugins`. Die macOS-App (`Sources/Finksafe`) und die iPhone-App (`ios/`) brauchen
Xcode; sie prüft die CI auf `macos-latest`.

## Marke

Icon und Farben liegen unter `design/brand/` (Quelle: Icon-Paar 09, „FinkSafe · Himbeere“). Neue Farben nur dort
und in den daraus abgeleiteten Assets einführen, nicht als Einzelwerte im Code.

## Commits

Kurze deutsche Betreffzeile im Stil der bestehenden Historie. Keine Secrets committen.
