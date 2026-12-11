## finksafe

- Swift-Paket (`Package.swift`): plattformneutral sind `FinksafeCore`, `FinksafeSync`, `finksafe-broker`, `finksafe-cli` und `finksafe-plugin-test`; nur auf macOS gibt es die App (`Sources/Finksafe`), `FinksafeUpdater` und `finksafe-keychain-probe`. Die iPhone-App liegt unter `ios/` (XcodeGen, `ios/project.yml`).
- In der Sandbox laufen `swift build`, `swift test` und `.build/debug/finksafe-plugin-test plugins` unter Linux. Die macOS-App und die iPhone-App brauchen Xcode und lassen sich hier nicht bauen; die CI (`macos-latest`) prüft sie. Diese Grenze im Statuskommentar nennen, wenn Code unter `Sources/Finksafe`, `Sources/FinksafeUpdater` oder `ios/` betroffen ist, und dort besonders sorgfältig nach vorhandenen Mustern schreiben.
- Code, der nur auf Apple-Plattformen läuft (`#if os(macOS)`, `#if canImport(AppKit)`), nicht für Linux umbauen.
- Sicherheitsgrenzen aus `docs/adr/` gelten: Agenten sehen nie Zugangsdaten (ADR 0001), Schwärzung zentral (ADR 0002). Nichts, was Geheimnisse in Logs, Antworten oder Tests schreibt.
- Plugins sind JSON unter `plugins/` mit Tests unter `plugins/tests/`; jede Plugin-Änderung braucht ihren Test.
- Farben und Icon kommen aus `design/brand/` (siehe `AGENTS.md`); SVG nach PNG rendert `rsvg-convert`.
- Keine Secrets aus `.env*`-Dateien lesen, ausgeben oder committen.
