## finksafe

- Prüfe gegen die ADRs unter `docs/adr/`: Kein Pfad, über den ein Agent Zugangsdaten, Tokens oder OTP-Geheimnisse zu sehen bekommt.
- Änderungen an `Sources/Finksafe` oder `ios/` sind in der Sandbox nicht kompilierbar: Lies sie besonders genau auf Tippfehler, fehlende Importe und API-Verfügbarkeit (macOS 14, iOS 17).
