# Finksafe

Tresor für Zugänge, die KI-Agenten benutzen dürfen, ohne sie je zu sehen: Webseiten-Logins (Payload, Directus …),
API-Tokens (Hetzner, DigitalOcean …), 2FA-Codes (TOTP) und Passkeys. Finksafe meldet sich selbst an und reicht die
Anfragen des Agenten eingeloggt durch. Was eine Seite oder API kann, beschreibt ein **Plugin** (eine JSON-Datei mit
Tests). Zugriff gibt es nur nach Freigabe: per Touch ID in der App oder per Agentenschlüssel, höchstens 60 Minuten,
jederzeit sperrbar.

## Aufbau

```mermaid
flowchart LR
  subgraph Agent["Agent (Claude Code, Buzz …)"]
    A[Agent] -- stdio --> M[finksafe-mcp.mjs]
  end
  M -- "list_entries · check_login · request · unlock · lock" --> B
  subgraph Mac["macOS"]
    App[Finksafe.app<br/>SwiftUI, Touch ID] -- "private Pipe<br/>Einträge, Freigaben, Schlüssel" --> B[finksafe-broker]
    B -- "nur Broker lesbar" --> K[(Schlüsselbund:<br/>Tresor)]
    P[[Plugins<br/>im signierten Bundle]] --> B
  end
  B -- "Login + Anfrage, nur zur Basis-URL des Eintrags" --> S[cms.example.ch · cms.example · api.hetzner.cloud · api.digitalocean.com]
```

| Teil | Aufgabe |
|---|---|
| `Finksafe.app` (`Sources/Finksafe`) | Oberfläche im Stil von 1Password: Seitenleiste (Alle Einträge, je Plugin, Freigaben, Agentenschlüssel), Liste, Detail. Einträge anlegen/bearbeiten, OTP per QR-Bild, Passkeys erzeugen, Touch-ID-Freigaben, Agentenschlüssel. Startet den Broker als Kindprozess. |
| `finksafe-broker` (`Sources/finksafe-broker`) | Einziger Prozess mit Zugriff auf den Tresor. Prüft Freigaben bei jeder Anfrage, führt Plugin-Logins aus (Passwort, Formular+CSRF+Cookies, TOTP, Passkey), cacht Sessions im Speicher, routet Anfragen, schwärzt Geheimnisse in Antworten. |
| `FinksafeCore` | Tresor, Freigaben, Plugin-Engine, TOTP (RFC 6238), Software-Passkeys (WebAuthn, ES256), Routing-Prüfung. |
| `plugins/*.json` + `plugins/tests/*.test.json` | Mitgelieferte Plugins und ihre Tests. |
| `mcp/finksafe-mcp.mjs` | stdio-MCP-Server ohne Abhängigkeiten; Konfiguration nur über Umgebungsvariablen. |
| `docker/` | Optionale abgeschottete Agentenlaufzeit (Linux-VM, Gateway). |

## Schnellstart

Voraussetzungen: macOS 14+, Xcode/Swift 6, Node 22+. Für die Agentenlaufzeit Docker Desktop.

```sh
make build      # baut build/Finksafe.app (signiert, Plugins im Bundle)
make app        # startet die App; der Broker lauscht auf 127.0.0.1:47123
make register   # MCP bei Claude Code registrieren (siehe unten)
```

In der App:
1. „+“ → Plugin wählen (z. B. „Payload CMS (v3)“) → Name, Adresse, E-Mail, Passwort → „Anlegen“.
2. Eintrag wählen → „Verbindung testen“.
3. „Für 1 Stunde freigeben“ (Touch ID) – oder unter „Freigaben“ mehrere Einträge auf einmal.
4. Im Agenten: „Liste meine Finksafe-Einträge“, „Hol die Seiten von cms.example.ch“.

Signatur: `make build` nimmt die erste „Developer ID Application“-Identität aus dem Schlüsselbund, sonst die erste
„Apple Development“-Identität, sonst ad-hoc (`FINKSAFE_SIGN_IDENTITY` überschreibt). Mit fester Identität bleibt der
Tresor über Neubauten lesbar. Nach einem Neubau mit anderer Identität zeigt die App „Tresor nicht lesbar“ →
„Tresor freigeben …“ → macOS fragt einmal nach.

## Installation und Updates

```sh
make install    # baut, kopiert nach /Applications und startet
```

Für den Dauerbetrieb `/Applications/Finksafe.app` unter Systemeinstellungen › Allgemein › Anmeldeobjekte eintragen;
Agenten erreichen den Tresor nur, solange die App läuft.

**Updates:** Die App fragt beim Start und alle 6 Stunden die neueste Release dieses Repos ab
(`FinksafeUpdateRepository` in `Resources/Info.plist`). Gibt es eine neuere Version, erscheint unten in der
Seitenleiste „Update x.y.z verfügbar“ mit Release-Notes, „Herunterladen“ und „Installieren und neu starten“; manuell
über das App-Menü „Nach Updates suchen …“. Vor der Installation prüft die App
- die SHA-256-Prüfsumme des Archivs,
- dass die neue App gültig signiert ist und vom **selben Entwicklerteam** stammt wie die installierte (so bleibt der
  Tresor lesbar, und eine untergeschobene App wird nicht installiert),
- dass die Version im Archiv zur Release passt.

Releases ab 0.3.0 sind mit **Developer ID** signiert und von Apple **notarisiert**: Ein Download aus GitHub startet
ohne Gatekeeper-Warnung. 0.2.x ist nur mit dem Apple-Development-Zertifikat signiert und wird auf fremden Macs
blockiert. Selbst gebaute Installationen nehmen keine Updates fremder Teams an – das ist Absicht.

**Release erstellen** (Maintainer, sauberer Arbeitsstand, `gh` angemeldet). Einmalig pro Mac:

```sh
make notarization-setup   # Developer-ID-Zertifikat (Xcode) + Notar-Zugang im Schlüsselbund (notarytool)
```

Danach je Release:

```sh
make release VERSION=0.3.0 NOTES="- Neu: …"
```

Das Skript prüft zuerst Zertifikat und Notar-Zugang, setzt dann Version und Build-Nummer, baut und signiert mit
Zeitstempel, führt Unit- und Plugin-Tests aus, notarisiert, heftet das Ticket an (`stapler`), prüft mit Gatekeeper
(`spctl`), packt `Finksafe-0.3.0.zip` samt `.sha256`, committet, taggt, pusht und legt die GitHub-Release an.
Schlägt ein Schritt fehl, bleibt die Version unverändert.

## Linux

Auf Linux gibt es keine App: Der Broker läuft als systemd-Dienst unter dem Systembenutzer `finksafe`
([ADR 0005](docs/adr/0005-linux-als-dienst-unter-eigenem-benutzer.md)). Der Tresor ist die Datei
`/var/lib/finksafe/vault.fsv` (0600, ChaCha20-Poly1305); ihr Schlüssel liegt mit `systemd-creds` verschlüsselt in
`/etc/finksafe/vault-key.cred` – gebunden an das TPM2 des Rechners, ohne TPM an den Rechnerschlüssel von systemd.
Agenten laufen unter anderen Benutzern und erreichen nur den Anfrageport (MCP). Verwaltet wird mit `finksafe-cli`
über den Unix-Socket `/run/finksafe/admin.sock`, den nur root und Mitglieder der Gruppe `finksafe-admin` benutzen
dürfen (der Broker prüft bei jeder Verbindung, wer am anderen Ende ist). Ein Passwort gibt es dort nicht: Die
Unix-Gruppe ist die Grenze.

Voraussetzungen: systemd ≥ 250 (Debian 12, Ubuntu 24.04, Fedora 36 und neuer), `libcurl` (Paket `libcurl4` bzw.
`libcurl`), Node 22+ für den MCP-Server der Agenten.

```sh
make linux                                   # auf einem Rechner mit Docker: baut build/linux/<arch>/ und testet
sudo scripts/install-linux.sh                # auf dem Linux-Rechner: baut mit lokalem Swift oder nimmt build/linux/<arch>/
sudo scripts/install-linux.sh --bin-dir DIR  # fertige Binaries (finksafe-broker, finksafe-cli)
sudo scripts/install-linux.sh --uninstall    # Dienst und Programme weg; Tresor und Schlüssel bleiben (--purge löscht sie)
```

Das Skript legt `finksafe-broker` und `finksafe-cli` nach `/usr/local/bin`, Plugins und MCP-Server nach
`/usr/local/share/finksafe`, den Benutzer `finksafe` und die Gruppe `finksafe-admin` an, fragt, ob der aufrufende
Benutzer in die Gruppe soll (gilt nach dem nächsten Anmelden), erzeugt den Tresorschlüssel (32 Zufallsbytes direkt in
`systemd-creds`, nie auf dem Bildschirm) und startet `finksafe.service` (`packaging/linux/finksafe.service`:
`ProtectSystem=strict`, `ProtectHome=yes`, `NoNewPrivileges`, keine Capabilities, `MemoryDenyWriteExecute` …).
Status: `systemctl status finksafe`, Protokoll: `journalctl -u finksafe`.

Ohne den Rechner (bzw. sein TPM) ist der Tresor nicht lesbar. Eine zweite Kopie entsteht über die
Tresor-Synchronisation (unten).

### Verwalten mit finksafe-cli

```sh
finksafe-cli status
finksafe-cli plugins
finksafe-cli entry add hetzner-cloud --name "Hetzner Prod" --secret token   # Token wird verdeckt abgefragt
finksafe-cli entry add payload --name "CMS" --field url=https://cms.example.ch --field email=bot@example.ch
finksafe-cli entry list | show <id> | edit <id> --name "…" --secret password | delete <id>
finksafe-cli key create buzz --entries hetzner-prod                          # zeigt den Agentenschlüssel einmal
finksafe-cli key list | revoke <id>
finksafe-cli requests                                                        # offene Anfragen der Agenten
finksafe-cli approve <anfrage-id> [--minutes 5..60] | deny <anfrage-id>
finksafe-cli approve <anfrage-id> [--remember]                              # Befehl: zeigt ihn, fragt nach; --remember merkt ihn
finksafe-cli grants | lock
finksafe-cli commands <eintrag> | commands forget <eintrag> <id>            # gemerkte Befehle
finksafe-cli log [--commands] [--limit 50]                                  # Audit-Log (auch: audit)
```

Geheimnisse nimmt `finksafe-cli` nie als Argument (Prozessliste, Shell-Verlauf): `--secret <feld>` fragt verdeckt,
mit `--stdin` kommt je Geheimnis eine Zeile von stdin. Pflichtfelder, die geheim sind, fragt `entry add` von selbst ab.
`entry show` zeigt nur nicht geheime Felder, Geheimnisse als `••••`; Werte auslesen (`copy_secret`, `totp_code`) geht
über den Socket nicht. `FINKSAFE_ADMIN_SOCKET` setzt einen anderen Socket.

### Agenten und Freigaben

Agenten bekommen denselben MCP-Server wie auf dem Mac, mit ihrem Agentenschlüssel:

```json
{ "mcpServers": { "finksafe": {
  "command": "node", "args": ["/usr/local/share/finksafe/mcp/finksafe-mcp.mjs"],
  "env": { "FINKSAFE_AGENT_KEY": "fsk_…" } } } }
```

Freigeben lässt sich auf drei Wegen: mit `unlock` und dem Agentenschlüssel (für dessen Einträge), mit
`finksafe-cli approve`, wenn ein Agent per `request_access` fragt (auf Linux auch ohne eingerichtete Fernfreigabe),
oder unterwegs per iPhone-App bzw. Passkey-Seite. Dafür wie auf dem Mac `finksafe-cli remote setup` (setzt
`tailscale serve` für die Freigabeseite auf 127.0.0.1:47125), dann `finksafe-cli remote pair` bzw. `remote enroll` –
der QR-Code erscheint im Terminal. Apple-Push spricht der Broker direkt per HTTP/2 an (libcurl mit nghttp2).

Befehle ([Befehle über Finksafe](#befehle-über-finksafe)) schicken Agenten per MCP (`finksafe_exec`) oder mit
`finksafe-cli run`; beides erreicht nur den Anfrageport. Sie laufen als Dienstbenutzer `finksafe` in dessen Sandbox,
nicht als Benutzer des Agenten. Ohne Fernfreigabe bestätigt sie `finksafe-cli approve <anfrage-id> [--remember]`.

### Synchronisation mit Syncthing

Der Dienst sieht nur Ordner, die ihm freigegeben sind. Den Syncthing-Ordner bei der Installation angeben:

```sh
sudo scripts/install-linux.sh --sync-folder /srv/finksafe-sync
finksafe-cli sync create /srv/finksafe-sync      # neuer Verbund – oder: sync join, dann am Mac zulassen
finksafe-cli sync status | approve <id> | remove <id> | now | leave
```

Das Skript gibt dem Dienst den Ordner per Drop-in frei (`ReadWritePaths=`, unter `/home` mit `ProtectHome=tmpfs` und
`BindPaths=`) und dem Benutzer `finksafe` Lese- und Schreibrechte per ACL. Der Ordner muss vorher existieren.

### Tests (Docker)

```sh
make linux               # swift build -c release + swift test + Plugin-Tests im Container swift:6.1-jammy
make linux-smoke         # Broker als Benutzer finksafe, finksafe-cli als root/Gruppenmitglied/Fremder, Agent, Freigabe, Tresordatei
make linux-install-test  # install-linux.sh mit echtem systemd (Ubuntu 24.04): Dienst, systemd-creds, Sync-Ordner, Deinstallation
```

## Mitgelieferte Plugins

| Plugin | Felder | Anmeldung | Agent erreicht |
|---|---|---|---|
| `payload` – Payload CMS (v3) | Adresse, Benutzer-Sammlung (`users`), E-Mail, Passwort | `POST /api/<sammlung>/login` → `Authorization: JWT <token>`, Session bis `exp` (max. 1 h) | `/api/**` |
| `directus` – Directus | Adresse, E-Mail, Passwort, 2FA (TOTP, optional) | `POST /auth/login` (mit `otp`, wenn gesetzt) → `Bearer` | `/items/**`, `/files/**`, `/users/**`, `/collections/**`, `/fields/**`, `/server/**` … |
| `hetzner-cloud` – Hetzner Cloud API v1 | API-Token | `Bearer`, `https://api.hetzner.cloud/v1` | alles; Rechte bestimmt das Token (Read / Read & Write, ein Projekt) |
| `hetzner-api` – Hetzner API v1 | API-Token | `Bearer`, `https://api.hetzner.com/v1` (z. B. Storage Boxes) | alles |
| `digitalocean` – DigitalOcean API v2 | Personal Access Token | `Bearer`, `https://api.digitalocean.com/v2` (die API hinter `doctl`) | alles |
| `bearer-api` – beliebige API mit Bearer-Token | Basis-URL, Token, Testpfad | `Bearer` | alles unter der Basis-URL |

Beliebig viele Einträge pro Plugin, z. B. „Hetzner Prod“, „Hetzner Test“, „DO Kunde A“.

Für Werkzeuge wie `doctl`, `psql` oder `docker` gibt es [Befehle über Finksafe](#befehle-über-finksafe): Finksafe führt
den Befehl aus und gibt das Geheimnis nur an diesen einen Prozess, nach Bestätigung durch dich.

## Freigaben und Agentenschlüssel

- **Touch ID:** in der App einen Eintrag oder eine Auswahl (oder alle) für 60 Minuten freigeben. Mehrere Freigaben
  können gleichzeitig laufen; ein Eintrag ist nutzbar, solange eine ihn abdeckt.
- **Fernfreigabe (Passkey):** Der Agent bittet mit `request_access` um bestimmte Einträge; Finksafe meldet das per
  Apple-Push an die Finksafe-App, und du gibst auf dem iPhone mit Face ID frei – oder am Mac in der App mit Touch ID.
  Siehe unten.
- **Agentenschlüssel:** unter „Agentenschlüssel“ → „Neuer Schlüssel“: Name (z. B. „Buzz“), gültig für ausgewählte
  oder alle Einträge, Touch ID. Der Schlüssel (`fsk_…`) wird **einmal** angezeigt; im Tresor liegt nur sein SHA-256-Hash.
  Beim Agenten als `FINKSAFE_AGENT_KEY` in die MCP-Konfiguration eintragen. Das MCP-Tool `unlock` gibt dann die
  Einträge des Schlüssels für 60 Minuten frei. Widerrufen jederzeit in der App.
- **Sperren:** „Jetzt sperren“ in der App oder MCP-Tool `lock` beendet alle Freigaben und verwirft alle Sessions.
  Laufende Anfragen werden abgebrochen; ihr Ergebnis wird nicht mehr ausgeliefert.
- Die Frist läuft ab der Freigabe (`CLOCK_MONOTONIC`, läuft im Ruhezustand weiter), Aufrufe verlängern sie nicht,
  ein Neustart von App oder Broker sperrt alles.

Ein Agentenschlüssel heißt: Der Agent kann sich ohne dich freigeben. Gib ihn nur für die Einträge aus, die dieser
Agent wirklich braucht.

## Not-Aus

Für den Ernstfall (ein Agent macht Unsinn, ein Gerät ist verloren): Der Not-Aus sperrt jede Finksafe-Instanz des
Verbunds, bis ein Mensch ihn aufhebt ([ADR 0009](docs/adr/0009-not-aus-gilt-im-ganzen-verbund.md)). Anders als „Jetzt
sperren“ kann sich danach kein Agent wieder freigeben, auch nicht mit seinem Agentenschlüssel.

- **Auslösen** dürfen nur Menschen: auf Linux `finksafe-cli notaus trigger` (Admin-Socket, Rückfrage; `--yes` ohne),
  das gekoppelte iPhone mit der Aktion `notaus` (Geräteschlüssel, ohne Face ID). Über MCP gibt es keinen Weg; `lock` bleibt, wie es ist. Auslösen, während er schon aktiv ist, ändert nichts.
- **Sofort** enden auf der Instanz alle Freigaben, zwischengespeicherten Sitzungen und laufenden Anfragen; offene
  Freigabe-Anfragen werden abgelehnt, ein wartender Agent bekommt `emergency_stop`.
- **Solange er aktiv ist,** weist die Instanz `unlock`, `request_access` (ohne Anfrage, ohne Push), `request`,
  `check_login`, das Freigeben einer Anfrage (App, iPhone, Passkey-Seite, `finksafe-cli approve`) und `grant` ab.
  Agenten bekommen `emergency_stop` mit dem Satz „Not-Aus aktiv: Finksafe ist auf allen Instanzen gesperrt, bis ein
  Mensch ihn aufhebt.“; `list_entries` antwortet weiter, mit `emergency_stop: true`. Ablehnen und `lock` gehen weiter.
- **Verbund:** Der Zustand liegt im Tresor (hält über einen Neustart) und geht als Sync-Datensatz `notaus` an alle
  Geräte; jede Instanz übernimmt ihn beim nächsten Abgleich (2 Sekunden nach dem Start, dann alle 15 Sekunden) und
  bestätigt ihn mit `notaus_ack` in ihrer Gerätedatei. Gleiche Version von „aktiv“ und „nicht aktiv“ ergibt „aktiv“;
  ein entferntes Gerät kann ihn weder auslösen noch aufheben. Instanzen mit einer Version ohne Not-Aus befolgen ihn
  nicht und bleiben „noch nicht erreicht“ – alle Instanzen eines Verbunds aktualisieren.
- **Direkt im Tailnet** ([ADR 0010](docs/adr/0010-not-aus-direkt-ueber-das-tailnet.md)): Ändert ein Mensch den
  Zustand auf einer Instanz, schickt ihr Broker ihn sofort an die Freigabeseite jeder anderen Instanz, deren Adresse
  (`device.origin`, also mit eingerichteter Fernfreigabe) im Sync-Ordner steht – alle gleichzeitig, je höchstens
  5 Sekunden, ohne Wiederholen – und gleicht danach ab. Beglaubigt ist er mit dem Tresorschlüssel des Verbunds; ein
  Stand, der so oder über den Abgleich ankommt, wird nicht weitergeschickt. Wer nicht antwortet, bekommt ihn über den
  Sync-Ordner.
- **Aufheben** gilt für den ganzen Verbund: auf Linux `finksafe-cli notaus lift` (Rückfrage), auf dem iPhone mit der
  Aktion `notaus_lift` (Freigabeschlüssel, also nur mit Face ID; mit dem Geräteschlüssel `wrong_key`). Aufheben öffnet nichts;
  danach ist jede Instanz gesperrt wie nach einem Neustart.
- **Anzeigen:** `finksafe-cli notaus` zeigt Zeit, auslösendes Gerät („laut <Gerät>“) und je Instanz „bestätigt“ oder
  „noch nicht erreicht“; auf dem Mac ohne Passwort, auslösen und aufheben dort in der App. `finksafe-cli status` nennt
  ihn in einer Zeile.
- **Protokoll:** `notaus` beim Auslösen und beim Übernehmen, `notaus_lift` beim Aufheben, abgewiesene Aufrufe mit dem
  Ergebnis `emergency_stop`.

### Fernfreigabe per Passkey

Für unterwegs, wenn ein Agent auf dem Mac läuft (z. B. Claude Code in einer Fernsitzung):

```mermaid
sequenceDiagram
  participant A as Agent (MCP)
  participant B as Broker
  participant N as Apple-Push (APNs)
  participant P as Finksafe-App (iPhone)
  A->>B: request_access(Einträge, Minuten, Grund)
  B->>N: Push „Freigabe angefragt“ (Agent, Anzahl, Dauer)
  N->>P: Mitteilung
  P->>B: Anfrage im Tailnet abrufen (tailscale serve)
  P->>B: Face ID → Signatur des Freigabeschlüssels über genau diese Anfrage
  B->>A: approved (Freigabe für genau diese Einträge und Minuten)
```

Einrichten in der App unter „Fernfreigabe“:
1. **Adresse:** „Von Tailscale übernehmen“ (MagicDNS-Name des Macs, HTTPS im Tailnet muss aktiv sein), dann
   „Tailscale-Weiterleitung einrichten“ – das führt `tailscale serve --bg --https=47124 http://127.0.0.1:47125` aus
   (Tailnet-Port 47124 → lokaler Port 47125 des Brokers; die beiden müssen verschieden sein, weil `tailscale serve`
   auf allen Adressen lauscht). Die Freigabeseite ist damit nur im eigenen Tailnet erreichbar.
2. **iPhone-App koppeln und Apple-Push einrichten:** siehe [iPhone-App](#iphone-app); danach „Testnachricht senden“.
3. **Passkey:** „Passkey hinzufügen …“ (Touch ID) zeigt einen QR-Code; auf dem iPhone öffnen und mit Face ID einen
   Passkey anlegen. Der Link gilt 10 Minuten und einmal.

Regeln: Eine Anfrage nennt Einträge (1–20) und Minuten (≤ 60) und gilt 5 Minuten; höchstens 3 offene Anfragen. Die
Freigabe gilt genau für diese Einträge und Minuten. Die Push-Nachricht enthält nur Agent, Anzahl und Dauer – keine
Eintragsnamen, keinen Grund; die Details zeigt erst die App bzw. die Seite im Tailnet. Der Broker
prüft Herkunft (`https://<mac>.ts.net:47124`), RP-ID, Nutzerverifikation (Face ID) und die Signatur über eine
einmalige Challenge dieser Anfrage. Ablehnen geht ohne Passkey. Alles landet im Audit-Log.

Die Passkey-Freigabeseite (`/r/<anfrage-id>`) bleibt, aber Finksafe verschickt keinen Link mehr dorthin. Ohne
gekoppeltes iPhone bekommt niemand eine Nachricht: Du gibst am Mac in der App frei oder auf Linux mit
`finksafe-cli approve` (offene Anfragen zeigt `finksafe-cli requests`).

Grenzen: Der Mac muss wach sein und Finksafe laufen. Wer den Link hat, sieht Agent und Eintragsnamen, kann aber ohne
Passkey nichts freigeben.

**Update von älteren Versionen:** Thema und Token des früheren zweiten Benachrichtigungswegs verwirft Finksafe beim
nächsten Speichern des Tresors (jede Änderung, nicht nur an der Fernfreigabe). Danach öffnet eine ältere
Finksafe-Version einen Tresor mit Fernfreigabe nicht mehr – nicht auf eine ältere Version zurückgehen und alle
Instanzen eines Verbunds aktualisieren
([ADR 0011](docs/adr/0011-hinweise-nur-per-apple-push.md)).

### Fernfreigabe per Terminal einrichten

Ohne Zugang zur App (z. B. per SSH über Tailscale) geht die Einrichtung mit dem mitgelieferten `finksafe-cli`. Jede
Änderung fragt nach deinem **macOS-Anmeldepasswort** – ein Agent mit Shell auf dem Mac kennt es nicht, und wer es
kennt, kommt ohnehin an den Schlüsselbund. Nach 3 falschen Passwörtern ist der Weg bis zum nächsten App-Start
gesperrt. Das Passwort nur in einem eigenen Terminal eingeben, nie in einer Agentensitzung.

`make install` legt `finksafe-cli` in den `PATH` (Homebrew-`bin`, sonst `/usr/local/bin`); sonst liegt es unter
`/Applications/Finksafe.app/Contents/MacOS/finksafe-cli`.

```sh
finksafe-cli remote setup        # Tailscale-Adresse, tailscale serve; nennt als nächsten Schritt remote pair
finksafe-cli remote test-push    # Testnachricht aufs iPhone
finksafe-cli remote enroll       # Link + QR-Code: auf dem iPhone öffnen, „Passkey anlegen“ mit Face ID
finksafe-cli remote status       # ohne Passwort: eingerichtet?, Passkeys, offene Anfragen
finksafe-cli commands <eintrag>  # gemerkte Befehle eines Eintrags; commands forget <eintrag> <id> vergisst einen
finksafe-cli log --commands      # Audit-Log, hier nur Befehle (--limit N, Standard 50)
```

Weitere Befehle: `remote delete-passkey <id>`, `remote pair`, `remote apns …`, `remote delete-device <id>`,
`remote disable`, Optionen siehe `finksafe-cli --help`. Ohne Passwort gehen nur `remote status`, `sync status` und die
Agentenbefehle `run` und `toolbox` ([Befehle über Finksafe](#befehle-über-finksafe)).

### iPhone-App

Die Finksafe-App fürs iPhone (`ios/`, SwiftUI, iOS 17+, per TestFlight) bekommt Anfragen per Apple-Push und ersetzt
die Freigabeseite, wenn du willst – die bleibt als Weg ohne App:
- Push direkt von Apple (APNs, vom Mac gesendet), „Freigeben“ und „Ablehnen“ direkt in der Mitteilung;
- offene Anfragen, laufende Freigaben mit Restzeit, alle Einträge, letzte Aktivität;
- „Alles sperren“ und Einträge selbst freigeben (5–60 Minuten);
- Not-Aus auslösen und mit Face ID aufheben; `status` liefert ihn samt Instanzen und deren Adressen, damit das iPhone
  die anderen Instanzen auch ohne seinen Mac erreicht (sie kennen es über den Sync-Datensatz `remote_device`);
- Befehle der Agenten ansehen und bestätigen (einmal oder „merken“, mit Face ID);
- Tab „Tresor“: der synchronisierte Tresor (siehe [Synchronisation](#synchronisation)), Werte kopieren mit Face ID.

Sicherheit: Beim Koppeln (QR-Code vom Mac, erzeugt nach Touch ID bzw. macOS-Passwort, 10 Minuten, einmal) legt das
iPhone zwei Schlüssel im Secure Enclave an. Der **Geräteschlüssel** signiert Lesen, Ablehnen, Sperren; der
**Freigabeschlüssel** ist nur mit Face ID nutzbar und signiert Freigeben. Jeder Aufruf ist über den genauen Inhalt und
eine einmalige Challenge des Macs signiert; eine Freigabe mit dem Geräteschlüssel lehnt der Mac ab (`wrong_key`). Die
Push-Nachricht nennt nur Agent, Anzahl und Dauer, keine Eintragsnamen. Der Mac speichert nur die öffentlichen
Schlüssel; der APNs-Schlüssel (.p8) liegt im Tresor.

Einrichten (einmalig, `make ios-setup` führt durch): APNs-Schlüssel im Apple-Developer-Portal anlegen und mit
`finksafe-cli remote apns --team-id … --key-id … --key-file AuthKey_….p8` (oder in der App unter „Apple-Push“)
hinterlegen, App-Eintrag in App Store Connect, `make testflight`, TestFlight auf dem iPhone, dann in der App „Mit Mac
koppeln“ und am Mac „iPhone koppeln …“ bzw. `finksafe-cli remote pair`.

## Synchronisation

Derselbe Tresor auf mehreren Macs, Linux-Rechnern und dem iPhone, über einen Ordner, den ein beliebiger Dienst abgleicht
(iCloud Drive, Syncthing, Dropbox …; [ADR 0003](docs/adr/0003-sync-ueber-verschluesselte-geraetedateien.md)). Jedes
Gerät schreibt nur seine eigene, mit dem Tresorschlüssel verschlüsselte Datei `devices/<id>.fsync` – der Dienst sieht
nur Chiffrat. Abgeglichen werden Einträge (samt gemerkter Befehle), Agentenschlüssel, gekoppelte iPhones und die
Push-Einstellungen; Freigaben, Protokoll und die Passkeys der Freigabeseite (an die Adresse des Macs gebunden) bleiben
pro Rechner. Gleichzeitige Änderungen desselben Eintrags: die spätere gewinnt, das Protokoll vermerkt die andere.

- **Mac:** „Synchronisation“ → Ordner wählen (Vorschlag `iCloud Drive/Finksafe`) → „Neuen Verbund anlegen“; auf
  weiteren Macs „Einem Verbund beitreten“.
- **Beitreten:** Das neue Gerät zeigt einen Prüfcode (`ABCD-EFGH-IJKL`). Ein Gerät des Verbunds zeigt dieselbe
  Anfrage; nur zulassen (Touch ID), wenn beide Codes gleich sind. Erst dann bekommt das neue Gerät den
  Tresorschlüssel, verschlüsselt nur für sich.
- **Entfernen:** erzeugt einen neuen Tresorschlüssel für die übrigen Geräte. Was das entfernte Gerät kannte, hatte es
  – betroffene Zugangsdaten beim Dienst ändern.
- **iPhone:** Einstellungen → „Tresor synchronisieren“ → Ordner in der Dateien-App wählen → Prüfcode am Mac zulassen.
  Das iPhone liest nur ([ADR 0004](docs/adr/0004-iphone-zeigt-passwoerter-nur-mit-face-id.md)): Der Schlüssel liegt im
  Secure Enclave bzw. Schlüsselbund hinter Face ID, Werte werden nie angezeigt, nur kopiert (60 Sekunden, nur dieses
  Gerät).
- **Terminal / Linux:** `finksafe-cli sync status | create <ordner> | join <ordner> | approve <id> | remove <id> | now | leave`.

Mit Linux im Verbund braucht es einen Dienst für alle Geräte (iCloud Drive gibt es dort nicht), z. B. Syncthing – auf
dem iPhone über eine Datei-App wie Möbius Sync.

## Audit-Log

Unter „Protokoll“ zeigt die App jede Aktion: Zeit, Agent, Aktion, Eintrag, Details, Ergebnis, Dauer. Filter nach
Agent und Eintrag; in der Detailansicht eines Eintrags stehen seine letzten Aktionen.

- **Agentenaktionen:** `list_entries`, `check_login`, `request` (Methode und Pfad, z. B. `PATCH /api/pages/12` →
  `HTTP 200`), `unlock`, `lock`. Auch abgewiesene Anfragen (`locked`, `invalid_request`, `denied`).
- **App-Aktionen:** Freigabe per Touch ID, Sperren, Einträge speichern/löschen, Verbindung testen, OTP-Code anzeigen, Geheimnis kopieren,
  Passkeys, Agentenschlüssel erstellen/widerrufen, Tresor freigeben.
- **Wer:** Mit Agentenschlüssel ist der Name **verifiziert** (Name des Schlüssels, grünes Siegel). Ohne Schlüssel
  steht dort `FINKSAFE_AGENT_NAME` oder der MCP-Client aus dem Handshake (z. B. `claude-code 2.1.341`) als „nicht
  verifiziert“, dazu der Prozess, der den MCP-Server gestartet hat (z. B. `claude`, pid). Aus der Agentenlaufzeit
  kommende Anfragen sind mit `sandbox` markiert.
- **Nie im Log:** Bodies, Query-Werte, Antworten, Passwörter, Tokens.
- **Manipulationsschutz:** `~/Library/Application Support/Finksafe/audit.jsonl`, je Zeile
  `<HMAC> <JSON>`. Das HMAC verkettet jede Zeile mit der vorherigen; der Schlüssel liegt im Tresor. Ändern, Einfügen
  oder Löschen einer Zeile zeigt die App als „Protokoll wurde verändert (ab Eintrag N)“. Abschneiden am Ende und
  Löschen der ganzen Datei sind so nicht erkennbar.

## Kopieren

Benutzername, Adresse und andere Textfelder kopiert das Symbol neben dem Wert. Passwörter und Tokens: „Kopieren“
(Touch ID) legt den Wert in die Zwischenablage – nur auf diesem Mac (nicht per Universal Clipboard aufs iPhone),
als „concealed/transient“ markiert (Zwischenablage-Verläufe speichern ihn nicht) und nach 60 Sekunden wieder
gelöscht, sofern du inzwischen nichts anderes kopiert hast. Angezeigt wird der Wert nie. Jede Kopie steht im Audit-Log.
Solange der Wert in der Zwischenablage liegt, kann ihn jedes Programm auf dem Mac lesen – auch ein Agent mit Shell.

## OTP und Passkeys

- **OTP (TOTP):** Feld vom Typ `totp` (z. B. Directus „2FA“): `otpauth://…`-Link oder Base32-Schlüssel einfügen,
  oder „QR-Code aus Bild …“. Finksafe berechnet den Code beim Login selbst. In der App zeigt „Code anzeigen“
  (Touch ID) den aktuellen Code für dich.
- **Passkeys:** Finksafe ist ein eigener Software-Authenticator (ES256, Attestation „none“) für **automatische**
  Logins. Bei einem Eintrag mit Passkey-Feld und Registrierungsablauf im Plugin: „Passkey erstellen“ → Finksafe meldet
  sich mit Passwort an und registriert einen zusätzlichen Passkey bei der Seite. Danach kann das Passwort gelöscht
  werden; der Login läuft per Passkey. Bestehende Passkeys aus 1Password werden nicht übernommen, und Finksafe ist kein
  Passkey-Anbieter für deinen Browser.

## MCP-Konfiguration

| Variable | Standard | Bedeutung |
|---|---|---|
| `FINKSAFE_BROKER` | `127.0.0.1:47123` | Broker; in der Agentenlaufzeit `gateway:47123` |
| `FINKSAFE_AGENT_KEY` | – | Agentenschlüssel für `unlock` (optional), macht den Namen im Audit-Log verifiziert |
| `FINKSAFE_AGENT_NAME` | – | Name im Audit-Log (ohne Schlüssel unverifiziert) |
| `FINKSAFE_TIMEOUT_MS` | `90000` | Wartezeit auf eine Antwort |

### Nur env hinterlegen, dann bei Claude registrieren

```sh
cp .env.example .env      # Werte setzen, optional FINKSAFE_AGENT_KEY
make register             # = scripts/register-claude.sh, Standard-Scope user
claude mcp get finksafe   # Status: ✔ Connected
```

Das Skript liest nur `FINKSAFE_*` aus `.env` (gesetzte Umgebungsvariablen haben Vorrang), weist Schlüssel mit
`PASSWORD`, `SECRET` oder `TOKEN` im Namen ab und registriert per `claude mcp add-json`. Weitere Variablen:
`FINKSAFE_MCP_NAME` (`finksafe`), `FINKSAFE_CLAUDE_SCOPE` (`user` | `local` | `project`), `FINKSAFE_MCP_PATH`,
`FINKSAFE_NODE`, `FINKSAFE_ENV_FILE`.

Andere Agenten (z. B. Buzz) – stdio-Eintrag:

```json
{
  "mcpServers": {
    "finksafe": {
      "command": "node",
      "args": ["/PFAD/ZU/finksafe/mcp/finksafe-mcp.mjs"],
      "env": { "FINKSAFE_BROKER": "127.0.0.1:47123", "FINKSAFE_AGENT_KEY": "fsk_…" }
    }
  }
}
```

### Werkzeuge

| Tool | Eingabe | Antwort |
|---|---|---|
| `list_entries` | – | `entries`: id, name, plugin, base, allow, granted, remaining – nie Geheimnisse; bei Not-Aus `emergency_stop: true` |
| `check_login` | `entry` | `success` · `invalid_credentials` · `locked` · `expired` · `unavailable` · `invalid_request` · `emergency_stop` |
| `request` | `entry`, `method` (GET/POST/PUT/PATCH/DELETE), `path`, optional `query`, `body` oder `raw` (`content_type` + `base64`, z. B. Uploads) | `status: ok` + `http_status`, `content_type`, `body` (oder `body_base64`); sonst `locked` · `expired` · `not_configured` · `invalid_request` · `login_failed` · `unavailable` · `emergency_stop` |
| `unlock` | – (Schlüssel aus env) | `unlocked` + Einträge · `denied` · `not_configured` · `emergency_stop` |
| `request_access` | `entries` (Namen/ids), `minutes` (1–60), `reason`, `wait_seconds` (0–120); oder `request_id` zum Weiterwarten | `approved` · `pending` (+ `request_id`, erneut aufrufen) · `denied` · `expired` · `not_configured` · `too_many_requests` · `invalid_request` · `emergency_stop` |
| `lock` | – | `locked` |
| `finksafe_toolbox` | – | `tools`: id, name, binaries, installed, path, entries (passende Einträge), examples, help, persists, install |
| `finksafe_exec` | `entry`, `argv`, optional `tool`, `env`, `stdin`, `files`, `cwd`, `input`, `timeout_seconds` (1–600), `reason`, `wait_seconds` (0–120); oder `request_id` zum Weiterwarten | `ok` + `exit_code`, `stdout`, `stderr`, `truncated`, `redacted`, `timed_out`, `duration_ms` · `approval_required` (+ `request_id`, `risks`) · `denied` · `expired` · `locked` · `tool_missing` · `secret_in_arguments` · `unknown_field` · `invalid_request` · `cwd_missing` · `spawn_failed` · `too_many_requests` · `already_used` |

Beispiel (MCP Inspector):

```sh
npx -y @modelcontextprotocol/inspector --cli node mcp/finksafe-mcp.mjs \
  --method tools/call --tool-name request \
  --tool-arg entry=cms.example.ch --tool-arg method=GET --tool-arg path=/api/pages
```

Finksafe garantiert für `request`:
- Ziel ist immer die Basis-URL des Eintrags (https; http nur für localhost), der Pfad muss zu den `allow`-Mustern des
  Plugins passen; `..`, `//`, `?`, `#`, `%` im Pfad werden abgewiesen. Keine Redirects, keine Proxies.
- Anmeldedaten hängt der Broker an. Agenten sehen **keine Zugangsdaten** – weder die des Eintrags noch solche, die
  eine API ausliefert (Datenbank-Passwörter, Verbindungs-URIs mit Passwort, Registry-Auths, Root-Passwörter, private
  Schlüssel, Tokens). Jede Antwort jedes Plugins läuft durch die Schwärzung im Broker
  ([ADR 0001](docs/adr/0001-agenten-sehen-keine-zugangsdaten.md), [ADR 0002](docs/adr/0002-schwaerzung-zentral-und-im-zweifel-mehr.md)):
  - bekannte Geheimnisse des Eintrags und der Sitzung, auch base64-, base64url- und URL-kodiert;
  - Werte unter Zugangsdaten-Schlüsseln (`password`, `root_password`, `secret`, `token`, `auth`, `credentials`,
    `private_key`, `api_key`, … und `redact_keys` des Plugins);
  - Zugangsdaten-Formen in jedem Text: Passwort in URLs (`postgresql://doadmin:[redacted]@host…` – Nutzer und Host
    bleiben lesbar), private Schlüssel, JWTs, bekannte Token-Formate (DigitalOcean, GitHub, GitLab, Slack, Stripe,
    OpenAI/Anthropic, Google), `password=…`, `Authorization: Bearer …`.
  `redacted` in der Antwort nennt die Anzahl, das Audit-Log ebenso. Binärdaten, die sich nicht prüfen lassen (Archive,
  PDFs, `application/octet-stream`), werden nicht ausgeliefert (`withheld`); Bilder, Audio, Video und Schriften schon.
- Im Zweifel wird mehr geschwärzt (z. B. ein Datum unter `password_updated_at`). Was die Schwärzung nicht erkennen
  kann: ein Passwort ohne erkennbaren Schlüssel und ohne bekanntes Format mitten in Fließtext. Was erlaubt ist,
  entscheidet weiter der Zugang (Rolle, Token-Rechte) – was der Agent davon *sieht*, entscheidet Finksafe.

## Befehle über Finksafe

Manche Zugänge brauchen ein Kommandozeilenwerkzeug statt HTTP (`psql`, `mysqldump`, `docker login`, `kubectl`,
`doctl` …). Der Agent nennt Finksafe den Befehl, Finksafe führt ihn mit dem Geheimnis aus und gibt Exit-Code und
bereinigte Ausgabe zurück; das Geheimnis sieht der Agent nie
([ADR 0006](docs/adr/0006-agenten-lassen-befehle-von-finksafe-ausfuehren.md)).

- **Ohne Shell:** Der Befehl ist eine Argumentliste (`["psql", "-c", "select 1"]`); Pipes, Umleitungen, `~` und
  `$VAR` gibt es nicht. Finksafe sucht das Programm im eigenen `PATH` und in `/opt/homebrew/bin`, `/usr/local/bin`,
  `/usr/bin`, `/bin`, startet es mit schlanker Umgebung (`PATH`, `HOME`, `USER`, `LANG`, `TERM=dumb` und was das
  Werkzeugprofil oder der Agent setzt) und bricht es nach `timeout_seconds` ab (1–600, Standard 120).
- **Vorlagen:** `{{feld}}` setzt den Wert eines Feldes des Eintrags ein (`{{host}}`, `{{user}}` …), `{{files.NAME}}`
  den Pfad einer Datei, die Finksafe nur für diesen Lauf schreibt (0600 in einem privaten Ordner, danach gelöscht).
  Geheime Felder (Passwort, Token, privater Schlüssel; OTP ergibt den aktuellen Code) dürfen nur in `env`, `stdin` und
  `files` stehen – nie im Befehl oder in `cwd` (`secret_in_arguments`), denn Argumente sieht jeder Prozess auf dem
  Rechner. Ein unbekanntes Feld ergibt `unknown_field`, ein leeres optionales Feld eine leere Zeichenkette.
- **Bestätigung:** Jeden neuen Befehl bestätigt der Mensch genau so, wie er laufen wird – am Mac (Touch ID), in der
  iPhone-App, auf der Freigabeseite oder auf Linux mit `finksafe-cli approve`: „Einmal ausführen“ oder „Ausführen und
  merken“. Gemerkte Befehle hängen am Eintrag (und synchronisieren mit ihm) und laufen ohne Rückfrage, aber nur
  solange der Eintrag freigegeben ist (`unlock`, `request_access`; höchstens 60 Minuten). Jede Änderung – ein
  Argument, eine Variable, das Verzeichnis – ist ein neuer Befehl.
- **Risiken** stehen in jeder Bestätigung: Shells und Interpreter (`sh`, `python`, `node` …) führen beliebigen Code
  aus; `cat`, `base64`, `echo` & Co. können ein Geheimnis lesbar ausgeben oder kopieren; Netzwerkwerkzeuge ohne Profil
  (`curl`, `nc` …) können es verschicken; unbekannte Werkzeuge; Werkzeuge, die die Anmeldung selbst speichern
  (`docker login` → `~/.docker/config.json`, dort kann ein Agent sie lesen); und wenn der Agent selbst bestimmt, wohin
  das Geheimnis geht.
- **Ausgabe:** stdout und stderr (je höchstens 1 MiB, sonst `truncated`) laufen durch dieselbe Schwärzung wie
  `request`, dazu jeder geheime Wert des Eintrags, auch kodiert; `redacted` nennt die Anzahl.
- **Protokoll:** Aktion `exec` mit dem Befehl, wie der Mensch ihn bestätigt hat (Dateien als `‹Datei NAME›`), und
  dem Ergebnis (`exit 0`, `timeout` …); dazu `command_remember` und `command_forget`. In der App Filter „Befehle“, im
  Terminal `finksafe-cli log --commands`.
- **Linux:** Befehle laufen als Dienstbenutzer `finksafe` in der Sandbox des Dienstes, nicht als Benutzer des Agenten.

### Über MCP

Erst `finksafe_toolbox` (welches Werkzeug, welcher Eintrag passt, Beispiele), dann `finksafe_exec`:

```json
{ "entry": "db-prod", "argv": ["psql", "-c", "select count(*) from orders"], "reason": "Bestellungen zählen", "wait_seconds": 60 }
```

Der Aufruf wartet bis zu `wait_seconds` (Standard 60) auf die Bestätigung und führt dann aus. Kommt
`approval_required` mit `request_id`, sagt der Agent dem Menschen Bescheid und ruft mit `request_id` erneut auf.

### Im Terminal

Für Agenten ohne MCP spricht `finksafe-cli run` denselben Anfrageport (`FINKSAFE_BROKER`, `FINKSAFE_AGENT_KEY`,
`FINKSAFE_AGENT_NAME` wie beim MCP-Server) – ohne Passwort:

```sh
finksafe-cli toolbox                                                  # Werkzeuge, passende Einträge, Beispiele
finksafe-cli run --entry db-prod -- psql -c 'select count(*) from orders'
finksafe-cli run --entry db-prod --input-file import.sql -- psql      # nicht geheime Daten über stdin
finksafe-cli run --entry api -- curl -H @{{files.auth}} https://api.example.com/me
finksafe-cli run --entry server --reason "Logs ansehen" -- ssh -i {{files.key}} -o IdentitiesOnly=yes {{user}}@{{host}} journalctl -n 50
finksafe-cli run --request <id> --wait 120                            # nach Exit 75: weiter auf die Bestätigung warten
```

`run` gibt stdout und stderr des Befehls aus und endet mit seinem Exit-Code; Hinweise (geschwärzt, gekürzt) stehen mit
`finksafe:` auf stderr. Ohne `--entry` nimmt `run` den einen Eintrag, der zum Werkzeug passt. Ist
`FINKSAFE_AGENT_KEY` gesetzt und der Eintrag nicht freigegeben, gibt `run` ihn vorher frei (`unlock`), damit gemerkte
Befehle laufen. Weitere Optionen: `--tool`, `--stdin vorlage`, `--file NAME=vorlage`, `--cwd DIR` (relativ wird
absolut; muss für Finksafe erreichbar sein), `--timeout S`, `--wait S`. Eigene Exit-Codes: 75 wartet auf Bestätigung
(Anfrage-id auf stdout), 77 abgelehnt oder nicht freigegeben, 124 Zeitlimit, 126 nicht startbar, 127 Werkzeug fehlt,
64 ungültig (z. B. `secret_in_arguments`), 69 Finksafe nicht erreichbar.

Gemerkte Befehle verwaltet der Mensch in der App (Eintrag → „Gemerkte Befehle“ → „Vergessen“) oder im Terminal:

```sh
finksafe-cli commands db-prod                 # gemerkte Befehle mit id, Nutzung, zuletzt benutzt
finksafe-cli commands forget db-prod <id>     # danach fragt Finksafe wieder
finksafe-cli log --commands --limit 20        # Protokoll, nur Befehle
```

Auf dem Mac fragen `commands` und `log` nach dem macOS-Anmeldepasswort wie die übrigen Verwaltungsbefehle
([Fernfreigabe per Terminal](#fernfreigabe-per-terminal-einrichten)); auf Linux gilt die Gruppe `finksafe-admin`.

## Werkzeugkasten

Werkzeugprofile (`toolbox/<id>.json`) sagen Finksafe, wie ein Werkzeug die Anmeldung bekommt. Der Agent nennt dann nur
den Befehl, und die Bestätigung zeigt ein bekanntes Werkzeug statt „Unbekanntes Werkzeug“. Geladen werden sie wie
Plugins: aus dem App-Bundle (`Resources/toolbox`), auf Linux aus `/usr/local/share/finksafe/toolbox`.

```json
{ "id": "psql", "name": "PostgreSQL (psql, pg_dump …)", "binaries": ["psql", "pg_dump", "pg_restore", "pg_dumpall"],
  "plugins": ["postgres"],
  "env": { "PGPASSWORD": "{{password}}", "PGHOST": "{{host}}", "PGPORT": "{{port}}", "PGUSER": "{{user}}", "PGDATABASE": "{{database}}" },
  "stdin": null, "files": {}, "persists": null,
  "install": { "brew": "libpq", "apt": "postgresql-client" },
  "examples": [["psql", "-c", "select version()"]],
  "help": "Verbindung kommt aus den Feldern des Eintrags (PGHOST/PGUSER …); Passwort über PGPASSWORD." }
```

- `binaries`: Programme, für die das Profil gilt (`argv[0]` ohne Pfad); `tool` in der Anfrage wählt eines ausdrücklich.
  Passen mehrere Profile, gewinnt das zum Plugin des Eintrags.
- `plugins`: zu welchen Einträgen (Plugin-id) das Werkzeug passt. Nur dann setzt Finksafe `env`/`stdin`/`files` des
  Profils ein; sonst bestimmt der Agent selbst, wohin das Geheimnis geht, und die Bestätigung warnt davor.
- `env`, `stdin`, `files`: wohin die Felder gehen – dieselben Vorlagen wie oben (geheime Felder also nie in `examples`).
  Eine Datei, die mit `#!` beginnt, wird ausführbar (für `GIT_ASKPASS`/`SSH_ASKPASS`).
- `when_args`: Das Profil gilt nur, wenn diese Argumente im Befehl stehen (z. B. `login --password-stdin` bei Docker,
  damit `docker run -i` nie das Passwort auf stdin bekommt).
- `persists`: wo das Werkzeug die Anmeldung selbst ablegt; die Bestätigung warnt davor.
- `install` (Paket für `brew` bzw. `apt`), `examples` (fertige Argumentlisten), `help` (ein Satz für Agenten).

Mitgeliefert:

| Werkzeug | Eintrag (Plugin) | Anmeldung über |
|---|---|---|
| `psql`, `pg_dump`, `pg_restore`, `pg_dumpall` | `postgres` | `PGPASSWORD` (+ `PGHOST`, `PGPORT`, `PGUSER`, `PGDATABASE`, `PGSSLMODE`) |
| `mysql`, `mysqldump`, `mariadb` … | `mysql` | `MYSQL_PWD` (+ `MYSQL_HOST`, `MYSQL_TCP_PORT`) |
| `redis-cli` | `zugang` | `REDISCLI_AUTH` |
| `doctl` · `hcloud` | `digitalocean` · `hetzner-cloud` | `DIGITALOCEAN_ACCESS_TOKEN` · `HCLOUD_TOKEN` |
| `terraform`, `tofu` | `aws`, `digitalocean`, `hetzner-cloud` | Provider-Variablen (`AWS_*`, `DIGITALOCEAN_TOKEN`, `HCLOUD_TOKEN`, `TF_VAR_…`); ohne passenden Eintrag allgemein |
| `gh` · `glab` | `zugang`, `bearer-api` · `zugang` | `GH_TOKEN` · `GITLAB_TOKEN` (+ `GITLAB_HOST`) |
| `docker login` · `helm registry login` | `docker-registry` | Passwort über stdin, nur mit `--password-stdin`; beide speichern die Anmeldung danach selbst |
| `kubectl` · `helm` | `kubernetes` | `KUBECONFIG` auf eine kurzlebige Datei aus dem kubeconfig-Feld |
| `aws` · `rclone` | `aws` | `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, Region · S3-Remote `s3:` über `RCLONE_CONFIG_S3_*` |
| `ssh`, `scp`, `sftp`, `rsync` | `ssh` | Schlüssel als kurzlebige Datei (`-i {{files.key}} -o IdentitiesOnly=yes`), Passphrase/Passwort über `SSH_ASKPASS` |
| `sshpass` | `ssh` | `SSHPASS` (`sshpass -e …`) |
| `git` (HTTPS) | `zugang` | `GIT_ASKPASS` auf ein kurzlebiges Skript; Credential-Helper aus, nichts landet im Schlüsselbund |
| `curl` | `zugang`, `bearer-api`, `digitalocean`, `hetzner-*` | `-H @{{files.auth}}` mit `Authorization: Bearer …` in der Datei |
| `npm` | `zugang`, `bearer-api` | kurzlebige `.npmrc` mit `NPM_TOKEN` |
| `wrangler` · `flyctl` · `vercel` · `netlify` | `zugang`, `bearer-api` | `CLOUDFLARE_API_TOKEN` · `FLY_API_TOKEN` · `VERCEL_TOKEN` · `NETLIFY_AUTH_TOKEN` |
| `stripe` · `supabase` · `sentry-cli` | `zugang`, `bearer-api` | `STRIPE_API_KEY` · `SUPABASE_ACCESS_TOKEN` · `SENTRY_AUTH_TOKEN` |
| `restic` · `borg` | `zugang` | `RESTIC_PASSWORD` (+ `RESTIC_REPOSITORY`) · `BORG_PASSPHRASE` (+ `BORG_REPO`) |

Dazu Plugins ohne HTTP, nur für Befehle (bei ihnen entfällt „Verbindung testen“): `postgres`, `mysql`, `ssh`,
`docker-registry`, `kubernetes`, `aws` und `zugang` (allgemein: Adresse, Benutzer, Passwort, Token).

`finksafe-cli toolbox --doctor` zeigt, welche Werkzeuge auf dem Rechner von Finksafe installiert sind und welche
fehlen, mit `brew install …` bzw. `sudo apt install …`. Geprüft wird im `PATH` von Finksafe; auf Linux zählen nur
systemweit installierte Programme, denn der Dienstbenutzer `finksafe` sieht kein Home-Verzeichnis.

## Plugins entwickeln

Ein Plugin ist `plugins/<id>.json`, sein Test `plugins/tests/<id>.test.json`. Ablauf:

```sh
$EDITOR plugins/meinesite.json plugins/tests/meinesite.test.json
make test-plugins     # alle Plugins gegen ihre Testszenarien, ohne Netz, Sekunden
make build            # Plugins landen signiert im App-Bundle; Broker lädt nur diese
```

Beispiel Payload (gekürzt):

```json
{
  "id": "payload", "name": "Payload CMS (v3)", "description": "…",
  "fields": [
    { "key": "url", "label": "Adresse", "type": "url", "required": true },
    { "key": "collection", "label": "Benutzer-Sammlung", "type": "text", "default": "users" },
    { "key": "email", "label": "E-Mail", "type": "text", "required": true },
    { "key": "password", "label": "Passwort", "type": "secret", "required": true }
  ],
  "base": "{url}",
  "allow": ["/api/**"],
  "session": { "ttl": 3600, "expires_at": "{exp}" },
  "login": [
    { "name": "login", "method": "POST", "url": "{base}/api/{collection}/login",
      "json": { "email": "{email}", "password": "{password}" }, "expect": [200],
      "extract": { "token": "json:token", "exp": "json:exp" } }
  ],
  "auth": { "headers": { "Authorization": "JWT {token}" } },
  "check": { "method": "GET", "path": "/api/{collection}/me", "success": [200], "invalid": [401, 403] }
}
```

Referenz:
- **Feldtypen:** `text`, `url`, `secret`, `totp` (liefert den aktuellen Code), `passkey`. `"multiline": true` bei
  `text`/`secret` für mehrzeilige Werte (SSH-Schlüssel, kubeconfig).
- **`base` fehlt:** Plugin ohne HTTP – nur für [Befehle](#befehle-über-finksafe); `request` und `check_login` antworten
  `not_supported`.
- **Platzhalter:** `{feld}`, `{base}`, oder ein Wert, den ein früherer Schritt extrahiert hat; `{{`/`}}` sind
  Klammern. Ein JSON-String, der genau `"{name}"` ist, setzt den Wert roh ein (z. B. eine Passkey-Antwort). Der
  Loader lehnt unbekannte Platzhalter ab.
- **Schritte:** `method`, `url` (muss auf der Seite der Basis-URL bleiben), `headers`, `json` oder `form`, `expect`
  (Standard 2xx; 401/403 → falsche Zugangsdaten), `extract` (`json:pfad.0.feld`, `header:Name`, `cookie:name`,
  `regex:(gruppe)`), `when`/`unless` (Feld gesetzt / nicht gesetzt). Cookies aus allen Schritten werden gesammelt und
  mitgeschickt; Redirects werden nie verfolgt (eine 302 ist nur ein Status).
- **Passkey-Schritte:** `{"passkey_assert": {"field": "passkey", "options": "{opts}"}, "as": "assertion"}` im Login;
  `{"passkey_create": …, "as": "credential"}` in `passkey_registration` (läuft nach dem Login).
- **`auth`:** `headers`, `query`, `cookies: true` – auf jede durchgereichte Anfrage angewendet.
- **`redact_keys`:** zusätzliche Schlüssel, deren Werte nie zum Agenten gehen (z. B. `["kiosk_pin"]`). Die
  eingebauten Zugangsdaten-Schlüssel und -Formen gelten immer; ein Plugin kann sie nicht abschalten.
- **`session`:** `ttl` (Sekunden, Standard 600) und/oder `expires_at` (Unix-Zeit). Eine 401 auf eine durchgereichte
  Anfrage löst einmal einen neuen Login aus.
- **`check`:** für „Verbindung testen“ und `check_login`.

Testszenario: `entry` (Feldwerte, künstlich), `exchanges` (erwartete Anfragen – Methode, exakte URL, Header-/JSON-/
Formular-Teilmengen – und die Antworten darauf), `actions` (`{"check": "success"}`,
`{"request": {…}, "expect_status": 200}` oder `"expect_result": "invalid_request"`, optional `"expect_body"` als
Teilmenge der geschwärzten Antwort), optional `now` (feste Zeit für
TOTP) und `secrets` (Werte, die in keiner Agenten-Ausgabe auftauchen dürfen). Der Runner scheitert bei falscher
Reihenfolge, abweichendem Inhalt, ungenutzten Erwartungen oder sichtbaren Geheimnissen.

## Agentenlaufzeit (Docker)

```sh
claude setup-token     # Claude-Anmeldung für den Container (oder API-Key)
( umask 077; read -rs "?Token: " T; printf 'CLAUDE_CODE_OAUTH_TOKEN=%s\n' "$T" > .env.agent )
make sandbox           # Gateway + Shell im Agent-Container; dort: claude
```

Der Agent-Container hängt nur an einem internen Netz. Erreichbar ist nur das Gateway:
- `gateway:47123` leitet nur die fünf Broker-Operationen weiter, aus ihren bekannten Feldern neu aufgebaut.
- `gateway:3128` ist ein HTTPS-Proxy nur zu `FINKSAFE_EGRESS_ALLOW` (Standard `api.anthropic.com`).

Geteilt wird nur `FINKSAFE_WORKSPACE` (Standard `sandbox-workspace/`). Mounte weder `$HOME` noch dieses Repo. Für
`unlock` im Container `FINKSAFE_AGENT_KEY` in `.env.agent` eintragen und im Container `FINKSAFE_AGENT_KEY=…
sh /opt/finksafe/register-claude.sh` ausführen.

## Sicherheitsgrenze

| Grenze | Umsetzung | Automatisch geprüft |
|---|---|---|
| Geheimnisse nur im Broker | Ein Schlüsselbund-Eintrag (Tresor), lesbar nur für die signierte Broker-Binary; die App bekommt einen Wert nur nach Touch ID zum Kopieren (`copy_secret`, `totp_code`) | Fremdes Programm liest still → abgelehnt; Status zeigt Geheimnisse nur als „gesetzt“ |
| Steuerung nur aus der App | Private stdin/stdout-Pipe; Produktiv-Broker startet nur unter der signierten App und nur mit intaktem Bundle (Plugins) | Fremder Start → Exit 78 |
| Freigabe | Touch ID (Auswahl), Passkey-Fernfreigabe oder Agentenschlüssel; ≤ 60 min, kein Verlängern, Neustart sperrt; Sperre bricht ab | Unit-Tests mit kontrollierbarer Uhr; E2E: 3-s-Frist, Sperre/Ablauf während langsamer Anfrage, Neustart, Teilmengen |
| Fernfreigabe | Passkey (ES256, Nutzerverifikation) über eine einmalige Challenge je Anfrage, Herkunft und RP-ID fest; Seite nur im Tailnet; POST nur als JSON | Unit-Tests: falsche Challenge/Herkunft/RP-ID/Typ, ohne UV, manipulierte Signatur, fremder Passkey, Zähler-Replay; E2E mit Software-Authenticator |
| Feste Ziele | Basis-URL je Eintrag, `allow`-Muster, keine Redirects/Proxies, Login-Schritte nur zur selben Seite | Pfade außerhalb/`//`/`..`/`?`/`#`/`%2e` → `invalid_request` ohne Anfrage; Redirect nie verfolgt; Login-Schritt zu fremdem Host → abgewiesen |
| Kein Leck | Schwärzung jeder Antwort im Broker: bekannte Geheimnisse (auch kodiert), Zugangsdaten-Schlüssel, Zugangsdaten-Formen; nicht prüfbare Binärdaten zurückgehalten | Unit-Tests mit echten Antwortformen (DigitalOcean-Datenbank, Registry-Auth, Hetzner-Root-Passwort, OAuth, JWT, PEM, Env-Dateien); Plugin-Szenarien mit `secrets`; E2E: DB-Zugangsdaten, Registry-Auth, Zip; Leak-Scan über MCP-Antworten, MCP-stderr, Broker-Log, Steuerantworten, Audit-Log, Mock-Logs, `ps -E`, Zwischenablage, Unified Log |
| Audit-Log | Jede Agenten- und App-Aktion, HMAC-verkettet, Schlüssel im Tresor | Einträge mit Agent, Aktion, Ergebnis; verifizierter Name nur mit Schlüssel; geänderte Zeile → `broken` |
| Agent in der VM | Docker-Desktop-VM, internes Netz, Gateway | Kein Mac-Schlüsselbund, keine Mac-Prozesse, Mac per Name/IP nicht erreichbar, kein Internet außer Allowlist; Anfragen über das Gateway funktionieren |

Ein Agent mit Shell-Zugriff **direkt auf dem Mac** ist nicht wirksam getrennt (das gilt auch für kopierte Passwörter,
solange sie in der Zwischenablage liegen): Er könnte die App umbauen und neu
signieren, Schlüsselbund-Dialoge auslösen oder (mit Bedienungshilfen-Rechten) die App bedienen; Touch ID bleibt
dann trotzdem nötig, ein ausgegebener Agentenschlüssel nicht. Echte Trennung bietet die Agentenlaufzeit.
Session-Tokens und Passwörter liegen während einer Anfrage im Speicher des Brokers.

## Tests

```sh
make test          # 44 Unit-Tests: Freigaben, Abbruch, TOTP (RFC-6238-Vektoren), Passkey-Signatur, WebAuthn-Prüfung, Fernfreigabe, Templates, Routing, Tresor, Engine, Audit-Log, Updater
make test-plugins  # 11 Plugin-Szenarien (payload, directus, hetzner-cloud, hetzner-api, digitalocean, bearer-api)
make e2e           # 187 Prüfungen mit echten Binaries, MCP-SDK-Client, Mock-Seiten, echter WebAuthn-RP, Fernfreigabe mit Software-Passkey und Terminal-Einrichtung, Audit-Log, Docker-Grenze
make e2e-local     # ohne Docker
npm run e2e:mocks  # nur die Mock-Seiten
```

Die E2E-Prüfung nutzt eigene Ports (Broker 47133, Freigabeseite 47134, Mocks 47140–47145), einen eigenen Tresor pro Lauf
(`de.finksmart.finksafe.e2e.vault`) und Test-Plugins aus `Tests/e2e/plugins`; am Ende löscht sie ihren Tresor.
Liegt `.env.agent` vor, lässt sie zusätzlich Claude Code im Container `list_entries` aufrufen.

## Offene manuelle Prüfungen

1. **Echte Zugänge:** Payload (cms.example.ch), Directus mit 2FA, Hetzner- und DigitalOcean-Token anlegen, „Verbindung
   testen“, freigeben, im Agenten Inhalte lesen und ändern. Die Plugins sind gegen Mock-Server und Fixtures geprüft,
   nicht gegen die echten Dienste.
2. **App-Bedienung:** Eintrag anlegen/bearbeiten/löschen, QR-Bild einlesen, „Code anzeigen“, Freigabe per Touch ID
   (Einzeln, Auswahl), Agentenschlüssel erstellen/kopieren/widerrufen. Die App ist gebaut und startet; die Abläufe
   darin sind nicht automatisiert getestet (der Broker dahinter schon).
3. **Passkey gegen eine echte Seite:** gegen `@simplewebauthn/server` geprüft; jede Seite braucht ihr eigenes Plugin
   mit Registrierungs- und Login-Endpunkten.
4. **Claude Code in der VM:** braucht `.env.agent`.

## Protokolle

**Anfragekanal** (MCP-Server → Broker, TCP 127.0.0.1:47123, eine JSON-Zeile hin, eine zurück):
`{"op":"list_entries"}`, `{"op":"check_login","entry"}`, `{"op":"request","entry","method","path","query","body"|"raw"}`,
`{"op":"unlock","agent_key"}`, `{"op":"request_access","entries","minutes","reason","wait_seconds"|"request_id"}`, `{"op":"lock"}`,
`{"op":"exec","entry","tool","argv","env","stdin","files","cwd","input","timeout_seconds","reason","wait_seconds"|"request_id"}`
(Antwort `ok` mit `exit_code`, `stdout`, `stderr`, `redacted` …, oder `approval_required` mit `request_id` und `risks`),
`{"op":"toolbox"}`, `{"op":"remote_admin","action","password",…}` (nur `finksafe-cli`; nicht über MCP oder Gateway;
`status`, `sync_status`, `command_list`, `audit`, `notaus_status` ohne Passwort). Bei Not-Aus antworten `unlock`,
`request_access`, `request` und `check_login` mit `{"status":"emergency_stop","message":…}`.

**Freigabeseite** (HTTP 127.0.0.1:47125, im Tailnet per `tailscale serve` auf :47124): `GET /r/<id>` (Freigabe oder
Befehl), `POST /r/<id>/options|approve|deny` (`approve` mit `"remember": true` merkt einen Befehl),
`GET /enroll/<token>`, `POST /enroll/<token>/options|finish`, `POST /api/pair|challenge|call` (iPhone-App, signiert;
Aktionen `status`, `deny`, `lock`, `notaus`, `update_token`, `unpair` mit dem Geräteschlüssel, `approve`, `grant`,
`notaus_lift` mit dem Freigabeschlüssel; `status` enthält `notaus` wie der Steuerkanal, `notaus` und `notaus_lift`
antworten mit `triggered` bzw. `lifted` und `notaus`).
`POST /api/notaus` (Not-Aus von Instanz zu Instanz, ADR 0010): `{"v":1,"key_id","box"}` – der Datensatz
`notaus/verbund`, ChaChaPoly mit dem Tresorschlüssel `key_id`, zusätzliche Daten `finksafe-notaus-v1|<key_id>`;
Antwort `{"status":"ok","device","version"}` mit der Gerätekennung des Empfängers und der Version, die er jetzt hält.
Lässt sich die Nachricht nicht mit einem Tresorschlüssel des Verbunds öffnen (oder nur mit einem, den ein entferntes
Gerät hält): 403, kein Eintrag im Protokoll. Ein älterer Stand verliert nach Version.

**Steuerkanal** (App ↔ Broker, stdin/stdout, JSON-Zeilen, Antworten in Reihenfolge; auf Linux dieselben Ops über
`/run/finksafe/admin.sock`, ohne `copy_secret`, `totp_code`, `delete_vault`): `status`, `save_entry`,
`delete_entry`, `check_entry`, `copy_secret`, `totp_code`, `passkey_create`, `passkey_delete`, `grant`, `lock`,
`create_agent_key`, `revoke_agent_key`, `reload_vault`, `audit_log` (Filter `entry`, `agent`, `actions`),
`remote_save`, `remote_disable`, `remote_enroll`, `remote_credential_delete`, `remote_credential_rename`,
`remote_test_push`, `remote_pair`, `remote_apns_save`, `remote_apns_clear`, `remote_device_delete`,
`remote_device_rename`, `approve_request`, `deny_request`, `command_approve` (`request`, `remember`),
`command_forget` (`entry`, `command`), `toolbox`, `sync_status`, `sync_create`, `sync_join`, `sync_approve`,
`sync_remove`, `sync_leave`, `sync_now`, `notaus_trigger`, `notaus_lift` (`status` enthält `notaus`: `active`, `time`,
`device_id`, `device_name`, `via`, `version`, `instances`), `delete_vault` (nur Testprofil). Jede Anfrage des MCP-Servers trägt
`agent` (`client`, `name`, `pid`, `key`) für das Audit-Log.

## Lizenz

MIT, siehe [LICENSE](LICENSE).
