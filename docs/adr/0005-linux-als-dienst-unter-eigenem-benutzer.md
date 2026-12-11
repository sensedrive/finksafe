---
status: accepted
---

# Linux: Broker als Dienst unter eigenem Benutzer, Tresor als verschlüsselte Datei

Auf Linux gibt es weder Schlüsselbund noch Touch ID noch die Mac-App. Der Broker läuft dort als systemd-Dienst unter
einem eigenen Systembenutzer `finksafe`; Agenten laufen unter anderen Benutzern und erreichen nur den Anfrageport. Der
Tresor ist eine Datei (nur für `finksafe` lesbar, 0600), verschlüsselt mit einem Schlüssel, den systemd-creds an das TPM
des Rechners bindet (ohne TPM: an den Rechnerschlüssel von systemd). Verwaltet wird mit `finksafe-cli` über einen
Unix-Socket, der nur Root und Mitglieder der Gruppe `finksafe-admin` annimmt (geprüft über die Peer-Credentials);
freigegeben wird über die iPhone-App oder die Passkey-Seite.

Das trennt Agent und Tresor auf Linux sogar stärker als auf dem Mac, wo ein Agent mit Shell unter demselben Benutzer
läuft. Die Mac-Mechanismen (Signaturprüfung des Elternprozesses, macOS-Passwort für `remote_admin`) entfallen dort,
weil die Unix-Benutzergrenze sie ersetzt.
