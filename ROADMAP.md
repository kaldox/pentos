# Roadmap

Hier steht, was noch kommen soll und was bewusst nicht. Was erledigt ist, steht im
[Changelog](CHANGELOG.md). PentOS ist ein Hobby-Projekt, Termine gibt es keine.

> English version: [`ROADMAP.en.md`](ROADMAP.en.md)

## Geplant

- **KI-Lernkarten und Notiz-Zusammenfassungen**, ausschließlich aus den eigenen
  Projektdaten.
- **Reicheres Screenshot-Handling**, etwa automatisierte Screenshots über
  `gowitness` (Headless-Chrome-Screenshot-Tool, passt ins Runner/Parser-Muster)
  statt nur manuell angehängter Dateien.
- **AzureHound-Unterstützung** für den BloodHound-Import (Entra ID hat ein
  anderes Schema als SharpHound, bisher nicht abgedeckt). Rechercheversuch
  am 2026-08-16: Schema deutlich grösser/komplexer als SharpHound (folgt
  dem vollen Microsoft-Graph-API-Objektmodell, ein einzelner User-Knoten
  hat 60+ Felder), offizielle Doku enthält kein konkretes Beispiel-JSON.
  Bestätigt bisher nur: `IngestRequest{Meta{Type,Version,Count}, Data}`-
  Wrapper existiert, Global-Admin-Erkennung läuft über eine `roleTemplateId`.
  Für eine saubere Umsetzung braucht es entweder echten Testtenant-Zugriff
  oder ein veröffentlichtes Beispiel-Export zum Gegenprüfen - bewusst nicht
  auf Verdacht gebaut, um den „Schema verifiziert, nicht geraten"-Standard
  der anderen Importer/Parser nicht zu brechen.
- **Mehr strukturierte Parser** für weitere Tools, damit deren Ausgabe
  automatisch zu Hosts, Diensten und Findings wird.

## Bewusst nicht geplant

Das ist kein Versehen, sondern Absicht und Teil der Idee von PentOS:

- **Keine autonome Ausführung von Angriffen.** Die KI analysiert und schlägt
  vor; gestartet wird nur, was der Mensch selbst auslöst. `ai next --act`
  bleibt dabei: es zeigt Vorschläge, ausgeführt wird erst nach expliziter
  Bestätigung pro Schritt. Ein echter „Auto-Hack"-Modus (Ketten ohne
  Bestätigung) kommt nicht.
- **Kein Tor-/Anonymisierungs-Support gegenüber dem Ziel.** Proxychains wird
  unterstützt, aber nur für den legitimen Pivot-Fall (SOCKS durch einen
  Foothold ins interne Netz). Traffic gegenüber einem autorisierten Testziel
  bewusst zu anonymisieren, widerspricht der Nachvollziehbarkeit, die eine
  Rules-of-Engagement eigentlich sicherstellen soll - und ist für echtes
  Scanning technisch ohnehin ungeeignet (Latenz, geblockte Exit-Nodes).
- **Kein Cloud-Zwang.** PentOS bleibt lokal-first und lauffähig ohne externe
  Dienste; eine Cloud-Anbindung wird nie Voraussetzung.
- **Kein Ersatz für eigenes Verständnis.** Die Lern-Reports und der Advisor
  erklären, sie nehmen einem das Nachdenken nicht ab.

---

Eine Idee, die hier fehlt? Vorschläge gerne über die
[Issues](https://github.com/kaldox/pentos/issues).
