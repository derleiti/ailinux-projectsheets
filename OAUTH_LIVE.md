# ProjectSheets OAuth — Live-Vorbereitung (Slice 6)

Status: Vorbereitung, **nicht live**. Kein Deploy, keine Domainänderung.
Live braucht Markus' eigenes Go plus die unten beschriebenen Bausteine.

## Ablauf aus LLM-Sicht

1. MCP-Call ohne Token → `401` mit `WWW-Authenticate` und
   Protected-Resource-Metadata (`/.well-known/oauth-protected-resource/v1/mcp`,
   Resource `https://projectsheets.ailinux.me/v1/mcp`).
2. Authorization-Server-Metadata lesen (Issuer
   `https://projectsheets.ailinux.me/oauth`, Endpoints unter `/oauth/*`,
   nur PKCE S256, `token_endpoint_auth_method: none`,
   Grants `authorization_code` + `refresh_token`).
3. Dynamic Client Registration: `POST /oauth/register` mit exakten
   HTTPS-Redirect-URIs (Loopback-HTTP nur für Desktop), kein Client-Secret.
4. `GET /oauth/authorize` mit PKCE-Challenge, Scope `projectsheets`,
   Resource, Agent-Name, Projekt-IDs und Rolle. Antwort:
   `pending_human_consent` plus `consent_url`. **Kein Passwortfeld,
   das LLM loggt sich nie ein und sieht nie Zugangsdaten.**
5. Mensch öffnet die Consent-Seite (`GET /oauth/consent?request_id=…`),
   loggt sich mit dem AILinux-Konto ein und bestätigt oder lehnt ab.
   Die Seite zeigt Client, Agent, Projekte, Rolle, Scope und Resource.
   Ein Consent = eine widerrufbare Agenten-Identität, Grants exakt für
   die consentierten Projekte, keine stille Ausweitung.
6. Nach Freigabe: Einmal-Code (5 Min., gehasht gespeichert) →
   `POST /oauth/token` mit `grant_type=authorization_code`, PKCE-Verifier,
   Client/Redirect/Resource-Bindung → Access-Token (1 h) plus
   Refresh-Token (30 Tage). Nur SHA-256-Hashes werden gespeichert.
7. Refresh: `POST /oauth/token` mit `grant_type=refresh_token` rotiert
   beide Tokens (gleiche Token-Familie). **Reuse eines rotierten
   Refresh-Tokens widerruft die ganze Familie** (Diebstahl-Signal) und
   wird auditiert. Widerruf: `POST /oauth/revoke` mit Access-Token
   (nur dieses) oder Refresh-Token (ganze Familie), sofort wirksam.

## WordPress-Admin-Proof-Schnittstelle

Consent-Freigabe läuft serverseitig über einen injizierten Verifier:

```python
Board(db_path, wordpress_proof_verifier=verify)

def verify(proof: dict) -> dict | None:
    # proof kommt von der Human-Seite / dem WP-Plugin, z. B.
    # {"wordpress_user": "markus", "assertion": "<signiert>", "nonce": "..."}
    # Rückgabe bei Erfolg: {"human": "markus", "is_admin": True,
    #                       "source": "wordpress"}
    # sonst None. Proof-Inhalte werden nie geloggt oder gespeichert.
```

Regeln:

- Default ist **kein Verifier** → `oauth_approve_with_proof` lehnt ab,
  Consent-Buttons sind deaktiviert. Das ist das Live-Gate.
- Der echte Verifier muss eine serverseitig prüfbare WordPress-Admin-
  Bestätigung verlangen (z. B. mu-Plugin auf ailinux.me stellt nach
  Admin-Login eine kurzlebige, signierte Assertion mit User, Site,
  Ablauf und Nonce aus; ProjectSheets prüft Signatur, Ablauf, Nonce
  und Admin-Rolle). Kein Passwort, kein Cookie des Menschen an Agenten.
- `mock_wordpress_admin_proof_verifier()` und
  `PROJECTSHEETS_WP_PROOF_MODE=mock` sind **nur für Tests/lokale Dev**
  und dürfen auf einer öffentlichen Instanz nie aktiv sein.
- Audit: `oauth_wordpress_proof_verified`, `oauth_consent_approved` /
  `oauth_consent_denied`, `oauth_token_issued`, `oauth_token_refreshed`,
  `oauth_refresh_reuse_detected`, `oauth_token_family_revoked` —
  ohne Proof- oder Token-Werte.

## Scheduler

`Board.scheduler_tick()` liefert freigegebene, noch nicht zugestellte
Folgeprompts aller Projekte mit aktivem Auto-Reprompt nach, sobald
Cooldown/Budget-Fenster offen sind, und lässt Claims/Aushandlungen
ablaufen. Alle Slice-5-Regeln bleiben: nur freigegeben, Owner schaltet
je Projekt ein, Kill-Switch, Budget, Cooldown, Dedup, Tiefe max 3,
kein Gate per Folgeprompt. Serverstart startet den Scheduler-Thread
(`PROJECTSHEETS_SCHEDULER_INTERVAL` Sekunden, Default 60, `0` = aus).
Status via Tool `board_scheduler_status` und im Brief.

## Systemnachrichten

Claim (claimt/freigegeben/abgelaufen/vergeben), Statuswechsel und
Gate-Ereignisse (angelegt/geändert/Gate-Status) erscheinen als
Chat-Systemnachrichten (`kind=claim|status|gate`, Autor `system`,
Eintrag-Referenzen). Sie kosten kein Chat-Budget und prompten niemanden.

## Fehlt für Live

- Echtes WordPress-Admin-Proof (mu-Plugin + Signaturprüfung) und
  Consent-UI mit AILinux-Login/Session, CSRF-Schutz auf der Human-Seite.
- Web-UI mit Login/Schreiben, Team-Chat projektübergreifend.
- GitHub-Repo `ailinux-projectsheets` anlegen.
- Deploy auf projectsheets.ailinux.me nur mit Markus' eigenem Go
  (inkl. TLS, Reverse-Proxy, DB-Backup, Rate-Limits am Edge).
