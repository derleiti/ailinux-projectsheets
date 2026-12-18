# ProjectSheets OAuth — Slice 8 echtes MCP + OAuth-Redirects

Status: Service live seit 2026-12-17 (https://projectsheets.ailinux.me,
Health/Web-UI 200, MCP ohne Token 401, Mock-Modus auf Prod geprüft
aus). Slice 7 (echtes Proof) ist gemergt (PR #1) und deployt.
Slice 8 (echtes MCP + Redirects) ist Branch/PR; Merge, mu-Plugin-
Update und Service-Restart brauchen je Markus' eigenes Go.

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
   `client_name` optional (RFC 7591), Metadaten werden validiert und mit
   `scope`/`client_id_issued_at` zurückgegeben. Überspringt ein Client
   DCR und sendet eine unbekannte, wohlgeformte `client_id` (live
   beobachtet 2026-12-17: Muse-Connect-Karte sendete die Issuer-Domain),
   wird der Public Client beim Authorize für die validierte
   Redirect-URI auto-provisioniert und auditiert; Consent-Seite zeigt
   Client und Redirect-URI, Grants erst nach WP-Admin-Proof und
   signierter Projektauswahl.
4. `GET /oauth/authorize` nur mit Standard-Parametern
   (response_type/client_id/redirect_uri/scope/resource/
   code_challenge/state). Scope kanonisch `projectsheets`, Alias `mcp`
   akzeptiert und normalisiert, unbekannte Scopes abgelehnt.
   Identische doppelte `resource`/`scope` toleriert, abweichende
   Duplikate Fehler. Antwort: **302 auf die Consent-Seite**; Fehler
   als OAuth-Error-Redirect nur auf registrierte redirect_uri, sonst
   400 JSON. `agent` optional (Default: normalisierte, client-
   gebundene Identität aus client_name), Rolle immer `agent`.
   **Kein Passwortfeld, das LLM loggt sich nie ein.**
5. Mensch wählt auf der Consent-Seite die Projekte (Checkboxen
   existierender Projekte und/oder „neues Projekt anlegen"),
   loggt sich mit dem AILinux-Konto ein und bestätigt oder lehnt ab.
   Ohne Auswahl keine Freigabe (Request bleibt pending). Die Auswahl
   steht in der signierten WP-Assertion und wird beim Approve
   serverseitig geprüft; Grants entstehen erst mit der Entscheidung,
   exakt für die gewählten Projekte, keine stille Ausweitung, keine
   Erweiterung einer vorgebundenen Auswahl. Approve → **302 auf
   redirect_uri?code=…&state=…**, Deny → `error=access_denied`.
   Code nur im Redirect, nie im Body/Log.
6. Nach Freigabe: Einmal-Code (5 Min., gehasht gespeichert) →
   `POST /oauth/token` (form-encoded oder JSON) mit
   `grant_type=authorization_code`, PKCE-Verifier,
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

## Slice 7 umgesetzt (Branch/PR)

- mu-Plugin `wordpress/projectsheets-owner.php`: nach WP-Admin-Login
  (`manage_options`, WP-Nonce) kurzlebige HMAC-Assertion (User, Site,
  Audience, Purpose, Request-ID, Decision, Ablauf 300 s, Nonce).
  Installation als mu-Plugin mit Modus **644**, Secret als
  `PROJECTSHEETS_WP_PROOF_SECRET` in wp-config.php und gleicher Wert
  als Service-Env, nie im Repo/Chat/Log.
- Verifier prüft Signatur, Issuer/Site, Audience, Purpose, Decision,
  Request-Bindung, Admin-Rolle, Ablauf und Nonce-Einmaligkeit
  (Nonce nur als Hash gespeichert). Consent-POST braucht CSRF-Token.
  OAuth-Pfade senden CSP `form-action 'self' https:` und COOP
  allow-popups.
- Mock-Modus verweigert Start auf öffentlicher Base-URL.
- Negativtests: kein Secret, Replay, abgelaufen, kurze Nonce,
  Nicht-Admin, fremde Request-ID, falsche Decision/Issuer/Audience/
  Signatur, CSRF ohne Token, Mock auf Prod.

## Slice 8 umgesetzt (Branch/PR)

- Echtes MCP: `POST /v1/mcp` JSON-RPC 2.0 (`initialize`,
  `notifications/initialized` 202, `ping`, `tools/list` 36 Tools mit
  inputSchemas, `tools/call` über dieselbe Dispatch-Logik inkl.
  Grants/Budgets/Gates, Fehler als isError, unbekannte Methode
  -32601, ohne Token 401 + WWW-Authenticate). Legacy
  `{tool,arguments}` bleibt dokumentiert und getestet. GET/DELETE
  auf /v1/mcp: 405 (kein SSE).
- Authorize/Decide-Redirects, Scope-Entscheidung, Projektauswahl im
  Consent (s. oben), mu-Plugin zeigt Auswahl und signiert sie mit.
- Tests 73/73 inkl. HTTP-Flow Register → Authorize-302 → Consent →
  Decide-302 → Token form-encoded → MCP initialize/tools/list/call,
  Negativtests Auswahl fehlt/erweitert, Duplikate, PKCE falsch,
  Code-Reuse, fremdes Projekt, Deny.

## Fehlt für Live-Connect

- Merge-Go, mu-Plugin-Update (644) + Service-Restart mit Backup
  (je eigenes Go, Zielmaschine ailinux), danach Live-Beweis: echter
  Connect über die Karte mit Markus' Consent inkl. Projektauswahl,
  dann tools/list und ein echter tools/call über den verbundenen
  Client. Health 200 allein ist kein Beweis.
- Web-UI mit Login/Schreiben, Team-Chat projektübergreifend.

## Slice 11 Web-UI Login + Owner-Schreiben

- `GET /login` startet eine Einmal-Challenge (10 Min., nur Hash in DB)
  und schickt den Menschen zur WordPress-Proof-Seite
  (`?projectsheets_login=…`). Das mu-Plugin (1.2.0) verlangt
  WP-Admin-Login + WP-Nonce und postet eine signierte Assertion mit
  eigenem Purpose `projectsheets_web_login`, gebunden an die
  Challenge, an `POST /login/callback`. Consent-Assertions können
  nicht einloggen und umgekehrt (Purpose-Trennung, Negativtest).
- Session: opakes Token, nur SHA-256-Hash in DB, Cookie `ps_session`
  HttpOnly/Secure/SameSite=Lax, 12 h, Logout widerruft sofort.
  Jede Schreibaktion braucht Session + per-Session-CSRF-Token.
- Schreiben nur als Projekt-Owner (`projects.owner` + Owner-Grant):
  Projekt anlegen (`POST /web/projects`), Eintrag erstellen
  (`/web/entries`), Eintrag bearbeiten inkl. Status/Evidence/Gate
  (`/web/entries/update`, Optimistic Locking über Version), Chat
  posten (`/web/chat`). Agenten und fremde Owner schreiben im Web
  nichts. Kein Passwortfeld, Secret-Scanner und Audit wie bei MCP.
- CSP: App setzt `form-action 'self' https://ailinux.me` auf
  Web-/Login-Seiten; der projectsheets-Vhost muss `/login` wie
  `/oauth/` von der globalen `form-action 'self'` ausnehmen, und der
  ailinux.me-Vhost muss `projectsheets_login=` wie
  `projectsheets_consent=` behandeln, sonst blockiert Chrome still.

## Slice 12 Login-Portal login.ailinux.me

- Web-Login (`GET /login`) und MCP-Consent führen primär über
  `https://login.ailinux.me` (Anmelden, Konto erstellen via
  `tab=register`, Google). Registrierung ist invite-only
  (fail-closed, Beta-/Invite-Code), nicht offen.
- Das Portal synchronisiert danach die WordPress-Session
  (One-Time-Browser-Code, Zweck `wordpress`) und leitet auf die
  signierte WP-Admin-Proof-Seite auf ailinux.me weiter. Erst der
  Proof erzeugt ProjectSheets-Session bzw. Consent-Entscheidung.
  Kein Passwort und kein AILinux-Token erreicht ProjectSheets/KI.
- Consent-Auswahl geht über `POST /oauth/consent/login-start`
  (CSRF-geprüft) durchs Portal; Direkt-WordPress bleibt Fallback.
- CSP `form-action` exakt um `https://login.ailinux.me` erweitert
  (App + projectsheets-Vhost), sonst blockiert Chrome die Kette.
- Grenze: Schreiben/Consent bleiben WP-Admin-/Projekt-Owner-Gate.
  Ein neu erstelltes Nicht-Admin-Konto kann sich anmelden, aber noch
  keine eigenen Projekte schreiben (Multi-Tenant = eigener Slice).

## Slice 13 Edit/Delete + Mehrbenutzer-Onboarding (Draft, nicht live)

- Reihenfolge verbindlich: erst AILinux-/WordPress-Login, danach
  Projektauswahl. Die unauthentifizierte Consent-Seite zeigt nur
  Client/Agent/Rolle/Scope, keine Projektnamen/-liste (kein Leak).
  `POST /oauth/consent/login-start` trägt keine Auswahl mehr durchs
  Portal. Das mu-Plugin (1.3.0) lässt jeden eingeloggten WP-User zu
  (kein `manage_options` mehr), Assertion mit `sub`, `sub_id`
  (WP-User-ID) und ehrlichem `is_admin`, `decision=login` an
  `POST /oauth/consent/login-callback`. ProjectSheets öffnet eine
  10-Minuten-Consent-Session (Cookie `ps_consent`, nur Hash in DB),
  zeigt dann nur die eigenen Projekte des WP-Users, Entscheidung via
  `POST /oauth/consent/decide-session` (Session-CSRF). Legacy-Flow
  mit Auswahl in der Assertion (`/oauth/consent/decide`) bleibt für
  die Übergangszeit, prüft aber ebenfalls Ownership.
- Derselbe WP-User steuert Web-UI und KI-Grants: `web_sessions.wp_user_id`,
  `projects.owner_wp_id`, `grants.owner_wp_id` (Migration + Backfill
  beim ersten Login/Consent mit `sub_id`). Consent gibt nur eigene
  Projekte frei, Admin-Status ist keine Ausnahme. Agent-Identität
  wird pro Owner namespaced (`<owner>::<agent>`); bestehende
  Tokens/Grants behalten die alte Identität bis zum Reconnect.
  Refresh schneidet mit aktuellen Grants: widerrufene Grants und
  gelöschte Projekte kommen nicht zurück.
- Web-UI: anonym keine Projekte, eingeloggt nur eigene. Alles darin
  editierbar/löschbar (nur Owner, Session + CSRF, Audit, Bestätigung):
  Projekt Name/Ziel + Löschen mit getipptem Projektnamen (Kaskade),
  Einträge inkl. Sheet/Evidence + Delete (Gate-Einträge nur Owner),
  Chat Edit (`edited_at`)/Delete (Append-only-Trigger per Migration
  entfernt, Audit bleibt append-only), Folgeprompts
  Titel/Prompt/Grund/Ziel/Status + Delete (Dedup-Hash neu),
  Agent-Grants widerrufen, Auto-Reprompt schalten/pausieren.
  Ohne Session 401, fremder User/CSRF 403.
- Deploy-Gates (je Markus' Go): Merge, mu-Plugin 1.3.0 installieren
  (Mode 644), Service-Restart mit DB-Backup, danach Live-Beweis mit
  Nicht-Admin-Testkonto: Consent zeigt vor Login keine Projekte,
  nach Login nur eigene, Web-UI Edit/Delete, KI-Connect mit Grant
  nur auf eigene Projekte.

## Token Introspection P1 (Draft, flag default off)

`POST /oauth/introspect` (RFC 7662) exists behind a feature flag and is
**off by default**: while off it returns 404 and discovery does not
advertise it. Enabling is an owner deploy decision, in this order:
register the resource server as a confidential client
(`client_secret_basic`, secret returned once, only its SHA-256 hash is
stored), set `PROJECTSHEETS_INTROSPECTION_CLIENTS=<client_id>[,...]`,
optionally `PROJECTSHEETS_INTROSPECTION_RESOURCES=<resource-url>[,...]`
(default: the MCP resource) and
`PROJECTSHEETS_INTROSPECTION_RATE_PER_MINUTE` (default 600), then
`PROJECTSHEETS_INTROSPECTION_ENABLED=1` and restart.

Callers authenticate with HTTP Basic only; public clients and
non-allowlisted clients are rejected (401/403). Every inactive token
(unknown, expired, revoked, refresh token, foreign resource) returns
exactly `{"active": false}`. Active responses carry `iss`, `sub`
(agent identity), `client_id`, `aud`, `scope`, `exp`/`iat`/`nbf`,
`token_type` and `granted_projects` (consented projects intersected
with live grants, so grant revocation is immediate). Tokens and caller
secrets are never logged or audited. New scopes/consent
(`projectsheets:read/write/admin`) are a later slice (P3); P1 changes
nothing for existing clients while the flag is off.

## Fine-grained scopes P3 (draft)

New scopes projectsheets:read / :write / :admin (write implies read,
admin implies write) require a fresh consent; the consent page explains
each scope and warns on admin. Legacy projectsheets/mcp are unchanged
and never silently mapped onto the new scopes. A read-only token sees
only read tools in tools/list and write calls fail with
insufficient_scope; introspection carries the exact consented scope.
