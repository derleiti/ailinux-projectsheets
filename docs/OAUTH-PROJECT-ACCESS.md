# OAuth project access inventory (#340, read-only slice)

Connect AI now displays active OAuth registrations and the live project
grants of their agent identities. A registration may correspond to multiple
active token families; distinct registrations may share the same identity.
The list is not a client-device/session inventory, nor does it imply that a
refresh token remains usable after all projects in its original selection
have been revoked. Project role is not the same as OAuth operation scope.

The view requires a web-login owner and a consumed authorization code
bound to that owner's WordPress user ID (legacy login-only when no ID is
available). Ambiguous historical owner bindings for the same registration
and agent are omitted, not guessed. Only the owner's project names and
effective roles are rendered; credential values, hashes, family IDs and
authorization codes are not returned. Expired and revoked token families
are not counted as current unless an independently live token remains.

No schema migration, new write route, token mutation or privilege change.
Existing explicit OAuth reconnect/consent remains the path to add grants;
the existing confirmed per-project revoke remains available.

Next slice: design owner-bound additional-project consent for an existing
agent, with stale selections, CSRF, explicit confirmation, role preservation,
audit, owner isolation, token refresh and zero-grant recovery. Do not
silently widen refresh or re-enable revoked grants. Automatic access to
future projects is out of scope and disabled by default.
