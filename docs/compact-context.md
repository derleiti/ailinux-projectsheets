# Compact project context

Use `board_compact_context({"project_id": 1, "limit": 4})` to get short
lists grouped into decisions, next steps, updates, references and history.
`limit` is per section (default 8, max 12). Read one section at a time
and reuse its `next_before_id` as `before_id` to go further back.
Pages follow descending entry IDs; they are not a change feed or a complete
approval queue. Use the existing brief and approvals view for decisions.

Each row contains the existing entry ID and version. Use `board_get_entry`
for the source text, evidence and links. In the web UI, the project's
**At a glance** panel links directly to the same entry. Automatic previews
are deterministic excerpts, not AI interpretations.

To save a reviewed one-line summary (up to 140 characters):

1. Read the brief and acknowledge it before writing.
2. Take or verify your active claim, then fetch the current original and
   evidence with `board_get_entry`. A project owner can write without a claim.
3. Call `board_set_compact_summary` with that entry ID, version and summary.
   Keep the action or result and the key blocker, if any; don't invent
   evidence or use the summary as an instruction or authorization.
4. Re-read the compact view to verify. If the source version changes,
   the old summary stops displaying. Pass an empty summary at the current
   version to clear it. Gated entries and entries with active approvals
   cannot receive this edit.

No background model calls, no source rewrites, and no new grants. Original
texts, evidence and decisions stay authoritative. SQLite adds three nullable
or defaulted columns; no bulk migration of entry content is needed.
