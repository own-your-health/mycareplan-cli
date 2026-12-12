# Fixtures

Synthetic. Every value here is invented; none comes from a real account.

`api/` holds MyCarePlan API answers in the shapes `docs/api.md` records:
the field names, nesting and types are the API's, and every value (names, ids, dates, titles, text) was
made up for these tests. The scenario (how many documents, which kinds,
which dates) was invented too and says nothing about any account.

`appointments.json` and `vitals-table.json` take their field names from the
web app's script (its appointment list and its vitals form), not from an
answer: docs/api.md says which are unconfirmed.

`web/` stands in for the web app's sign-in page and script, which hold its
OAuth client; the client id and secret here are placeholders, not the real
app's.

Never add a raw capture. A document link from a real answer is a live
credential while its token lasts.

`written-by-v0.2.0.json` is a config, vault and vault key that v0.2.0's own code
wrote, with dummy values: the mock's account and a made-up vault key.
