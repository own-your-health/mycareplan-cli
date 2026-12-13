# MyCarePlan, as mycareplan talks to it

Learned from the web app's own script and the requests it makes. Paths and
field names below are the API's; every example value is invented.

## The service

Qure4u runs MyCarePlan for many practices from one place:

| Host | What it is |
|---|---|
| `web.my-care-plan.com` | The web app (Angular). Its sign-in page asks for a user name and password and no practice |
| `api.my-care-plan.com` | The API every app talks to: `/oauth/v2/token` and reads under `/api/` |
| `mobile.my-care-plan.com`, `www.my-care-plan.com` | The mobile site and the marketing site; not used |

A practice's branded app ("<Practice> CarePlan") is the same service. An
account can be connected to several practices (`/api/current-user-clinics`).

## The OAuth client

The web app is an OAuth client whose id and secret sit in its public script:
the sign-in page names `main.<hash>.js`, and its production settings read
`serverUrl:"https://api.my-care-plan.com",clientId:"…",clientSecret:"…"`.
The script also holds other environments' settings, so only the block that
names the production `serverUrl` is read. `mycareplan` reads the client at
sign-in and keeps it in the vault; it is not in this repository.

## Signing in

```text
POST https://api.my-care-plan.com/oauth/v2/token
Authorization: Basic base64(<clientId>:<clientSecret>)
Content-Type: application/x-www-form-urlencoded

username=<user name>&password=<password>&grant_type=password
```

- 200: `{"access_token", "expires_in", "token_type": "bearer", "scope",
  "refresh_token"}`. `expires_in` is seconds; observed 3600.
- 400 `{"error": "invalid_grant", "error_description": "Invalid username and
  password combination"}` for a wrong user name or password alike. The web
  app shows the description.
- 200 with `auth_code` and no `access_token`: the account has two-factor
  sign-in; the code is redeemed with a second grant
  (`https://api.qure4u.com/doc/grunttypes/grant_oauth_two_factor`). Not
  supported yet.

What an answer to the password grant says of a stored password:

| Answer | Next command |
|---|---|
| `invalid_grant` | does not send it (`refused`) |
| `auth_code` | does not send it (`needs_person`): each grant can send a code |
| none after the request went out, a 200 that does not read, or any answer not in this table | sends it once more after 15 minutes, then no more (`outcome_unknown`) |
| another of OAuth's own errors (`invalid_client`, `invalid_request`, `invalid_scope`, `unauthorized_client`, `unsupported_grant_type`), 429, a 5xx, no connection | sends it: the password was not judged |

Within one command the first renewal that fails is the last: every later request
of the command gets that failure, and nothing more is sent. An export ends
incomplete there.

## Sessions

Reads under `/api/` carry `Authorization: Bearer <access_token>`; 401 when
it has ended. Renewal is the same endpoint and client:
`grant_type=refresh_token&refresh_token=<refresh_token>` (the web app sends
it as JSON; form-encoded works the same). `mycareplan` renews a minute
before `expires_in` runs out, or on a 401, once per command, and signs in
with the password when the refresh token is refused. Both run under mycareplan's
lock, together at most 60 seconds. Whether a spent refresh token is retired is
not known, so no two commands spend one.

## Reading

| Request | Answer |
|---|---|
| `GET /api/user/account` | The account: `id` (the user id every other path takes), `username`, `email`, `firstName`, `lastName`, `birthdate`, `timezone`, … |
| `GET /api/current-user-clinics` | A list of the practices the account is connected to: `id`, `clinicUuid`, `title`, `phone`, `address`, `timezone`, `patientId`, `userId`, `moduleSettings`, `permissions` |
| `GET /api/appointments` | A list of appointments: `appointmentId`, `appointmentStartAt`, `timezone`, `doctorName`, `doctorImage`, `appointmentTitle`, `clinicName`, `isVideoAppointment` (the fields the web app's list shows; no status) |
| `GET /api/messaging/threads` | A list of threads: `threadId`, `title`, `unreadCount`, `lastMessage`, `participantList` |
| `GET /api/messaging/threads/<threadId>/messages?count=<n>&dir=desc&order=createdAt&page=<p>` | `{"messageList": [...], "participantList", "clinicId", "clinicName", "noReply"}`; each message `messageId`, `text`, `createdAt`, `isOwner`, `attachments`. A page shorter than `count` is the last |
| `GET /api/chart-vitals` | The vitals the app charts: `id`, `label`, `stringId` |
| `GET /api/vitals/users/<id>/values/table?vitalStringIdList[]=<stringId>…&startDate=<ISO date-time>&finishDate=<ISO date-time>&limit=<1-100>&offset=<n>` | A list of the patient's values. The body is the list; the total is the `x-total-count` header. The web app for patients never reads this table, so its row fields are not confirmed: `mycareplan` reads `stringId`, `value`, `unit` and `measuredDateAt` (the names the app's vitals form writes), with `id` and `clinicName` when present |
| `GET /api/users/<id>/documents/signed` | A list of signed documents, one group per document: `entityId`, `entityType` (`clinic_document`), `title`, `clinic` (`id`, `name`), `items` (`id`, `href`, `signedAt`, `expiresAt`) |
| `GET /api/attachment/users/<id>/documents/clinics/<clinicId>` | The practice's documents for the patient, one per file: `id`, `attachmentId`, `fileName`, `href`, `type` (a snake_case name for the kind of document), `signedAt`, `expiresAt`, `hasAttachment` |
| `GET <href>` (`/api/v8/attachment/…`) | The document's file, `application/pdf`, directly (no redirect) |

The two documents lists name the same files by the same `href`;
`mycareplan` keeps one file per `href`.

## What mycareplan emits

`records export` writes `records-stream/v1` (health-records/v1, method
`portal`):

- the `Organization` (the practice's `title` when the account has one
  practice) and a `Patient` whose id is a digest of the API and the user id;
- an `Encounter` per past appointment, `appt-<appointmentId>`: `period.start`
  from `appointmentStartAt`, `type` the title, the doctor as a participant
  and the clinic as `serviceProvider`. The list carries no status, so
  `status` is `unknown`; a future appointment is not a record;
- an `Observation` per vitals row whose type, value, unit and time are known
  (`vital-<id>`): weight, height, BMI, blood pressure (systolic and
  diastolic components), heart rate, temperature, respiratory rate, oxygen
  saturation and blood glucose, with their LOINC codes and UCUM units. A row
  that names a clinic has it as `performer`;
- a `DocumentReference` and `Binary` per list (`appointments`, `vitals`,
  `signed-documents`, `documents-<clinicId>`), each the API's answer kept
  whole as JSON, and `message-threads`, a plain-text transcript of every
  thread, oldest message first, with who wrote each (the messages are kept
  only there; attachments are counted, not exported). A threads answer or
  message page in a shape mycareplan does not know is an error, not an
  empty transcript;
- a `DocumentReference` and `Binary` per signed document's PDF
  (`doc-<attachmentId>`).

Every resource carries `meta.source` `mycareplan:api` and the tag
`mapped-from-patient-app`. `--since` bounds the PDFs, the Encounters and the
Observations; the lists are always written. A list, thread or file that
cannot be read is a skip in the trailer; a refused sign-in, or a sign-in that
cannot be renewed, ends the stream incomplete.

## Traps

- The user name is not always the email address, and a wrong one is the same
  `invalid_grant` as a wrong password.
- `/api/vitals` is the catalog of every vital type (about 1,400), not the
  patient's values.
- The vitals table needs every parameter: `vitalStringIdList[]` with
  brackets (without them, "The collection is invalid."), ISO date-times
  (`MM/DD/YYYY` is refused), and `limit` from 1 to 100.
- A patient token gets 403 from
  `/api/clinics/<clinicId>/users/<id>/questionnaire-results` and
  `/api/clinics/<clinicId>/users/<id>/vitals[/values]`, 404 from
  `/api/clinic/account-info`, and 400 from `/api/todo-events/list` without
  its parameters. They are staff or task views; `mycareplan` does not read
  them.
- The web app sends a JSON body for the refresh grant and a form for the
  password grant.
