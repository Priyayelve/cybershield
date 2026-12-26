# CyberShield REST API

Use the same origin as the UI. Send JSON with Content-Type application/json and include Authorization: Bearer TOKEN on every /api route except session creation. All times are Unix seconds. Body size is capped at 4096 bytes. Accepted fields are strings up to 500 characters. Unknown fields, NUL characters and unpaired Unicode surrogates are rejected.

## Session and reads

| Method and path | Result |
|---|---|
| GET /health | Public. Runs a database query and returns {"status":"ok"} on success. |
| POST /api/session | Public. Returns {"token":"…"} for a one-hour session. |
| GET /api/state | Returns role, sandbox boolean, now, owners, alerts, logs, incidents, files, indicators and audit. |
| GET /api/assistant/{alert_id} | Returns reason and advice for the selected alert. |
| GET /api/export/{table} | CSV attachment. Use alerts, logs, incidents or audit. Nested history is excluded from incident rows. |

Request a demo with `{"mode":"demo"}`. Request an independent sandbox with `{"mode":"sandbox","role":"Security Analyst"}`. Roles are Viewer (default), Security Analyst and Admin. Demo sessions only allow Viewer. No endpoint accepts a caller-supplied workspace identifier.

Example for local testing with curl and Python 3

```sh
base=http://127.0.0.1:5050/api
token=$(curl -fsS "$base/session" -H 'Content-Type: application/json' \
  -d '{"mode":"sandbox","role":"Security Analyst"}' | python3 -c 'import sys,json;print(json.load(sys.stdin)["token"])')
curl -fsS "$base/simulate" -H "Authorization: Bearer $token" \
  -H 'Content-Type: application/json' -d '{"scenario":"Failures"}'
curl -fsS "$base/state" -H "Authorization: Bearer $token" | python3 -c 'import sys,json;print(json.load(sys.stdin)["alerts"][0])'
unset token
```

Records are returned as one snapshot. Search, filters, pagination and dashboard aggregations run in the browser. Alerts include id, title, time, severity, status, source, account and evidence (log ID). Logs have id, time, event, source, account and new_device. Incidents include id, alert, title, time, severity, owner, status and chronological history. Audit entries include target, time, actor and action. Use IDs from your current snapshot.

## Sandbox writes

Analysts and Admins can perform the first three actions. Only Admins can reset. Successful writes return the new audit entry. The target of a creation response is the incident ID. Refresh state after changes.

| Method and path | Example body | Behavior |
|---|---|---|
| POST /api/simulate | `{"scenario":"Login"}` | Login generates a suspicious success. Failures adds five failures. Normal adds one ordinary success. |
| POST /api/incidents | `{"alert":"ALT-2401"}` | Creates one case per open alert and marks the alert Investigating. Returns 201. |
| PATCH /api/incidents/{incident_id} | `{"owner":"Maya Chen","status":"Resolved","note":"Confirmed fictional device."}` | All three fields required. Use an owner from state. Status accepts Open, Investigating or Resolved. Resolution requires nonblank text. Reopening puts the alert back under investigation. |
| POST /api/reset | `{}` | Reseeds this workspace and retains audit records. Expiry stays unchanged. |

## Errors

Expected API failures return a JSON object with an error string. Success defaults to 200 except where specified.

| Status | Meaning |
|---|---|
| 400 / 413 / 415 | Invalid fields, oversized body or unsupported content type |
| 401 | Missing, invalid or expired bearer session. Start another session. |
| 403 | Role or mode forbids the action |
| 404 | Unknown resource in the current workspace |
| 409 | Duplicate case, concurrent update or workspace limit. Refresh or start a fresh sandbox. |
| 429 | Sandbox capacity reached. Retry after expiry. |

The server checks for 100 active sandboxes before creation, rejects entire batches that would exceed 2,000 log rows and stops edits at 500 audit entries. Capacity checks are best effort under concurrency.
