# REST API

JSON over HTTPS under `/api/v1`, for scripts, SIEM and ticketing systems. Create a token under **your account → API tokens** and send it with every request:

```
Authorization: Bearer easm_...
```

A token acts with its own role, and never more than its owner's current role. Each token may make 10 requests a second, with bursts of 120.

## Reading (viewer)

| Request | Returns | Query |
|---|---|---|
| `GET /targets` | Monitored domains with their state | |
| `GET /findings` | Findings, worst first | `target`, `status` (`open`, `ack`, `resolved`, `all`), `severity` (lowest to include) |
| `GET /assets` | The inventory | `target`, `q`, `limit` |
| `GET /events` | The change log | `target`, `type`, `severity`, `days`, `limit`, `offset` |
| `GET /threats` | Threat intelligence: open threat findings, exploited vulnerabilities on your assets, newly exploited ones, ransomware claims and the state of each list | |
| `GET /suppliers` | The supplier watch list, with the ransomware claims about each and whether they were reviewed | |
| `GET /threats/lookup` | What the downloaded lists and your inventory say about one indicator. `listed: false` does not prove it is harmless; `not_checked` names lists that were not available | `indicator`: an IP address, domain, web address, CVE number or name |
| `GET /report` | The report as JSON | `target`, `days` |
| `GET /export/sarif`, `GET /export/stix` | Findings as SARIF 2.1.0 or STIX 2.1 | as for `/findings` |

## Triage and scans (analyst)

| Request | Body |
|---|---|
| `POST /scan` | `{"target":"example.com","refresh":false}`. Answers 202 |
| `POST /findings/{id}` | `{"action":"assign","assignee":"ana","due":"2027-01-31"}`. An empty or missing value clears it. Findings then show `fix_by`: the due date, or else the target for the severity from *Settings → Time to fix* |
| `POST /findings/{id}` | `{"action":"accept","reason":"behind the VPN from March","until":"2027-03-31"}`. `until` is optional |
| `POST /findings/{id}` | `{"action":"reopen"}`, for an accepted finding |

`POST /findings/{id}` answers with the finding as it is now.

## Domains (administrator)

| Request | Body |
|---|---|
| `POST /targets` | See below. Answers 201 with the new `id` |
| `DELETE /targets/{domain}` | None. Removes the domain **and all its stored data**. Answers 204 |

```json
{
  "domain": "example.com",
  "authorised": true,
  "expected_asns": [64500],
  "org_keywords": ["EXAMPLE-CORP"],
  "ignore_patterns": ["^ci-\\d+\\.example\\.com$"],
  "interval_minutes": 360,
  "notes": "owner: web team"
}
```

`domain` and `authorised` are required. `"authorised": true` states that you have authorisation to scan the domain, the same confirmation the web interface asks for, and it is kept in the audit log.

## Errors

`{"error":"..."}` with status 400 (the request is wrong; unknown fields are refused), 401 (no valid token), 403 (the token's role is too low), 404, 409 (already monitored, a scan is running, or the finding is in another state) or 429 (too many requests). Every change is in the audit log with the token's name.
