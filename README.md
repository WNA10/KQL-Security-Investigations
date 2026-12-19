# KQL Security Investigations

**Weslei Nascimento Andrade** · SOC Analyst · Brasília, Brazil  
[GitHub](https://github.com/WNA10) · [LinkedIn](https://www.linkedin.com/in/weslei-nascimento-andrade/)

Three Tier 1 investigations using synthetic events. I use KQL to narrow each alert to a specific question, document the evidence and decide what the next analyst needs to know.

| Investigation | Evidence to check | Decision |
| --- | --- | --- |
| [01 · Files created by curl](01-curl.kql) | File identity and certificate coverage | Escalate |
| [02 · Sign-in after failed attempts](02-identity.kql) | Event order and verified user activity | Close after verification |
| [03 · Upload alert](03-waf.kql) | Effective WAF action per request | Link and escalate |

## ✅ Lab validated · 3 of 3 checks passed

On December 19, 2026, I ran all three queries in **Azure Data Explorer** (`help.Samples`) using synthetic data. The screenshots show the observed results. Each query ends with an extra `project` in the screenshot to fit the relevant columns on screen. The published queries retain the full output.

The checks cover the sample cases only. Live connectors, production schemas and incident outcomes were outside the scope of this lab.

## Run a case

Open a query above, choose **Raw**, and copy the entire file into a KQL editor such as Microsoft Sentinel Logs. Run the whole script as one query. Each file contains its own sample data, fixed UTC timestamps and analysis. No production tables or external lookups are required. If the editor applies a separate time filter, include June 10–12, 2026.

The scenarios include fictional analyst notes outside the query results. No customer data is included.

## 01 · Which files did curl create?

**Endpoint · June 10, 09:15 UTC** · [Open query](01-curl.kql)

An alert on LAB-01 flags curl writing to a temporary directory. The fictional change calendar contains no approved deployment for this device. I want to know whether both files have certificate evidence on the affected endpoint.

| UTC | File | IsSigned | IsTrusted | Interpretation |
| --- | --- | --- | --- | --- |
| 09:14:10 | agent.exe | false | false | Unsigned |
| 09:14:40 | helper.dll | null | null | Unknown |

![Azure Data Explorer — agent.exe is unsigned and helper.dll has unknown signature status](01-curl-result.webp)

<details>
<summary>Reproduce the screenshot columns</summary>

Append this line to the query and run the entire script.

```kusto
| project Timestamp, DeviceId, FileName, IsSigned, IsTrusted, Signer, Signature
```

</details>

**Why the join matters.** A matching DLL hash appears on LAB-02. Joining on the hash alone would attribute another endpoint’s observation to LAB-01. An inner join on both keys would hide the DLL. A left outer join preserves both files and makes the missing evidence visible.

I retain SHA-256 for identification when available and SHA-1 for certificate correlation. All hash values are placeholders. The events establish file creation. Download origin, execution and malicious intent remain unknown.

> **Tier 2 handoff** — LAB-01 recorded two curl file creations within 30 seconds. One executable is unsigned and the DLL lacks local certificate evidence. No deployment was identified. Check the parent process, network destination and subsequent execution before deciding on containment.

**What would change my decision?** A verified deployment record matching the device, time, expected hashes and process chain could support closure under the runbook.

## 02 · Did the same source sign in successfully?

**Identity · June 11, 11:10 UTC** · [Open query](02-identity.kql)

An account generated several invalid-credential events. I grouped records by account, IP and application, then checked which success came first after a failure.

| Source | First failure | Earlier failures | First qualifying success |
| --- | --- | ---: | --- |
| 192.0.2.14 | 11:06 | 2 | 11:09 |

![Azure Data Explorer — Two failures from 192.0.2.14 before the 11:09 UTC sign-in](02-identity-result.webp)

<details>
<summary>Reproduce the screenshot columns</summary>

Append this line to the query and run the entire script.

```kusto
| project IPAddress, FirstFailure, EarlierFailures, FirstSuccess
```

</details>

The 11:05 success happened too early. The 11:08 success came from a different IP. The 11:10 failure occurred after the selected success and still needs an explanation. A shared IP alone cannot establish who signed in.

**Simulated follow-up evidence.** Through a verified support channel, the user confirmed switching between two managed devices after a password change. The identity team matched both sessions to those devices, confirmed the expected MFA activity and traced the final failure to a saved password. The retries stopped after the credential was updated.

> **Closure note** — Verified user activity after a password change. Both sessions and the final retry were accounted for. Record as benign activity under the lab runbook. Escalate if the user disputes a session or device evidence conflicts.

The query only identifies a sequence. Closure depends on the additional verification above. This small lab assumes unique success timestamps per group. For large datasets, deduplicate sign-in IDs and bound the join before use.

## 03 · Did the WAF block every upload request?

**Web security · June 12, 15:05 UTC** · [Open query](03-waf.kql)

A fictional upload alert references one web ACL and one application. I scoped the review to POST requests from 203.0.113.24 to the exact route `/lab/upload`.

| Action | Terminating rule | Unique events | Request IDs |
| --- | --- | ---: | --- |
| BLOCK | LabUploadRule | 2 | r1, r2 |
| ALLOW | Default_Action | 1 | r3 |

![Azure Data Explorer — Two blocked POSTs (r1 and r2) and one allowed POST (r3)](03-waf-result.webp)

<details>
<summary>Reproduce the screenshot columns</summary>

Append this line to the query and run the entire script.

```kusto
| project IP, Route, Method, Action, Requests, RequestIds
```

</details>

The duplicate copy of r1 counts once. Request r4 used GET and falls outside the scope. The allowed POST requires follow-up. Its payload could differ from the blocked requests. The logs provide no evidence of a stored file or web shell execution.

**Simulated ticket context.** LAB-203 already covers this source, application, route and time window. I would attach the new evidence to that ticket and verify the link before resolving any duplicate alert.

> **Tier 2 handoff** — At 15:03 UTC the WAF allowed r3 after two blocked POSTs. Correlate with application and storage logs using a shared request ID if available, otherwise use timestamp, source and route. Confirm whether a file was persisted and whether the server accessed it.

**Closure condition.** Verify an authorized upload or documented rejection by the application and account for related activity. Missing application logs leave the outcome unresolved.

## Schema references

- Microsoft Defender XDR · [DeviceFileEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table) and [DeviceFileCertificateInfo](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefilecertificateinfo-table)
- Microsoft Entra ID · [SigninLogs](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/signinlogs)
- Microsoft Sentinel · [AWSWAF](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/awswaf)

These are teaching examples. Verify field names, connector mappings, retention and local escalation criteria before adapting them to an authorized environment.
