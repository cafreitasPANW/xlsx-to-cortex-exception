# Prisma Cloud to Cortex Cloud exception migration

Convert a Prisma Cloud suppression spreadsheet into Cortex Cloud AppSec policy
exceptions. The tool retrieves the target tenant’s detection rules, maps policy
names, and generates exceptions without requiring edits to individual rows.

The `migrate` command displays a plan and asks for confirmation before creating
exceptions. You can also generate and inspect a plan without applying it.

## Before you begin

You need:

- Python 3.9 or later.
- A Cortex Cloud tenant with the Application Security add-on and AppSec policy
  exceptions available.
- An API key with permission to read AppSec rules and view/create policy exceptions.
- A Prisma Cloud `.xlsx` export with the columns shown under **Field mapping**.

**Approval is determined by the API key.** An Edit-only key creates exceptions
as `PENDING_APPROVAL`. A key with Approval permission creates them as `APPROVED`,
without a second review. Use an Edit-only key if your process requires approval
by another person.

## Install and configure

Run these commands from the project directory:

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
cp .env.example .env
chmod 600 .env
```

On Windows, activate the environment with `.venv\Scripts\activate`.

Edit `.env` with your tenant’s API URL and credentials:

```dotenv
CORTEX_BASE_URL=https://api-yourtenant.xdr.us.paloaltonetworks.com
CORTEX_API_KEY=your-api-key
CORTEX_API_KEY_ID=your-api-key-id
```

Use the API origin only, without an endpoint path. Environment variables take
precedence over `.env`; `--env /path/to/file` selects a different credentials file.
HTTPS certificate verification is always enabled, and redirects are refused.

Check connectivity:

```sh
python migrate.py check
```

This lists the number of exceptions visible to the key. It does not create or
change anything.

## Run a migration

```sh
python migrate.py migrate PrismaCloud_VCS_PR_Suppressions.xlsx
```

The tool reads the workbook, retrieves the Cortex rules and displays a summary:
the Prisma policy, the matching Cortex rule, the number of source rows and
generated exceptions, and the reason and row numbers for anything not mapped.
It then saves a timestamped plan and asks you to type `CREATE`. Any other answer,
or an unavailable input stream, cancels without creating exceptions.

For a demo or pilot, limit the number of planned exceptions processed:

```sh
python migrate.py migrate PrismaCloud_VCS_PR_Suppressions.xlsx --limit 1
```

The summary and saved plan still cover the whole workbook. The first exception
counts toward the limit even if it already exists and is reused. Remaining
exceptions are deferred; run again without the limit to process the full plan.

**Review the scope before confirming.** Exceptions use global AppSec policy
bindings and match repository and file by substring. They can affect other PRs,
resources and similarly named repositories or files. An API key with approval
permission may create them already approved. Export relevant open issues first.

If some rows cannot be mapped, the confirmation explicitly says those rows will
be skipped. The program creates only the mapped exceptions, prints the outcome
of each one and saves a timestamped journal. It exits with a nonzero status if
any rows remain blocked, even if mapped exceptions were created.

With more than one worksheet, specify the name:

```sh
python migrate.py migrate workbook.xlsx --sheet "PR Suppressions"
```

### Generate a plan without creating exceptions

```sh
python migrate.py auto PrismaCloud_VCS_PR_Suppressions.xlsx \
  --sheet "PR Suppressions" \
  --output migration-plan.json
```

The command reads every source row, retrieves all pages of the tenant’s AppSec
rule catalog, and saves:

- The Prisma-to-Cortex rule mappings.
- Generated API payloads and the source rows represented by each exception.
- Any rows that could not be mapped, with an explanation.

The output file must not already exist. Use a new filename when regenerating
a plan; existing files are never overwritten.

### How rules are matched

The tool matches policy names against Cortex rule names, ignoring case and
repeated whitespace. For IaC rules, it also recognizes Cortex’s
`misconfiguration detected in code` suffix. For example:

| Prisma policy | Cortex finding name |
| --- | --- |
| Basic Auth Credential detected in code | Basic Auth Credential detected in code |
| AWS Lambda function is not configured for a DLQ | AWS Lambda function is not configured for a DLQ misconfiguration detected in code |

The finding type comes from the Cortex scanner: `SECRETS`, `IAC_MISCONFIGURATION`,
or `CICD_RISKS`. Missing or ambiguous rules are blocked. The tool does not use
fuzzy matching or substitute an unrelated detection rule.

If a policy has a different name in Cortex, provide one mapping per **policy**,
not per spreadsheet row:

```json
{
  "Prisma policy name": "APPSEC_AWS_116"
}
```

Save this as `migration-mappings.json`, then regenerate:

```sh
python migrate.py auto PrismaCloud_VCS_PR_Suppressions.xlsx \
  --sheet "PR Suppressions" \
  --mappings migration-mappings.json \
  --output migration-plan-v2.json
```

Every mapped rule ID must exist in the target catalog. Custom Prisma rules must
have a corresponding Cortex detection rule; migration does not create detection
rules from a name alone. If a custom rule is missing, obtain its definition and
create its Cortex equivalent before regenerating the plan.

When any rows are blocked, `auto` still saves the plan but exits with a nonzero
status. Inspect its `blocked` section before proceeding.

### Field mapping

| Source or setting | Generated exception |
| --- | --- |
| `Policy ID` | Matched Cortex rule name, used in `Finding Name EQ` |
| Cortex scanner | `Finding Type EQ` |
| `File Path` | `File Path CONTAINS` |
| `Repository` | `Repository Name CONTAINS` |
| Reason | `OTHER` |
| Description | “Automatically generated from Prisma Cloud suppression input,” followed by policy, repository, file and scope details |
| Policy binding | `GLOBAL` for `appsec` |
| Asset groups | Empty unless supplied with `--asset-group-id` |
| Expiration | None unless supplied with `--expires` |

`PR Number`, `Resource`, `Severity`, `Status`, `Author`, `Suppressed By`, and
`Justification/Comment` are retained in the local source record. Only rows with
`Status` equal to `SUPPRESSED` are eligible. Formula cells are rejected; export
them as literal values.

Each exception combines its four filters with **AND**. Rows with identical
conditions, asset groups and expiration become one exception, even if they
come from different PRs. Generated names are stable for the same scope, so
reordering the spreadsheet does not create additional exceptions. Names use
the format `prisma_policy_exception_<hash>`, where the hash is the first 24
hexadecimal characters of SHA-256 over the conditions, asset groups and expiry.

### Scope and expiration

To restrict exceptions to known asset groups or set an expiration:

```sh
python migrate.py auto PrismaCloud_VCS_PR_Suppressions.xlsx \
  --sheet "PR Suppressions" \
  --asset-group-id 123 \
  --asset-group-id 456 \
  --expires "2030-01-01T00:00:00Z" \
  --output migration-scoped.json
```

Use valid target-tenant group IDs. An expiration must be in the future and include
a timezone. With no asset groups selected, an exception applies within the last
saver’s scope-based access (SBAC); it is **not** an empty scope. Saving it as
another user can change that scope.

## Review and apply

Show a readable summary of the mappings and blocked rows:

```sh
python migrate.py plan migration-plan.json
```

For the API payloads in JSON, add `--json`.

**The automatic migration intentionally changes the scope model.** It matches
a finding name in a repository and file, rather than an individual PR or resource
identifier. `CONTAINS` is substring matching: similarly named repositories or
paths may also match. The exception can affect other PRs and resources in that
scope, and global binding covers current and future AppSec policies.

Confirm that this behavior is acceptable before applying. Export relevant open
issues first: approved exceptions can resolve matching issues at a later scan.
Detection continues, but policy enforcement may be suppressed.

Alternatively, to apply a saved plan non-interactively, run a one-exception pilot:

```sh
python migrate.py apply migration-plan.json \
  --confirm-global \
  --accept-scope-change \
  --limit 1 \
  --journal migration-pilot.jsonl
```

After validating the pilot in Cortex, apply the remaining plan:

```sh
python migrate.py apply migration-plan.json \
  --confirm-global \
  --accept-scope-change \
  --journal migration-results.jsonl
```

An existing active exception with the same name and payload is reused. A name
collision with different content, or a rejected exception, stops the run before
any creation. The tool never updates existing exceptions or changes their status.
Exceptions created by earlier versions with the name `Prisma migration <hash>`
are also reused when their payload matches. If both names exist, the run stops
for manual reconciliation. Plans generated before this naming change must be
regenerated with `auto` before applying.

If some rows remain blocked, applying is refused by default. To deliberately
migrate only mapped rows, add `--allow-partial`. Blocked rows remain uncreated;
the flag does not invent their mappings.

The journal records each attempt before sending it and each successful ID/status
afterward. It is flushed to disk after every record. Use a new journal filename
for each run.

### Verify the result

In the Cortex console:

1. Confirm the exception’s conditions, scope, status and expiration.
2. Preview matched findings, including similar findings that should remain enforced.
3. Approve pending exceptions through your normal review process.
4. Rerun representative PR checks and CI scans. Check issue behavior after the
   next periodic scan.

An exception takes effect only when approved and unexpired. If multiple policies
match a finding, all policies responsible for the action must be excepted before
that action is suppressed.

### Recover from an interrupted run

Creation stops at the first error. There is no automatic POST retry: a timeout
may occur after the server has created the exception.

Compare the journal and plan with the tenant’s exception list before rerunning.
The next run reuses matching active exceptions, including those created before
a response was lost. Conflicting or rejected entries require manual reconciliation.
Do not change generated names to bypass a conflict.

To stop an exception while retaining its record, reject it through the Cortex
console or API. Deletion is permanent. Neither action is performed by this tool.

## Offline planning and manual review

You can export the target catalog for repeatable, offline planning:

```sh
python migrate.py rules --output migration-rules.json
python migrate.py auto PrismaCloud_VCS_PR_Suppressions.xlsx \
  --sheet "PR Suppressions" \
  --rules-file migration-rules.json \
  --output migration-offline.json
```

Use a catalog exported from the intended target tenant, and refresh it after
changes to detection rules.

The earlier manual workflow remains available for exceptions requiring custom
conditions:

```sh
python migrate.py prepare PrismaCloud_VCS_PR_Suppressions.xlsx \
  --sheet "PR Suppressions" --output review.json
python migrate.py plan review.json
python migrate.py apply review.json \
  --confirm-global --journal migration-manual.jsonl
```

Manual entries require `decision: "equivalent"`, evidence, conditions, description
and reason before they can be applied. Automatic plans do not require row edits.

## Tests and data handling

```sh
python -m unittest discover -s tests -v
```

The tests cover rule matching, pagination, missing and ambiguous mappings,
deduplication, confirmation requirements, collision handling and restart journals.
Generated Secrets and IaC filters were also tested in the lab using temporary
exceptions bound to nonexistent policies; both test exceptions were deleted.
API acceptance verifies the request contract, not the findings or scan behavior
in a customer tenant.

Keep API keys out of source control and rotate any key shared in chat. Credentials,
workbooks, plans and journals should be stored and retained according to your
organization’s data-handling requirements. This repository ignores `.env` files,
`.xlsx` files, `review*.json`, and `migration*.json`/`migration*.jsonl`. Files saved
under other names may not be ignored.

## Product documentation

- [Policy Exceptions API](https://cortex-docs.paloaltonetworks.com/cortex-cloud-api/aspm-cicd-and-application-security/policy-exceptions)
- [AppSec Rules API](https://cortex-docs.paloaltonetworks.com/cortex-cloud-api/aspm-cicd-and-application-security/rules)
- [AppSec rule reference](https://cortex-docs.paloaltonetworks.com/appsec-rules)
- [Conditions and scope](https://cortex-docs.paloaltonetworks.com/application-security/application-security-posture-management-aspm/unified-application-security-policies/appsec-policy-exceptions/appsec-policy-exception-references/reference-d-conditions-and-scope)
