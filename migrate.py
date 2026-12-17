#!/usr/bin/env python3
"""Migrate Prisma Cloud suppressions to Cortex Cloud AppSec policy exceptions."""

import argparse
import hashlib
import json
import os
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import date, datetime, timezone
from pathlib import Path

from openpyxl import load_workbook


HEADERS = (
    "Repository", "PR Number", "File Path", "Resource", "Policy ID",
    "Severity", "Status", "Author", "Suppressed By", "Justification/Comment",
)
REASONS = {
    "RISK_ACCEPTED", "VENDOR_DEPENDENCY", "PLANNED_REMEDIATION",
    "COMPENSATING_CONTROL", "FALSE_POSITIVE", "OTHER",
}
ENDPOINT = "/public_api/appsec/v1/policies/exceptions"
RULES_ENDPOINT = "/public_api/appsec/v1/rules"
SCANNER_TYPES = {"SECRETS": "SECRETS", "IAC": "IAC_MISCONFIGURATION", "CICD": "CICD_RISKS"}
NAME_PREFIX = "prisma_policy_exception_"
LEGACY_NAME_PREFIX = "Prisma migration "


class MigrationError(Exception):
    pass


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def source_hash(source):
    return hashlib.sha256(canonical(source).encode("utf-8")).hexdigest()


def cell_value(value):
    if isinstance(value, (date, datetime)):
        return value.isoformat()
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    raise MigrationError(f"Unsupported workbook cell type: {type(value).__name__}")


def prepare(workbook_path, sheet_name):
    workbook = load_workbook(workbook_path, read_only=True, data_only=False)
    try:
        if sheet_name is None:
            if len(workbook.sheetnames) != 1:
                raise MigrationError(f"Workbook has multiple sheets; select one with --sheet: {workbook.sheetnames}")
            sheet_name = workbook.sheetnames[0]
        if sheet_name not in workbook.sheetnames:
            raise MigrationError(f"Worksheet not found: {sheet_name}; available: {workbook.sheetnames}")
        sheet = workbook[sheet_name]
        rows = sheet.iter_rows()
        try:
            header_cells = next(rows)
        except StopIteration:
            raise MigrationError("Worksheet is empty") from None
        headers = [cell.value for cell in header_cells]
        for header in HEADERS:
            if headers.count(header) != 1:
                raise MigrationError(f"Expected exactly one {header!r} column")
        indexes = [headers.index(header) for header in HEADERS]
        entries = []
        for row_number, row in enumerate(rows, start=2):
            cells = [row[index] if index < len(row) else None for index in indexes]
            if any(cell is not None and cell.data_type == "f" for cell in cells):
                raise MigrationError(f"Formula found in source row {row_number}; export literal values")
            values = [cell_value(cell.value) if cell is not None else None for cell in cells]
            if all(value is None for value in values):
                continue
            source = {"sheet": sheet_name, "row": row_number, "values": dict(zip(HEADERS, values))}
            digest = source_hash(source)
            entries.append({
                "source": source,
                "source_sha256": digest,
                "decision": "needs_review",
                "equivalence_evidence": "",
                "description": f"Prisma Cloud suppression; source worksheet {sheet_name}, row {row_number}.",
                "reasonCategory": "OTHER",
                "conditions": [],
                "assetGroupIds": [],
                "dateExpires": None,
            })
        if not entries:
            raise MigrationError("Worksheet has no source rows")
        return {"format": 1, "entries": entries}
    finally:
        workbook.close()


def parse_date(value):
    if not isinstance(value, str):
        raise MigrationError("dateExpires must be an ISO 8601 date-time with a timezone")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise MigrationError("dateExpires must be an ISO 8601 date-time with a timezone") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise MigrationError("dateExpires must include a timezone")
    if parsed <= datetime.now(timezone.utc):
        raise MigrationError("dateExpires must be in the future")


def validate_conditions(conditions):
    if not isinstance(conditions, list) or not conditions:
        raise MigrationError("conditions must contain at least one reviewed condition group")
    for group in conditions:
        if not isinstance(group, dict) or set(group) != {"AND"}:
            raise MigrationError("each condition group must have only an AND array")
        clauses = group["AND"]
        if not isinstance(clauses, list) or not clauses:
            raise MigrationError("AND must contain condition filters")
        for clause in clauses:
            if not isinstance(clause, dict) or set(clause) != {"SEARCH_FIELD", "SEARCH_TYPE", "SEARCH_VALUE"}:
                raise MigrationError("each filter must have SEARCH_FIELD, SEARCH_TYPE and SEARCH_VALUE")
            if not isinstance(clause["SEARCH_FIELD"], str) or not clause["SEARCH_FIELD"].strip():
                raise MigrationError("SEARCH_FIELD must be nonempty")
            if not isinstance(clause["SEARCH_TYPE"], str) or not clause["SEARCH_TYPE"].strip():
                raise MigrationError("SEARCH_TYPE must be nonempty")
            if clause["SEARCH_VALUE"] is None or clause["SEARCH_VALUE"] == "":
                raise MigrationError("SEARCH_VALUE must be nonempty")
        if not any(c["SEARCH_FIELD"] == "Finding Type" and c["SEARCH_TYPE"] == "EQ"
                   and isinstance(c["SEARCH_VALUE"], str) and c["SEARCH_VALUE"].strip() for c in clauses):
            raise MigrationError("every AND group must include Finding Type with EQ")


def build_payload(entry):
    source = entry.get("source")
    if not isinstance(source, dict) or entry.get("source_sha256") != source_hash(source):
        raise MigrationError("source data changed or source hash is invalid; prepare the workbook again")
    values = source.get("values")
    if not isinstance(values, dict) or values.get("Status") != "SUPPRESSED":
        raise MigrationError("only SUPPRESSED source rows can be migrated")
    if entry.get("decision") != "automatic" and (
        not isinstance(entry.get("equivalence_evidence"), str) or not entry["equivalence_evidence"].strip()
    ):
        raise MigrationError("equivalence_evidence is required")
    description = entry.get("description")
    if not isinstance(description, str) or not description.strip() or len(description) > 2000:
        raise MigrationError("description must contain 1 to 2000 characters")
    if not isinstance(entry.get("reasonCategory"), str) or entry["reasonCategory"] not in REASONS:
        raise MigrationError("invalid reasonCategory")
    conditions = entry.get("conditions")
    validate_conditions(conditions)
    groups = entry.get("assetGroupIds")
    if not isinstance(groups, list) or any(type(group) is not int or group < 0 for group in groups):
        raise MigrationError("assetGroupIds must be an array of nonnegative integer IDs")
    payload = {
        "name": f"{NAME_PREFIX}{entry['source_sha256'][:24]}",
        "description": description,
        "reasonCategory": entry["reasonCategory"],
        "conditions": conditions,
        "bindings": [{"policyType": "appsec", "mode": "GLOBAL"}],
        "assetGroupIds": groups,
    }
    if entry.get("dateExpires") is not None:
        parse_date(entry["dateExpires"])
        payload["dateExpires"] = entry["dateExpires"]
    return payload


def reviewed_entries(review):
    if not isinstance(review, dict) or review.get("format") != 1 or not isinstance(review.get("entries"), list):
        raise MigrationError("invalid review file format")
    ready = []
    seen = set()
    pending = 0
    for entry in review["entries"]:
        if not isinstance(entry, dict):
            raise MigrationError("review entry must be an object")
        decision = entry.get("decision")
        if decision not in ("needs_review", "not_equivalent", "equivalent"):
            raise MigrationError(f"invalid review decision: {decision!r}")
        if decision != "equivalent":
            pending += 1
            continue
        try:
            payload = build_payload(entry)
        except MigrationError as exc:
            source = entry.get("source")
            row = source.get("row", "?") if isinstance(source, dict) else "?"
            raise MigrationError(f"Source row {row}: {exc}") from exc
        if payload["name"] in seen:
            raise MigrationError(f"duplicate reviewed source: {payload['name']}")
        seen.add(payload["name"])
        ready.append((entry, payload))
    return ready, pending


def load_env(path):
    values = {}
    if path.exists():
        for line_number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            key, separator, value = line.partition("=")
            if not separator or not key.strip():
                raise MigrationError(f"Invalid .env line {line_number}")
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                value = value[1:-1]
            values[key.strip()] = value
    for key in ("CORTEX_BASE_URL", "CORTEX_API_KEY", "CORTEX_API_KEY_ID"):
        if key in os.environ:
            values[key] = os.environ[key]
        if not values.get(key) or values[key] == "replace-me":
            raise MigrationError(f"Missing {key} in environment or {path}")
    url = urllib.parse.urlsplit(values["CORTEX_BASE_URL"])
    if url.scheme != "https" or not url.hostname or url.username or url.password or url.path not in ("", "/") or url.query or url.fragment:
        raise MigrationError("CORTEX_BASE_URL must be an HTTPS origin without credentials, path, query or fragment")
    return values


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def request_api(env, method, payload=None, *, endpoint=ENDPOINT):
    url = env["CORTEX_BASE_URL"].rstrip("/") + endpoint
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    request = urllib.request.Request(
        url, data=body, method=method,
        headers={"Authorization": env["CORTEX_API_KEY"], "x-xdr-auth-id": env["CORTEX_API_KEY_ID"],
                 "Content-Type": "application/json", "Accept": "application/json"},
    )
    opener = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    try:
        with opener.open(request, timeout=30) as response:
            data = response.read()
            status = response.status
    except urllib.error.HTTPError as exc:
        detail = exc.read(4096).decode("utf-8", errors="replace")
        for secret in (env["CORTEX_API_KEY"], env["CORTEX_API_KEY_ID"]):
            detail = detail.replace(secret, "[redacted]")
        raise MigrationError(f"{method} failed with HTTP {exc.code}: {detail}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise MigrationError(f"{method} failed: {exc}; a POST may have succeeded, reconcile before retrying") from exc
    expected = {"GET": 200, "POST": 201, "DELETE": 204}[method]
    if status != expected:
        raise MigrationError(f"{method} returned unexpected HTTP {status}")
    if status == 204:
        return None
    try:
        return json.loads(data)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise MigrationError(f"{method} returned invalid JSON; reconcile before retrying") from exc


def load_review(path):
    with path.open(encoding="utf-8") as file:
        return json.load(file)


def write_private_json(path, value):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as file:
        json.dump(value, file, indent=2, ensure_ascii=False)
        file.write("\n")


def get_rules(env):
    rules = []
    offset = 0
    seen_offsets = set()
    while True:
        if offset in seen_offsets:
            raise MigrationError("Rules API repeated a pagination offset")
        seen_offsets.add(offset)
        query = urllib.parse.urlencode({"offset": offset, "limit": 100, "sortBy": "name", "sortOrder": 1})
        page = request_api(env, "GET", endpoint=f"{RULES_ENDPOINT}?{query}")
        if not isinstance(page, dict) or not isinstance(page.get("rules"), list) or "nextOffset" not in page:
            raise MigrationError("Unexpected rules response")
        for rule in page["rules"]:
            if not isinstance(rule, dict) or not isinstance(rule.get("id"), str) or not rule["id"] or not isinstance(rule.get("name"), str) or not rule["name"].strip():
                raise MigrationError("Invalid rule in rules response")
            rules.append(rule)
        next_offset = page["nextOffset"]
        if next_offset is None:
            return rules
        if type(next_offset) not in (int, float) or (
            type(next_offset) is float and not next_offset.is_integer()
        ):
            raise MigrationError("Invalid rules pagination offset")
        next_offset = int(next_offset)
        if next_offset <= offset:
            raise MigrationError("Rules pagination did not advance")
        offset = next_offset


def normalized_name(name):
    return " ".join(name.casefold().split())


def required_text(values, key):
    value = values.get(key)
    if not isinstance(value, str) or not value.strip():
        raise MigrationError(f"{key} must be a nonempty string")
    return value.strip()


def automatic_plan(inventory, rules, overrides=None, asset_group_ids=None, expires=None):
    overrides = {} if overrides is None else overrides
    if not isinstance(overrides, dict) or any(not isinstance(k, str) or not isinstance(v, str) for k, v in overrides.items()):
        raise MigrationError("Rule mappings must be a JSON object of Prisma policy names to Cortex rule IDs")
    by_name = {}
    by_id = {}
    for rule in rules:
        by_name.setdefault(normalized_name(rule["name"]), []).append(rule)
        suffix = " misconfiguration detected in code"
        normalized = normalized_name(rule["name"])
        if rule.get("scanner") == "IAC" and normalized.endswith(suffix):
            by_name.setdefault(normalized[:-len(suffix)], []).append(rule)
        by_id.setdefault(rule["id"], []).append(rule)
    entries = []
    blocked = []
    deduplicated = {}
    mappings = {}
    for source_entry in inventory["entries"]:
        source = source_entry["source"]
        values = source["values"]
        if values["Status"] != "SUPPRESSED":
            blocked.append({"row": source["row"], "policy": values["Policy ID"], "error": "Status is not SUPPRESSED"})
            continue
        try:
            policy = required_text(values, "Policy ID")
            repository = required_text(values, "Repository")
            file_path = required_text(values, "File Path")
            candidates = by_id.get(overrides[policy], []) if policy in overrides else by_name.get(normalized_name(policy), [])
            if len(candidates) != 1:
                raise MigrationError(f"Expected one Cortex rule, found {len(candidates)}; provide a policy-to-rule-ID mapping")
            rule = candidates[0]
            finding_type = SCANNER_TYPES.get(rule.get("scanner"))
            if finding_type is None:
                raise MigrationError(f"Unsupported scanner: {rule.get('scanner')}")
            mappings[policy] = {"id": rule["id"], "name": rule["name"], "findingType": finding_type,
                                "isEnabled": rule.get("isEnabled")}
            filters = [
                {"SEARCH_FIELD": "Finding Type", "SEARCH_TYPE": "EQ", "SEARCH_VALUE": finding_type},
                {"SEARCH_FIELD": "Finding Name", "SEARCH_TYPE": "EQ", "SEARCH_VALUE": rule["name"]},
                {"SEARCH_FIELD": "File Path", "SEARCH_TYPE": "CONTAINS", "SEARCH_VALUE": file_path},
                {"SEARCH_FIELD": "Repository Name", "SEARCH_TYPE": "CONTAINS", "SEARCH_VALUE": repository},
            ]
            identity = {"conditions": [{"AND": filters}], "assetGroupIds": asset_group_ids or [], "dateExpires": expires}
            digest = source_hash(identity)
            if digest in deduplicated:
                deduplicated[digest]["source_rows"].append(source["row"])
                deduplicated[digest]["sources"].append(source)
                continue
            generated = {
                **source_entry,
                "decision": "automatic",
                "description": (
                    "Automatically generated from Prisma Cloud suppression input. "
                    f"Policy: {policy}. Repository: {repository}. File: {file_path}. "
                    "Scope: matching finding name, repository and file across pull requests and resources."
                ),
                "reasonCategory": "OTHER",
                "conditions": identity["conditions"],
                "assetGroupIds": identity["assetGroupIds"],
                "dateExpires": expires,
                "source_rows": [source["row"]],
                "sources": [source],
                "migration_identity": digest,
            }
            payload = build_payload(generated)
            payload["name"] = f"{NAME_PREFIX}{digest[:24]}"
            generated["payload"] = payload
            deduplicated[digest] = generated
            entries.append(generated)
        except MigrationError as exc:
            blocked.append({"row": source["row"], "policy": values["Policy ID"], "error": str(exc)})
    return {"format": 1, "mode": "automatic", "sourceRows": len(inventory["entries"]),
            "exceptionCount": len(entries), "ruleMappings": mappings, "blocked": blocked, "entries": entries,
            "scopeNotice": "Global AppSec binding; repository/file substring matching; no PR or resource-identifier restriction."}


def automatic_entries(plan):
    if not isinstance(plan, dict) or plan.get("format") != 1 or plan.get("mode") != "automatic":
        raise MigrationError("Invalid automatic plan format")
    if not isinstance(plan.get("entries"), list) or not isinstance(plan.get("blocked"), list):
        raise MigrationError("Invalid automatic plan entries")
    ready = []
    seen = set()
    for entry in plan["entries"]:
        if not isinstance(entry, dict) or entry.get("decision") != "automatic":
            raise MigrationError("Invalid automatic entry")
        payload = build_payload(entry)
        identity = {"conditions": payload["conditions"], "assetGroupIds": payload["assetGroupIds"],
                    "dateExpires": payload.get("dateExpires")}
        digest = source_hash(identity)
        payload["name"] = f"{NAME_PREFIX}{digest[:24]}"
        if entry.get("migration_identity") != digest or entry.get("payload") != payload:
            raise MigrationError("Automatic plan changed; regenerate it instead of editing rows")
        if payload["name"] in seen:
            raise MigrationError("Duplicate exception in automatic plan")
        seen.add(payload["name"])
        ready.append((entry, payload))
    return ready, len(plan["blocked"])


def explain_block(error):
    if error == "Status is not SUPPRESSED":
        return "Status is not SUPPRESSED."
    if error.startswith("Expected one Cortex rule, found "):
        count = error.split("found ", 1)[1].split(";", 1)[0]
        if count == "0":
            return "No matching rule found in the Cortex catalog."
        return f"Found {count} matching rules; cannot choose automatically."
    if error.endswith("must be a nonempty string"):
        return f"Required field missing or invalid: {error.removesuffix(' must be a nonempty string')}."
    if error.startswith("Unsupported scanner:"):
        return f"Unsupported scanner type: {error.split(':', 1)[1].strip()}."
    return error


def print_automatic_summary(plan):
    ready, blocked_count = automatic_entries(plan)
    groups = {}
    for entry, _ in ready:
        for source in entry.get("sources", [entry["source"]]):
            policy = source["values"]["Policy ID"]
            groups.setdefault(policy, {"rows": [], "names": set()})["rows"].append(source["row"])
            groups[policy]["names"].add(entry["payload"]["name"])
    print("\nMIGRATION SUMMARY")
    print(f"  Spreadsheet rows:     {plan['sourceRows']}")
    print(f"  Mapped rows:          {sum(len(group['rows']) for group in groups.values())}")
    print(f"  Generated exceptions: {len(ready)} (rows with the same scope are grouped)")
    print(f"  Blocked rows:         {blocked_count}")
    print("\nMAPPED RULES")
    if not groups:
        print("  None.")
    for policy, group in sorted(groups.items()):
        mapping = plan["ruleMappings"][policy]
        print(f"\n  Prisma : {policy}")
        print(f"  Cortex : {mapping['name']} [{mapping['id']}]")
        print(f"  Rows   : {len(group['rows'])} | Exceptions: {len(group['names'])} | Type: {mapping['findingType']}")
        if mapping.get("isEnabled") is False:
            print("  Warning: the Cortex rule is disabled.")
    blocked = {}
    for item in plan["blocked"]:
        key = (str(item.get("policy") or "(missing policy)"), item["error"])
        blocked.setdefault(key, []).append(item["row"])
    print("\nNOT MIGRATED")
    if not blocked:
        print("  None.")
    for (policy, error), rows in sorted(blocked.items()):
        print(f"\n  Prisma : {policy}")
        print(f"  Reason : {explain_block(error)}")
        print(f"  Rows   : {', '.join(map(str, rows))} ({len(rows)} total)")
    print("\nSCOPE: global AppSec policies; repository and file use substring matching.")
    print("  May affect other PRs and resources; without asset groups, the API key's access applies.")


def same_exception(existing, payload):
    return all(canonical(existing.get(key, [] if key == "assetGroupIds" else None)) == canonical(value)
               for key, value in payload.items() if key != "name") and existing.get("dateExpires") == payload.get("dateExpires")


def apply(ready, env, journal_path):
    existing = request_api(env, "GET")
    if not isinstance(existing, list) or any(not isinstance(item, dict) or not isinstance(item.get("name"), str) for item in existing):
        raise MigrationError("Unexpected list response; no exceptions created")
    existing_names = {}
    for item in existing:
        name = item["name"].casefold()
        if name in existing_names:
            raise MigrationError("Duplicate names in existing exceptions; reconcile before continuing")
        existing_names[name] = item
    collisions = []
    matches = {}
    for _, payload in ready:
        name = payload["name"]
        legacy_name = LEGACY_NAME_PREFIX + name.removeprefix(NAME_PREFIX)
        candidates = [existing_names[key.casefold()] for key in (name, legacy_name)
                      if key.casefold() in existing_names]
        if len(candidates) > 1:
            collisions.append(name)
            continue
        item = candidates[0] if candidates else None
        if item is not None and (
            not same_exception(item, payload) or not item.get("id")
            or item.get("status") not in ("APPROVED", "PENDING_APPROVAL")
        ):
            collisions.append(name)
        elif item is not None:
            matches[name] = item
    if collisions:
        raise MigrationError(f"Existing exception names require manual reconciliation: {', '.join(collisions)}")
    fd = os.open(journal_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", buffering=1) as journal:
        print("\nAPPLYING EXCEPTIONS")
        created = reused = 0
        for index, (entry, payload) in enumerate(ready, 1):
            source = entry["source"]["values"]
            print(f"\n  [{index}/{len(ready)}] Prisma: {source.get('Policy ID')}")
            print(f"  Repository: {source.get('Repository')} | File: {source.get('File Path')}")
            finding = next((clause["SEARCH_VALUE"] for group in payload["conditions"] for clause in group.get("AND", [])
                            if clause.get("SEARCH_FIELD") == "Finding Name"), None)
            if finding:
                print(f"  Cortex: {finding}")
            print(f"  Exception: {payload['name']}")
            record = {"source_sha256": entry["source_sha256"], "row": entry["source"]["row"],
                      "source_rows": entry.get("source_rows", [entry["source"]["row"]]), "name": payload["name"]}
            item = matches.get(payload["name"])
            if item is not None:
                record.update({"action": "existing", "id": item["id"], "status": item["status"],
                               "existing_name": item["name"]})
                journal.write(json.dumps(record) + "\n")
                journal.flush()
                os.fsync(journal.fileno())
                reused += 1
                print(f"  Result: already exists ({item['status']}; {item['id']})")
                continue
            journal.write(json.dumps({**record, "action": "attempt"}) + "\n")
            journal.flush()
            os.fsync(journal.fileno())
            print("  Sending...", flush=True)
            try:
                result = request_api(env, "POST", payload)
            except MigrationError as exc:
                raise MigrationError(f"{payload['name']}: {exc}") from exc
            if not isinstance(result, dict) or not isinstance(result.get("id"), str) or not result["id"] or result.get("status") not in (
                "APPROVED", "PENDING_APPROVAL",
            ):
                raise MigrationError(f"Unexpected create response for {payload['name']}; reconcile before retrying")
            record.update({"action": "created", "id": result["id"], "status": result["status"]})
            journal.write(json.dumps(record) + "\n")
            journal.flush()
            os.fsync(journal.fileno())
            created += 1
            print(f"  Result: created ({result['status']}; {result['id']})")
        print(f"\nCOMPLETE: {created} created; {reused} already existed. Journal: {journal_path}")


def confirm_migration(plan):
    print("\nWARNING: the API key may create exceptions that are immediately APPROVED.")
    print("Creation may affect PRs, resources and policies beyond the original suppressions.")
    if plan["blocked"]:
        print(f"The {len(plan['blocked'])} blocked rows will not be migrated.")
    print("Type CREATE to accept this scope and create only the mapped exceptions.")
    try:
        answer = input("Confirm: ").strip()
    except EOFError:
        raise MigrationError("Interactive confirmation unavailable; no exceptions created.") from None
    return answer == "CREATE"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    simple = sub.add_parser("migrate", help="Generate a plan, show a summary, and confirm before creating exceptions")
    simple.add_argument("workbook", type=Path)
    simple.add_argument("--sheet", help="Workbook sheet; required only when there is more than one")
    simple.add_argument("--env", type=Path, default=Path(".env"))
    simple.add_argument("--mappings", type=Path, help="JSON file with rule mappings")
    simple.add_argument("--limit", type=int, help="Apply only the first N planned exceptions for a pilot")
    prep = sub.add_parser("prepare", help="Create a review inventory; never contacts Cortex")
    prep.add_argument("workbook", type=Path)
    prep.add_argument("--sheet", required=True)
    prep.add_argument("--output", type=Path, required=True)
    auto = sub.add_parser("auto", help="Generate an automatic plan from the workbook and Cortex rule catalog")
    auto.add_argument("workbook", type=Path)
    auto.add_argument("--sheet", required=True)
    auto.add_argument("--output", type=Path, required=True)
    auto.add_argument("--env", type=Path, default=Path(".env"))
    auto.add_argument("--rules-file", type=Path, help="Use a previously exported rule catalog instead of the API")
    auto.add_argument("--mappings", type=Path, help="JSON object mapping Prisma policy names to Cortex rule IDs")
    auto.add_argument("--asset-group-id", type=int, action="append", default=[])
    auto.add_argument("--expires", help="Future ISO 8601 expiration with timezone")
    rules = sub.add_parser("rules", help="Export all Cortex AppSec detection rules")
    rules.add_argument("--env", type=Path, default=Path(".env"))
    rules.add_argument("--output", type=Path, required=True)
    check = sub.add_parser("check", help="Test credentials with a read-only list request")
    check.add_argument("--env", type=Path, default=Path(".env"))
    plan = sub.add_parser("plan", help="Show validated automatic or manual payloads; never contacts Cortex")
    plan.add_argument("review", type=Path)
    plan.add_argument("--json", action="store_true", help="Show API payloads as JSON")
    run = sub.add_parser("apply", help="Create exceptions from an automatic or manual plan")
    run.add_argument("review", type=Path)
    run.add_argument("--env", type=Path, default=Path(".env"))
    run.add_argument("--journal", type=Path, required=True)
    run.add_argument("--confirm-global", action="store_true")
    run.add_argument("--accept-scope-change", action="store_true",
                     help="Accept repository/file substring scope across PRs and resources for automatic plans")
    run.add_argument("--allow-partial", action="store_true", help="Apply mapped exceptions even when some rows are blocked")
    run.add_argument("--limit", type=int, help="Apply only the first N planned exceptions for a pilot")
    args = parser.parse_args()
    if args.command == "migrate":
        if args.limit is not None and args.limit <= 0:
            raise MigrationError("--limit must be a positive integer")
        env = load_env(args.env)
        inventory = prepare(args.workbook, args.sheet)
        print("Fetching Cortex rules...", flush=True)
        catalog = get_rules(env)
        mappings = load_review(args.mappings) if args.mappings else None
        result = automatic_plan(inventory, catalog, mappings)
        ready, _ = automatic_entries(result)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-%f")
        plan_path = Path(f"migration-plan-{stamp}.json")
        write_private_json(plan_path, result)
        print_automatic_summary(result)
        print(f"\nFull plan: {plan_path}")
        print(f"Target tenant: {env['CORTEX_BASE_URL']}")
        if not ready:
            raise MigrationError("No exceptions mapped; nothing was created.")
        if args.limit is not None:
            selected = min(args.limit, len(ready))
            print(f"Pilot limit: {selected} of {len(ready)} planned exceptions selected; "
                  f"{len(ready) - selected} deferred.")
            ready = ready[:args.limit]
        if not confirm_migration(result):
            print("Cancelled. No exceptions created.")
            return
        journal_path = Path(f"migration-results-{stamp}.jsonl")
        apply(ready, env, journal_path)
        if result["blocked"]:
            raise MigrationError(f"{len(result['blocked'])} rows were not migrated; see the summary and plan.")
    elif args.command == "prepare":
        review = prepare(args.workbook, args.sheet)
        write_private_json(args.output, review)
        print(f"Prepared {len(review['entries'])} rows in {args.output}; all require review.")
    elif args.command == "rules":
        catalog = get_rules(load_env(args.env))
        write_private_json(args.output, catalog)
        print(f"Exported {len(catalog)} rules to {args.output}")
    elif args.command == "auto":
        if args.expires:
            parse_date(args.expires)
        if any(group < 0 for group in args.asset_group_id):
            raise MigrationError("Asset group IDs must be nonnegative")
        inventory = prepare(args.workbook, args.sheet)
        catalog = load_review(args.rules_file) if args.rules_file else get_rules(load_env(args.env))
        if not isinstance(catalog, list) or any(
            not isinstance(rule, dict) or not isinstance(rule.get("name"), str) or not rule["name"].strip()
            or not isinstance(rule.get("id"), str) or not rule["id"]
            for rule in catalog
        ):
            raise MigrationError("Invalid rule catalog")
        mappings = load_review(args.mappings) if args.mappings else None
        result = automatic_plan(inventory, catalog, mappings, args.asset_group_id, args.expires)
        write_private_json(args.output, result)
        print_automatic_summary(result)
        print(f"\nPlan saved to {args.output}. No exceptions created.")
        if result["blocked"]:
            raise MigrationError("Some rows could not be mapped; see the summary above and the plan's blocked section.")
    elif args.command == "check":
        result = request_api(load_env(args.env), "GET")
        if not isinstance(result, list):
            raise MigrationError("Unexpected list response")
        print(f"Connection successful; {len(result)} policy exceptions visible.")
    else:
        review = load_review(args.review)
        automatic = isinstance(review, dict) and review.get("mode") == "automatic"
        ready, pending = automatic_entries(review) if automatic else reviewed_entries(review)
        if args.command == "plan":
            if automatic and not args.json:
                print_automatic_summary(review)
            else:
                print(json.dumps([{"row": entry["source"]["row"], "payload": payload} for entry, payload in ready],
                                 indent=2, ensure_ascii=False))
        else:
            if not ready:
                raise MigrationError("No exceptions are ready for migration")
            if not args.confirm_global:
                raise MigrationError("Creation requires --confirm-global")
            if automatic and not args.accept_scope_change:
                raise MigrationError("Automatic creation requires --accept-scope-change")
            if automatic and pending and not args.allow_partial:
                raise MigrationError("Plan has blocked rows; fix the mappings or explicitly use --allow-partial")
            if args.limit is not None:
                if args.limit <= 0:
                    raise MigrationError("--limit must be a positive integer")
                ready = ready[:args.limit]
            apply(ready, load_env(args.env), args.journal)


if __name__ == "__main__":
    try:
        main()
    except (MigrationError, OSError, ValueError, json.JSONDecodeError) as error:
        print(f"Error: {error}", file=sys.stderr)
        sys.exit(1)
