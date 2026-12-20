import base64
import binascii
import csv
import io
import json
import math

MAX_INPUT = 4 * 1024 * 1024

def input_text(payload, *, limit=MAX_INPUT):
    text, files = payload["text"], payload["files"]
    if not isinstance(text, str) or not isinstance(files, list):
        raise ValueError("Provide text or one UTF-8 file.")
    if text.strip() and files or len(files) > 1:
        raise ValueError("Provide either pasted text or one file, not both.")
    if files:
        entry = files[0]
        try:
            encoded = entry["base64"]
            if not isinstance(encoded, str) or len(encoded) > 4 * ((limit + 2) // 3):
                raise ValueError("Input file is too large or invalid.")
            raw = base64.b64decode(encoded, validate=True)
            if len(raw) > limit:
                raise ValueError("Input file is too large.")
            text = raw.decode("utf-8-sig")
        except (KeyError, TypeError, binascii.Error, UnicodeDecodeError):
            raise ValueError("Use a valid UTF-8 file.") from None
    if not text.strip():
        raise ValueError("Input is empty.")
    if len(text.encode("utf-8")) > limit:
        raise ValueError("Input is too large (4 MiB maximum).")
    return text.lstrip("\ufeff")


def parse_json(text, label="input"):
    def strict_object(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError("duplicate object key")
            obj[key] = value
        return obj
    def reject_constant(value):
        raise ValueError("non-finite number")
    def finite_float(value):
        out = float(value)
        if not math.isfinite(out):
            raise ValueError("non-finite number")
        return out
    try:
        return json.loads(text, object_pairs_hook=strict_object, parse_constant=reject_constant, parse_float=finite_float)
    except (ValueError, RecursionError):
        raise ValueError(f"Invalid JSON in {label}; use unique keys and finite numbers.") from None


def record_list(data, label, *, max_rows=10000):
    if not isinstance(data, list) or len(data) > max_rows or any(not isinstance(row, dict) for row in data):
        raise ValueError(f"Provide up to {max_rows} objects for {label}.")
    return data


def require_options(payload):
    options = payload["options"]
    if not isinstance(options, dict):
        raise ValueError("Options must be a JSON object.")
    return options


def json_lines(text):
    rows = []
    for line_no, line in enumerate(text.splitlines(), 1):
        if line.strip():
            rows.append(parse_json(line, f"line {line_no}"))
            if len(rows) > 10000:
                raise ValueError("Use at most 10,000 input records.")
    return record_list(rows, "JSONL")


def parse_csv(text):
    try:
        reader = csv.reader(io.StringIO(text, newline=""), strict=True)
        headers = next(reader, [])
        if not headers or any(not key.strip() for key in headers) or len(set(headers)) != len(headers):
            raise ValueError("CSV needs unique nonempty column names.")
        rows = []
        for line in reader:
            if not line:
                continue
            if len(line) != len(headers):
                raise ValueError(f"CSV row near line {reader.line_num} does not match the header width.")
            rows.append(dict(zip(headers, line)))
            if len(rows) > 10000:
                raise ValueError("Use at most 10,000 CSV rows.")
        return headers, rows
    except csv.Error:
        raise ValueError("Invalid CSV; check field quotes, delimiters, and maximum cell size.") from None

import ipaddress

INFO = {
    "title": "Detection Data Contract Monitor",
    "description": "Measure field completeness and validity by source, and compare quality with a baseline.",
    "input_help": "Paste/upload JSON with records, contracts, and optional baseline. Every record needs source. Contracts map source to field rules: type (string, integer, number, boolean, ip, object or array), required (true/false), and optional enum.",
    "source": "https://devpost.com/software/luminary-ydkwsi",
}

TYPES = {"string", "integer", "number", "boolean", "ip", "object", "array"}


def valid_type(value, kind):
    if kind == "ip":
        if not isinstance(value, str) or "%" in value:
            return False
        try:
            ipaddress.ip_address(value)
        except ValueError:
            return False
        return True
    if kind == "number":
        return type(value) in (int, float)
    return type(value) is {"string": str, "integer": int, "boolean": bool, "object": dict, "array": list}[kind]


def quality(rows, contracts):
    groups = {}
    for idx, row in enumerate(rows, 1):
        source = row.get("source")
        if not isinstance(source, str) or not source.strip():
            raise ValueError(f"Record {idx} needs a source label.")
        group = groups.setdefault(source, [])
        group.append(row)
        if len(groups) > 100:
            raise ValueError("Use at most 100 source labels.")
    result = {}
    for source, group in groups.items():
        rules = contracts.get(source, contracts.get("*"))
        if rules is None:
            result[source] = {"records": len(group), "status": "no_contract", "fields": {}, "unexpected_field_counts": {}}
            continue
        fields, unexpected = {}, {}
        for row in group:
            for name in row.keys() - rules.keys() - {"source"}:
                if name in unexpected or len(unexpected) < 100:
                    unexpected[name] = unexpected.get(name, 0) + 1
        for field, rule in rules.items():
            missing = null = invalid = 0
            for row in group:
                if field not in row:
                    missing += 1
                elif row[field] is None:
                    null += 1
                elif not valid_type(row[field], rule["type"]) or (
                    "enum" in rule and not any(type(row[field]) is type(x) and row[field] == x for x in rule["enum"])
                ):
                    invalid += 1
            valid = len(group) - missing - null - invalid
            required = rule.get("required", True)
            fields[field] = {"missing": missing, "null": null, "invalid": invalid, "valid": valid,
                             "required": required, "completeness": (len(group) - missing - null) / len(group),
                             "valid_fraction": valid / len(group),
                             "passing": not invalid and (not required or not (missing or null))}
        result[source] = {"records": len(group), "status": "passing" if all(x["passing"] for x in fields.values()) else "review",
                          "fields": fields, "unexpected_field_counts": dict(sorted(unexpected.items()))}
    return result


def run(payload):
    options = require_options(payload)
    data = parse_json(input_text(payload))
    if not isinstance(data, dict):
        raise ValueError("Input must be a JSON object containing records and contracts.")
    contracts = data.get("contracts")
    if not isinstance(contracts, dict) or not 1 <= len(contracts) <= 100:
        raise ValueError("Provide 1–100 source contracts.")
    for fields in contracts.values():
        if not isinstance(fields, dict) or not 1 <= len(fields) <= 50:
            raise ValueError("Each contract must have 1–50 fields.")
        for name, rule in fields.items():
            if not name or not isinstance(rule, dict) or not isinstance(rule.get("type"), str) or rule["type"] not in TYPES:
                raise ValueError("Each contract field needs a supported type.")
            if type(rule.get("required", True)) is not bool or ("enum" in rule and
                (not isinstance(rule["enum"], list) or not rule["enum"] or len(rule["enum"]) > 100 or
                 any(not valid_type(x, rule["type"]) for x in rule["enum"]))):
                raise ValueError("A contract enum needs 1–100 correctly typed values; required must be true/false.")
    threshold = options.get("drift_percentage_points", 15)
    if type(threshold) not in (int, float) or not 0 < threshold <= 100:
        raise ValueError("drift_percentage_points must be greater than 0 and at most 100.")
    current = quality(record_list(data.get("records"), "records"), contracts)
    baseline = quality(record_list(data.get("baseline", []), "baseline"), contracts)
    drift = []
    source_changes = []
    for source in sorted(current.keys() | baseline.keys()):
        if source not in current or source not in baseline:
            if "baseline" in data:
                source_changes.append({"source": source, "status": "added" if source in current else "missing_now"})
            continue
        for name, stats in sorted(current[source]["fields"].items()):
            before = baseline[source]["fields"][name]
            for metric in ("completeness", "valid_fraction"):
                change = round(100 * (stats[metric] - before[metric]), 6)
                if abs(change) >= threshold:
                    drift.append({"source": source, "field": name, "metric": metric,
                                  "percentage_point_change": change, "direction": "improved" if change > 0 else "declined"})
    return {"sources": current, "baseline_source_count": len(baseline), "drift": drift, "source_changes": source_changes}
