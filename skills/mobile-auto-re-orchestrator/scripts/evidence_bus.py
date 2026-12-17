#!/usr/bin/env python3
"""Local evidence timeline for authorized mobile reverse-engineering runs.

The bus links APK/IPA artifacts, UI actions, screenshots, captured traffic,
static-analysis findings, dynamic hook vectors, and 1:1 verification records.
It is deliberately boring: JSONL plus SHA-256, Python standard library only.
"""

import argparse
import datetime
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile


SCHEMA_VERSION = "1.0"
CASE_FILE = "case.json"
EVENTS_FILE = "events.jsonl"
ASSETS_DIR = "assets"
REQUIRED_STAGES = (
    "artifact",
    "screen",
    "traffic",
    "static",
    "dynamic",
    "verification",
)
CORRELATED_STAGES = (
    "artifact",
    "screen",
    "traffic",
    "static",
    "dynamic",
    "verification",
)


class EvidenceError(Exception):
    """An input error that should be returned as structured JSON."""

    def __init__(self, message, code="invalid_input"):
        super().__init__(message)
        self.code = code


def configure_utf8_stdio():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds").replace(
        "+00:00", "Z"
    )


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def safe_component(text):
    value = os.path.basename(text or "evidence.bin")
    value = re.sub(r"[^A-Za-z0-9._-]+", "_", value).strip("._")
    return value[:120] or "evidence.bin"


def read_json(path, code="bad_json"):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except FileNotFoundError as exc:
        raise EvidenceError("File not found: {}".format(path), "missing_file") from exc
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise EvidenceError("Invalid JSON in {}: {}".format(path, exc), code) from exc
    except OSError as exc:
        raise EvidenceError("Cannot read {}: {}".format(path, exc), "file_error") from exc


def atomic_write_json(path, value):
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    fd, temp_path = tempfile.mkstemp(prefix=".evidence-", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(value, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_path, path)
    finally:
        if os.path.exists(temp_path):
            os.unlink(temp_path)


def paths(root):
    root = os.path.abspath(root)
    return {
        "root": root,
        "case": os.path.join(root, CASE_FILE),
        "events": os.path.join(root, EVENTS_FILE),
        "assets": os.path.join(root, ASSETS_DIR),
    }


def ensure_case(root):
    layout = paths(root)
    if not os.path.isfile(layout["case"]):
        raise EvidenceError(
            "Evidence case not found at {}. Run 'init' first.".format(layout["case"]),
            "case_not_found",
        )
    case = read_json(layout["case"])
    if not isinstance(case, dict) or case.get("schema_version") != SCHEMA_VERSION:
        raise EvidenceError("Unsupported or malformed case manifest", "bad_manifest")
    return layout, case


def read_events(layout):
    if not os.path.isfile(layout["events"]):
        return []
    events = []
    try:
        with open(layout["events"], "r", encoding="utf-8") as handle:
            for line_number, raw in enumerate(handle, 1):
                text = raw.strip()
                if not text:
                    continue
                try:
                    event = json.loads(text)
                except json.JSONDecodeError as exc:
                    raise EvidenceError(
                        "Invalid event JSON at line {}: {}".format(line_number, exc),
                        "bad_event_json",
                    ) from exc
                if not isinstance(event, dict):
                    raise EvidenceError(
                        "Event at line {} must be a JSON object".format(line_number),
                        "bad_event_json",
                    )
                events.append(event)
    except UnicodeDecodeError as exc:
        raise EvidenceError("events.jsonl is not valid UTF-8: {}".format(exc), "bad_event_json") from exc
    except OSError as exc:
        raise EvidenceError("Cannot read events.jsonl: {}".format(exc), "file_error") from exc
    return events


def next_event_number(events):
    highest = 0
    for event in events:
        match = re.match(r"^evt-(\d+)$", str(event.get("event_id", "")))
        if match:
            highest = max(highest, int(match.group(1)))
    return highest + 1


def event_correlation_id(event):
    return str(event.get("correlation_id", "")).strip()


def build_file_record(source_path, root, event_id, ingest):
    source_path = os.path.abspath(source_path)
    if not os.path.isfile(source_path):
        raise EvidenceError("Evidence file not found: {}".format(source_path), "missing_file")

    record = {
        "name": os.path.basename(source_path),
        "sha256": sha256_file(source_path),
        "size": os.path.getsize(source_path),
        "ingested": bool(ingest),
    }
    if ingest:
        assets = os.path.join(root, ASSETS_DIR)
        os.makedirs(assets, exist_ok=True)
        filename = "{}-{}".format(event_id, safe_component(source_path))
        destination = os.path.join(assets, filename)
        fd, temp_path = tempfile.mkstemp(prefix=".ingest-", suffix=".tmp", dir=assets)
        os.close(fd)
        try:
            shutil.copyfile(source_path, temp_path)
            os.replace(temp_path, destination)
        finally:
            if os.path.exists(temp_path):
                os.unlink(temp_path)
        relative = os.path.relpath(destination, root).replace(os.sep, "/")
        record["path"] = relative
    else:
        record["path"] = source_path
    return record


def parse_data_values(items, data_json):
    data = {}
    for item in items or []:
        if "=" not in item:
            raise EvidenceError("--data must use KEY=VALUE syntax: {}".format(item), "bad_data")
        key, value = item.split("=", 1)
        key = key.strip()
        if not key:
            raise EvidenceError("--data key cannot be empty", "bad_data")
        data[key] = value

    if data_json:
        extra = None
        if os.path.isfile(data_json):
            extra = read_json(data_json)
        else:
            try:
                extra = json.loads(data_json)
            except json.JSONDecodeError as exc:
                raise EvidenceError(
                    "--data-json must be an object or a JSON file path: {}".format(exc),
                    "bad_data",
                ) from exc
        if not isinstance(extra, dict):
            raise EvidenceError("--data-json must resolve to a JSON object", "bad_data")
        data.update(extra)
    return data


def command_init(args):
    layout = paths(args.root)
    if os.path.isfile(layout["case"]):
        raise EvidenceError(
            "Evidence case already exists at {}; refusing to overwrite it".format(layout["case"]),
            "case_exists",
        )

    target_record = None
    if args.target:
        target = os.path.abspath(args.target)
        if not os.path.isfile(target):
            raise EvidenceError("Target file not found: {}".format(target), "missing_file")
        target_record = {
            "name": os.path.basename(target),
            "path": target,
            "sha256": sha256_file(target),
            "size": os.path.getsize(target),
        }

    case_id = args.case_id or "case-{}".format(
        datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H%M%S")
    )
    case = {
        "schema_version": SCHEMA_VERSION,
        "case_id": case_id,
        "label": args.label or "",
        "scope": args.scope or "",
        "created_at": utc_now(),
        "target": target_record,
        "required_stages": list(REQUIRED_STAGES),
        "correlated_stages": list(CORRELATED_STAGES),
    }
    os.makedirs(layout["assets"], exist_ok=True)
    atomic_write_json(layout["case"], case)
    with open(layout["events"], "a", encoding="utf-8"):
        pass
    return {
        "ok": True,
        "root": layout["root"],
        "case_id": case_id,
        "target": target_record,
        "required_stages": list(REQUIRED_STAGES),
        "correlated_stages": list(CORRELATED_STAGES),
    }


def command_append(args):
    layout, case = ensure_case(args.root)
    events = read_events(layout)
    event_number = next_event_number(events)
    event_id = "evt-{:06d}".format(event_number)
    correlation_id = (args.correlation_id or "").strip()
    if not correlation_id:
        raise EvidenceError("correlation_id cannot be empty or whitespace", "missing_correlation_id")
    data = parse_data_values(args.data, args.data_json)

    file_record = None
    if args.file:
        file_record = build_file_record(args.file, layout["root"], event_id, args.ingest)

    event = {
        "event_id": event_id,
        "recorded_at": utc_now(),
        "stage": args.stage,
        "kind": args.kind or args.stage,
        "correlation_id": correlation_id,
        "summary": args.summary or "",
        "data": data,
        "file": file_record,
    }
    with open(layout["events"], "a", encoding="utf-8") as handle:
        handle.write(json.dumps(event, ensure_ascii=False, separators=(",", ":")) + "\n")
        handle.flush()
        os.fsync(handle.fileno())
    return {"ok": True, "event": event, "index_file": layout["events"]}


def has_substantive_payload(event):
    if isinstance(event.get("file"), dict) and event["file"].get("path"):
        return True
    data = event.get("data")
    if isinstance(data, dict):
        for value in data.values():
            if value is not None and str(value).strip():
                return True
    return False


def resolve_recorded_file(layout, event):
    file_record = event.get("file")
    if not isinstance(file_record, dict) or not file_record.get("path"):
        return None, None
    recorded = str(file_record["path"])
    is_relative = not os.path.isabs(recorded)
    resolved = os.path.abspath(os.path.join(layout["root"], recorded) if is_relative else recorded)
    if file_record.get("ingested") or is_relative:
        try:
            if os.path.commonpath([layout["root"], resolved]) != layout["root"]:
                return None, "path_escape"
        except ValueError:
            return None, "path_escape"
    return resolved, None


def verification_passed(event):
    data = event.get("data")
    if not isinstance(data, dict):
        return False
    expected = data.get("expected")
    actual = data.get("actual")
    if not isinstance(expected, str) or not isinstance(actual, str):
        return False
    if not expected.strip() or not actual.strip():
        return False
    return expected == actual


def validate_case(root):
    layout, case = ensure_case(root)
    events = read_events(layout)
    errors = []
    seen_ids = set()
    stage_events = {stage: [] for stage in REQUIRED_STAGES}
    correlation_stages = {}

    if not events:
        errors.append({"code": "no_events", "message": "The evidence bus has no events"})

    target_record = case.get("target")
    if isinstance(target_record, dict) and target_record.get("path"):
        target_path = os.path.abspath(str(target_record["path"]))
        if not os.path.isfile(target_path):
            errors.append(
                {
                    "code": "missing_target_file",
                    "message": "Case manifest target artifact is missing",
                    "path": target_path,
                }
            )
        else:
            expected_size = target_record.get("size")
            actual_size = os.path.getsize(target_path)
            if expected_size is not None and actual_size != expected_size:
                errors.append(
                    {
                        "code": "target_size_mismatch",
                        "message": "Case manifest target artifact size changed",
                        "expected_size": expected_size,
                        "actual_size": actual_size,
                    }
                )
            expected_target_hash = str(target_record.get("sha256", ""))
            actual_target_hash = sha256_file(target_path)
            if expected_target_hash and actual_target_hash != expected_target_hash:
                errors.append(
                    {
                        "code": "target_sha256_mismatch",
                        "message": "Case manifest target artifact hash changed",
                        "expected_sha256": expected_target_hash,
                        "actual_sha256": actual_target_hash,
                    }
                )

    for index, event in enumerate(events, 1):
        event_id = str(event.get("event_id", ""))
        if not re.match(r"^evt-\d{6,}$", event_id):
            errors.append(
                {"code": "bad_event_id", "event_index": index, "message": "Invalid event_id"}
            )
        elif event_id in seen_ids:
            errors.append(
                {"code": "duplicate_event_id", "event_id": event_id, "message": "Duplicate event_id"}
            )
        seen_ids.add(event_id)

        stage = event.get("stage")
        if stage not in REQUIRED_STAGES:
            errors.append(
                {
                    "code": "bad_stage",
                    "event_id": event_id,
                    "message": "Unknown stage '{}'".format(stage),
                }
            )
        else:
            stage_events[stage].append(event)

        correlation_id = event_correlation_id(event)
        if not correlation_id:
            errors.append(
                {
                    "code": "missing_correlation_id",
                    "event_id": event_id,
                    "message": "correlation_id cannot be empty",
                }
            )
        elif stage in CORRELATED_STAGES:
            correlation_stages.setdefault(correlation_id, set()).add(stage)

        if stage in REQUIRED_STAGES and not has_substantive_payload(event):
            errors.append(
                {
                    "code": "empty_evidence_event",
                    "event_id": event_id,
                    "stage": stage,
                    "message": "Evidence event must include either a recorded file or non-empty metadata",
                }
            )

        if stage == "verification":
            data = event.get("data")
            if not isinstance(data, dict) or "expected" not in data or "actual" not in data:
                errors.append(
                    {
                        "code": "incomplete_verification",
                        "event_id": event_id,
                        "message": "Verification requires data.expected and data.actual",
                    }
                )

        file_record = event.get("file")
        if file_record:
            resolved, resolve_err = resolve_recorded_file(layout, event)
            if resolve_err == "path_escape":
                errors.append(
                    {
                        "code": "path_escape",
                        "event_id": event_id,
                        "message": "Relative or ingested evidence file escapes the case root directory",
                    }
                )
                continue
            if not resolved or not os.path.isfile(resolved):
                errors.append(
                    {
                        "code": "missing_evidence_file",
                        "event_id": event_id,
                        "message": "Recorded evidence file is missing",
                    }
                )
                continue
            expected_size = file_record.get("size")
            actual_size = os.path.getsize(resolved)
            if expected_size is not None and actual_size != expected_size:
                errors.append(
                    {
                        "code": "size_mismatch",
                        "event_id": event_id,
                        "message": "Evidence file size changed",
                        "expected_size": expected_size,
                        "actual_size": actual_size,
                    }
                )
            actual_hash = sha256_file(resolved)
            expected_hash = str(file_record.get("sha256", ""))
            if actual_hash != expected_hash:
                errors.append(
                    {
                        "code": "sha256_mismatch",
                        "event_id": event_id,
                        "message": "Evidence file hash changed",
                        "expected_sha256": expected_hash,
                        "actual_sha256": actual_hash,
                    }
                )

    missing_stages = [stage for stage in REQUIRED_STAGES if not stage_events[stage]]
    verified_correlation_ids = []
    incomplete_correlations = {}
    for correlation_id, stages in sorted(correlation_stages.items()):
        missing = [stage for stage in CORRELATED_STAGES if stage not in stages]
        if missing:
            incomplete_correlations[correlation_id] = missing
            continue
        checks = [
            event
            for event in stage_events["verification"]
            if event_correlation_id(event) == correlation_id
        ]
        passing = [event for event in checks if verification_passed(event)]
        if passing:
            verified_correlation_ids.append(correlation_id)
        else:
            incomplete_correlations[correlation_id] = ["passing-verification"]

    complete = not errors and not missing_stages and bool(verified_correlation_ids)
    result = {
        "ok": complete,
        "valid": not errors,
        "complete": complete,
        "root": layout["root"],
        "case_id": case.get("case_id"),
        "event_count": len(events),
        "required_stages": list(REQUIRED_STAGES),
        "correlated_stages": list(CORRELATED_STAGES),
        "observed_stages": {stage: len(stage_events[stage]) for stage in REQUIRED_STAGES},
        "missing_stages": missing_stages,
        "verified_correlation_ids": verified_correlation_ids,
        "incomplete_correlations": incomplete_correlations,
        "errors": errors,
    }
    return result


def command_validate(args):
    result = validate_case(args.root)
    return result, 0 if result["complete"] else 1


def command_list(args):
    layout, case = ensure_case(args.root)
    events = read_events(layout)
    if args.correlation_id:
        events = [
            event
            for event in events
            if event_correlation_id(event) == args.correlation_id.strip()
        ]
    if args.stage:
        events = [event for event in events if event.get("stage") == args.stage]
    return {
        "ok": True,
        "case_id": case.get("case_id"),
        "root": layout["root"],
        "event_count": len(events),
        "events": events,
    }


def command_report(args):
    layout, case = ensure_case(args.root)
    validation = validate_case(args.root)
    events = read_events(layout)
    if args.correlation_id:
        cid_filter = args.correlation_id.strip()
        events = [e for e in events if event_correlation_id(e) == cid_filter]

    status = "COMPLETE" if validation["complete"] else "INCOMPLETE"
    grouped = {stage: [] for stage in REQUIRED_STAGES}
    for ev in events:
        st = ev.get("stage")
        if st in grouped:
            grouped[st].append(ev)

    payload = {
        "ok": validation["complete"],
        "status": status,
        "case_id": case.get("case_id"),
        "scope": case.get("scope"),
        "target": case.get("target"),
        "verified_correlation_ids": validation["verified_correlation_ids"],
        "incomplete_correlations": validation["incomplete_correlations"],
        "missing_stages": validation["missing_stages"],
        "errors": validation["errors"],
        "stages": {
            st: [
                {
                    "event_id": ev.get("event_id"),
                    "correlation_id": ev.get("correlation_id"),
                    "kind": ev.get("kind"),
                    "summary": ev.get("summary"),
                    "data": ev.get("data"),
                    "file": ev.get("file"),
                }
                for ev in evs
            ]
            for st, evs in grouped.items()
        },
    }
    exit_code = 0 if validation["complete"] else 1
    if args.format == "markdown":
        lines = [
            f"# Mobile RE Evidence Report — `{case.get('case_id')}` ({status})",
            "",
            f"- **Scope**: `{case.get('scope') or 'unspecified'}`",
        ]
        target = case.get("target") or {}
        if target:
            lines.append(
                f"- **Target Artifact**: `{target.get('name')}` (SHA-256: `{target.get('sha256')}`, {target.get('size')} bytes)"
            )
        lines.append(f"- **Verified Correlations**: `{', '.join(validation['verified_correlation_ids']) or 'none'}`")
        if validation["missing_stages"]:
            lines.append(f"- **Missing Stages**: `{', '.join(validation['missing_stages'])}`")
        if validation["incomplete_correlations"]:
            lines.append(f"- **Incomplete Correlations**: `{json.dumps(validation['incomplete_correlations'], ensure_ascii=False)}`")
        if validation["errors"]:
            lines.append(f"- **Integrity Errors**: `{len(validation['errors'])}`")
        lines.append("")
        for st in REQUIRED_STAGES:
            lines.append(f"## Stage: `{st}` ({len(grouped[st])} event(s))")
            if not grouped[st]:
                lines.append("- *(missing)*")
            for ev in grouped[st]:
                file_info = ev.get("file") or {}
                file_tag = f" | file=`{file_info.get('path')}` sha256=`{str(file_info.get('sha256', ''))[:12]}...`" if file_info else ""
                data_tag = f" | data={json.dumps(ev.get('data'), ensure_ascii=False)}" if ev.get("data") else ""
                lines.append(
                    f"- `{ev.get('event_id')}` [`{ev.get('correlation_id')}`] `{ev.get('kind')}`: {ev.get('summary') or '-'}{file_tag}{data_tag}"
                )
            lines.append("")
        return {"_raw_text": "\n".join(lines)}, exit_code
    return payload, exit_code


def print_json(value):
    print(json.dumps(value, ensure_ascii=False, indent=2))


def build_parser():
    parser = argparse.ArgumentParser(
        description="Maintain a SHA-256 evidence timeline for authorized mobile RE runs."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    init_parser = subparsers.add_parser("init", help="Create a new evidence case")
    init_parser.add_argument("--root", required=True, help="Evidence directory")
    init_parser.add_argument("--case-id", help="Stable case identifier")
    init_parser.add_argument("--target", help="APK/IPA/SO file or another target artifact")
    init_parser.add_argument("--label", help="Human-readable target label")
    init_parser.add_argument("--scope", help="Recorded authorization or test scope")
    init_parser.set_defaults(handler=command_init)

    append_parser = subparsers.add_parser("append", help="Append one evidence event")
    append_parser.add_argument("--root", required=True, help="Evidence directory")
    append_parser.add_argument("--stage", required=True, choices=REQUIRED_STAGES)
    append_parser.add_argument("--kind", help="Concrete event type, e.g. screenshot or http-capture")
    append_parser.add_argument("--correlation-id", required=True, help="Journey or request identity")
    append_parser.add_argument("--summary", help="Short human-readable description")
    append_parser.add_argument("--file", help="Evidence file to hash")
    append_parser.add_argument(
        "--ingest",
        action="store_true",
        help="Copy the file into the case assets directory instead of referencing it",
    )
    append_parser.add_argument(
        "--data",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="String metadata; repeat for multiple keys",
    )
    append_parser.add_argument("--data-json", help="JSON object literal or path to a JSON object file")
    append_parser.set_defaults(handler=command_append)

    validate_parser = subparsers.add_parser("validate", help="Validate evidence integrity and closure")
    validate_parser.add_argument("--root", required=True, help="Evidence directory")
    validate_parser.set_defaults(handler=command_validate)

    list_parser = subparsers.add_parser("list", help="List evidence events")
    list_parser.add_argument("--root", required=True, help="Evidence directory")
    list_parser.add_argument("--correlation-id", help="Filter by correlation identity")
    list_parser.add_argument("--stage", choices=REQUIRED_STAGES, help="Filter by stage")
    list_parser.set_defaults(handler=command_list)

    report_parser = subparsers.add_parser("report", help="Render an evidence-backed report summary")
    report_parser.add_argument("--root", required=True, help="Evidence directory")
    report_parser.add_argument("--correlation-id", help="Filter by correlation identity")
    report_parser.add_argument("--format", choices=("json", "markdown"), default="json", help="Report output format")
    report_parser.set_defaults(handler=command_report)
    return parser


def main(argv=None):
    configure_utf8_stdio()
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        output = args.handler(args)
        if isinstance(output, tuple):
            value, code = output
            if isinstance(value, dict) and "_raw_text" in value:
                print(value["_raw_text"])
            else:
                print_json(value)
            return code
        print_json(output)
        return 0
    except EvidenceError as exc:
        print_json(
            {
                "ok": False,
                "error_code": exc.code,
                "message": str(exc),
            }
        )
        return 2
    except Exception as exc:
        print_json(
            {
                "ok": False,
                "error_code": "internal_error",
                "message": str(exc),
            }
        )
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
