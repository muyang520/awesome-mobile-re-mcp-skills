#!/usr/bin/env python3
"""Scoped mitmproxy addon for `ios-re-mcp`.

Reads live filter settings from `<capture_dir>/capture_config.json` and writes:
  - Raw HTTP requests to `<capture_dir>/flows/flow-000001.http`
  - Bounded metadata lines to `<capture_dir>/flows.jsonl`

Launch via:
  mitmdump -q -p 8080 -s mitm_capture_addon.py --set ios_re_capture_dir=/path/to/capture
"""
import datetime
import hashlib
import json
import os
import time


DEFAULT_EXCLUDES = (
    "apple.com",
    "icloud.com",
    "mzstatic.com",
    "aaplimg.com",
    "apple-cloudkit.com",
    "crashlytics.com",
    "app-measurement.com",
)


def _utc_now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _host_matches(host, patterns):
    h = (host or "").lower()
    for pat in patterns:
        p = str(pat or "").strip().lower().lstrip("*.")
        if not p:
            continue
        if h == p or h.endswith("." + p) or p in h:
            return True
    return False


class IosReCaptureAddon:
    def __init__(self):
        self.capture_dir = os.environ.get("IOS_RE_CAPTURE_DIR", "")
        self.counter = 0

    def load(self, loader):
        loader.add_option(
            name="ios_re_capture_dir",
            typespec=str,
            default=self.capture_dir,
            help="Directory containing capture_config.json and output flows",
        )

    def _get_dir(self):
        try:
            from mitmproxy import ctx  # type: ignore

            val = getattr(ctx.options, "ios_re_capture_dir", "") or self.capture_dir
            return val
        except Exception:
            return self.capture_dir

    def _load_config(self, capture_dir):
        cfg_path = os.path.join(capture_dir, "capture_config.json")
        if not os.path.isfile(cfg_path):
            return {"paused": False, "include_hosts": [], "exclude_hosts": list(DEFAULT_EXCLUDES), "path_contains": ""}
        try:
            with open(cfg_path, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {"paused": False, "include_hosts": [], "exclude_hosts": list(DEFAULT_EXCLUDES), "path_contains": ""}

    def response(self, flow):
        capture_dir = self._get_dir()
        if not capture_dir:
            return
        cfg = self._load_config(capture_dir)
        if cfg.get("paused"):
            return

        req = flow.request
        resp = flow.response
        host = req.pretty_host or req.host or ""
        path = req.path or "/"

        excludes = cfg.get("exclude_hosts")
        if excludes is None:
            excludes = list(DEFAULT_EXCLUDES)
        if _host_matches(host, excludes):
            return

        includes = cfg.get("include_hosts") or []
        if includes and not _host_matches(host, includes):
            return

        path_filter = str(cfg.get("path_contains") or "").strip()
        if path_filter and path_filter not in path:
            return

        methods = [str(m).upper() for m in (cfg.get("methods") or []) if str(m).strip()]
        if methods and req.method.upper() not in methods:
            return

        self.counter += 1
        flow_id = f"flow-{self.counter:06d}"
        flows_dir = os.path.join(capture_dir, "flows")
        os.makedirs(flows_dir, exist_ok=True)
        raw_http_path = os.path.join(flows_dir, f"{flow_id}.http")
        raw_resp_path = os.path.join(flows_dir, f"{flow_id}.resp.http")

        lines = [f"{req.method} {path} HTTP/1.1", f"Host: {host}"]
        req_headers = {}
        for k, v in req.headers.items(multi=True):
            if k.lower() != "host":
                lines.append(f"{k}: {v}")
            req_headers[k] = v
        raw_body_bytes = req.raw_content or b""
        try:
            decoded_req_body = req.get_content(strict=False)
            if decoded_req_body is None:
                decoded_req_body = raw_body_bytes
        except Exception:
            decoded_req_body = raw_body_bytes
        cap_limit = 512 * 1024
        raw_req_bytes = ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8", errors="replace") + decoded_req_body[:cap_limit]
        with open(raw_http_path, "wb") as hf:
            hf.write(raw_req_bytes)

        resp_raw_bytes = (resp.raw_content or b"") if resp else b""
        resp_headers = {}
        resp_content_type = ""
        resp_reason = ""
        if resp is not None:
            resp_reason = getattr(resp, "reason", "") or ""
            resp_lines = [f"HTTP/1.1 {resp.status_code} {resp_reason}".strip()]
            for k, v in resp.headers.items(multi=True):
                resp_lines.append(f"{k}: {v}")
                resp_headers[k] = v
                if k.lower() == "content-type" and not resp_content_type:
                    resp_content_type = v.split(";", 1)[0].strip()
            try:
                decoded_resp_body = resp.get_content(strict=False)
                if decoded_resp_body is None:
                    decoded_resp_body = resp_raw_bytes
            except Exception:
                decoded_resp_body = resp_raw_bytes
            raw_resp_out = ("\r\n".join(resp_lines) + "\r\n\r\n").encode("utf-8", errors="replace") + decoded_resp_body[:cap_limit]
            with open(raw_resp_path, "wb") as rf:
                rf.write(raw_resp_out)
        else:
            raw_resp_path = ""

        duration_ms = None
        try:
            t_start = getattr(req, "timestamp_start", None)
            t_end = getattr(resp, "timestamp_end", None) if resp else None
            if t_start and t_end and t_end >= t_start:
                duration_ms = int(round((t_end - t_start) * 1000))
        except Exception:
            duration_ms = None

        scheme = getattr(req, "scheme", "") or "http"
        pretty_url = getattr(req, "pretty_url", "") or f"{scheme}://{host}{path}"

        record = {
            "flow_id": flow_id,
            "captured_at": _utc_now(),
            "epoch": time.time(),
            "correlation_id": cfg.get("correlation_id") or "",
            "scheme": scheme,
            "url": pretty_url,
            "method": req.method,
            "host": host,
            "path": path.split("?", 1)[0],
            "full_path": path,
            "status_code": resp.status_code if resp else None,
            "status_reason": resp_reason,
            "content_type": resp_content_type,
            "duration_ms": duration_ms,
            "request_headers": req_headers,
            "response_headers": resp_headers,
            "request_size": len(raw_body_bytes),
            "request_sha256": hashlib.sha256(
                ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8", errors="replace") + raw_body_bytes
            ).hexdigest(),
            "response_size": len(resp_raw_bytes),
            "response_sha256": hashlib.sha256(resp_raw_bytes).hexdigest(),
            "raw_http_path": raw_http_path,
            "raw_resp_path": raw_resp_path,
        }
        index_path = os.path.join(capture_dir, "flows.jsonl")
        with open(index_path, "a", encoding="utf-8") as jf:
            jf.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")


addons = [IosReCaptureAddon()]
