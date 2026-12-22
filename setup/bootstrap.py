"""Configures Elasticsearch (init) and Kibana (import). Safe to run again."""

import json
import os
import sys
import time

import requests

from hunting import dashboards, logsources, templates

ES = os.environ.get("ELASTICSEARCH_URL", "http://elasticsearch:9200")
KIBANA = os.environ.get("KIBANA_URL", "http://kibana:5601")
RULES = os.environ.get("RULES_FILE", "/rules/rules.ndjson")
LOOKBACK = 300  # Seconds of overlap between two runs of a rule.
BATCH = 100

session = requests.Session()
session.auth = ("elastic", os.environ["ELASTIC_PASSWORD"])
session.headers.update({"kbn-xsrf": "true", "x-elastic-internal-origin": "hunting-elk"})


def call(method, url, ok=(), **kwargs):
    """Send a request, retrying while the service is busy or restarting."""
    kwargs.setdefault("timeout", 600)
    for attempt in range(6):
        try:
            response = session.request(method, url, **kwargs)
        except requests.ConnectionError:
            response = None
        if response is not None and response.status_code not in (429, 502, 503, 504):
            break
        time.sleep(2 ** attempt)
    if response is None:
        sys.exit(f"{method} {url}: no connection")
    if not response.ok and response.status_code not in ok:
        sys.exit(f"{method} {url}: {response.status_code} {response.text[:2000]}")
    return response


def init():
    call("POST", f"{ES}/_security/user/kibana_system/_password",
         json={"password": os.environ["KIBANA_PASSWORD"]})
    call("PUT", f"{ES}/_security/role/hunting_logstash", json=templates.LOGSTASH_ROLE)
    call("PUT", f"{ES}/_security/user/hunting_logstash",
         json={"password": os.environ["LOGSTASH_PASSWORD"], "roles": ["hunting_logstash"]})
    call("PUT", f"{ES}/_ingest/pipeline/hunting-ingested", json=templates.INGEST_PIPELINE)
    call("PUT", f"{ES}/_index_template/hunting",
         json=templates.index_template(os.environ["RETENTION"]))
    # Rules fail on missing indices, so every stream exists from the start.
    existing = {s["name"] for s in call("GET", f"{ES}/_data_stream/hunting-*").json()["data_streams"]}
    for stream in logsources.STREAMS:
        if f"hunting-{stream}" not in existing:
            call("PUT", f"{ES}/_data_stream/hunting-{stream}")
    call("PUT", f"{ES}/_data_stream/hunting-*/_lifecycle",
         json={"data_retention": os.environ["RETENTION"]})
    print(f"Elasticsearch is ready with {len(logsources.STREAMS)} data streams")


def import_dashboards():
    for view in dashboards.DATA_VIEWS:
        call("POST", f"{KIBANA}/api/data_views/data_view",
             json={"data_view": view, "override": True})
    for dashboard_id, body in dashboards.DASHBOARDS.items():
        call("PUT", f"{KIBANA}/api/dashboards/{dashboard_id}", json=body,
             headers={"elastic-api-version": "2023-10-31"})
    print(f"Imported {len(dashboards.DASHBOARDS)} dashboards")


def configure_security():
    call("POST", f"{KIBANA}/api/detection_engine/index")
    current = call("GET", f"{KIBANA}/internal/kibana/settings").json()["settings"]
    changes = {}
    indices = current.get("securitySolution:defaultIndex", {}).get("userValue")
    if not indices or "hunting-*" not in indices:
        changes["securitySolution:defaultIndex"] = ["hunting-*", "logs-*"]
    if "userValue" not in current.get("defaultIndex", {}):
        changes["defaultIndex"] = "hunting-events"
    if changes:
        call("POST", f"{KIBANA}/internal/kibana/settings", json={"changes": changes})


def installed_rules():
    data = call("GET", f"{KIBANA}/api/detection_engine/rules/_find", params={
        "filter": 'alert.attributes.tags: "Sigma"', "per_page": 10000,
    }).json()
    return {r["rule_id"]: r for r in data["data"]}


def import_rules():
    interval = os.environ["RULE_INTERVAL"]
    seconds = int(interval[:-1]) * {"s": 1, "m": 60, "h": 3600}[interval[-1]]
    schedule = {"interval": interval, "from": f"now-{seconds + LOOKBACK}s", "to": "now"}
    installed = installed_rules()
    pending = []
    with open(RULES) as f:
        for line in f:
            rule = {**json.loads(line), **schedule, "enabled": True}
            old = installed.get(rule["rule_id"])
            if old:
                if all(old.get(k) == v for k, v in rule.items() if k != "enabled"):
                    continue
                # Keep what an analyst changed: disabled state, exceptions, actions.
                for key in ("enabled", "exceptions_list", "actions"):
                    rule[key] = old[key]
            pending.append(rule)
    print(f"{len(installed)} Sigma rules installed, {len(pending)} new or changed", flush=True)
    failed = []
    for start in range(0, len(pending), BATCH):
        batch = pending[start:start + BATCH]
        lines = "\n".join(json.dumps(r) for r in batch)
        result = call("POST", f"{KIBANA}/api/detection_engine/rules/_import?overwrite=true",
                      files={"file": ("rules.ndjson", lines)}).json()
        failed += result["errors"]
        print(f"  {start + len(batch)}/{len(pending)}", flush=True)
    for error in failed:
        print("  failed:", json.dumps(error)[:500])
    rules = installed_rules().values()
    print(f"{len(rules)} Sigma rules installed, {sum(r['enabled'] for r in rules)} enabled")
    if failed:
        sys.exit(f"{len(failed)} rules could not be imported")


if __name__ == "__main__":
    if sys.argv[1:] == ["init"]:
        init()
    elif sys.argv[1:] == ["import"]:
        configure_security()
        import_dashboards()
        import_rules()
    else:
        sys.exit("usage: bootstrap.py init|import")
