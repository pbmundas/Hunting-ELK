"""Data views and dashboards, in the format of Kibana's Dashboards API."""

EVENTS = "hunting-events"
ALERTS = "hunting-alerts"


def _from_source(field):
    """Runtime field for a value that alerts carry but do not index."""
    parent, child = field.split(".")
    return {"type": "keyword", "script": {"source": (
        f"def v = params._source['{field}'];"
        f"if (v == null && params._source['{parent}'] instanceof Map)"
        f" {{ v = params._source['{parent}']['{child}']; }}"
        "if (v != null) { emit(v.toString()); }"
    )}}


DATA_VIEWS = [
    {
        "id": EVENTS, "name": "Hunting events", "title": "hunting-*",
        "timeFieldName": "@timestamp",
        # Ports and status codes are names, so no thousands separator.
        "fieldFormats": {
            f: {"id": "string"}
            for f in ("destination.port", "source.port", "http.response.status_code")
        },
    },
    {
        "id": ALERTS, "name": "Hunting alerts",
        "title": ".alerts-security.alerts-default",
        "timeFieldName": "@timestamp", "allowNoIndex": True, "allowHidden": True,
        "runtimeFieldMap": {
            f: _from_source(f)
            for f in ("labels.dataset", "labels.scenario", "event.dataset")
        },
    },
]

SEVERITY = {
    "critical": "#dc3c3d", "high": "#f18a59", "medium": "#fbb315", "low": "#8da2bb",
}
BLUE = {"type": "static", "color": "#2a78d6"}
RED = {"type": "static", "color": SEVERITY["critical"]}
GRAY = {"type": "static", "color": "#98a2b3"}

RULE = "kibana.alert.rule.name"
SEV = "kibana.alert.severity"
TACTIC = "kibana.alert.rule.threat.tactic.name"
TECHNIQUE = "kibana.alert.rule.threat.technique.name"
TECHNIQUE_ID = "kibana.alert.rule.threat.technique.id"


# --- building blocks -------------------------------------------------------

def _source(view):
    return {"type": "data_view_reference", "ref_id": view}


def _query(expression):
    return {"query": {"language": "kql", "expression": expression}} if expression else {}


def _vis(title, config):
    return {"type": "vis", "config": {"title": title, **config}}


def _breakdown(field, limit):
    column = terms(field, limit)
    if field == SEV:
        column["color"] = {
            "mode": "categorical", "palette": "default",
            "mapping": [
                {"values": [name], "color": {"type": "color_code", "value": color}}
                for name, color in SEVERITY.items()
            ],
        }
    return column


def terms(field, limit=10, label=None, rare=False):
    column = {"operation": "terms", "fields": [field], "limit": limit}
    if label:
        column["label"] = label
    if rare:
        column["rank_by"] = {"type": "metric", "metric_index": 0, "direction": "asc"}
    return column


def count(label="Events", **extra):
    return {"operation": "count", "label": label, **extra}


def unique(field, label):
    return {"operation": "unique_count", "field": field, "label": label}


def latest(field, label):
    return {"operation": "last_value", "field": field, "label": label,
            "time_field": "@timestamp"}


def earliest(field, label):
    return {"operation": "min", "field": field, "label": label}


def newest(field, label):
    return {"operation": "max", "field": field, "label": label}


def metric(title, view, query="", measure=None, color=None):
    primary = {"type": "primary", **(measure or count(title))}
    primary["label"] = title
    if color:
        primary |= {"color": color, "apply_color_to": "value"}
    config = {"type": "metric", "data_source": _source(view), "metrics": [primary], **_query(query)}
    return {"type": "vis", "config": {"title": title, "hide_title": True, **config}}


def over_time(title, view, by=None, query="", limit=6, kind="bar_stacked", measures=None):
    layer = {
        "type": kind, "data_source": _source(view),
        "x": {"operation": "date_histogram", "field": "@timestamp"},
        "y": measures or [count("Alerts" if view == ALERTS else "Events")],
    }
    if by:
        layer["breakdown_by"] = _breakdown(by, limit)
    elif not measures:
        layer["y"][0]["color"] = BLUE
    return _vis(title, {
        "type": "xy", "layers": [layer], **_query(query),
        "legend": {"visibility": "visible" if by or measures else "hidden",
                   "placement": "outside", "position": "bottom"},
        "axis": {"x": {"title": {"visible": False}}, "y": {"title": {"visible": False}}},
    })


def compare(title, view, query="", shift="1w"):
    """This period as a line over the same period one shift earlier."""
    noun = "Alerts" if view == ALERTS else "Events"
    return over_time(title, view, query=query, kind="line", measures=[
        count(f"{noun}, this period", color=BLUE),
        count(f"{noun}, one week earlier", time_shift=shift, color=GRAY),
    ])


def top(title, view, field, query="", limit=10):
    """Horizontal bars, largest first."""
    return _vis(title, {
        "type": "xy", **_query(query), "legend": {"visibility": "hidden"},
        "layers": [{
            "type": "bar_horizontal", "data_source": _source(view),
            "x": terms(field, limit),
            "y": [count("Alerts" if view == ALERTS else "Events", color=BLUE)],
        }],
        "axis": {"x": {"title": {"visible": False}}, "y": {"title": {"visible": False}}},
    })


# One hue from light to dark; empty cells stay blank.
HEAT = {"type": "dynamic", "range": "percentage", "steps": [
    {"color": "#cde2fb", "lt": 20},
    {"color": "#9ec5f4", "gte": 20, "lt": 40},
    {"color": "#6da7ec", "gte": 40, "lt": 60},
    {"color": "#2a78d6", "gte": 60, "lt": 80},
    {"color": "#104281", "gte": 80},
]}


def heatmap(title, view, field, query="", limit=15, x=None):
    return _vis(title, {
        "type": "heatmap", "data_source": _source(view), **_query(query),
        "x": x or {"operation": "date_histogram", "field": "@timestamp"},
        "y": terms(field, limit),
        "metric": {**count("Alerts" if view == ALERTS else "Events"),
                   "empty_as_null": True, "color": HEAT},
        "axis": {
            "x": {"title": {"visible": False}, "scale": "ordinal" if x else "temporal",
                  "labels": {"orientation": "angled" if x else "horizontal"}},
            "y": {"title": {"visible": False}},
        },
    })


def table(title, view, rows, query="", measures=None):
    # Without this, a row disappears when any column after the first is missing.
    rows = [rows[0]] + [
        {**r, "other_bucket": {"include_documents_without_field": True}} for r in rows[1:]
    ]
    return _vis(title, {
        "type": "data_table", "data_source": _source(view), **_query(query),
        "rows": rows,
        "metrics": measures or [count("Alerts" if view == ALERTS else "Events")],
    })


def dashboard(title, description, rows, view, controls, period="now-24h"):
    """rows: list of (height, [panel or (panel, width), ...]) on a 48 column grid."""
    panels, y = [], 0
    for height, cells in rows:
        cells = [c if isinstance(c, tuple) else (c, 48 // len(cells)) for c in cells]
        x = 0
        for panel, width in cells:
            panels.append({**panel, "grid": {"x": x, "y": y, "w": width, "h": height}})
            x += width
        y += height
    return {
        "title": f"[Hunting] {title}",
        "description": description,
        "time_range": {"from": period, "to": "now"},
        "panels": panels,
        "pinned_panels": [
            {"type": "options_list_control", "width": "small",
             "config": {"data_view_id": view, "field_name": field, "title": label}}
            for field, label in controls
        ],
    }


# --- dashboards ------------------------------------------------------------

HOST, USER = ("host.name", "Host"), ("user.name", "User")
ALERT_CONTROLS = [(SEV, "Severity"), (TACTIC, "Tactic"), HOST, USER, ("labels.dataset", "Dataset")]
DATASET = ("labels.dataset", "Dataset")
EVENT_CONTROLS = [HOST, USER, DATASET]

PROCESS = "event.category: process and event.action: process-created"
PROCESS_ANY = f"({PROCESS}) or (event.dataset: linux* and event.category: process) or (event.dataset: macos* and event.category: process)"
POWERSHELL = "event.code: 4104"
LOGIN = "event.category: authentication"
FAILED = f"{LOGIN} and event.outcome: failure"
SUCCESS = f"{LOGIN} and event.outcome: success"
DNS = "dns.question.name: *"
OUTBOUND = "destination.ip: * and not destination.ip: (" + " or ".join([
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
    "224.0.0.0/4", "255.255.255.255", "0.0.0.0",
    '"::"', '"::1"', '"fc00::/7"', '"fe80::/10"', '"ff00::/8"',
]) + ")"
WEB = "event.category: web"
CLOUD = "event.dataset: (aws* or azure* or gcp* or m365* or okta* or onelogin* or github* or bitbucket* or kubernetes*)"
LABELLED = "labels.dataset: *"
LOLBINS = "process.name: (" + " or ".join([
    "bitsadmin.exe", "certutil.exe", "cmstp.exe", "cscript.exe", "installutil.exe",
    "msbuild.exe", "mshta.exe", "msiexec.exe", "regasm.exe", "regsvcs.exe",
    "regsvr32.exe", "rundll32.exe", "wmic.exe", "wscript.exe",
]) + ")"
OFFICE_CHILD = "process.parent.name: (winword.exe or excel.exe or powerpnt.exe or outlook.exe or onenote.exe)"
RUN_KEYS = "registry.path: (*\\\\CurrentVersion\\\\Run* or *\\\\Winlogon\\\\* or *\\\\Image File Execution Options\\\\*)"
SERVICES = "event.action: service-installed"
TASKS = "event.action: scheduled-task-created"
LOG_CLEARED = "event.action: (audit-log-cleared or log-cleared)"
STARTUP = "file.path: *\\\\Start Menu\\\\Programs\\\\Startup\\\\*"

DASHBOARDS = {
    "hunting-detection-overview": dashboard(
        "Threat detection overview",
        "Start here: what fired, how severe it is and who is affected.",
        [
            (7, [
                metric("Open alerts", ALERTS, "kibana.alert.workflow_status: open"),
                metric("Critical", ALERTS, f"{SEV}: critical", color=RED),
                metric("High", ALERTS, f"{SEV}: high"),
                metric("Rules fired", ALERTS, measure=unique(RULE, "Rules")),
                metric("Hosts affected", ALERTS, measure=unique("host.name", "Hosts")),
                metric("Users affected", ALERTS, measure=unique("user.name", "Users")),
            ]),
            (13, [(over_time("Alerts over time by severity", ALERTS, SEV), 30),
                  (top("Alerts by ATT&CK tactic", ALERTS, TACTIC, limit=14), 18)]),
            (16, [(table("Rules that fired most", ALERTS,
                         [terms(RULE, 25, "Rule"), terms(SEV, 1, "Severity")],
                         measures=[count("Alerts"), unique("host.name", "Hosts"),
                                   latest("@timestamp", "Last alert")]), 48)]),
            (13, [top("Hosts by alerts", ALERTS, "host.name"),
                  top("Users by alerts", ALERTS, "user.name"),
                  top("Source addresses by alerts", ALERTS, "source.ip")]),
            (14, [table("Alerts by dataset scenario", ALERTS,
                        [terms("labels.scenario", 25, "Scenario"),
                         terms("labels.dataset", 1, "Dataset")], "labels.dataset: *",
                        [count("Alerts"), unique(RULE, "Rules")])]),
            (15, [table("Rare rules (fewest alerts first)", ALERTS,
                        [terms(RULE, 20, "Rule", rare=True), terms("host.name", 3, "Host")]),
                  table("Processes behind alerts", ALERTS,
                        [terms("process.name", 15, "Process"),
                         terms("process.parent.name", 3, "Parent")])]),
        ], ALERTS, ALERT_CONTROLS),

    "hunting-alert-trends": dashboard(
        "Alert trends",
        "How detections change over time, and which rules need tuning.",
        [
            (14, [compare("Alerts compared with one week earlier", ALERTS)]),
            (14, [over_time("Alerts by tactic", ALERTS, TACTIC),
                  over_time("Hosts and users with alerts", ALERTS, kind="line", measures=[
                      unique("host.name", "Hosts"), unique("user.name", "Users")])]),
            (18, [heatmap("Alerts per rule over time", ALERTS, RULE, limit=20)]),
            (16, [table("Rules in the last 24 hours against the whole period", ALERTS,
                        [terms(RULE, 25, "Rule")], measures=[
                            count("Whole period"),
                            {**count("Last 24 hours"),
                             "filter": {"language": "kql", "expression": '@timestamp >= "now-24h"'}}]),
                  heatmap("Alerts per host over time", ALERTS, "host.name")]),
        ], ALERTS, ALERT_CONTROLS, "now-7d"),

    "hunting-attack-coverage": dashboard(
        "ATT&CK activity",
        "Alerts arranged by MITRE ATT&CK tactic and technique.",
        [
            (7, [metric("Tactics observed", ALERTS, measure=unique(TACTIC, "Tactics")),
                 metric("Techniques observed", ALERTS, measure=unique(TECHNIQUE_ID, "Techniques")),
                 metric("Alerts without a technique", ALERTS, f"not {TECHNIQUE_ID}: *")]),
            (16, [heatmap("Tactics over time", ALERTS, TACTIC)]),
            (16, [heatmap("Tactics by host", ALERTS, "host.name", x=terms(TACTIC, 15))]),
            (18, [(top("Top techniques", ALERTS, TECHNIQUE, limit=20), 18),
                  (table("Techniques, rules and hosts", ALERTS, [
                      terms(TECHNIQUE_ID, 25, "Technique ID"), terms(TECHNIQUE, 1, "Technique"),
                      terms(RULE, 3, "Rule"), terms("host.name", 3, "Host")]), 30)]),
        ], ALERTS, ALERT_CONTROLS, "now-7d"),

    "hunting-process": dashboard(
        "Process hunting",
        "Rare executables, odd parents, living-off-the-land tools and PowerShell.",
        [
            (7, [metric("Process starts", EVENTS, PROCESS_ANY),
                 metric("Distinct executables", EVENTS, PROCESS_ANY, unique("process.executable", "Executables")),
                 metric("LOLBin starts", EVENTS, f"({PROCESS_ANY}) and {LOLBINS}"),
                 metric("Started by Office", EVENTS, f"({PROCESS_ANY}) and {OFFICE_CHILD}", color=RED)]),
            (12, [over_time("Process starts by host", EVENTS, "host.name", PROCESS_ANY)]),
            (16, [table("Rarest executables", EVENTS,
                        [terms("process.executable", 25, "Executable", rare=True),
                         terms("host.name", 3, "Host")], PROCESS_ANY),
                  table("Rarest parent and child pairs", EVENTS,
                        [terms("process.parent.name", 15, "Parent", rare=True),
                         terms("process.name", 5, "Child", rare=True)],
                        f"({PROCESS_ANY}) and process.parent.name: *")]),
            (16, [table("LOLBin command lines", EVENTS,
                        [terms("process.name", 14, "Process"),
                         terms("process.command_line", 5, "Command line", rare=True),
                         terms("host.name", 1, "Host")],
                        f"({PROCESS_ANY}) and {LOLBINS}")]),
            (16, [table("Started from user-writable folders", EVENTS,
                        [terms("process.executable", 20, "Executable"),
                         terms("user.name", 2, "User")],
                        f"({PROCESS_ANY}) and process.executable: (*\\\\Users\\\\* or *\\\\ProgramData\\\\* or *\\\\Temp\\\\* or /tmp/* or /dev/shm/* or /var/tmp/*)"),
                  table("Encoded or hidden PowerShell", EVENTS,
                        [terms("process.command_line", 20, "Command line"),
                         terms("host.name", 1, "Host")],
                        f"({PROCESS_ANY}) and process.name: (powershell.exe or pwsh.exe) and process.command_line: (*-enc* or *hidden* or *downloadstring* or *frombase64* or *iex*)")]),
            (14, [table("PowerShell script blocks, rarest first", EVENTS,
                        [terms("winlog.event_data.ScriptBlockText", 20, "Script block", rare=True),
                         terms("host.name", 1, "Host")], POWERSHELL)]),
        ], EVENTS, EVENT_CONTROLS),

    "hunting-authentication": dashboard(
        "Authentication hunting",
        "Brute force, password spraying and lateral movement across Windows and Linux.",
        [
            (7, [metric("Failed logons", EVENTS, FAILED, color=RED),
                 metric("Successful logons", EVENTS, SUCCESS),
                 metric("Accounts with failures", EVENTS, FAILED, unique("user.name", "Accounts")),
                 metric("Sources with failures", EVENTS, FAILED, unique("source.ip", "Sources"))]),
            (13, [over_time("Logons by outcome", EVENTS, "event.outcome", LOGIN),
                  compare("Failed logons compared with one week earlier", EVENTS, FAILED)]),
            (16, [table("Password spraying: accounts tried per source", EVENTS,
                        [terms("source.ip", 20, "Source")], FAILED,
                        [unique("user.name", "Accounts tried"), count("Failures"),
                         unique("host.name", "Hosts")]),
                  table("Brute force: failures per account", EVENTS,
                        [terms("user.name", 20, "Account")], FAILED,
                        [count("Failures"), unique("source.ip", "Sources"),
                         latest("@timestamp", "Last failure")])]),
            (16, [table("Lateral movement: hosts reached per account", EVENTS,
                        [terms("user.name", 20, "Account")],
                        f"{SUCCESS} and source.ip: * and not source.ip: 127.0.0.1",
                        [unique("host.name", "Hosts reached"), unique("source.ip", "Sources"),
                         count("Logons")]),
                  over_time("Windows logon types", EVENTS, "winlog.event_data.LogonType",
                            "event.code: (4624 or 4625)")]),
            (14, [table("Rarest source and account pairs", EVENTS,
                        [terms("source.ip", 15, "Source", rare=True),
                         terms("user.name", 3, "Account", rare=True),
                         terms("host.name", 2, "Host")], SUCCESS),
                  table("Account and group changes", EVENTS,
                        [terms("event.action", 10, "Change"),
                         terms("winlog.event_data.TargetUserName", 10, "Target"),
                         terms("user.name", 3, "Changed by")],
                        "event.action: (user-created or group-member-added)")]),
        ], EVENTS, EVENT_CONTROLS),

    "hunting-network": dashboard(
        "Network, DNS and web hunting",
        "Beacons, rare destinations, suspicious DNS and web attacks.",
        [
            (7, [metric("Connections to the internet", EVENTS, OUTBOUND),
                 metric("External addresses", EVENTS, OUTBOUND, unique("destination.ip", "Addresses")),
                 metric("DNS names queried", EVENTS, DNS, unique("dns.question.name", "Names")),
                 metric("Web server errors", EVENTS, f"{WEB} and http.response.status_code: 5*")]),
            (13, [over_time("External connections by destination port", EVENTS, "destination.port", OUTBOUND),
                  over_time("DNS queries by host", EVENTS, "host.name", DNS)]),
            (16, [table("Rarest external destinations", EVENTS,
                        [terms("destination.ip", 25, "Destination", rare=True),
                         terms("destination.port", 2, "Port"),
                         terms("process.name", 2, "Process")], OUTBOUND),
                  heatmap("Beaconing: connections per destination over time", EVENTS,
                          "destination.ip", OUTBOUND)]),
            (16, [table("Rarest DNS names", EVENTS,
                        [terms("dns.question.name", 25, "Name", rare=True),
                         terms("process.name", 2, "Process"), terms("host.name", 2, "Host")], DNS),
                  table("Processes that talk to the internet", EVENTS,
                        [terms("process.name", 20, "Process", rare=True)], OUTBOUND,
                        [count("Connections"), unique("destination.ip", "Destinations")])]),
            (16, [over_time("Web requests by status", EVENTS, "http.response.status_code", WEB),
                  table("User agents, rarest first", EVENTS,
                        [terms("user_agent.original", 20, "User agent", rare=True),
                         terms("source.ip", 2, "Source")], WEB)]),
            (14, [table("Requests with attack patterns", EVENTS,
                        [terms("url.original", 20, "Request", rare=True),
                         terms("source.ip", 2, "Source"),
                         terms("http.response.status_code", 2, "Status")],
                        f"{WEB} and url.original: (*..* or *select* or *union* or *passwd* or *script* or *jndi* or *cmd* or *%00* or *.env*)")]),
        ], EVENTS, EVENT_CONTROLS),

    "hunting-persistence": dashboard(
        "Persistence and evasion hunting",
        "Autoruns, services, scheduled tasks, cleared logs and injected code.",
        [
            (7, [metric("Autorun registry changes", EVENTS, RUN_KEYS),
                 metric("Services installed", EVENTS, SERVICES),
                 metric("Scheduled tasks created", EVENTS, TASKS),
                 metric("Logs cleared", EVENTS, LOG_CLEARED, color=RED),
                 metric("Remote threads", EVENTS, "event.action: remote-thread-created"),
                 metric("LSASS accessed", EVENTS, "event.action: process-accessed and winlog.event_data.TargetImage: *lsass.exe")]),
            (13, [over_time("Persistence events", EVENTS, "event.action",
                            f"({RUN_KEYS}) or {SERVICES} or {TASKS} or {LOG_CLEARED} or ({STARTUP})")]),
            (16, [table("Autorun registry values", EVENTS,
                        [terms("registry.path", 20, "Key", rare=True),
                         terms("winlog.event_data.Details", 2, "Value"),
                         terms("process.name", 2, "Set by")], RUN_KEYS),
                  table("Services installed", EVENTS,
                        [terms("winlog.event_data.ServiceName", 20, "Service", rare=True),
                         terms("winlog.event_data.ImagePath", 2, "Command"),
                         terms("host.name", 2, "Host")], SERVICES)]),
            (16, [table("Scheduled tasks created", EVENTS,
                        [terms("winlog.event_data.TaskName", 20, "Task", rare=True),
                         terms("user.name", 2, "User"), terms("host.name", 2, "Host")], TASKS),
                  table("Processes that opened LSASS", EVENTS,
                        [terms("process.executable", 20, "Process", rare=True),
                         terms("winlog.event_data.GrantedAccess", 3, "Access"),
                         terms("host.name", 2, "Host")],
                        "event.action: process-accessed and winlog.event_data.TargetImage: *lsass.exe")]),
            (14, [table("Executables and scripts written to disk", EVENTS,
                        [terms("file.path", 25, "File", rare=True),
                         terms("process.name", 2, "Written by"), terms("host.name", 1, "Host")],
                        "event.action: file-created and file.path: (*.exe or *.dll or *.ps1 or *.bat or *.vbs or *.js or *.hta or *.lnk or *.scr)")]),
        ], EVENTS, EVENT_CONTROLS),

    "hunting-cloud": dashboard(
        "Cloud and identity hunting",
        "Rare API calls and unusual callers in cloud, SaaS and Kubernetes audit logs.",
        [
            (7, [metric("Audit events", EVENTS, CLOUD),
                 metric("Callers", EVENTS, CLOUD, unique("user.name", "Callers")),
                 metric("Source addresses", EVENTS, CLOUD, unique("source.ip", "Addresses")),
                 metric("Events with an error", EVENTS, f"({CLOUD}) and event.reason: *", color=RED)]),
            (13, [over_time("Audit events by source", EVENTS, "event.dataset", CLOUD),
                  over_time("Errors by reason", EVENTS, "event.reason", f"({CLOUD}) and event.reason: *")]),
            (16, [table("Rarest actions", EVENTS,
                        [terms("event.action", 25, "Action", rare=True),
                         terms("event.dataset", 1, "Source"), terms("user.name", 2, "Caller")], CLOUD),
                  table("Callers by number of source addresses", EVENTS,
                        [terms("user.name", 20, "Caller")], CLOUD,
                        [unique("source.ip", "Addresses"), unique("event.action", "Actions"),
                         count("Events")])]),
            (14, [table("Rarest user agents", EVENTS,
                        [terms("user_agent.original", 20, "User agent", rare=True),
                         terms("user.name", 2, "Caller"), terms("source.ip", 2, "Source")], CLOUD)]),
        ], EVENTS, [("event.dataset", "Source"), USER, DATASET]),

    "hunting-data-sources": dashboard(
        "Event trends and data sources",
        "Whether logs still arrive, and how volumes change. A silent host is a blind spot.",
        [
            (7, [metric("Events", EVENTS),
                 metric("Data sources", EVENTS, measure=unique("event.dataset", "Sources")),
                 metric("Hosts reporting", EVENTS, measure=unique("host.name", "Hosts")),
                 metric("Truncated events", EVENTS, "tags: truncated")]),
            (14, [compare("Events compared with one week earlier", EVENTS)]),
            (14, [over_time("Events by data source", EVENTS, "event.dataset", limit=8),
                  over_time("Events by category", EVENTS, "event.category", limit=8)]),
            (18, [heatmap("Events per host over time (gaps are silent hosts)", EVENTS, "host.name", limit=25)]),
            (16, [table("Last event per data source", EVENTS,
                        [terms("event.dataset", 50, "Source")],
                        measures=[latest("@timestamp", "Last event"), count("Events"),
                                  unique("host.name", "Hosts")]),
                  table("Last event per host", EVENTS, [terms("host.name", 50, "Host")],
                        measures=[latest("@timestamp", "Last event"), count("Events")])]),
        ], EVENTS, [("event.dataset", "Source"), HOST, DATASET], "now-7d"),

    "hunting-datasets": dashboard(
        "Attack datasets",
        "The public datasets that were loaded, with their original timestamps.",
        [
            (7, [metric("Dataset events", EVENTS, LABELLED),
                 metric("Scenarios", EVENTS, LABELLED, unique("labels.scenario", "Scenarios")),
                 metric("Techniques", EVENTS, LABELLED, unique("labels.technique", "Techniques")),
                 metric("Hosts", EVENTS, LABELLED, unique("host.name", "Hosts"))]),
            (13, [over_time("Dataset events over time", EVENTS, "labels.dataset", LABELLED, limit=9)]),
            (14, [table("Time range of each dataset (set the time picker to this)", EVENTS,
                        [terms("labels.dataset", 20, "Dataset")], LABELLED,
                        [count("Events"), earliest("@timestamp", "First event"),
                         newest("@timestamp", "Last event"), unique("host.name", "Hosts")])]),
            (18, [table("Scenarios", EVENTS,
                        [terms("labels.scenario", 100, "Scenario")], LABELLED,
                        [latest("labels.dataset", "Dataset"),
                         latest("labels.technique", "Technique"), count("Events"), earliest("@timestamp", "First event"),
                         newest("@timestamp", "Last event")])]),
            (14, [top("Events by data source", EVENTS, "event.dataset", LABELLED, 15),
                  top("Events by technique", EVENTS, "labels.technique", LABELLED, 15)]),
        ], EVENTS, [DATASET, ("labels.technique", "Technique"), ("labels.scenario", "Scenario"),
                    ("event.dataset", "Source")], "2016-01-01T00:00:00.000Z"),
}

_links = " | ".join(
    f"[{d['title'].removeprefix('[Hunting] ')}](/app/dashboards#/view/{i})"
    for i, d in DASHBOARDS.items()
)
for _d in DASHBOARDS.values():
    for _p in _d["panels"]:
        _p["grid"]["y"] += 4
    _d["panels"].insert(0, {
        "type": "markdown", "grid": {"x": 0, "y": 0, "w": 48, "h": 4},
        "config": {"content": _links, "settings": {"open_links_in_new_tab": False}},
    })
