"""Turns the many formats of the public datasets into records for Logstash.

Every parser yields dictionaries. Keys that start with "_" are an envelope that
logstash/scripts/normalize.rb understands: _raw (original text), _time, _host.
"""

import csv
import io
import json
import re
import xml.etree.ElementTree as ET

LIST_KEYS = ("Records", "records", "value", "items", "findings", "Findings",
             "configurationItems", "entries", "events")
KV = re.compile(r'([\w.\-]+)=("(?:[^"\\]|\\.)*"|\S*)')


# --- generic formats --------------------------------------------------------

def lines(text):
    for line in text.splitlines():
        if line.strip():
            yield {"_raw": line}


def json_records(text):
    """A JSON array, a wrapped array, one object, or one object per line."""
    try:
        data = json.loads(text)
    except ValueError:
        for line in text.splitlines():
            if line.strip():
                yield from json_line(line)
        return
    if isinstance(data, dict):
        key = next((k for k in LIST_KEYS if isinstance(data.get(k), list)), None)
        if key and len(data) <= 3:
            data = data[key]
    for item in data if isinstance(data, list) else [data]:
        yield item if isinstance(item, dict) else {"_raw": json.dumps(item)}


def json_line(line):
    try:
        item = json.loads(line)
    except ValueError:
        item = None
    yield item if isinstance(item, dict) else {"_raw": line}


def key_values(text):
    for line in text.splitlines():
        if line.strip():
            yield {"_raw": line, **{k: v.strip('"') for k, v in KV.findall(line)}}


def csv_records(text):
    rows = list(csv.reader(io.StringIO(text)))
    if not rows:
        return
    header = rows[0]
    if all(re.fullmatch(r"[A-Za-z][\w .\-]*", c) for c in header):
        for row in rows[1:]:
            yield dict(zip(header, row))
    else:
        for row in rows:
            yield {"_raw": ",".join(row), **{f"column{i}": c for i, c in enumerate(row, 1)}}


def w3c(text, separator=None):
    """IIS and VPC flow logs: a header names the space separated columns."""
    header = None
    for line in text.splitlines():
        if line.startswith("#Fields:"):
            header = line[8:].split()
        elif line.startswith("version account-id"):
            header = line.split()
        elif line.strip() and not line.startswith("#"):
            values = line.split()
            record = {"_raw": line}
            if header and len(header) == len(values):
                record |= {k: v for k, v in zip(header, values) if v != "-"}
            yield record


def iis(text):
    names = {"cs(User-Agent)": "cs-user-agent", "cs(Referer)": "cs-referer", "c-ip": "src_ip",
             "s-ip": "dst_ip"}
    for r in w3c(text):
        r = {names.get(k, k): v for k, v in r.items()}
        if "date" in r and "time" in r:
            r["_time"] = f"{r.pop('date')}T{r.pop('time')}Z"
        if "cs-uri-stem" in r:
            query = r.get("cs-uri-query")
            r["cs-uri"] = r["cs-uri-stem"] + (f"?{query}" if query else "")
        if "cs-user-agent" in r:
            r["cs-user-agent"] = r["cs-user-agent"].replace("+", " ")
        yield r


# --- Windows and Sysmon XML -------------------------------------------------

def _local(tag):
    return tag.rsplit("}", 1)[-1]


def event_xml(text):
    """One <Event> element as a flat record with Sigma's field names."""
    root = ET.fromstring(re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", text))
    record, unnamed = {}, []
    for section in root:
        name = _local(section.tag)
        if name == "System":
            for item in section:
                tag = _local(item.tag)
                if tag == "Provider":
                    record["Provider_Name"] = item.get("Name")
                elif tag == "TimeCreated":
                    record["@timestamp"] = item.get("SystemTime")
                elif tag in ("EventID", "Channel", "Computer", "Level", "Keywords"):
                    record[tag] = item.text
        elif name in ("EventData", "UserData"):
            for item in section.iter():
                if len(item) or item is section:
                    continue
                key = item.get("Name") or _local(item.tag)
                if key == "Data":
                    unnamed.append(item.text or "")
                elif item.text is not None:
                    record[key] = item.text
        elif name == "RenderingInfo":
            for item in section:
                if _local(item.tag) == "Message" and item.text:
                    record["Message"] = item.text
    if unnamed:
        record["Data"] = "\n".join(unnamed)
    return record


def windows_xml(text):
    for match in re.finditer(r"<Event[ >].*?</Event>", text, re.S):
        try:
            yield event_xml(match[0])
        except ET.ParseError:
            yield {"_raw": match[0]}


# Section headings of Security event messages and the prefix Sigma fields use.
_SECTIONS = {
    "subject": "Subject", "creator subject": "Subject", "target subject": "Target",
    "new logon": "Target", "account for which logon failed": "Target",
    "target account": "Target", "new account": "Target", "member": "Member",
    "group": "Target", "account information": "Target",
    "account whose credentials were used": "Target",
}
_NAMES = {
    "new process name": "NewProcessName", "new process id": "NewProcessId",
    "creator process id": "ProcessId", "creator process name": "ParentProcessName",
    "process command line": "CommandLine", "process name": "ProcessName",
    "caller process name": "ProcessName", "process id": "ProcessId",
    "logon type": "LogonType", "source network address": "IpAddress",
    "client address": "IpAddress", "source port": "IpPort", "client port": "IpPort",
    "workstation name": "WorkstationName", "logon process": "LogonProcessName",
    "authentication package": "AuthenticationPackageName", "status": "Status",
    "failure code": "Status", "result code": "Status", "sub status": "SubStatus",
    "service name": "ServiceName", "service file name": "ImagePath",
    "service type": "ServiceType", "service start type": "StartType",
    "ticket encryption type": "TicketEncryptionType", "ticket options": "TicketOptions",
    "object name": "ObjectName", "object type": "ObjectType", "share name": "ShareName",
    "relative target name": "RelativeTargetName", "accesses": "AccessList",
    "access mask": "AccessMask", "task name": "TaskName", "task content": "TaskContent",
    "privileges": "PrivilegeList", "source address": "SourceAddress",
    "destination address": "DestAddress", "destination port": "DestPort",
    "application name": "Application",
}
_ACCOUNT = {"account name": "UserName", "account domain": "DomainName",
            "security id": "UserSid", "logon id": "LogonId", "group name": "UserName",
            "supplied realm name": "DomainName", "user id": "UserSid"}


def windows_text(text):
    """Splunk's WinEventLog text: key=value lines, then the rendered message."""
    head, _, message = text.partition("Message=")
    keys = dict(re.findall(r"^(\w+)=(.*?)\s*$", head, re.M))
    record = {"EventID": keys.get("EventCode"), "Channel": keys.get("LogName"),
              "Computer": keys.get("ComputerName"), "Provider_Name": keys.get("SourceName"),
              "Message": message}
    if record["Provider_Name"] == "Microsoft Windows security auditing.":
        record["Provider_Name"] = "Microsoft-Windows-Security-Auditing"
    section = ""
    for line in message.splitlines():
        match = re.match(r"\s*([^:]{2,60}):\s*(.*?)\s*$", line)
        if not match:
            continue
        label, value = match[1].strip().lower(), match[2]
        if not value:
            section = _SECTIONS.get(label, "")
        elif label in _ACCOUNT and section:
            record.setdefault(section + _ACCOUNT[label], value)
        elif label in _NAMES:
            record.setdefault(_NAMES[label], value)
    yield record


# --- security products ------------------------------------------------------

def cef(text):
    for line in text.splitlines():
        parts = re.split(r"(?<!\\)\|", line[line.find("CEF:"):], maxsplit=7)
        if len(parts) < 8:
            yield {"_raw": line}
            continue
        fields = dict(re.findall(r"(\w+)=(.*?)(?=\s+\w+=|$)", parts[7]))
        names = ("vendor", "product", "version", "signature", "name", "severity")
        yield {"_raw": line, **dict(zip(names, parts[1:7])), **fields, "action": fields.get("act")}


def leef(text):
    for line in text.splitlines():
        parts = line[line.find("LEEF:"):].split("|", 5)
        if len(parts) < 6:
            yield {"_raw": line}
            continue
        fields = dict(p.split("=", 1) for p in parts[5].split("\t") if "=" in p)
        yield {"_raw": line, "event": parts[4], **fields}


def panos(text):
    common = ["", "receive_time", "serial", "log_type", "subtype", "", "generated_time",
              "src_ip", "dst_ip", "nat_src", "nat_dst", "rule", "user", "dst_user", "app",
              "vsys", "from_zone", "to_zone", "in_interface", "out_interface", "log_action",
              "", "session", "repeat", "src_port", "dst_port", "", "", "flags", "protocol",
              "action"]
    for row in csv.reader(io.StringIO(text)):
        if row:
            record = {k: v for k, v in zip(common, row) if k and v}
            yield {"_raw": ",".join(row), **record, "_time": record.get("generated_time")}


_ASA = re.compile(r"from (?:\w+:)?(?P<src_ip>[\d.]+)[/(](?P<src_port>\d+)\)? to (?:\w+:)?(?P<dst_ip>[\d.]+)[/(](?P<dst_port>\d+)")
_ARROW = re.compile(r"(?P<src_ip>[\d.]+)[/:](?P<src_port>\d+)\s*->\s*(?P<dst_ip>[\d.]+)[/:](?P<dst_port>\d+)")


def _pattern(*patterns):
    def parse(text):
        for line in text.splitlines():
            if line.strip():
                match = next(filter(None, (p.search(line) for p in patterns)), None)
                yield {"_raw": line, **(match.groupdict() if match else {})}
    return parse


asa = _pattern(_ASA)
juniper = _pattern(_ARROW)
snort = _pattern(re.compile(
    r"\[(?P<signature_id>[\d:]+)\] (?P<signature>.*?) \[\*\*\].*?\{(?P<proto>\w+)\} " + _ARROW.pattern))
haproxy = _pattern(re.compile(
    r': (?P<src_ip>[\d.]+):\d+ .*? \d[\d/+]* (?P<sc_status>\d{3}) .*"(?P<method>[A-Z]+) (?P<uri>\S+)'))
alb = _pattern(re.compile(
    r'^\S+ (?P<_time>\S+) \S+ (?P<src_ip>[\d.]+):\d+ .*?(?P<sc_status>\d{3}) \S+ \d+ \d+ "(?P<method>\w+) (?P<uri>\S+) [^"]*" "(?P<agent>[^"]*)"'))


def _web(parser):
    names = {"sc_status": "sc-status", "method": "cs-method", "uri": "cs-uri", "agent": "cs-user-agent"}
    return lambda text: ({names.get(k, k): v for k, v in r.items()} for r in parser(text))


def traefik(text):
    for r in json_records(text):
        yield {**r, "src_ip": r.get("ClientHost"), "cs-method": r.get("RequestMethod"),
               "cs-uri": r.get("RequestPath"), "sc-status": r.get("DownstreamStatus"),
               "cs-host": r.get("RequestHost"), "cs-user-agent": r.get("request_User-Agent"),
               "_time": r.get("StartUTC") or r.get("time")}


def zeek(text):
    """Zeek logs, either JSON or tab separated with a #fields header."""
    header, path = None, None
    for line in text.splitlines():
        if line.startswith("#fields"):
            header = line.split("\t")[1:]
        elif line.startswith("#path"):
            path = line.split("\t")[-1]
        elif line.startswith("#") or not line.strip():
            continue
        elif line.startswith("{"):
            for record in json_line(line):
                for old in [k for k in record if k.startswith("id_")]:
                    record["id." + old[3:]] = record.pop(old)
                yield {**record, "_service": record.pop("@stream", None)}
        elif header:
            values = zip(header, line.split("\t"))
            yield {**{k: v for k, v in values if v not in ("-", "(empty)")}, "_service": path}


def stream_http(text):
    for r in json_line(text):
        yield {**r, "src_ip": r.get("src_ip"), "dst_ip": r.get("dest_ip"),
               "cs-method": r.get("http_method"), "cs-uri": r.get("uri"),
               "sc-status": r.get("status"), "cs-host": r.get("site"),
               "cs-user-agent": r.get("http_user_agent"), "cs-referer": r.get("http_referrer"),
               "_time": r.get("timestamp") or r.get("endtime")}


def stream_dns(text):
    for r in json_line(text):
        yield {**r, "query": r.get("query"), "record_type": r.get("query_type"),
               "answer": r.get("host_addr") or r.get("answer"), "dst_ip": r.get("dest_ip"),
               "_time": r.get("timestamp") or r.get("endtime")}


def stream_flow(text):
    for r in json_line(text):
        yield {**r, "dst_ip": r.get("dest_ip"), "dst_port": r.get("dest_port"),
               "_time": r.get("timestamp") or r.get("endtime")}


def defender(text):
    for r in json_records(text):
        yield {**r.get("properties", {}), **r} if isinstance(r.get("properties"), dict) else r


def sentinel(text):
    """Microsoft Sentinel exports that wrap the original event in a column."""
    for r in json_records(text):
        body = r.get("EventData") or r.get("SyslogMessage")
        if isinstance(body, str) and "<Event" in body:
            if body.lstrip().startswith("<EventData"):
                body = f"<Event>{body}</Event>"
            try:
                record = event_xml(body[body.index("<Event"):body.rindex(">") + 1])
            except (ET.ParseError, ValueError):
                record = {}
            names = {"EventID": "EventID", "Channel": "Channel", "Computer": "Computer",
                     "TimeGenerated": "@timestamp"}
            for old, new in names.items():
                if not record.get(new) and r.get(old):
                    record[new] = r[old]
            yield record
        elif isinstance(r.get("SyslogMessage"), str):
            yield {"_raw": r["SyslogMessage"], "_time": r.get("TimeGenerated"), "_host": r.get("Computer")}
        else:
            yield r


# --- which parser reads what -------------------------------------------------

# Splunk sourcetype (regex) -> source, service, parser. First match wins.
SOURCETYPES = [(re.compile(p, re.I), *rest) for p, *rest in [
    (r"XmlWinEventLog", "windows", None, windows_xml),
    (r"WinEventLog|MSExchange:Management", "windows", None, windows_text),
    (r"sysmon.?linux", "linux", "sysmon", windows_xml),
    (r"auditd|linux[:_]audit", "linux", "auditd", lines),
    (r"linux_secure", "linux", "auth", lines),
    (r"linux_messages|syslog$|^(cron|dmesg|bootstrap|alternatives|bash_history|unix)", "linux", "syslog", lines),
    (r"osquery", "osquery", None, json_records),
    (r"aws:cloudtrail", "aws", "cloudtrail", json_records),
    (r"aws:cloudwatchlogs:vpcflow", "aws", "vpcflow", lines),
    (r"^aws|guardduty", "aws", None, json_records),
    (r"azure:monitor:aad|ms:aad", "azure", None, json_records),
    (r"^azure|mscs:azure", "azure", "activitylogs", json_records),
    (r"^(o365|ms:o365)", "m365", "audit", json_records),
    (r"OktaIM2", "okta", "okta", json_records),
    (r"^(gws|gsuite|google)", "gcp", "google_workspace", json_records),
    (r"cisco:duo", "duo", None, json_records),
    (r"cisco:(asa|ios)", "cisco", "syslog", asa),
    (r"cisco:evm", "cisco_evm", None, json_records),
    (r"^cisco", "cisco", None, json_records),
    (r"crowdstrike", "crowdstrike", None, json_records),
    (r"suricata", "suricata", None, json_records),
    (r"stream:http", "webserver", "stream", stream_http),
    (r"stream:dns", "dns", "stream", stream_dns),
    (r"^stream:", "firewall", "stream", stream_flow),
    (r"(zeek|bro):(\w+)", "zeek", None, zeek),
    (r"fgt_|fortigate", "fortigate", None, key_values),
    (r"^pan[:_]", "paloalto", None, panos),
    (r"iis", "webserver", "iis", iis),
    (r"apache:error|nginx:plus:error", "webserver", "error", lines),
    (r"access|nginx|apache", "webserver", None, lines),
    (r"vmw", "vmware", None, lines),
    (r"symantec", "symantec", None, lines),
    (r"json", "other", None, json_records),
]]


def for_sourcetype(sourcetype):
    for pattern, source, service, parser in SOURCETYPES:
        if pattern.search(sourcetype):
            return source, service, parser
    return "other", re.sub(r"\W+", "_", sourcetype.lower()).strip("_") or None, lines


# Folder of security-log-samples -> source, service, parser.
SAMPLES = {
    "apache-error": ("webserver", "error", lines),
    "auditd": ("linux", "auditd", lines),
    "auth-log": ("linux", "auth", lines),
    "aws-alb": ("webserver", "alb", _web(alb)),
    "aws-s3-access": ("aws", "s3access", lines),
    "azure-activity": ("azure", "activitylogs", json_records),
    "azure-ad-signin": ("azure", "signinlogs", json_records),
    "cef": ("cef", None, cef),
    "cisco-asa": ("cisco", "syslog", asa),
    "cloudtrail": ("aws", "cloudtrail", json_records),
    "ecs": ("firewall", "ecs", json_records),
    "evtx": ("windows", None, windows_xml),
    "f5-asm": ("f5", None, key_values),
    "fortigate": ("fortigate", None, key_values),
    "gcp-audit": ("gcp", "audit", json_records),
    "generic-csv": ("application", "csv", csv_records),
    "github-audit": ("github", "audit", json_records),
    "google-workspace": ("gcp", "google_workspace", json_records),
    "haproxy": ("webserver", "haproxy", _web(haproxy)),
    "iis": ("webserver", "iis", iis),
    "juniper-srx": ("juniper", None, juniper),
    "k8s-audit": ("kubernetes", "audit", json_records),
    "leef": ("leef", None, leef),
    "m365": ("m365", "audit", json_records),
    "mysql": ("database", "mysql", lines),
    "nginx": ("webserver", "nginx", lines),
    "nginx-error": ("webserver", "error", lines),
    "okta": ("okta", "okta", json_records),
    "panos": ("paloalto", None, panos),
    "postgresql": ("database", "postgresql", csv_records),
    "snort": ("snort", None, snort),
    "syslog": ("linux", "syslog", lines),
    "sysmon": ("windows", None, windows_xml),
    "traefik": ("webserver", "traefik", traefik),
    "vpc-flow": ("aws", "vpcflow", w3c),
    "zeek": ("zeek", None, zeek),
}


def for_sample(folder, filename):
    if folder in SAMPLES:
        return SAMPLES[folder]
    if folder.startswith("aws-"):
        return "aws", folder[4:], json_records
    return folder, None, json_records if filename.endswith(".json") else lines
