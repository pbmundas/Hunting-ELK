# Log sources

Sigma rules only match if an event is in the right data stream and has the expected field names.
Logstash does both, based on the name of the source.

## How the source is chosen

| Intake | Source |
|---|---|
| HTTP `:8080` | the path: `/aws/cloudtrail` is source `aws`, service `cloudtrail` |
| Files in `ingest/` | the folder: `ingest/okta/export.json` is source `okta` |
| Beats `:5044` | Winlogbeat is `windows`, Auditbeat is `linux`. For Filebeat set `fields.source` |
| Syslog `:5514` TCP and UDP | `cisco` for Cisco message formats, otherwise `linux` |

Files must end in `.json`, `.jsonl`, `.ndjson` or `.log`. JSON may be one object per line, or an
array on a single line.

```yaml
# filebeat.yml
filebeat.inputs:
  - type: filestream
    id: nginx
    paths: [/var/log/nginx/access.log]
    fields: {source: webserver}
output.logstash:
  hosts: ["hunting-elk-host:5044"]
```

Set `INGEST_BIND` in `.env` before you send logs from another machine. The intake ports have no
authentication, so allow only your own hosts in the firewall.

## Sources and field names

| Source | Expected content | Field names in rules |
|---|---|---|
| `windows` | Winlogbeat, EVTX converted to JSON, or flat JSON | `winlog.event_data.*` |
| `linux`, `macos` | Auditbeat, `audit.log`, syslog, Sysmon for Linux | ECS, and `auditd.*` |
| `webserver`, `proxy` | combined log format, Squid, or JSON with `cs-*` and `c-*` names | ECS |
| `dns`, `firewall` | JSON with `query`, `src_ip`, `dst_ip` and so on | ECS |
| `aws`, `azure`, `gcp`, `m365`, `okta`, `github`, `kubernetes`, `zeek`, `cisco` and others | native JSON of the product | `<source>.<native field>` |

For Zeek, name the log: `/zeek/dns`, `/zeek/http`, `/zeek/smb_files`.

Common ECS fields such as `source.ip`, `user.name` and `event.action` are filled for every source,
so you can pivot across sources. The mapping is in [mapping/fields.json](../mapping/fields.json);
the rule converter and Logstash both read it.

## Windows

Most rules need [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon). Process rules
also work with Security event 4688 if command line auditing is on, except for fields that only
Sysmon has. Use Winlogbeat **without** its ingest pipelines, because those rename the fields:

```yaml
# winlogbeat.yml
winlogbeat.event_logs:
  - name: Security
  - name: System
  - name: Application
  - name: Windows PowerShell
  - name: Microsoft-Windows-PowerShell/Operational
  - name: Microsoft-Windows-Sysmon/Operational
  - name: Microsoft-Windows-Windows Defender/Operational
  - name: Microsoft-Windows-TaskScheduler/Operational
output.logstash:
  hosts: ["hunting-elk-host:5044"]
```

Rules in the categories `file_access` and `file_rename` need the Microsoft-Windows-Kernel-File
provider, which Sysmon does not record.
