"""Elasticsearch objects: ingest pipeline, index template, role and user."""

KEYWORD = {"type": "keyword", "normalizer": "lowercase", "ignore_above": 32766}
IP = {"type": "ip", "ignore_malformed": True}
LONG = {"type": "long", "ignore_malformed": True}
DATE = {"type": "date", "ignore_malformed": True}

# Declared up front so dashboards and ES|QL rules work before any data arrives.
KEYWORD_FIELDS = """
cloud.account.id cloud.region destination.domain dns.answers.data
dns.question.name dns.question.type event.action event.category event.code
event.dataset event.outcome event.provider event.reason file.path host.name
http.request.method http.response.status_code network.initiated
labels.dataset labels.scenario labels.technique labels.verdict
network.transport process.command_line process.executable process.name
process.parent.command_line process.parent.executable process.parent.name
process.working_directory registry.path source.domain url.domain url.original
url.path url.query user.domain user.name user_agent.original
winlog.channel winlog.computer_name winlog.provider_name
winlog.event_data.CommandLine winlog.event_data.Image
winlog.event_data.LogonType winlog.event_data.OriginalFileName
winlog.event_data.ParentImage winlog.event_data.ParentUser
winlog.event_data.ProcessName winlog.event_data.Product
winlog.event_data.ScriptBlockText winlog.event_data.ServiceName
winlog.event_data.SubjectUserName winlog.event_data.TargetFilename
winlog.event_data.TargetInfo winlog.event_data.TargetServerName
winlog.event_data.TargetUserName winlog.event_data.User
aws.eventName aws.eventSource aws.requestParameters.userName
aws.responseElements.accessKey.userName aws.userIdentity.arn
""".split()

TYPED_FIELDS = {
    "@timestamp": {"type": "date"},
    "event.ingested": DATE,
    "event.created": DATE,
    "source.ip": IP,
    "source.port": LONG,
    "source.bytes": LONG,
    "destination.ip": IP,
    "destination.port": LONG,
    "destination.bytes": LONG,
    "http.response.bytes": LONG,
    "network.bytes": LONG,
    "process.pid": LONG,
    "process.parent.pid": LONG,
    "message": KEYWORD,
    # Lower-case copy of the message for rules without field names. The wildcard
    # type answers *text* searches far faster than a keyword.
    "message_search": {"type": "wildcard"},
}


ADDRESS = {**KEYWORD, "fields": {"ip": IP}}
TYPED_FIELDS["winlog.event_data.IpAddress"] = ADDRESS


INGEST_PIPELINE = {
    "description": "Adds the arrival time and message copy that the detection rules search on",
    "processors": [
        {"set": {"field": "event.ingested", "value": "{{{_ingest.timestamp}}}"}},
        {"lowercase": {"field": "message", "target_field": "message_search",
                       "ignore_missing": True}},
    ],
}


def index_template(retention):
    return {
        "index_patterns": ["hunting-*"],
        "priority": 500,
        "data_stream": {},
        "template": {
            "lifecycle": {"data_retention": retention},
            # Documents that cannot be indexed are kept for inspection.
            "data_stream_options": {"failure_store": {"enabled": True}},
            "settings": {
                "index.number_of_replicas": 0,
                "index.refresh_interval": "5s",
                "index.final_pipeline": "hunting-ingested",
                "index.mapping.total_fields.limit": 5000,
                "index.mapping.total_fields.ignore_dynamic_beyond_limit": True,
                # Sigma keyword rules have no field name.
                "index.query.default_field": "message_search",
                # Sigma matching is case-insensitive.
                "analysis": {
                    "normalizer": {
                        "lowercase": {"type": "custom", "filter": ["lowercase"]}
                    }
                },
            },
            "mappings": {
                "_source": {"excludes": ["message_search"]},
                # Vendors use one name for a value in some events and for an object
                # in others. Flat names let "a" and "a.b" exist side by side.
                "subobjects": False,
                "date_detection": False,
                "dynamic_templates": [
                    {"addresses": {
                        "path_match": ["winlog.event_data.*Ip",
                                       "winlog.event_data.*Address"],
                        "match_mapping_type": ["string", "long"],
                        "mapping": ADDRESS,
                    }},
                    # Rules use wildcards on any vendor field, which only
                    # keywords support, so numbers become keywords as well.
                    {"keywords": {
                        "match_mapping_type": ["string", "long", "double", "boolean"],
                        "mapping": KEYWORD,
                    }},
                ],
                "properties": {**dict.fromkeys(KEYWORD_FIELDS, KEYWORD), **TYPED_FIELDS},
            },
        },
    }


LOGSTASH_ROLE = {
    "cluster": ["monitor"],
    "indices": [
        {"names": ["hunting-*"], "privileges": ["create_doc", "auto_configure"]}
    ],
}
