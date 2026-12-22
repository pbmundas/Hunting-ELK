"""Convert every rule in a SigmaHQ checkout to Kibana detection rules.

Usage: convert.py <sigma checkout> <ATT&CK STIX file> <output directory>
Writes rules.ndjson and report.json (including every rule that was skipped).
"""

import collections
import functools
import json
import pathlib
import re
import sys

from sigma.backends.elasticsearch.elasticsearch_esql import ESQLBackend
from sigma.backends.elasticsearch.elasticsearch_lucene import LuceneBackend
from sigma.collection import SigmaCollection
from sigma.data import mitre_attack
from sigma.pipelines.common import windows_logsource_mapping
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import (
    AddConditionTransformation,
    ConvertTypeTransformation,
    FieldFunctionTransformation,
)
from sigma.types import SigmaRegularExpression

from hunting import logsources as ls

RULE_DIRS = {
    "rules": "Generic",
    "rules-emerging-threats": "Emerging Threats",
    "rules-threat-hunting": "Threat Hunting",
    "rules-compliance": "Compliance",
    "rules-dfir": "DFIR",
}
RISK = {"informational": 5, "low": 21, "medium": 47, "high": 73, "critical": 99}


def lowercase_regex(pattern):
    """Lowercase a regex but leave escapes such as \\W or \\S alone."""
    return re.sub(
        r"\\.|[^\\]+", lambda m: m[0] if m[0][0] == "\\" else m[0].lower(),
        pattern, flags=re.S,
    )


class HuntingBackend(LuceneBackend):
    """Lucene backend for the field types defined in hunting/templates.py."""

    def convert_condition_field_eq_val_cidr(self, cond, state):
        # Windows address fields hold strings such as "-", so they are keywords
        # with an ip sub-field.
        if cond.field.startswith("winlog.event_data."):
            cond.field += ".ip"
        return super().convert_condition_field_eq_val_cidr(cond, state)

    unbound_value_re_expression = "message_search:/{value}/"

    def convert_condition_val_str(self, cond, state):
        # message_search holds lower case only and has no normalizer.
        return super().convert_condition_val_str(cond, state).lower()

    # Fields are indexed in lower case, so there is no need to expand "a" to "[aA]".
    re_native_ignore_case = True

    def convert_value_re(self, r, state):
        # Lucene has no word boundary or newline escape. A boundary becomes "one
        # non-word character", which only misses matches at the very start or
        # end of a value.
        adapted = {r"\b": "[^a-zA-Z0-9_]", r"\n": "\n"}
        pattern = re.sub(
            r"\\.", lambda m: adapted.get(m[0], m[0]), str(r.regexp), flags=re.S
        )
        # Wide ranges such as .{2,128} exceed Elasticsearch's complexity limit, so
        # they lose their upper bound.
        pattern = re.sub(
            r"\{(\d+),(\d+)\}",
            lambda m: f"{{{m[1]},}}" if int(m[2]) >= 32 else m[0], pattern,
        )
        r = SigmaRegularExpression(pattern, r.flags)
        # Keywords are indexed in lower case, and Lucene does not normalize
        # regular expressions.
        return lowercase_regex(super().convert_value_re(r, state))


@functools.cache
def backends(product, category, service):
    conditions, fields = {}, {}
    prefix = ls.source_name(product, category, service)
    if product == "windows":
        prefix, fields = "winlog.event_data", ls.WINDOWS_FIELDS
        conditions = dict(ls.WINDOWS_CATEGORIES.get(category, {}))
        if service in windows_logsource_mapping:
            conditions["Channel"] = windows_logsource_mapping[service]
    elif product in ("linux", "macos") and category in ls.HOST_CATEGORIES:
        fields = ls.HOST_FIELDS
        conditions = {"event.category": ls.HOST_CATEGORIES[category]}
    elif product in ("linux", "macos"):
        fields = ls.HOST_FIELDS
        prefix = service or product
    elif category in ls.CATEGORY_FIELDS:
        fields = ls.CATEGORY_FIELDS[category]
    elif product == "zeek" and service:
        conditions = {"event.dataset": f"zeek.{service}"}
    elif ls.stream_name(product, category, service) in ("network", "edr"):
        # Several products share this stream, and keyword rules name no field.
        conditions = {"event.dataset": f"{prefix}*"}

    def rename(field):
        if field is None:
            return None
        if field in fields:
            return fields[field]
        if field.startswith(("event.", prefix + ".")) or field == "destination.port":
            return field
        return f"{prefix}.{field}"

    def pipeline(*extra):
        steps = [FieldFunctionTransformation({}, rename), *extra]
        if conditions:
            steps.insert(0, AddConditionTransformation(dict(conditions)))
        return ProcessingPipeline(items=[ProcessingItem(step) for step in steps])

    # ES|QL is strictly typed: keyword fields cannot be compared to numbers.
    return (
        HuntingBackend(pipeline()),
        ESQLBackend(pipeline(ConvertTypeTransformation("str"))),
    )


def threat(tags):
    """Kibana ATT&CK blocks, pairing each technique with its real tactics."""
    ids = {n: i for i, n in mitre_attack.mitre_attack_tactics.items()}
    techniques = mitre_attack.mitre_attack_techniques
    tactics_of = mitre_attack.mitre_attack_techniques_tactics_mapping
    tagged = [t.name.replace("_", "-").lower() for t in tags if t.namespace == "attack"]
    rule_tactics = [t for t in tagged if t in ids]
    blocks = {t: {} for t in rule_tactics}
    for tag in tagged:
        tid = tag.upper()
        if not re.fullmatch(r"T\d{4}(\.\d{3})?", tid) or tid not in techniques:
            continue
        parent = tid[:5]
        if parent not in techniques:
            continue
        own = tactics_of.get(tid, [])
        for tactic in [t for t in own if t in rule_tactics] or own[:1]:
            tech = blocks.setdefault(tactic, {}).setdefault(parent, {})
            if tid != parent:
                tech[tid] = techniques[tid]

    def link(kind, i):
        return f"https://attack.mitre.org/{kind}/{i.replace('.', '/')}/"

    return [
        {
            "framework": "MITRE ATT&CK",
            "tactic": {
                "id": ids[tactic],
                "name": tactic.replace("-", " ").title().replace(" And ", " and "),
                "reference": link("tactics", ids[tactic]),
            },
            "technique": [
                {
                    "id": i, "name": techniques[i],
                    "reference": link("techniques", i),
                    "subtechnique": [
                        {"id": s, "name": n, "reference": link("techniques", s)}
                        for s, n in subs.items()
                    ],
                }
                for i, subs in techs.items()
            ],
        }
        for tactic, techs in blocks.items()
    ]


def field_modifiers(path):
    """Field expressions such as ``User|fieldref`` used in a rule file."""
    return re.findall(r"^\s*(?:- )?([\w.\-]+\|[\w|]+):", path.read_text(), re.M)


def convert(rule, group, path):
    src = rule.logsource
    key = (src.product, src.category, src.service)
    index = f"hunting-{ls.stream_name(*key)}"
    lucene, esql = backends(*key)
    if any("fieldref" in q for q in field_modifiers(path)):
        # Only ES|QL can compare two fields.
        (query,) = esql.convert_rule(rule)
        query = query.replace("from *", f"from {index}", 1)
        search = {"type": "esql", "language": "esql", "query": query}
    else:
        query = " OR ".join(f"({q})" for q in lucene.convert_rule(rule))
        search = {
            "type": "query", "language": "lucene", "query": query, "index": [index],
        }
    level = rule.level.name.lower() if rule.level else "medium"
    status = rule.status.name.lower() if rule.status else "unknown"
    source = f"https://github.com/SigmaHQ/sigma/blob/master/{group[1]}"
    return {
        # Prefixed because a few Sigma ids are also used by Elastic's own rules.
        "rule_id": f"sigma-{rule.id}",
        **search,
        "name": rule.title,
        "description": (rule.description or rule.title).strip(),
        "severity": "low" if level == "informational" else level,
        "risk_score": RISK[level],
        "author": [rule.author] if rule.author else ["SigmaHQ"],
        "license": rule.license or "DRL-1.1",
        "references": [str(r) for r in rule.references] + [source],
        "false_positives": [str(f) for f in rule.falsepositives],
        "threat": threat(rule.tags),
        "tags": [
            "Sigma", f"Sigma: {group[0]}", f"Level: {level}", f"Status: {status}",
            f"Source: {ls.source_name(*key)}",
        ] + ([f"Category: {src.category}"] if src.category else [])
          + ([f"Service: {src.service}"] if src.service else [])
          + sorted({t.name.upper() for t in rule.tags if t.namespace == "cve"}),
        "timestamp_override": "event.ingested",
        "max_signals": 100,
    }


def main(checkout, attack, out):
    mitre_attack.set_url(attack)
    print("ATT&CK version", mitre_attack.mitre_attack_version)
    checkout, out = pathlib.Path(checkout), pathlib.Path(out)
    out.mkdir(parents=True, exist_ok=True)
    rules, skipped, seen = [], [], set()
    for folder, group in RULE_DIRS.items():
        for path in sorted((checkout / folder).rglob("*.yml")):
            rel = str(path.relative_to(checkout))
            try:
                for rule in SigmaCollection.load_ruleset([path]).rules:
                    converted = convert(rule, (group, rel), path)
                    if converted["rule_id"] in seen:
                        raise ValueError("duplicate rule id")
                    seen.add(converted["rule_id"])
                    rules.append(converted)
            except Exception as error:
                skipped.append({"rule": rel, "reason": f"{type(error).__name__}: {error}"})
    placeholders = sorted((checkout / "rules-placeholder").rglob("*.yml"))
    skipped += [
        {"rule": str(p.relative_to(checkout)),
         "reason": "Placeholder rule: needs site-specific values"}
        for p in placeholders
    ]
    with open(out / "rules.ndjson", "w") as f:
        f.writelines(json.dumps(r) + "\n" for r in rules)
    report = {
        "converted": len(rules),
        "by_source": collections.Counter(
            t for r in rules for t in r["tags"] if t.startswith("Source: ")
        ),
        "by_severity": collections.Counter(r["severity"] for r in rules),
        "skipped": skipped,
    }
    (out / "report.json").write_text(json.dumps(report, indent=2))
    print(f"Converted {len(rules)} rules, skipped {len(skipped)}")
    if not rules:
        sys.exit("No rules were converted")


if __name__ == "__main__":
    main(*sys.argv[1:4])
