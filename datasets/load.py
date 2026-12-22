"""Downloads public attack datasets and sends them to Logstash.

DATASETS selects what to load. Finished files are remembered in /data, so an
interrupted run continues where it stopped.
"""

import collections
import gzip
import http.client
import io
import json
import os
import pathlib
import re
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile

import requests
import yaml
from evtx import PyEvtxParser
from splunk_ddss_extractor.native_decoder import NativeJournalDecoder

import parsers

DATA = pathlib.Path(os.environ.get("DATA_DIR", "/data"))
LOGSTASH = os.environ.get("LOGSTASH_URL", "http://logstash:8080")
SELECTED = os.environ.get("DATASETS", "").replace(",", " ").split()
MAX_MB = float(os.environ.get("ATTACK_DATA_MAX_MB") or 10)
BATCH_BYTES = 2_000_000
TECHNIQUE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")

BOTS = "https://s3.amazonaws.com/botsdataset"
GITHUB = "https://github.com"

session = requests.Session()


# --- sending -----------------------------------------------------------------

class Sender:
    """Batches records that share a source, service and origin."""

    def __init__(self, dataset):
        self.dataset = dataset
        self.sent = 0
        self.buffers = collections.defaultdict(lambda: [[], 0])

    def add(self, source, service, record, **labels):
        key = (source, service, tuple(sorted((k, v) for k, v in labels.items() if v)))
        line = record if isinstance(record, str) else json.dumps(record, default=str)
        buffer = self.buffers[key]
        buffer[0].append(line)
        buffer[1] += len(line)
        if buffer[1] >= BATCH_BYTES:
            self.flush(key)

    def flush(self, only=None):
        for key in [only] if only else list(self.buffers):
            lines, _ = self.buffers.pop(key)
            source, service, labels = key
            headers = {"X-Dataset": self.dataset, "Content-Type": "text/plain"}
            headers |= {f"X-{k}": v.encode("ascii", "replace").decode() for k, v in labels}
            post(f"/{source}" + (f"/{service}" if service else ""), "\n".join(lines) + "\n", headers)
            self.sent += len(lines)


def post(path, body, headers):
    for attempt in range(60):
        try:
            response = session.post(LOGSTASH + path, data=body.encode(), headers=headers, timeout=300)
            if response.ok:
                return
            if response.status_code != 429:  # 429: Logstash is busy.
                sys.exit(f"Logstash answered {response.status_code}: {response.text[:300]}")
        except (requests.ConnectionError, requests.Timeout):
            pass
        time.sleep(min(2 ** attempt, 15))
    sys.exit("Logstash does not accept data")


# --- downloading ---------------------------------------------------------------

def download(url, target):
    if target.exists():
        return target
    target.parent.mkdir(parents=True, exist_ok=True)
    part = target.with_name(target.name + ".part")
    for attempt in range(4):
        try:
            with session.get(url, stream=True, timeout=120) as response:
                response.raise_for_status()
                with open(part, "wb") as f:
                    for chunk in response.iter_content(1 << 20):
                        f.write(chunk)
            part.rename(target)
            return target
        except (requests.RequestException, http.client.HTTPException) as error:
            print(f"  retrying {url}: {error}", flush=True)
            time.sleep(5 * (attempt + 1))
    raise RuntimeError(f"could not download {url}")


def repository(name):
    """Downloads and unpacks the default branch of a GitHub repository."""
    folder = DATA / name.split("/")[1]
    if not folder.exists():
        archive = download(f"https://codeload.github.com/{name}/tar.gz/HEAD", DATA / "repo.tar.gz")
        temporary = folder.with_name(folder.name + ".part")
        with tarfile.open(archive) as tar:
            for member in tar:
                member.name = member.name.partition("/")[2]
                if member.name and (member.isfile() or member.isdir()):
                    tar.extract(member, temporary, filter="data")
        archive.unlink()
        temporary.rename(folder)
    return folder


def lfs_urls(repo, pointers):
    """Asks GitHub where the large files behind LFS pointers are."""
    urls = {}
    for start in range(0, len(pointers), 100):
        response = session.post(
            f"{GITHUB}/{repo}.git/info/lfs/objects/batch",
            data=json.dumps({
                "operation": "download", "transfers": ["basic"],
                "objects": [{"oid": o, "size": s} for o, s in pointers[start:start + 100]],
            }),
            headers={"Accept": "application/vnd.git-lfs+json",
                     "Content-Type": "application/vnd.git-lfs+json"},
            timeout=120,
        )
        response.raise_for_status()
        for item in response.json()["objects"]:
            if "actions" in item:
                urls[item["oid"]] = item["actions"]["download"]["href"]
    return urls


# --- progress --------------------------------------------------------------------

class Done:
    def __init__(self, dataset):
        self.path = DATA / f"{dataset}.done"
        self.names = set(self.path.read_text().splitlines()) if self.path.exists() else set()

    def add(self, name):
        self.names.add(name)
        with open(self.path, "a") as f:
            f.write(name + "\n")


def technique_of(*texts):
    match = TECHNIQUE.search(" ".join(t for t in texts if t))
    return match[0] if match else None


# --- datasets ----------------------------------------------------------------------

def security_datasets(send, done):
    root = repository("OTRF/Security-Datasets") / "datasets"
    techniques = {}
    for path in (root / "atomic/_metadata").glob("*.y*ml"):
        meta = yaml.safe_load(path.read_text())
        for mapping in meta.get("attack_mappings") or []:
            sub = mapping.get("sub-technique")
            name = str(mapping.get("technique")) + (f".{sub}" if sub else "")
            for item in meta.get("files") or []:
                techniques.setdefault(str(item.get("link")).rsplit("/", 1)[-1], name)
    for path in sorted(p for p in root.rglob("*") if p.suffix.lower() in (".zip", ".gz")):
        name = str(path.relative_to(root))
        if name in done.names:
            continue
        labels = {"scenario": name.rsplit(".", 1)[0].removesuffix(".tar"),
                  "technique": techniques.get(path.name)}
        try:
            for member, stream in archive_members(path):
                # macOS file attributes, and Zeek's list of its own scripts.
                if member.rpartition("/")[2].startswith(("._", "loaded_scripts")):
                    continue
                load_security_dataset(send, name, member, stream, labels)
        except RuntimeError as error:  # Password protected captures.
            print(f"  skipped {name}: {error}", flush=True)
        send.flush()
        done.add(name)


def archive_members(path):
    if path.suffix.lower() == ".zip":
        with zipfile.ZipFile(path) as archive:
            for info in archive.infolist():
                if not info.is_dir():
                    with archive.open(info) as stream:
                        yield info.filename, stream
    else:
        with tarfile.open(path) as archive:
            for member in archive:
                if member.isfile():
                    yield member.name, archive.extractfile(member)


def load_security_dataset(send, archive, member, stream, labels):
    suffix = member.rsplit(".", 1)[-1].lower()
    if suffix not in ("json", "log", "csv"):
        return
    text = io.TextIOWrapper(stream, encoding="utf-8", errors="replace")
    if "zeek" in archive:
        for record in parsers.zeek(text.read()):
            send.add("zeek", None, record, **labels)
    elif "/linux/" in archive:
        for record in parsers.lines(text.read()):
            send.add("linux", "auditd", record, **labels)
    elif "/aws/" in archive:
        parser = parsers.csv_records if suffix == "csv" else parsers.json_records
        for record in parser(text.read()):
            send.add("aws", "cloudtrail", record, **labels)
    elif "GoldenSAML" in archive or "Log4Shell" in archive:
        source, service = {
            "AADAuditEvents": ("azure", "auditlogs"), "OfficeActivity": ("m365", "audit"),
            "Microsoft365": ("mdatp", None), "syslog_": ("linux", "syslog"),
            "vminsights": ("firewall", "vminsights"),
        }.get(next((k for k in ("AADAuditEvents", "OfficeActivity", "Microsoft365", "syslog_",
                                "vminsights") if k in member), ""), ("windows", None))
        for record in parsers.sentinel(text.read()):
            send.add(source, service, record, **labels)
    else:
        for line in text:  # Up to 1.7 GB, already one flat event per line.
            if line.strip():
                send.add("windows", None, line.strip(), **labels)


def attack_data(send, done):
    repo = "splunk/attack_data"
    root = repository(repo)
    sourcetypes = {}
    for path in (root / "datasets").rglob("*.yml"):
        try:
            meta = yaml.safe_load(path.read_text(errors="replace"))
        except yaml.YAMLError:
            continue
        if not isinstance(meta, dict):
            continue
        names = meta.get("sourcetypes") or []
        for item in meta.get("datasets") or meta.get("dataset") or []:
            if isinstance(item, dict) and item.get("path"):
                sourcetypes[item["path"].strip("/")] = item.get("sourcetype") or ""
            elif isinstance(item, str) and len(names) == 1:
                sourcetypes["datasets/" + item.partition("/datasets/")[2]] = names[0]
    files, pointers = [], []
    for path in sorted((root / "datasets").rglob("*")):
        name = str(path.relative_to(root))
        if not path.is_file() or path.suffix not in (".log", ".json", ".ndjson", ".txt", ".csv"):
            continue
        if name in done.names:
            continue
        with open(path, "rb") as f:
            head = f.read(300)
        oid = None
        if head.startswith(b"version https://git-lfs"):
            oid = re.search(rb"sha256:(\w+)", head)[1].decode()
            size = int(re.search(rb"size (\d+)", head)[1])
            if size > MAX_MB * 1e6:
                continue
            pointers.append((oid, size))
        files.append((name, path, oid))
    print(f"  {len(files)} files up to {MAX_MB:g} MB", flush=True)
    urls, problem = {}, None
    try:
        urls = lfs_urls(repo, pointers)
    except requests.RequestException as error:
        problem = f"GitHub did not offer the large files: {error}"
    missing = 0
    for name, path, oid in files:
        if oid and oid not in urls:
            missing += 1
            continue
        if oid:
            large = download(urls[oid], DATA / "attack_data.tmp")
            text = large.read_text(errors="replace")
            large.unlink()
        else:
            text = path.read_text(errors="replace")
        source, service, parser = parsers.for_sourcetype(sourcetypes.get(name) or guess(name, text))
        labels = {"scenario": name.removeprefix("datasets/"), "technique": technique_of(name)}
        for record in parser(text):
            send.add(source, service, record, **labels)
        send.flush()
        done.add(name)
    if missing:
        raise RuntimeError(f"{missing} files were not available. {problem or ''}")


def guess(name, text):
    """Sourcetype for files that no metadata describes."""
    if "<Event" in text[:500]:
        return "sysmon:linux" if "Linux-Sysmon" in text[:3000] else "XmlWinEventLog"
    if "type=" in text[:60] and "msg=audit(" in text[:200]:
        return "auditd"
    for word in ("cloudtrail", "suricata", "zeek", "okta", "o365", "crowdstrike", "osquery"):
        if word in name.lower():
            return {"cloudtrail": "aws:cloudtrail", "o365": "o365:", "okta": "OktaIM2",
                    "zeek": "zeek:json"}.get(word, word)
    return "json" if text.lstrip()[:1] in ("{", "[") else "unknown"


def security_log_samples(send, done):
    root = repository("logtriage-cyber/security-log-samples") / "samples"
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        folder, verdict, _ = path.relative_to(root).parts
        name = str(path.relative_to(root))
        if name in done.names:
            continue
        source, service, parser = parsers.for_sample(folder, path.name)
        for record in parser(path.read_text(errors="replace")):
            send.add(source, service, record, scenario=name, verdict=verdict)
        send.flush()
        done.add(name)


def splunk_events(send, events, scenario):
    """Events exported from Splunk: raw text, sourcetype, host and time."""
    for raw, sourcetype, host, when in events:
        source, service, parser = parsers.for_sourcetype(sourcetype)
        records = list(parser(raw))
        if all(r.keys() == {"_raw"} for r in records):
            records = [{"_raw": raw}]  # Splunk already split events; keep all lines together.
        for record in records:
            record.setdefault("_host", host)
            if "@timestamp" not in record:
                record["_time"] = when
            send.add(source, service, record, scenario=scenario)


def bots_archive(url):
    """BOTS as Splunk index buckets. Each bucket holds its raw events in a journal."""
    def load(send, done):
        name = send.dataset
        archive = download(url, DATA / f"{name}.tgz")
        with tarfile.open(archive, "r|gz") as tar:
            for member in tar:
                if not member.name.endswith("/rawdata/journal.gz") or member.name in done.names:
                    continue
                bucket = member.name.split("/")[-3]
                if bucket.startswith("DISABLED"):  # Splunk does not search these either.
                    continue
                print(f"  {bucket}", flush=True)
                with gzip.open(tar.extractfile(member)) as journal:
                    splunk_events(send, journal_events(journal, bucket), name)
                send.flush()
                done.add(member.name)
        archive.unlink()
    return load


def journal_events(journal, bucket):
    decoder = NativeJournalDecoder(journal)
    while decoder.scan():
        event = decoder.get_event()
        yield (event["event"], strip_key(event["sourcetype"]), strip_key(event["host"]),
               event["time"])
    if decoder.err():
        print(f"  {bucket}: stopped early: {decoder.err()}", flush=True)


def strip_key(value):
    return str(value or "").partition("::")[2]


def evtx_files(repo):
    def load(send, done):
        root = repository(repo)
        for path in sorted(root.rglob("*.evtx")):
            name = str(path.relative_to(root))
            if name in done.names:
                continue
            labels = {"scenario": name.removesuffix(".evtx"), "technique": technique_of(name.upper())}
            try:
                for record in PyEvtxParser(str(path)).records_json():
                    send.add("windows", None, record["data"].replace("\n", " "), **labels)
            except (RuntimeError, OSError) as error:
                print(f"  damaged file {name}: {error}", flush=True)
            send.flush()
            done.add(name)
    return load


def pcap_attack(send, done):
    root = repository("sbousseaden/PCAP-ATTACK")
    captures = [(p, str(p.relative_to(root))) for p in sorted(root.rglob("*.pcap*"))]
    for path, name in captures:
        if name in done.names:
            continue
        with tempfile.TemporaryDirectory() as folder:
            result = subprocess.run(
                ["zeek", "-C", "-r", str(path.resolve()), "LogAscii::use_json=T", "local"],
                cwd=folder, capture_output=True, text=True, timeout=600,
            )
            if result.returncode:
                print(f"  Zeek could not read {name}: {result.stderr[-300:]}", flush=True)
            for log in sorted(pathlib.Path(folder).glob("*.log")):
                if log.stem in ("loaded_scripts", "packet_filter", "stats", "telemetry"):
                    continue
                for record in parsers.zeek(log.read_text(errors="replace")):
                    record["_service"] = log.stem
                    send.add("zeek", None, record, scenario=name.rsplit(".", 1)[0])
        send.flush()
        done.add(name)


LOADERS = {
    "security-log-samples": security_log_samples,
    "evtx-attack-samples": evtx_files("sbousseaden/EVTX-ATTACK-SAMPLES"),
    "evtx-to-mitre-attack": evtx_files("mdecrevoisier/EVTX-to-MITRE-Attack"),
    "pcap-attack": pcap_attack,
    "attack-data": attack_data,
    "botsv1": bots_archive(f"{BOTS}/botsv1/botsv1-attack-only.tgz"),
    "botsv2": bots_archive(f"{BOTS}/botsv2/botsv2_data_set_attack_only.tgz"),
    "botsv3": bots_archive(f"{BOTS}/botsv3/botsv3_data_set.tgz"),
    "security-datasets": security_datasets,
}


def main():
    # BOTS v2 is a 3.4 GB download, so it has to be asked for.
    selected = SELECTED or [name for name in LOADERS if name != "botsv2"]
    unknown = set(selected) - set(LOADERS)
    if unknown:
        sys.exit(f"Unknown dataset: {', '.join(sorted(unknown))}. Known: {', '.join(LOADERS)}")
    DATA.mkdir(parents=True, exist_ok=True)
    failed = []
    for name in selected:
        started = time.time()
        send = Sender(name)
        print(f"{name}: loading", flush=True)
        try:
            LOADERS[name](send, Done(name))
            send.flush()
        except (requests.RequestException, RuntimeError, OSError) as error:
            failed.append(name)
            print(f"{name}: failed: {error}", flush=True)
        print(f"{name}: sent {send.sent} events in {time.time() - started:.0f} s", flush=True)
    if failed:
        sys.exit(f"Not complete: {', '.join(failed)}. Run again to continue.")


if __name__ == "__main__":
    main()
