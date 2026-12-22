"""Tests for the dataset loader: log parsers and Git LFS downloads."""

import hashlib
import http.server
import io
import json
import pathlib
import sys
import tarfile
import threading

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).parent.parent / "datasets"))

import load  # noqa: E402
import parsers  # noqa: E402


def test_iis_uses_header_and_joins_query():
    [record] = parsers.iis(
        "#Fields: date time c-ip cs-uri-stem cs-uri-query cs(User-Agent) cs(Referer)\n"
        "2024-01-02 03:04:05 198.51.100.7 /a.aspx id=1 Mozilla/5.0+(X11) -\n"
    )
    assert record["_time"] == "2024-01-02T03:04:05Z"
    assert record["src_ip"] == "198.51.100.7"
    assert record["cs-uri"] == "/a.aspx?id=1"
    assert record["cs-user-agent"] == "Mozilla/5.0 (X11)"
    assert "cs-referer" not in record


def test_cef_keeps_spaces_in_values():
    [record] = parsers.cef("CEF:0|Acme|FW|1.0|100|Blocked|7|act=deny msg=two words src=192.0.2.1")
    assert (record["vendor"], record["signature"]) == ("Acme", "100")
    assert (record["action"], record["msg"], record["src"]) == ("deny", "two words", "192.0.2.1")


def test_malformed_lines_are_kept():
    assert list(parsers.cef("not cef")) == [{"_raw": "not cef"}]
    assert list(parsers.leef("not leef")) == [{"_raw": "not leef"}]
    assert list(parsers.json_line("{broken")) == [{"_raw": "{broken"}]


def test_windows_text_separates_subject_and_target():
    [record] = parsers.windows_text(
        "LogName=Security\nSourceName=Microsoft Windows security auditing.\nEventCode=4624\n"
        "ComputerName=dc1.example.com\nMessage=An account was successfully logged on.\n\n"
        "Subject:\n\tAccount Name:\t\tDC1$\n\n"
        "New Logon:\n\tAccount Name:\t\talice\n"
    )
    assert (record["EventID"], record["Channel"]) == ("4624", "Security")
    assert record["Provider_Name"] == "Microsoft-Windows-Security-Auditing"
    assert record["SubjectUserName"] == "DC1$"
    assert record["TargetUserName"] == "alice"


def test_multiline_splunk_event_stays_one_event():
    raw = "08/10/2016 21:40:01\nevent_status=\"0\"\nkey_path=\"HKLM\\\\run\""
    send = load.Sender("botsv1")
    load.splunk_events(send, [(raw, "WinRegistry", "we8105desk", 1470865201)], "botsv1")
    [(lines, _)] = send.buffers.values()
    [record] = map(json.loads, lines)
    assert record == {"_raw": raw, "_host": "we8105desk", "_time": 1470865201}


@pytest.fixture
def github(monkeypatch, tmp_path):
    """A local server that answers like GitHub's LFS API and object storage."""
    content = b'{"eventName": "CreateUser"}\n'
    oid = hashlib.sha256(content).hexdigest()
    received = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def reply(self, body):
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            self.reply(content)

        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            if not self.path.endswith("/info/lfs/objects/batch"):
                received.append((self.path, dict(self.headers), body.decode()))
                return self.reply(b"ok")
            objects = []
            for item in json.loads(body)["objects"]:
                if item["oid"] == oid:
                    item["actions"] = {"download": {"href": f"{base}/object"}}
                else:
                    item["error"] = {"code": 404}
                objects.append(item)
            self.reply(json.dumps({"objects": objects}).encode())

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    base = f"http://127.0.0.1:{server.server_port}"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setattr(load.session, "trust_env", False)
    monkeypatch.setattr(load, "GITHUB", base)
    monkeypatch.setattr(load, "LOGSTASH", base)
    monkeypatch.setattr(load, "DATA", tmp_path)
    yield tmp_path, oid, len(content), received
    server.shutdown()


def test_repository_is_unpacked_without_top_folder(monkeypatch, tmp_path):
    def download(url, target):
        assert url == "https://codeload.github.com/owner/logs/tar.gz/HEAD"
        with tarfile.open(target, "w:gz") as tar:
            for name in ("logs-1a2b3c/README.md", "logs-1a2b3c/a/b.json"):
                member = tarfile.TarInfo(name)
                member.size = 2
                tar.addfile(member, io.BytesIO(b"{}"))
        return target

    monkeypatch.setattr(load, "DATA", tmp_path)
    monkeypatch.setattr(load, "download", download)
    folder = load.repository("owner/logs")
    assert (folder / "README.md").exists()
    assert (folder / "a/b.json").read_text() == "{}"
    assert [p.name for p in tmp_path.iterdir()] == ["logs"]


def pointer(oid, size):
    return f"version https://git-lfs.github.com/spec/v1\noid sha256:{oid}\nsize {size}\n"


def test_attack_data_downloads_lfs_files(github):
    data, oid, size, received = github
    folder = data / "attack_data/datasets/attack_techniques/T1136.003/create"
    folder.mkdir(parents=True)
    (folder / "cloudtrail.json").write_text(pointer(oid, size))
    (folder / "gone.json").write_text(pointer("0" * 64, 5))
    (folder / "huge.json").write_text(pointer("1" * 64, 10**9))
    (folder / "create.yml").write_text(
        "datasets:\n- path: /datasets/attack_techniques/T1136.003/create/cloudtrail.json\n"
        "  sourcetype: aws:cloudtrail\n"
    )
    done = load.Done("attack-data")
    with pytest.raises(RuntimeError, match="1 files were not available"):
        load.attack_data(load.Sender("attack-data"), done)
    [(path, headers, body)] = received
    assert path == "/aws/cloudtrail"
    assert "CreateUser" in body
    headers = {k.lower(): v for k, v in headers.items()}
    assert headers["x-dataset"] == "attack-data"
    assert headers["x-technique"] == "T1136.003"
    assert done.names == {"datasets/attack_techniques/T1136.003/create/cloudtrail.json"}
