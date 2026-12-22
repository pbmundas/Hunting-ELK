# Hunting-ELK

A threat hunting lab in Docker: Elasticsearch, Logstash and Kibana with

- **3,780 Sigma rules** converted to Kibana detection rules, imported and enabled
- **10 dashboards** for detection, trends, ATT&CK and hunting
- **Public attack datasets** (Security-Datasets, attack_data, EVTX samples, Splunk BOTS, PCAPs) that one command loads
- **Log intake** for Winlogbeat, Filebeat, Auditbeat, syslog, HTTP and dropped files

## Start

You need Docker with Compose 2.20 or newer, 10 GB of free memory, 4 CPU cores
and 30 GB of free disk space with the datasets.
On Linux, Elasticsearch also needs `sudo sysctl -w vm.max_map_count=262144`.

```sh
./scripts/init-env.sh        # creates .env with random passwords
docker compose up -d --build
docker compose logs -f import
```

The first start takes 5 to 10 minutes, depending on your connection. It is
finished when the `import` log says `3780 Sigma rules installed, 3780 enabled`. Then open <http://localhost:5601> and log in as
`elastic` with the `ELASTIC_PASSWORD` from `.env`.

On Windows, run these commands in WSL 2.

## Load the attack datasets

```sh
docker compose --profile datasets up -d --build datasets
docker compose logs -f datasets
```

This loads everything except BOTS v2. Without `attack-data` that is 5.2 million events, which
take about 45 minutes on 4 cores and use 11 GB of disk. To choose, set `DATASETS` in `.env`, for example
`DATASETS=evtx-attack-samples botsv3`.

| Name | Source | Download |
|---|---|---|
| `security-log-samples` | [logtriage-cyber/security-log-samples](https://github.com/logtriage-cyber/security-log-samples) | 2 MB |
| `evtx-attack-samples` | [sbousseaden/EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) | 50 MB |
| `evtx-to-mitre-attack` | [mdecrevoisier/EVTX-to-MITRE-Attack](https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack) | 50 MB |
| `pcap-attack` | [sbousseaden/PCAP-ATTACK](https://github.com/sbousseaden/PCAP-ATTACK), read with Zeek | 13 MB |
| `attack-data` | [splunk/attack_data](https://github.com/splunk/attack_data) | 1.3 GB |
| `botsv1` | [splunk/botsv1](https://github.com/splunk/botsv1), attack-only edition | 134 MB |
| `botsv3` | [splunk/botsv3](https://github.com/splunk/botsv3) | 335 MB |
| `security-datasets` | [OTRF/Security-Datasets](https://github.com/OTRF/Security-Datasets) | 600 MB |
| `botsv2` | [splunk/botsv2](https://github.com/splunk/botsv2), attack-only edition | 3.4 GB |

Events keep their **original timestamps** (2016 to today), so set the time picker to match.
The *Attack datasets* dashboard lists the time range of every dataset and scenario. Alerts
carry the time at which the rule fired, so they show up under the current date.

Every event has `labels.dataset` and `labels.scenario`, and where the source states them also
`labels.technique` and `labels.verdict` (`benign` or `malicious`).

- `attack-data` skips files over 10 MB (1.3 of 12 GB remain). Raise `ATTACK_DATA_MAX_MB` for more.
- BOTS v1 and v2 use Splunk's "attack-only" editions, which leave out most background noise.
- Packet captures inside Security-Datasets are not loaded, only their Zeek logs. Some are password protected.
- A run that was interrupted continues with the next file when you start it again. To load a
  dataset a second time, delete its `.done` file in the `datasets` volume.

## Dashboards

All are under **Dashboards**, prefixed with `[Hunting]`, and link to each other.

| Dashboard | Use it to |
|---|---|
| Threat detection overview | see what fired, how severe it is and who is affected |
| Alert trends | compare with last week and find rules to tune |
| ATT&CK activity | see tactics and techniques over time and per host |
| Process hunting | find rare executables, odd parents, LOLBins and PowerShell |
| Authentication hunting | find spraying, brute force and lateral movement |
| Network, DNS and web hunting | find beacons, rare destinations and web attacks |
| Persistence and evasion hunting | review autoruns, services, tasks and cleared logs |
| Cloud and identity hunting | find rare API calls and unusual callers |
| Event trends and data sources | notice hosts and sources that went silent |
| Attack datasets | pick a dataset, scenario and time range |

Rules and alerts are under **Security > Rules** and **Security > Alerts**.

## Send your own logs

See [docs/log-sources.md](docs/log-sources.md). In short:

```sh
# Beats: point output.logstash at port 5044
# Files: drop them in ingest/<source>/, for example ingest/windows/export.json
# HTTP:
curl --data-binary @cloudtrail.json http://localhost:8080/aws/cloudtrail
```

## Sigma rules

The image build downloads the SigmaHQ repository at `SIGMA_REF` and converts all rules in
`rules`, `rules-emerging-threats`, `rules-threat-hunting` and `rules-compliance`. 27 rules are
skipped because they contain placeholders, such as your list of domain controllers, that only
you can fill in. `docker compose run --rm --entrypoint cat import /rules/report.json` lists them.

To update, change `SIGMA_REF` in `.env` to a newer commit or tag and run:

```sh
docker compose build import && docker compose up -d import
```

Only new and changed rules are imported. Rules that you disabled stay disabled, and your
exceptions and actions are kept.

Good to know:

- Each rule runs every 15 minutes (`RULE_INTERVAL`) over events that arrived since the last run.
- "All rules enabled" is noisy by design. The tags `Sigma: Threat Hunting` and `Level: low` are
  the first candidates to disable: filter by tag in **Security > Rules** and use the bulk actions.
- A rule creates at most 100 alerts per run, Kibana's default. A noisy rule therefore does not
  alert on every matching event of a large dataset. Open the rule's query in Discover to see all.
- A rule can only fire if its log source is sent to this stack.
- Matching ignores upper and lower case, as Sigma requires, so field values are shown in lower
  case in dashboards. The original text is in each event.
- About 15 rules were adapted because Elasticsearch has no equivalent expression: word
  boundaries (`\b`) need a neighbouring character, and wide ranges such as `.{2,128}` have no
  upper limit.

## Security

This is a lab. Elasticsearch and Kibana require a login, but traffic is not encrypted and the
intake ports have no authentication. Everything listens on `127.0.0.1` unless you change the
`*_BIND` settings in `.env`. The datasets contain real attack traces such as malicious command
lines and URLs: do not open or run anything that you find in them.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `elasticsearch` exits at once | Set `vm.max_map_count` (see Start) or lower `ES_HEAP` |
| A dashboard is empty | Widen the time picker, then check *Event trends and data sources* |
| No alerts after loading data | Wait one `RULE_INTERVAL` |
| Events are missing | Search the failure store: `GET hunting-*::failures/_search` in Dev Tools |
| Start over | `docker compose --profile datasets down -v` deletes all data |

## Tests

```sh
pip install -r datasets/requirements.txt pytest
python -m pytest tests
```

## Licences

The code in this repository does not contain third-party rules or data. Sigma rules are
downloaded at build time under the
[Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License), and each rule
keeps its author and references. Every dataset has its own licence in its repository. The
Elastic images are used under the Elastic License with the free Basic tier.
