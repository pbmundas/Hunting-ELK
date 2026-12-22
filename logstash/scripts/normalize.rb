# Routes each event to a data stream and gives it the field names that the
# converted Sigma rules and the dashboards expect. See docs/log-sources.md.

require "json"
require "time"
require "ipaddr"

MAX_BYTES = 32_000 # Lucene rejects terms over 32,766 bytes.

WINDOWS_CATEGORIES = {
  "Microsoft-Windows-Sysmon/Operational" => {
    1 => "process", 3 => "network", 5 => "process", 6 => "driver", 7 => "library",
    8 => "process", 10 => "process", 11 => "file", 12 => "registry", 13 => "registry",
    14 => "registry", 15 => "file", 17 => "file", 18 => "file", 22 => "network",
    23 => "file", 25 => "process", 26 => "file"
  },
  "Security" => {
    4624 => "authentication", 4625 => "authentication", 4634 => "authentication",
    4648 => "authentication", 4672 => "iam", 4688 => "process", 4689 => "process",
    4720 => "iam", 4726 => "iam", 4728 => "iam", 4732 => "iam", 4756 => "iam",
    4768 => "authentication", 4769 => "authentication", 4771 => "authentication",
    4776 => "authentication"
  }
}

WINDOWS_ACTIONS = {
  "Microsoft-Windows-Sysmon/Operational" => {
    1 => "process-created", 3 => "network-connection", 5 => "process-terminated",
    6 => "driver-loaded", 7 => "image-loaded", 8 => "remote-thread-created",
    10 => "process-accessed", 11 => "file-created", 12 => "registry-object",
    13 => "registry-value-set", 14 => "registry-renamed", 15 => "stream-created",
    17 => "pipe-created", 18 => "pipe-connected", 19 => "wmi-filter",
    20 => "wmi-consumer", 21 => "wmi-binding", 22 => "dns-query", 23 => "file-deleted",
    25 => "process-tampering", 26 => "file-deleted"
  },
  "Security" => {
    1102 => "audit-log-cleared", 4624 => "logged-in", 4625 => "logon-failed",
    4634 => "logged-out", 4648 => "logged-in-explicit", 4672 => "special-privileges",
    4688 => "process-created", 4697 => "service-installed", 4698 => "scheduled-task-created",
    4720 => "user-created", 4728 => "group-member-added", 4732 => "group-member-added",
    4756 => "group-member-added", 4768 => "kerberos-tgt-requested",
    4769 => "kerberos-service-ticket-requested", 4771 => "kerberos-preauth-failed"
  },
  "System" => { 104 => "log-cleared", 7045 => "service-installed" }
}

# ECS copies of winlog.event_data, for dashboards and pivoting. First match wins.
WINDOWS_ECS = {
  "process.command_line" => %w[CommandLine],
  "process.executable" => %w[Image SourceImage ProcessName],
  "process.pid" => %w[ProcessId SourceProcessId],
  "process.working_directory" => %w[CurrentDirectory],
  "process.parent.executable" => %w[ParentImage],
  "process.parent.command_line" => %w[ParentCommandLine],
  "process.parent.pid" => %w[ParentProcessId],
  "file.path" => %w[TargetFilename ImageLoaded PipeName],
  "registry.path" => %w[TargetObject],
  "source.ip" => %w[SourceIp IpAddress SourceAddress ClientAddress],
  "source.port" => %w[SourcePort IpPort],
  "source.domain" => %w[SourceHostname WorkstationName],
  "destination.ip" => %w[DestinationIp DestAddress],
  "destination.port" => %w[DestinationPort DestPort],
  "destination.domain" => %w[DestinationHostname],
  "network.transport" => %w[Protocol],
  "dns.question.name" => %w[QueryName]
}

# For exports that leave out the channel.
CHANNELS = {
  "Microsoft-Windows-Security-Auditing" => "Security",
  "Microsoft-Windows-Sysmon" => "Microsoft-Windows-Sysmon/Operational",
  "Microsoft-Windows-PowerShell" => "Microsoft-Windows-PowerShell/Operational"
}.freeze

AUDITD_LINE = /\A(?:node=(?<node>\S+) )?type=(?<type>\S+) msg=audit\((?<ts>[\d.]+):\d+\):\s*(?<rest>.*)\z/m
SYSLOG_LINE = /\A(?:<\d+>)?(?:\d+ )?(?<ts>[A-Z][a-z]{2}\s+\d+ [\d:]{8}|\d{4}-\d\d-\d\dT\S+) (?<host>\S+) (?<program>[\w.\/()-]+)(?:\[\d+\])?:? (?<rest>.*)\z/m
SSH_LOGIN = /(?<result>Accepted|Failed) (?<method>\S+) for (?:invalid user )?(?<user>\S*) from (?<ip>\S+) port (?<port>\d+)/
ACCESS_LINE = /\A(?:(?<vhost>[\w.-]+:\d+) )?(?<ip>\S+) \S+ (?<user>\S+) \[(?<ts>[^\]]+)\] "(?:(?<method>[A-Z]+) )?(?<uri>.*?)(?: HTTP\/[\d.]+)?" (?<status>\d{3}) (?<bytes>\d+|-)(?: "(?<referer>[^"]*)" "(?<agent>.*?)")?/
SQUID_LINE = /\A(?<ts>\d+\.\d+)\s+\d+ (?<ip>\S+) \w+\/(?<status>\d{3}) (?<bytes>\d+) (?<method>[A-Z_]+) (?<uri>\S+) (?<user>\S+) \w+\/(?<dst>\S+)/

def register(params)
  fields = JSON.parse(File.read(params["fields_file"]))
  @streams = fields["streams"]
  @groups = fields["stream_groups"]
  @host_fields = fields["host_fields"]
  @category_fields = fields["category_fields"]
  @vendor_ecs = fields["vendor_ecs"]
end

# --- helpers ---------------------------------------------------------------

def ref(path)
  "[" + path.gsub(".", "][") + "]"
end

def blank?(value)
  value.nil? || value == "" || value == "-" || value == [] || value == {}
end

def put(event, path, value)
  return if blank?(value)
  value = value.first if value.is_a?(Array) && path.end_with?(".ip")
  if path.end_with?(".ip")
    value = begin
      IPAddr.new(value.to_s.sub(/\A::ffff:/i, "")).to_s
    rescue IPAddr::Error
      return
    end
  end
  return if value.is_a?(Hash)
  event.set(ref(path), value) if blank?(event.get(ref(path)))
end

# Reads "a.b" from nested objects as well as from flat keys with dots.
def dig(hash, path)
  return nil unless hash.is_a?(Hash)
  return hash[path] if hash.key?(path)
  parts = path.split(".")
  (1...parts.size).each do |n|
    value = dig(hash[parts[0...n].join(".")], parts[n..-1].join("."))
    return value unless value.nil?
  end
  nil
end

def set_time(event, value)
  return if blank?(value)
  time =
    if value.is_a?(Numeric) || value.to_s =~ /\A\d{9,}(\.\d+)?\z/
      number = value.to_f
      number /= 1000 while number > 100_000_000_000
      Time.at(number)
    else
      begin
        text = value.to_s
        # Log timestamps without a zone are read as UTC.
        text += " UTC" unless text =~ /(Z|[+-]\d\d:?\d\d|UTC|GMT)\z/
        Time.parse(text)
      rescue ArgumentError
        nil
      end
    end
  return unless time
  event.set("@timestamp", LogStash::Timestamp.new(time))
  event.set("[@metadata][timed]", true)
end

MONTHS = "Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec"
TIME_PATTERNS = [
  /\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?: ?(?:Z|UTC|[+-]\d\d:?\d\d))?/,
  /\d{4}\/\d\d\/\d\d \d\d:\d\d:\d\d/,
  /\d\d\/(?:#{MONTHS})\/\d{4}:\d\d:\d\d:\d\d(?:\.\d+)?(?: [+-]\d{4})?/,
  /(?:#{MONTHS}) +\d+ \d{4} \d\d:\d\d:\d\d/,
  /(?:#{MONTHS}) +\d+ \d\d:\d\d:\d\d(?:\.\d+)? \d{4}/,
  /(?<=\brt=)\d{13}/,
  /(?:#{MONTHS}) +\d+ \d\d:\d\d:\d\d/
].freeze

# Last resort for text formats without a parser of their own.
def find_time(event)
  text = event.get("message").to_s[0, 2000]
  found = TIME_PATTERNS.lazy.map { |pattern| text[pattern] }.find { |t| t }
  set_time(event, found.sub(/(\/\d{4}):/, '\1 ')) if found
end

def parse_json(text)
  return nil unless text.is_a?(String) && text =~ /\A\s*[{\[]/
  JSON.parse(text)
rescue JSON::ParserError
  nil
end

def basename(path)
  path.to_s.split(/[\\\/]/).last
end

# --- routing ---------------------------------------------------------------

def source_of(event)
  if (path = event.get("[@metadata][headers][request_path]"))
    parts = path.split("?").first.split("/").reject(&:empty?)
  elsif (path = event.get("[log][file][path]")) && path.start_with?("/ingest/")
    parts = path.sub("/ingest/", "").split("/")[0...-1]
  elsif (source = event.get("[fields][source]"))
    parts = [source, event.get("[fields][service]")]
  elsif event.get("winlog")
    parts = ["windows"]
  elsif event.get("tags")&.include?("syslog")
    parts = event.get("message") =~ /%[A-Z][\w-]*-\d-\w+:/ ? ["cisco"] : ["linux"]
  elsif event.get("[host][os][type]") == "macos"
    parts = ["macos"]
  elsif event.get("[agent][type]") == "auditbeat" || event.get("[log][file][path]").to_s =~ %r{/(auth|syslog|secure|messages|audit|cron)}
    parts = ["linux"]
  elsif event.get("[event][module]")
    parts = [event.get("[event][module]"), event.get("[event][dataset]").to_s.split(".")[1]]
  else
    parts = ["other"]
  end
  parts.compact.first(2).map { |p| p.downcase.gsub(/[^a-z0-9_.-]/, "_") }
end

def filter(event)
  source, service = source_of(event)
  source ||= "other"
  label(event)
  records = expand(event)
  records.map do |raw|
    out = records.size == 1 ? event : event.clone
    out.set("message", JSON.generate(raw)) if raw && records.size > 1
    raw, record_service = unwrap(out, raw)
    normalize(out, raw, source, record_service || service)
    set_time(out, out.get("[@metadata][time]"))
    finish(out, source, record_service || service)
    out
  end
end

# The dataset loader names the origin of its records in HTTP headers.
def label(event)
  %w[dataset scenario technique verdict].each do |name|
    put(event, "labels.#{name}", event.get("[@metadata][headers][x_#{name}]"))
  end
end

# One request or line can hold a JSON array or a CloudTrail/Azure style wrapper.
def expand(event)
  data = parse_json(event.get("message"))
  data = data["Records"] || data["records"] if data.is_a?(Hash) && (data["Records"] || data["records"]).is_a?(Array)
  return [data] unless data.is_a?(Array)
  data.empty? ? [nil] : data.map { |item| item.is_a?(Hash) ? item : { "value" => item } }
end

# Records from the dataset loader can carry their original text, time, host and
# service next to the fields that were parsed from it.
def unwrap(event, raw)
  return [raw, nil] unless raw
  envelope, fields = raw.partition { |k, _| %w[_raw _time _host _service].include?(k) }.map(&:to_h)
  return [raw, nil] if envelope.empty?
  event.set("message", envelope["_raw"] || JSON.generate(fields))
  event.set("[@metadata][time]", envelope["_time"])
  put(event, "host.name", envelope["_host"])
  [fields.empty? ? nil : fields, envelope["_service"]]
end

def normalize(event, raw, source, service)
  if source == "windows"
    normalize_windows(event, raw)
  elsif source == "linux" || source == "macos"
    normalize_host(event, raw, source, service)
  elsif %w[webserver apache nginx iis].include?(source)
    normalize_web(event, raw, "webserver")
  elsif source == "proxy"
    normalize_web(event, raw, "proxy")
  elsif source == "dns" || source == "firewall"
    normalize_generic(event, raw, source)
  else
    normalize_vendor(event, raw, source)
  end
end

def finish(event, source, service)
  stream = @groups.fetch(source, source)
  stream = "webserver" if source == "iis"
  stream = "other" unless @streams.include?(stream)
  event.set("[@metadata][stream]", stream)
  put(event, "event.dataset", service ? "#{source}.#{service}" : source)
  %w[process process.parent].each do |prefix|
    put(event, "#{prefix}.name", basename(event.get(ref("#{prefix}.executable"))))
  end
  ["[message]", "[winlog][event_data][ScriptBlockText]", "[process][command_line]",
   "[winlog][event_data][CommandLine]"].each do |field|
    value = event.get(field)
    next unless value.is_a?(String) && value.bytesize > MAX_BYTES
    event.set(field, value.byteslice(0, MAX_BYTES).scrub(""))
    event.tag("truncated")
  end
  find_time(event) unless event.get("[@metadata][timed]") || event.get("agent")
  event.remove("fields")
  event.remove("[event][original]") # The same text as "message".
end

# --- Windows ---------------------------------------------------------------

# Accepts Winlogbeat documents, EVTX exports ({"Event": {"System": ...}}) and
# flat records ({"EventID": 1, "Channel": ..., "Image": ...}).
def normalize_windows(event, raw)
  if raw && raw["winlog"].is_a?(Hash)
    raw.each { |k, v| event.set("[#{k}]", v) unless k.start_with?("@") }
    set_time(event, raw["@timestamp"])
  elsif raw && raw["Event"].is_a?(Hash)
    from_evtx(event, raw["Event"])
  elsif raw
    from_flat(event, raw)
  end

  data = event.get("[winlog][event_data]") || {}
  (event.get("[winlog][user_data]") || {}).each { |k, v| data[k] ||= v unless v.is_a?(Hash) }
  channel = event.get("[winlog][channel]").to_s
  if channel.empty? && (channel = CHANNELS[event.get("[winlog][provider_name]")].to_s) != ""
    event.set("[winlog][channel]", channel)
  end
  code = (event.get("[event][code]") || event.get("[winlog][event_id]")).to_s
  event.set("[event][code]", code)

  if channel == "Security" && code == "4688"
    data["Image"] ||= data["NewProcessName"]
    data["ParentImage"] ||= data["ParentProcessName"]
    data["User"] ||= [data["SubjectDomainName"], data["SubjectUserName"]].compact.join("\\")
  end
  # Classic events carry unnamed values that Sigma searches as "Data".
  params = data.keys.grep(/\Aparam\d+\z/).sort_by { |k| k[5..-1].to_i }
  data["Data"] ||= params.map { |k| data[k] }.join("\n") unless params.empty?
  data.delete_if { |_, v| v.nil? || v == {} }
  event.set("[winlog][event_data]", data) unless data.empty?

  WINDOWS_ECS.each do |target, names|
    put(event, target, names.map { |n| data[n] }.find { |v| !blank?(v) })
  end
  account = if %w[4624 4625 4768 4769 4771 4776].include?(code) && channel == "Security"
              [data["TargetDomainName"], data["TargetUserName"]]
            elsif !blank?(data["User"])
              data["User"].to_s.include?("\\") ? data["User"].split("\\", 2) : [nil, data["User"]]
            else
              [data["SubjectDomainName"], data["SubjectUserName"]]
            end
  put(event, "user.domain", account[0])
  put(event, "user.name", account[1])
  put(event, "host.name", event.get("[winlog][computer_name]"))

  number = code.to_i
  # Sysmon specific wording is replaced so all sources share the same values.
  action = WINDOWS_ACTIONS.dig(channel, number)
  event.set("[event][action]", action) if action
  category = WINDOWS_CATEGORIES.dig(channel, number)
  event.set("[event][category]", [category]) if category
  if category == "authentication"
    failed = [4625, 4771].include?(number) ||
             ([4768, 4776].include?(number) && !["0x0", nil].include?(data["Status"]))
    event.set("[event][outcome]", failed ? "failure" : "success")
  end
  short = channel.sub("Microsoft-Windows-", "").downcase.gsub(/[^a-z0-9]+/, "_")
  event.set("[event][dataset]", short.empty? ? "windows" : "windows.#{short}")
end

def from_evtx(event, evtx)
  system = evtx["System"] || {}
  id = system["EventID"]
  id = id["#text"] || id["Value"] if id.is_a?(Hash)
  provider = system["Provider"] || {}
  time = system["TimeCreated"] || {}
  set_time(event, dig(time, "#attributes.SystemTime") || time["SystemTime"])
  data = evtx["EventData"] || {}
  data["Data"] = [data["Data"]["#text"]].flatten if data["Data"].is_a?(Hash)
  if data.is_a?(Hash) && data["Data"].is_a?(Array)
    # Either named pairs or unnamed values, depending on the exporter.
    named = data["Data"].select { |d| d.is_a?(Hash) && d["@Name"] }
    data = named.empty? ? { "Data" => data["Data"].join("\n") } : named.to_h { |d| [d["@Name"], d["#text"]] }
  end
  data = data.reject { |k, _| k.start_with?("#") }
  (evtx["UserData"] || {}).each_value { |v| data.merge!(v.reject { |k, _| k.start_with?("#") }) if v.is_a?(Hash) }
  set_winlog(event, id, system["Channel"], system["Computer"],
             dig(provider, "#attributes.Name") || provider["Name"], data)
end

def from_flat(event, raw)
  meta = %w[EventID Channel Computer ComputerName Hostname Provider_Name SourceName @timestamp TimeCreated EventTime Message]
  set_time(event, raw["@timestamp"] || raw["TimeCreated"] || raw["UtcTime"] || raw["EventTime"])
  event.set("message", raw["Message"]) if raw["Message"]
  set_winlog(event, raw["EventID"], raw["Channel"],
             raw["Computer"] || raw["ComputerName"] || raw["Hostname"],
             raw["Provider_Name"] || raw["SourceName"], raw.reject { |k, _| meta.include?(k) })
end

def set_winlog(event, id, channel, computer, provider, data)
  event.set("[winlog]", {
    "event_id" => id.to_s, "channel" => channel, "computer_name" => computer,
    "provider_name" => provider, "event_data" => data
  }.reject { |_, v| v.nil? })
  event.set("[event][code]", id.to_s)
end

# --- Linux and macOS -------------------------------------------------------

def normalize_host(event, raw, source, service)
  raw = sysmon_linux(event, raw) if raw
  if raw
    @host_fields.each { |from, to| put(event, to, raw[from]) }
    # ECS documents, for example from Auditbeat or osquery.
    raw.each { |k, v| event.set("[#{k}]", v) if v.is_a?(Hash) && !k.start_with?("@") && !%w[Event].include?(k) }
    set_time(event, raw["@timestamp"] || raw["timestamp"] || raw["UtcTime"])
    put(event, "host.name", raw["Computer"] || raw["hostname"])
  elsif (m = AUDITD_LINE.match(event.get("message").to_s))
    parse_auditd(event, m)
  else
    parse_syslog(event)
  end

  if (data = event.get("[auditd][data]"))
    data.each { |k, v| event.set("[auditd][#{k}]", v) }
    event.set("[auditd][type]", event.get("[auditd][message_type]").to_s.upcase)
  end
  args = event.get("[process][args]")
  put(event, "process.command_line", args.join(" ")) if args.is_a?(Array)
  if event.get("[network][direction]")
    put(event, "network.initiated", %w[egress outbound].include?(event.get("[network][direction]")).to_s)
  end
  return if event.get("[event][category]")
  category = if event.get("[destination][ip]") then "network"
             elsif event.get("[process][command_line]") then "process"
             elsif event.get("[file][path]") then "file"
             end
  event.set("[event][category]", [category]) if category
end

# Sysmon for Linux in the same shapes as Windows events.
def sysmon_linux(event, raw)
  return raw unless raw["Event"].is_a?(Hash) || raw["winlog"].is_a?(Hash)
  normalize_windows(event, raw)
  data = event.get("[winlog][event_data]") || {}
  put(event, "user.name", data["User"])
  data
end

def parse_auditd(event, match)
  set_time(event, match[:ts])
  fields = {}
  # Enriched logs separate the resolved values with a group separator.
  match[:rest].tr("\x1d", " ").scan(/([\w-]+)=("[^"]*"|'[^']*'|\S+)/) do |key, value|
    if value.start_with?("'")
      value[1..-2].scan(/([\w-]+)=("[^"]*"|\S+)/) { |k, v| fields[k] ||= v.delete('"') }
    else
      fields[key] = value.delete('"')
    end
  end
  # auditd hex-encodes values that contain spaces or special characters.
  fields.each do |key, value|
    next unless key =~ /\A(a\d+|name|proctitle|exe|cmd|comm)\z/ && match[:type] != "SYSCALL"
    next unless value =~ /\A(?:[0-9A-F]{2}){2,}\z/ && value =~ /[A-F]|\A[2-7]/
    text = [value].pack("H*").force_encoding("UTF-8").tr("\0", " ")
    fields[key] = text if text.valid_encoding? && text =~ /\A[[:print:]\s]+\z/
  end
  fields["type"] = match[:type]
  event.set("[auditd]", fields)
  put(event, "host.name", match[:node])
  put(event, "event.action", match[:type].downcase)
  put(event, "process.executable", fields["exe"])
  put(event, "user.name", fields["acct"] || fields["AUID"])
  put(event, "source.ip", fields["addr"])
  put(event, "file.path", fields["name"]) if match[:type] == "PATH"
  if match[:type] == "EXECVE"
    args = (0...fields["argc"].to_i).map { |i| fields["a#{i}"] }.compact
    put(event, "process.command_line", args.join(" "))
    put(event, "process.executable", args.first)
  end
  return unless match[:type] =~ /\AUSER_(LOGIN|AUTH)\z/
  event.set("[event][category]", ["authentication"])
  event.set("[event][outcome]", fields["res"] == "success" ? "success" : "failure")
end

def parse_syslog(event)
  return unless (m = SYSLOG_LINE.match(event.get("message").to_s))
  set_time(event, m[:ts])
  event.set("[host][name]", m[:host])
  put(event, "process.name", basename(m[:program]))
  return unless (login = SSH_LOGIN.match(m[:rest]))
  event.set("[event][category]", ["authentication"])
  event.set("[event][action]", "ssh_login")
  event.set("[event][outcome]", login[:result] == "Accepted" ? "success" : "failure")
  put(event, "user.name", login[:user])
  put(event, "source.ip", login[:ip])
  put(event, "source.port", login[:port].to_i)
end

# --- Web, proxy, DNS, firewall ----------------------------------------------

def normalize_web(event, raw, kind)
  if raw
    normalize_generic(event, raw, kind)
  elsif (m = ACCESS_LINE.match(line = event.get("message").to_s) || SQUID_LINE.match(line))
    names = m.names
    set_time(event, m[:ts].sub(":", " "))
    put(event, "source.ip", m[:ip])
    put(event, "user.name", m[:user])
    put(event, "http.request.method", m[:method])
    put(event, "http.response.status_code", m[:status])
    put(event, "http.response.bytes", m[:bytes].to_i)
    put(event, "url.original", m[:uri])
    put(event, "http.request.referrer", m[:referer]) if names.include?("referer")
    put(event, "user_agent.original", m[:agent]) if names.include?("agent")
    put(event, "destination.ip", m[:dst]) if names.include?("dst")
  end
  uri = event.get("[url][original]").to_s
  if (m = %r{\A(?:\w+://)?(?:(?<host>[^/:?]+)(?::\d+)?)?(?<path>/[^?]*)?(?:\?(?<query>.*))?\z}.match(uri))
    put(event, "url.domain", m[:host])
    put(event, "url.path", m[:path])
    put(event, "url.query", m[:query])
    put(event, "url.extension", m[:path].to_s[/\.(\w{1,8})\z/, 1])
  end
  event.set("[event][category]", ["web"])
end

def normalize_generic(event, raw, kind)
  return unless raw
  normalize_vendor(event, raw, kind)
  (@category_fields[kind] || {}).each { |from, to| put(event, to, dig(raw, from)) }
  # Records that already use ECS names.
  raw.each { |k, v| event.set("[#{k}]", v) if v.is_a?(Hash) && %w[source destination url http user_agent dns network event host user].include?(k) }
  event.set("[event][category]", ["network"]) unless event.get("[event][category]")
end

# --- Everything else ---------------------------------------------------------

def normalize_vendor(event, raw, source)
  unless raw
    parse_syslog(event) unless source == "application"
    return
  end
  event.set("[#{source}]", raw)
  if source == "gcp"
    # Sigma's Google Cloud rules use the names of two different exporters.
    event.set("[gcp][audit][method_name]", dig(raw, "protoPayload.methodName"))
    event.set("[gcp][data][protoPayload]", raw["protoPayload"])
  end
  [@vendor_ecs[source], @vendor_ecs["*"]].compact.each do |table|
    table.each do |target, names|
      value = names.map { |n| dig(raw, n) }.find { |v| !blank?(v) && !v.is_a?(Hash) }
      if target == "timestamp"
        set_time(event, value) unless event.get("[@metadata][timed]")
      else
        put(event, target, value)
      end
    end
  end
end
