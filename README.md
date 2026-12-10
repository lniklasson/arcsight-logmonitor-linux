# ArcSight LogMonitor for Linux

A single-file Python script that monitors ArcSight SmartConnectors, ESM Manager, ArcMC and Logger hosts on Linux. It runs a set of health checks, keeps alarm state between runs and reports state changes (ALARM / CLEAR) to a local alert file and, optionally, as CEF over TCP Syslog.

- Python 3.6+ (tested on RHEL 8.10), standard library only
- Designed to run from cron, e.g. every 5 minutes
- Stateful: an alarm is sent once when a problem starts and a CLEAR once when it is resolved

## Checks

| # | Check | Source |
|---|-------|--------|
| 1 | Error pattern count (e.g. `[ERROR]`, `[FATAL]`) per connector | `agent.log`, `agent.log.1` |
| 2 | Average EPS per connector (min/max limits) | `[logStatus]` lines |
| 3 | Connector activity (`agent.log` recently updated) | file mtime |
| 4–6 | Disk free space, RAM and CPU usage | OS |
| 7–8 | Password and account expiration for local users | `chage -l` |
| 9 | ESM Manager services | `/etc/init.d/arcsight_services status` |
| 10 | ArcMC services | `/etc/init.d/arcsight_arcmc status` |
| 11 | Logger services | `/etc/init.d/arcsight_logger status` |
| 12 | ESM Manager EPS license status | `server.status.log` |
| 13 | TLS certificate expiration (Manager, ArcMC, Logger) | `https://localhost` |
| 14 | ESM Manager Java heap | `server.status.log` |
| 15 | SmartConnector Java memory | `agent.log` |
| 16 | Raw event flow (counter must increase within the lookback window) | `[logStatus]` lines |
| 17 | Drop count | `[logStatus]` lines |
| 18 | SLC event rate | `[logStatus]` lines |
| 19 | Receiver / destination status | `[logStatus]` lines |
| 20 | AgentStats: missing status line, cache (C), threads (ET/HT), sent events (S), throughput (T) | `[logStatus]` lines |
| 21 | Ping of the hosts listed in `PingHosts` (packet loss, optional round trip limit) | `ping` |
| – | Daily test alarm (and manual test via `-SendTest`) | – |

Log based checks always read `agent.log` and `agent.log.1` together, sorted by each line's own timestamp, so the newest data is used even right after a log rotation. Values older than `MaxLogEntryAgeMinutes` are not evaluated.

Every check can be enabled or disabled globally, and connector checks also per connector and per sub-check. When a check is switched off, a single CLEAR saying the check has been disabled is sent at the run where the change is detected.

## Installation

```bash
mkdir -p /opt/alertlogs/scripts/logmonitor
cp logmonitor.py /opt/alertlogs/scripts/logmonitor/
cd /opt/alertlogs/scripts/logmonitor

# Discover connectors and generate logmonitor.properties next to the script
python3 logmonitor.py -UpdateConfig -Debug

# Review and edit logmonitor.properties, then run the checks
python3 logmonitor.py -Check -Debug
```

Example cron entry:

```cron
*/5 * * * * /usr/bin/python3 /opt/alertlogs/scripts/logmonitor/logmonitor.py -Check >/dev/null 2>&1
```

Add `--copy-to-shared` if the host should publish its configuration and state to the shared directory, where `-Status` on other hosts and `-CheckConfig -Global` read them. `-Status` always shows the local host from its own state file. See [Central configuration sync](#central-configuration-sync).

Exit codes from `-Check`: `0` = no active alarms, `2` = at least one active alarm, `1` = configuration error, `3` = skipped because another run held the lock for longer than `LockTimeoutSeconds`.

## Usage

| Option | Description |
|--------|-------------|
| `-Check` | Run all enabled checks |
| `-UpdateConfig` | Scan the connector directory and create or update `logmonitor.properties`. Existing values are kept |
| `-CheckConfig [-Global] [-NonDefault]` | Compare the configuration with the default values |
| `-Status [-Alert] [-Local] [-Message] [-Debug] [--check-name <name>]` | Show the current status: this host from the local state file, other hosts from the shared directory (hosts running with `--copy-to-shared`) |
| `-SendTest` | Send a manual test alarm (cleared on the next `-Check`) |
| `-SendTestClear` | Send the CLEAR for the active test alarm right away (also `--SendTestClear`) |
| `--ping` | Run only the ping check (implies `-Check`) |
| `-ResetMonitoring` | Delete the state files (the alert log `arcsightalerts.log` is never deleted) |
| `-ResetConfig` | Delete the configuration and run `-UpdateConfig` |
| `--run-only <check>` | Run only the given check(s). Implies `-Check` |
| `--exclude-check <check>` | Skip the given check(s), even if enabled, and run everything else. Implies `-Check` |
| `--show-checks` | List the check ids for `--run-only` and `--exclude-check` |
| `--run-only-check <name>` | Run exactly one check, by its name from `-Status` (e.g. `myconn.eps`) or its setting key from `-CheckConfig` (e.g. `myconn.eps.enabled`). Implies `-Check` |
| `--copy-to-shared` | Copy the configuration and state file to the shared directories. Off by default |
| `-ConnectorPath <path>` | Override the connector root directory |
| `-Debug` | Print log output to the console, with colors |
| `--version` | Show the script version |

Run `python3 logmonitor.py -h` for the full help text, which ends with many examples.

Common commands:

```bash
python3 logmonitor.py --version                              # show the script version
python3 logmonitor.py -UpdateConfig -Debug                   # create/update logmonitor.properties
python3 logmonitor.py -CheckConfig -NonDefault               # settings that differ from the defaults
python3 logmonitor.py -Check --copy-to-shared                # normal run (cron), publish state
python3 logmonitor.py -Status -Local -Alert -Message -Debug  # active alarms with the log lines behind them
python3 logmonitor.py --run-only-check myconn.eps -Debug     # run exactly one check and show its evidence
python3 logmonitor.py -Check --exclude-check tls,cpu         # everything except TLS and CPU
python3 logmonitor.py -SendTest -Debug                       # manual test alarm
```

### Running selected checks

`--run-only` and `--exclude-check` take a check id or a function number, comma separated or repeated. Run `--show-checks` for the full list. The AgentStats sub-checks can be selected one by one (for example `agentstats_sent`), and `agentstats` selects all of them.

```bash
python3 logmonitor.py --show-checks
python3 logmonitor.py --run-only raw_events -Debug          # test a single check
python3 logmonitor.py --run-only agentstats_sent,17 -Debug  # two checks
python3 logmonitor.py -Check --exclude-check tls,cpu        # everything except TLS and CPU
```

- A check selected with `--run-only` must still be enabled in `logmonitor.properties`.
- A skipped check keeps its current state. No ALARM, CLEAR or "check disabled" message is sent for it, and it continues from the same state on the next normal run.
- The exit code only reflects the checks that ran.

### Check names and testing a single check

Every check result has a unique name that matches the setting that enables it in `logmonitor.properties`. `-Status` lists each check with its name and setting:

```text
$ python3 logmonitor.py -Status -Local -Alert -Message
Host: [host1] | Check: [connector1.eps] | Status: [ALARM] | Setting: connector1.eps.enabled | StateKey: 20261207...
  Message: connector1: abnormal average EPS! ...
```

| Check name | Setting in `logmonitor.properties` |
|------------|------------------------------------|
| `<connector>.pattern`, `.eps`, `.activity`, `.memory`, `.raw_events`, `.drop_count`, `.slc_rate`, `.status` | `<connector>.<check>.enabled` |
| `<connector>.agentstats.missing`, `.cache`, `.threads`, `.sent`, `.throughput` | `<connector>.agentstats.<check>.enabled` |
| `DiskCheck.root`, `DiskCheck.opt` | `DiskCheckEnabled` |
| `RamCheck`, `CpuCheck`, `ManagerCheck`, `ArcMCCheck`, `LoggerCheck`, `ManagerLicenseCheck`, `ManagerHeapCheck`, `TestAlarm` | `<name>Enabled` |
| `UserCheck.<user>.password`, `UserCheck.<user>.account` | `UserCheckEnabled` (+ `MonitoredUsers`) |
| `TlsCertCheck.manager`, `.arcmc`, `.logger` | `TlsCertCheckEnabled` |

Use the name (or the setting key, with `.enabled`) with `--run-only` or `--run-only-check` to run exactly that check:

```bash
python3 logmonitor.py --run-only connector1.eps -Debug
python3 logmonitor.py --run-only-check connector1.eps.enabled -Debug
python3 logmonitor.py --run-only-check DiskCheck.root -Debug
```

A broader setting key selects more: `connector1.enabled` runs all checks for that connector, and `DiskCheckEnabled` or `ConnectorRawEventCheckEnabled` run that check for every disk or connector.

Check names before v3.26.0 used underscores (`connector1_eps`, `connector_connector1_activity`, `disk_root`, `system_ram`). Existing state is renamed automatically on the first run with v3.26.0, with status and stateKey kept, so the rename sends no ALARM or CLEAR. The old names are still accepted by `--run-only-check`.

Combine it with `-Debug` to see how the check reached its decision. For every check that reads a log file, the output shows the log file, the line number and the log line(s) used, followed by the result:

```text
$ python3 logmonitor.py --run-only-check myconn.memory.enabled -Debug
[...] [INFO] Check selection: --run-only-check myconn.memory.enabled -> memory (connector 'myconn'). ...
[...] [EVIDENCE] myconn memory: /opt/arcsight/connectors/myconn/current/logs/agent.log:4711 | [2026-12-07 09:34:33,2][INFO ][...] Memory Usage: 300 Mb out of 1000 Mb
[...] [EVIDENCE] RESULT myconn.memory: OK - myconn Memory OK. Free Memory: 70.0% (Used: 300 Mb / 1000 Mb). ...
```

The check must still be enabled in `logmonitor.properties`; if a setting stops it, a warning names that setting. Like `--run-only`, all other checks are skipped and keep their state.

### Evidence in `-Status -Debug`

Every run stores, for each check, when it was evaluated and the evidence it used: the log file, line number and log line(s), or a note such as the modification time of `agent.log`. This also happens without `-Debug`, so the evidence behind an alarm raised by cron is available afterwards:

```text
$ python3 logmonitor.py -Status -Local -Alert -Message -Debug
Host: [host1] | Check: [connector1.pattern] | Status: [ALARM] | Setting: connector1.pattern.enabled | StateKey: 2026...
  Message: connector1: pattern threshold exceeded! Total matches: 4 ...
  Evaluated: 2026-12-07 10:07:29
  Evidence: 4 log line(s) used
    /opt/arcsight/connectors/connector1/current/logs/agent.log.1:21 | [2026-12-07 09:55:29,3][ERROR][...] Connection refused to receiver
    /opt/arcsight/connectors/connector1/current/logs/agent.log:10 | [2026-12-07 09:59:29,3][ERROR][...] Connection refused to receiver
    ...
```

Show a single check, or a group of checks, with `--check-name`. It accepts an exact name, a parent such as a connector name, wildcards, a setting key or an old name:

```bash
python3 logmonitor.py -Status -Local --check-name connector1.eps -Message -Debug
python3 logmonitor.py -Status -Local --check-name connector1 -Message      # all checks of connector1
python3 logmonitor.py -Status --check-name "*.eps" -Alert                  # EPS alarms on all hosts
python3 logmonitor.py -Status -Local --check-name DiskCheckEnabled         # DiskCheck.root, DiskCheck.opt
```

With `-Message` or `-Debug` the checks are separated by a line. `-Check -Debug` prints one block per check, with the check name and status, the setting, the message and the evidence:

```text
====================================================================================================
 CHECK  connector1.memory  ->  OK
 Setting  : connector1.memory.enabled
 Message  : connector1 Memory OK. Free Memory: 70.0% (Used: 300 Mb / 1000 Mb). ...
 Evidence : 1 log line(s) used
   /opt/arcsight/connectors/connector1/current/logs/agent.log:24 | [2026-12-07 10:30:09,2][INFO ][...] Memory Usage: 300 Mb out of 1000 Mb
====================================================================================================
```

At most 10 lines are stored per check (the first and last five). Checks that do not read a log file, such as the disk check, show only the evaluation time; their values are in the message.

### Ping check

List the hosts to ping in `logmonitor.properties`. Each host becomes its own check, `PingCheck.<label>`, with its own ALARM and CLEAR:

```properties
PingCheckEnabled=true
PingHosts=10.0.0.1,gw=10.0.0.254,logger01.example.local
PingAlarmPacketLossPercent=100
PingMaxAvgRttMs=200
```

The hosts are pinged in parallel with the system `ping` command on every `-Check`. To run only the ping check, or a single host:

```bash
python3 logmonitor.py --ping -Debug
python3 logmonitor.py --run-only-check PingCheck.gw -Debug
python3 logmonitor.py -Status -Local --check-name "PingCheck.*" -Message
```

A host that is removed from `PingHosts` gets a one-time CLEAR saying that the check has been disabled.

### Running as several users

Some checks may need root (for example the ArcSight init scripts), while you may prefer to run the rest as a service user. Split the checks with the same list on both sides:

```bash
# root
python3 logmonitor.py --run-only manager,license,heap
# service user
python3 logmonitor.py -Check --exclude-check manager,license,heap
```

This is safe because:

- **Run lock**: every run that writes state or configuration takes an exclusive lock on `logmonitor.lock` next to the state file (when the user can open it) and on `/tmp/logmonitor_<id>.lock`, which every user can use. The lock files stay in place between runs; a run is only active while it holds the lock. A run that starts while another is active waits up to `LockTimeoutSeconds` (default 120) and is otherwise skipped with exit code `3`, so the two runs never overwrite each other's state.
- **File ownership**: when running as root, files and directories the script creates are given the owner in `FileOwner` (`user` or `user:group`), or the owner of the script directory if `FileOwner` is empty. Root-owned files left by earlier runs are repaired as well. Install the script in a directory owned by the service user, or set `FileOwner`.

## Configuration

`-UpdateConfig` writes `logmonitor.properties` in the same directory as the script. A complete example with all settings and two connectors is available in [`logmonitor.properties.example`](logmonitor.properties.example). You can copy it to `logmonitor.properties` as a starting point and then run `-UpdateConfig`, which adds your own connectors and keeps your values.

Settings you will usually want to look at:

| Setting | Default | Description |
|---------|---------|-------------|
| `ConnectorsRootPath` | auto | Connector root. If the directory exists it is used; otherwise `/opt/connectors` or `/opt/arcsight/connectors` |
| `AlertLogPath` | `/opt/alertlogs/arcsightalerts.log` | Stateful alert file |
| `SharedLogMonitorPath` | `/shared/media/arcsight/alertlogs/scripts/logmonitor` | Shared directory for state and config sync between hosts |
| `SyslogEnabled` | `false` | Send CEF over TCP Syslog |
| `SyslogServer` / `SyslogPort` | `127.0.0.1` / `514` | Syslog destination |
| `CefDeviceVendor` | `LogMonitor` | CEF Device Vendor field |
| `MonitoredUsers` | *(empty)* | Comma separated local accounts for checks 7–8 |
| `MaxLogEntryAgeMinutes` | `17` | Older log values are not evaluated |
| `RawEventLookbackMinutes` | `15` | Window for the raw event flow check |
| `LockTimeoutSeconds` | `120` | Max wait for another running instance before the run is skipped |
| `FileOwner` | *(empty)* | Owner of files created when running as root. Empty = owner of the script directory |
| `PingHosts` | *(empty)* | Hosts for the ping check: `address` or `label=address`, comma separated |
| `PingCount` / `PingTimeoutSeconds` | `3` / `2` | Pings per host and seconds to wait for each reply |
| `PingAlarmPacketLossPercent` | `100` | Alarm when packet loss reaches this (100 = no reply at all) |
| `PingMaxAvgRttMs` | `0` | Alarm when the average round trip time is above this (0 = off) |
| `AlertEventID_*` / `AlertSeverity_*` | `ARC021`–`ARC046` / `WARN` | Event ID and severity per check |

Per connector settings use the connector directory name as prefix, for example:

```properties
myconnector.enabled=true
myconnector.min_eps=0.01
myconnector.max_eps=500
myconnector.agentstats.sent.enabled=false
```

## Alert format

`arcsightalerts.log`:

```
<MM DD YY HH:MM:SS> <SEVERITY|CLEAR>|<STATE_KEY>|<EVENT_ID>|<MESSAGE>
```

An ALARM and its CLEAR share the same `STATE_KEY`, so they can be correlated in the SIEM. The same line is sent in the CEF field `cs2` (`AlertLine`) when Syslog is enabled.

## Central configuration sync

To push a new configuration to a host, put `logmonitor_<hostname>.properties` and an empty `update_<hostname>.flag` in `SharedLogMonitorPath`. On the next run the host copies the file to its local `logmonitor.properties` and removes the flag file. This works with or without `--copy-to-shared`, since it only reads from the shared directory.

Copying in the other direction is opt-in. Only when a run is started with `--copy-to-shared` does the host write to the shared directories:

- `logmonitor_<hostname>.properties` to `SharedLogMonitorPath` and to `/shared/media/arcsight/alertlogs/scripts`
- `monitor_state_<hostname>.json` to `SharedLogMonitorPath`

These are the files `-Status` and `-CheckConfig -Global` read for other hosts, so a host that never runs with `--copy-to-shared` does not appear there. `-Status` always reads the local host from its own state file. Without the option nothing is written to the shared paths.

## License

[MIT](LICENSE) © 2026 Lars Niklasson
