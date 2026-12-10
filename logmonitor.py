#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
==============================================================================
SCRIPT NAME : logmonitor.py
DESCRIPTION : ArcSight SmartConnectors & System Monitoring Script for Linux
              (RHEL 8.10 / Python 3.6+ Compatible).
              Executes health checks (Disk, CPU, RAM, Connector Log Activity,
              Connector Java Memory, Connector Raw Event Flow & Restart Detection,
              Connector Drop Count, Connector SLC Event Rate, Connector Receiver Status,
              ESM Manager services via /etc/init.d/arcsight_services,
              ESM Manager License status via server.status.log,
              ESM Manager Java Heap Memory usage via server.status.log,
              ArcMC services via /etc/init.d/arcsight_arcmc, ArcSight Logger
              services via /etc/init.d/arcsight_logger, TLS Certificate Expiration,
              Log Pattern errors, EPS, Password Expiration, Account Expiration,
              Daily/Manual Test Alarm via -SendTest, Advanced AgentStats separate alarms
              with granular per-connector enable/disable sub-checks and dynamic CLEAR handling)
              and manages stateful alerts via file (arcsightalerts.log) and CEF Syslog (TCP).
              Provides status reporting across monitored hosts (-Status [-Alert] [-Local] [-Message]).

AUTHOR      : Lars Niklasson
LICENSE     : MIT (see LICENSE)
VERSION     : 3.30.0
DATE        : 2026-12-10

CHANGELOG   :
  v3.30.0 (2026-12-10)
    - New check Function 21: Ping. Pings every host in PingHosts (logmonitor.properties,
      'address' or 'label=address', comma separated) in parallel and raises an ALARM per
      host (check name PingCheck.<label>, Event ID ARC046) when the packet loss reaches
      PingAlarmPacketLossPercent (default 100 = no reply) or the average round trip time
      exceeds PingMaxAvgRttMs (default 0 = off). Runs with every -Check; new option
      --ping (-Ping) runs only the ping check. Hosts removed from PingHosts get a
      one-time 'check disabled' CLEAR. New settings: PingCheckEnabled, PingHosts,
      PingCount, PingTimeoutSeconds, PingAlarmPacketLossPercent, PingMaxAvgRttMs,
      AlertEventID_Func21, AlertSeverity_Func21.
    - New option -SendTestClear (--SendTestClear, --send-test-clear): sends the CLEAR for
      the active test alarm right away, with the same StateKey. Does nothing if no test
      alarm is active.
  v3.29.0 (2026-12-07)
    - -Check -Debug prints one block per check, separated by a line: check name and
      status (colored), setting, message and evidence (log file, line number, log lines).
      Checks that collected evidence but were skipped are shown as NOT EVALUATED, and
      checks switched off in the configuration as DISABLED.
    - -Status with -Message or -Debug separates the checks with a line, and only the
      header line of each check is colored.
    - New option --check-name <NAME> (-CheckName) for -Status: shows only the given
      check(s). Accepts an exact name (myconn.eps), a parent (myconn), wildcards
      (myconn.*, *.eps), a setting key (myconn.eps.enabled, DiskCheckEnabled) or an old
      name (myconn_eps).
  v3.28.1 (2026-12-07)
    - Fix: -Status showed "No state records found for current host" when the script ran
      without --copy-to-shared (since v3.24.0 only the shared copies were read). -Status
      now always reads this host from the local state file (StateFilePath), which is up
      to date after every run, and other hosts from SharedLogMonitorPath.
  v3.28.0 (2026-12-07)
    - New option --version (-Version): shows the script version and date. The version is
      read from this header, so it only has to be updated in one place. The -h banner
      shows the version too.
    - The script is referred to as logmonitor.py everywhere (was log_monitor.py in the
      header and help text).
  v3.27.0 (2026-12-07)
    - The evidence of every check (log file, line number and log line(s) used, or a note
      such as a file modification time) and the time of evaluation are now stored in the
      state, also for runs without -Debug.
    - -Status -Debug shows the stored evidence below each check, e.g.
      -Status -Local -Alert -Message -Debug shows the log lines behind every active alarm.
    - File and line numbers are found without a per-line index, so collecting the
      evidence on every run costs almost nothing.
    - Many more examples in -h.
  v3.26.0 (2026-12-07)
    - Check names now match logmonitor.properties: <connector>.<check> such as
      myconn.eps (setting myconn.eps.enabled), myconn.agentstats.sent, and for host
      checks the setting name without 'Enabled' such as DiskCheck.root, RamCheck,
      UserCheck.<user>.password and TlsCertCheck.manager. Existing state is renamed
      automatically on the first run; status and stateKey are kept, so no ALARM/CLEAR
      is sent because of the rename.
    - -Status shows the setting next to every check ("| Setting: myconn.eps.enabled")
      and also shows the new names for hosts that still run an older version.
    - --run-only and --run-only-check take an exact check name (as shown by -Status,
      also the old names), with or without '.enabled', and run only that check, e.g.
      --run-only myconn.eps.enabled or --run-only-check DiskCheck.root.
    - Warning when --run-only-check did not evaluate any check.
  v3.25.0 (2026-12-07)
    - New option --run-only-check <SETTING> (-RunOnlyCheck): runs only the check behind a
      setting key exactly as listed by -CheckConfig, e.g. myconn.raw_events.enabled
      (that connector only), myconn.enabled (all checks for one connector) or
      DiskCheckEnabled. Implies -Check. Warns when a setting in logmonitor.properties
      or a missing installation stops the selected check from running.
    - -Debug now prints, for every check that reads a log file, the log file, line
      number and log line(s) used for the decision (agent.log/agent.log.1 and
      server.status.log/.1), and the evaluated result (RESULT ... OK/ALARM) of every check.
  v3.24.1 (2026-11-30)
    - Run lock: in addition to logmonitor.lock next to the state file, every run also
      locks /tmp/logmonitor_<id>.lock (id derived from the state directory), which all
      users can open. Previously a user that could not create logmonitor.lock in the state
      directory (e.g. a directory created by root) ran without any lock and logged the
      warning "Could not open lock file". That warning is removed.
  v3.24.0 (2026-11-30)
    - New option --copy-to-shared (-CopyToShared). Copying logmonitor.properties and the
      state file to the shared directories (SharedLogMonitorPath and the central scripts
      path) now only happens when this option is given. Without it nothing is written to
      the shared paths. -Status and -CheckConfig -Global only show hosts that run with it.
      The flag-file based central config update still works without the option.
  v3.23.0 (2026-11-30)
    - Run lock: runs that write state or configuration take an exclusive lock
      (logmonitor.lock next to the state file), so two runs started at the same time,
      e.g. root with --run-only and a service user with -Check, can no longer overwrite
      each other's state. A second run waits up to LockTimeoutSeconds (default 120) and
      is otherwise skipped with exit code 3.
    - File ownership: when run as root, files and directories created by the script
      (state, alert log, script log incl. rotation, config, shared copies, lock file) are
      given the owner in FileOwner (user or user:group), or the owner of the script
      directory when FileOwner is empty. Existing root-owned files are repaired as well,
      so a non-root user can keep running the script after root has run it.
    - New settings: LockTimeoutSeconds, FileOwner.
  v3.22.0 (2026-11-30)
    - New option --run-only <CHECK> (-RunOnly): run only the given check(s). Implies -Check.
      The check must still be enabled in logmonitor.properties.
    - New option --exclude-check <CHECK> (-ExcludeCheck): skip the given check(s) even if
      enabled in logmonitor.properties and run everything else as usual. Implies -Check.
    - New option --show-checks (-ShowChecks): list the check ids for the two options above.
    - Checks can be given as id or function number, comma separated or repeated.
      AgentStats sub-checks can be selected individually (e.g. agentstats_sent).
    - Skipped checks keep their state: no ALARM, CLEAR or 'check disabled' message is
      generated for them, and they continue from the same state on the next normal run.
  v3.21.33 (2026-10-13)
    - AgentStats "sent events" (S) check rewritten. It no longer compares against values
      stored from previous script runs (lastS/lastChangeTime), which caused false alarms
      e.g. after a connector restart. It now evaluates the [logStatus] lines 2-17 minutes
      back: OK if the newest value in the window is higher than any earlier value (events
      sent) or lower than any earlier value (connector restart). ALARM only if the value
      is unchanged during the whole window. CLEAR is generated when recovering from ALARM.
  v3.21.32 (2026-10-12)
    - Function 16 (raw_events) no longer compares against the previous script run.
      It evaluates the [logStatus] lines of the last RawEventLookbackMinutes (default 15)
      and alarms only if the raw event counter did not increase at all in that window.
      Running -Check repeatedly in quick succession no longer causes false alarms.
    - Disabled checks: when a check (global, per connector or per sub-check, including
      users removed from MonitoredUsers) is switched off, a one-time CLEAR stating
      "check has been disabled in configuration" is written to arcsightalerts.log and
      Syslog at the run where the change is detected. The state entry is flagged as
      disabled so no further CLEARs are sent. Previously Func 15-19 and the system
      checks kept their ALARM state when disabled.
    - -Status shows disabled checks as DISABLED (yellow).
  v3.21.31 (2026-10-12)
    - All log parsing now reads agent.log AND agent.log.1 (and server.status.log/.1)
      through a common helper that sorts lines by their own timestamp, newest first.
      Previously the first match in file order could be an old line (e.g. when newer
      lines were filtered out, or when agent.log.1 held the most recent entries).
    - "Log time" in alarm messages is now the timestamp of the log line actually
      evaluated, not just the newest line in the file.
    - Pattern Search (Func 1) and EPS (Func 2) now include agent.log.1 and are no
      longer limited to the last 1000/2000 lines of agent.log.
    - New setting MaxLogEntryAgeMinutes (default 17): Func 15-19 skip evaluation if
      the newest matching line is older than this, instead of alarming on old data.
  v3.21.30 (2026-10-12)
    - ConnectorsRootPath in logmonitor.properties is now used as the primary
      connector root if the directory exists. Falls back to dynamic detection
      (/opt/connectors, then /opt/arcsight/connectors) otherwise.
  v3.21.29 (2026-09-21)
    - Added automatic CLEAR handling for AgentStats and granular sub-checks
      (.missing, .cache, .threads, .sent, .throughput) when disabled in config
      while in an active alarm state.
  v3.21.28 (2026-09-21)
    - Added granular per-connector enable/disable properties for each AgentStats
      sub-check (.agentstats.missing, .agentstats.cache, .agentstats.threads,
      .agentstats.sent, .agentstats.throughput).
  v3.21.27 (2026-09-15)
    - Fixed Function 16 (raw_events) false positive stalling alarms when running
      checks repeatedly in quick succession.
==============================================================================
"""

import sys
import os
import re
import json
import time
import socket
import ssl
import argparse
import subprocess
import shutil
import array
import bisect
from datetime import datetime, timedelta

# Global flag for console outputs (Debug)
IS_DEBUG_MODE = False
MANAGER_DIR_PATH = "/opt/arcsight/manager"
ARCMC_DIR_PATH = "/opt/arcsight/arcmc"
LOGGER_DIR_PATH = "/opt/arcsight/logger"
DEFAULT_SHARED_PATH = "/shared/media/arcsight/alertlogs/scripts/logmonitor"
DEFAULT_SCRIPT_LOG_PATH = "/opt/alertlogs/scripts/logmonitor/logmonitor.log"
CENTRAL_SCRIPTS_PATH = "/shared/media/arcsight/alertlogs/scripts"
DEFAULT_SYSLOG_SERVER = "127.0.0.1"
DEFAULT_CEF_VENDOR = "LogMonitor"

def is_manager_installed():
    """Returns True if /opt/arcsight/manager exists"""
    return os.path.exists(MANAGER_DIR_PATH)

def is_arcmc_installed():
    """Returns True if /opt/arcsight/arcmc exists"""
    return os.path.exists(ARCMC_DIR_PATH)

def is_logger_installed():
    """Returns True if /opt/arcsight/logger exists"""
    return os.path.exists(LOGGER_DIR_PATH)

def get_default_syslog_server():
    """Default Syslog server used when SyslogServer is not set in logmonitor.properties."""
    return DEFAULT_SYSLOG_SERVER

def get_dynamic_connectors_path(arg_path=""):
    """
    Determines the connectors root directory in the following priority order:
      1. -ConnectorPath argument (if specified on the command line)
      2. ConnectorsRootPath in logmonitor.properties (if the directory exists)
      3. /opt/connectors (if present)
      4. /opt/arcsight/connectors (fallback)
    """
    if arg_path:
        return arg_path

    cfg_path = existing_config.get("ConnectorsRootPath", "").strip()
    if cfg_path:
        if os.path.isdir(cfg_path):
            return cfg_path
        write_log(f"ConnectorsRootPath '{cfg_path}' from {CONFIG_FILE} does not exist. "
                  f"Falling back to dynamic connector path detection.", level="WARN")

    if os.path.exists("/opt/connectors"):
        return "/opt/connectors"
    return "/opt/arcsight/connectors"

# ----------------------------------------------------------------------
# Check selection (--run-only / --exclude-check / --show-checks)
# ----------------------------------------------------------------------
# (check id, function number, description, enable setting(s) in logmonitor.properties)
CHECK_DEFINITIONS = [
    ("testalarm", "-", "Daily scheduled test alarm", "TestAlarmEnabled"),
    ("pattern", "1", "Error pattern count per connector", "PatternSearchEnabled, <connector>.pattern.enabled"),
    ("eps", "2", "Average EPS per connector (min/max)", "EpsSearchEnabled, <connector>.eps.enabled"),
    ("activity", "3", "Connector activity (agent.log updated)", "ConnectorActivityCheckEnabled, <connector>.activity.enabled"),
    ("disk", "4", "Disk free space", "DiskCheckEnabled"),
    ("ram", "5", "RAM usage", "RamCheckEnabled"),
    ("cpu", "6", "CPU usage", "CpuCheckEnabled"),
    ("password", "7", "User password expiration", "UserCheckEnabled"),
    ("account", "8", "User account expiration", "UserCheckEnabled"),
    ("manager", "9", "ESM Manager services", "ManagerCheckEnabled"),
    ("arcmc", "10", "ArcMC services", "ArcMCCheckEnabled"),
    ("logger", "11", "ArcSight Logger services", "LoggerCheckEnabled"),
    ("license", "12", "ESM Manager EPS license status", "ManagerLicenseCheckEnabled"),
    ("tls", "13", "TLS certificate expiration", "TlsCertCheckEnabled"),
    ("heap", "14", "ESM Manager Java heap", "ManagerHeapCheckEnabled"),
    ("memory", "15", "SmartConnector Java memory", "ConnectorMemoryCheckEnabled, <connector>.memory.enabled"),
    ("raw_events", "16", "Raw event flow", "ConnectorRawEventCheckEnabled, <connector>.raw_events.enabled"),
    ("drop_count", "17", "Drop count", "ConnectorDropCountCheckEnabled, <connector>.drop_count.enabled"),
    ("slc_rate", "18", "SLC event rate", "ConnectorSlcRateCheckEnabled, <connector>.slc_rate.enabled"),
    ("status", "19", "Receiver / destination status", "ConnectorStatusCheckEnabled, <connector>.status.enabled"),
    ("agentstats", "20", "AgentStats - all sub-checks below", "AgentStatsCheckEnabled, <connector>.agentstats.enabled"),
    ("agentstats_missing", "20", "  AgentStats: [logStatus] line missing", "<connector>.agentstats.missing.enabled"),
    ("agentstats_cache", "20", "  AgentStats: cache (C) > 0", "<connector>.agentstats.cache.enabled"),
    ("agentstats_threads", "20", "  AgentStats: threads (ET/HT)", "<connector>.agentstats.threads.enabled"),
    ("agentstats_sent", "20", "  AgentStats: sent events (S) not changing", "<connector>.agentstats.sent.enabled"),
    ("agentstats_throughput", "20", "  AgentStats: throughput (T) is 0", "<connector>.agentstats.throughput.enabled"),
    ("ping", "21", "Ping the hosts listed in PingHosts", "PingCheckEnabled, PingHosts"),
]
CHECK_IDS = [c[0] for c in CHECK_DEFINITIONS]
CHECK_GROUPS = {"agentstats": [c for c in CHECK_IDS if c.startswith("agentstats_")]}
CHECK_PARENT = {child: group for group, children in CHECK_GROUPS.items() for child in children}

# Set from --run-only / --exclude-check in main()
RUN_ONLY_CHECKS = set()
EXCLUDED_CHECKS = set()

# Set from --copy-to-shared in main(): copy config and state to the shared directories
COPY_TO_SHARED = False

# Set from --run-only-check in main(): {(check id, connector name or None)}
RUN_ONLY_CHECK_PAIRS = set()
RUN_ONLY_CHECK_NOTES = []

# Checks that run per connector, and the per-connector setting suffix that controls each one
CONNECTOR_CHECK_IDS = ["pattern", "eps", "activity", "memory", "raw_events", "drop_count",
                       "slc_rate", "status", "agentstats"]
CONNECTOR_SETTING_SUFFIXES = {
    "pattern": ["pattern"], "eps": ["eps"], "min_eps": ["eps"], "max_eps": ["eps"],
    "activity": ["activity"], "memory": ["memory"], "raw_events": ["raw_events"],
    "drop_count": ["drop_count"], "slc_rate": ["slc_rate"], "status": ["status"],
    "agentstats": ["agentstats"], "agentstats.missing": ["agentstats_missing"],
    "agentstats.cache": ["agentstats_cache"], "agentstats.threads": ["agentstats_threads"],
    "agentstats.sent": ["agentstats_sent"], "agentstats.throughput": ["agentstats_throughput"],
}
# Global settings (as shown by -CheckConfig) and the check(s) they belong to
GLOBAL_SETTING_CHECKS = {
    "TestAlarmEnabled": ["testalarm"], "TestAlarmTime": ["testalarm"],
    "PatternSearchEnabled": ["pattern"], "PatternString": ["pattern"],
    "PatternThresholdCount": ["pattern"], "PatternLookbackMinutes": ["pattern"],
    "EpsSearchEnabled": ["eps"], "EpsLookbackMinutes": ["eps"],
    "ConnectorActivityCheckEnabled": ["activity"], "ConnectorMaxLogAgeMinutes": ["activity"],
    "DiskCheckEnabled": ["disk"], "DefaultMinDiskFreePercentThreshold": ["disk"],
    "RamCheckEnabled": ["ram"], "MaxRamUsagePercentThreshold": ["ram"],
    "CpuCheckEnabled": ["cpu"], "MaxCpuUsagePercentThreshold": ["cpu"],
    "UserCheckEnabled": ["password", "account"], "MonitoredUsers": ["password", "account"],
    "PasswordExpireThresholdDays": ["password"], "AccountExpireThresholdDays": ["account"],
    "ManagerCheckEnabled": ["manager"], "ArcMCCheckEnabled": ["arcmc"], "LoggerCheckEnabled": ["logger"],
    "ManagerLicenseCheckEnabled": ["license"],
    "TlsCertCheckEnabled": ["tls"], "TlsCertDaysThreshold": ["tls"],
    "ManagerHeapCheckEnabled": ["heap"], "ManagerMinHeapFreePercentThreshold": ["heap"],
    "PingCheckEnabled": ["ping"], "PingHosts": ["ping"], "PingCount": ["ping"], "PingTimeoutSeconds": ["ping"],
    "PingAlarmPacketLossPercent": ["ping"], "PingMaxAvgRttMs": ["ping"],
    "ConnectorMemoryCheckEnabled": ["memory"], "ConnectorMinMemoryFreePercentThreshold": ["memory"],
    "ConnectorRawEventCheckEnabled": ["raw_events"], "RawEventLookbackMinutes": ["raw_events"],
    "ConnectorDropCountCheckEnabled": ["drop_count"], "ConnectorSlcRateCheckEnabled": ["slc_rate"],
    "ConnectorStatusCheckEnabled": ["status"], "AgentStatsCheckEnabled": ["agentstats"],
}
# The global enable setting of each check
CHECK_GLOBAL_ENABLE_KEY = {
    "testalarm": "TestAlarmEnabled", "pattern": "PatternSearchEnabled", "eps": "EpsSearchEnabled",
    "activity": "ConnectorActivityCheckEnabled", "disk": "DiskCheckEnabled", "ram": "RamCheckEnabled",
    "cpu": "CpuCheckEnabled", "password": "UserCheckEnabled", "account": "UserCheckEnabled",
    "manager": "ManagerCheckEnabled", "arcmc": "ArcMCCheckEnabled", "logger": "LoggerCheckEnabled",
    "license": "ManagerLicenseCheckEnabled", "tls": "TlsCertCheckEnabled", "heap": "ManagerHeapCheckEnabled",
    "memory": "ConnectorMemoryCheckEnabled", "raw_events": "ConnectorRawEventCheckEnabled",
    "drop_count": "ConnectorDropCountCheckEnabled", "slc_rate": "ConnectorSlcRateCheckEnabled",
    "status": "ConnectorStatusCheckEnabled", "agentstats": "AgentStatsCheckEnabled",
    "ping": "PingCheckEnabled",
}

def resolve_run_only_check(values, connector_names):
    """
    Converts --run-only-check values (setting keys as listed by -CheckConfig) into a set of
    (check id, connector name or None) pairs. Examples:
      DiskCheckEnabled                     -> disk
      ConnectorRawEventCheckEnabled        -> raw_events for all connectors
      myconn.raw_events.enabled            -> raw_events for connector 'myconn' only
      myconn.agentstats.sent.enabled       -> AgentStats sent events for 'myconn'
      myconn.enabled                       -> all connector checks for 'myconn'
    The trailing '.enabled' may be left out. Raises ValueError for unknown keys.
    """
    global_lookup = {k.lower(): v for k, v in GLOBAL_SETTING_CHECKS.items()}
    pairs = set()
    notes = []
    for value in values or []:
        for raw_key in str(value).split(","):
            key = raw_key.strip()
            if not key:
                continue
            key = migrate_check_name(key)  # also accept the old status names, e.g. myconn_eps

            # Exact global check names: DiskCheck.root, UserCheck.<user>.password, TlsCertCheck.manager, RamCheck ...
            name = key[:-len(".enabled")] if key.endswith(".enabled") else key
            first, _, instance = name.partition(".")
            if first in GLOBAL_CHECK_NAMES:
                check_id, has_instances = GLOBAL_CHECK_NAMES[first]
                if first == "UserCheck":
                    user_name, _, kind = instance.partition(".")
                    if kind and kind not in ("password", "account"):
                        raise ValueError(f"'{key}' is not a check name. Use UserCheck.<user>.password or UserCheck.<user>.account.")
                    check_ids = [kind] if kind else ["password", "account"]
                    for cid in check_ids:
                        pairs.add((cid, user_name or None))
                    notes.append((key, check_ids, user_name or None))
                    continue
                if instance and not has_instances:
                    raise ValueError(f"'{key}' is not a check name. Use -Status or -CheckConfig to list the names.")
                pairs.add((check_id, instance or None))
                notes.append((key, [check_id], instance or None))
                continue

            if key.lower() in global_lookup:
                check_ids = global_lookup[key.lower()]
                for check_id in check_ids:
                    pairs.add((check_id, None))
                notes.append((key, check_ids, None))
                continue

            # Per-connector key: <connector>[.<check>][.enabled]
            matches = [c for c in connector_names if key == c or key.startswith(c + ".")]
            if not matches:
                if "." in key:
                    raise ValueError(f"Unknown connector in '{key}'. Connectors found: {', '.join(sorted(connector_names)) or 'none'}. "
                                     f"Use -CheckConfig to list the setting keys.")
                raise ValueError(f"'{key}' is not a check name or setting. Use -Status -Local for check names, "
                                 f"-CheckConfig for setting keys or --show-checks for check types "
                                 f"(e.g. myconn.eps, myconn.eps.enabled, DiskCheck.root or DiskCheckEnabled).")
            connector = max(matches, key=len)
            rest = key[len(connector):].lstrip(".")
            if rest == "enabled":
                rest = ""
            elif rest.endswith(".enabled"):
                rest = rest[:-len(".enabled")]

            if rest == "":
                check_ids = list(CONNECTOR_CHECK_IDS)
            elif rest in CONNECTOR_SETTING_SUFFIXES:
                check_ids = CONNECTOR_SETTING_SUFFIXES[rest]
            else:
                raise ValueError(f"'{key}' is not a check setting for connector '{connector}'. "
                                 f"Use -CheckConfig to list the setting keys.")
            for check_id in check_ids:
                pairs.add((check_id, connector))
            notes.append((key, check_ids, connector))
    return pairs, notes

# ----------------------------------------------------------------------
# Check names
# Every check result has a unique name (shown by -Status) that matches logmonitor.properties:
#   <connector>.eps                      <-> <connector>.eps.enabled
#   <connector>.agentstats.sent          <-> <connector>.agentstats.sent.enabled
#   DiskCheck.root, UserCheck.<user>.password, TlsCertCheck.manager, RamCheck, ...
#                                        <-> DiskCheckEnabled, UserCheckEnabled, ...
# ----------------------------------------------------------------------
GLOBAL_CHECK_NAMES = {
    # name (= setting key without 'Enabled') -> (check id, has instances)
    "TestAlarm": ("testalarm", False), "DiskCheck": ("disk", True), "RamCheck": ("ram", False),
    "CpuCheck": ("cpu", False), "UserCheck": (None, True), "ManagerCheck": ("manager", False),
    "ArcMCCheck": ("arcmc", False), "LoggerCheck": ("logger", False),
    "ManagerLicenseCheck": ("license", False), "TlsCertCheck": ("tls", True),
    "ManagerHeapCheck": ("heap", False), "PingCheck": ("ping", True),
}
_OLD_GLOBAL_NAMES = {
    "system_test_alarm": "TestAlarm", "system_ram": "RamCheck", "system_cpu": "CpuCheck",
    "manager_services": "ManagerCheck", "arcmc_services": "ArcMCCheck", "logger_services": "LoggerCheck",
    "manager_license_status": "ManagerLicenseCheck", "manager_heap_memory": "ManagerHeapCheck",
}
_OLD_CONNECTOR_SUFFIXES = [
    ("_agentstats_missing", "agentstats.missing"), ("_agentstats_cache", "agentstats.cache"),
    ("_agentstats_threads", "agentstats.threads"), ("_agentstats_sent", "agentstats.sent"),
    ("_agentstats_t", "agentstats.throughput"), ("_raw_events", "raw_events"),
    ("_drop_count", "drop_count"), ("_slc_rate", "slc_rate"), ("_dest_status", "status"),
    ("_pattern", "pattern"), ("_eps", "eps"), ("_memory", "memory"),
]

def migrate_check_name(name):
    """Converts a check name used before v3.26.0 (e.g. myconn_eps, disk_root) to the current name."""
    if name in _OLD_GLOBAL_NAMES:
        return _OLD_GLOBAL_NAMES[name]
    if name.startswith("disk_"):
        return "DiskCheck." + name[len("disk_"):]
    if name.startswith("user_") and name.endswith("_pwd_expire"):
        return f"UserCheck.{name[len('user_'):-len('_pwd_expire')]}.password"
    if name.startswith("user_") and name.endswith("_acct_expire"):
        return f"UserCheck.{name[len('user_'):-len('_acct_expire')]}.account"
    if name.endswith("_tls_cert") and "." not in name:
        return "TlsCertCheck." + name[:-len("_tls_cert")]
    if name.startswith("connector_") and name.endswith("_activity"):
        return name[len("connector_"):-len("_activity")] + ".activity"
    if "." not in name:
        for old_suffix, new_suffix in _OLD_CONNECTOR_SUFFIXES:
            if name.endswith(old_suffix) and len(name) > len(old_suffix):
                return name[:-len(old_suffix)] + "." + new_suffix
    return name

def setting_for_check_name(name):
    """Returns the logmonitor.properties setting that enables the check with this name."""
    first = name.split(".", 1)[0]
    if first in GLOBAL_CHECK_NAMES:
        return first + "Enabled"
    return name + ".enabled"

def migrate_state_names(state):
    """Renames state entries from old check names to the current ones (keeps stateKey and status)."""
    renamed = 0
    for old_name in list(state.keys()):
        new_name = migrate_check_name(old_name)
        if new_name != old_name:
            entry = state.pop(old_name)
            if new_name not in state:
                state[new_name] = entry
                renamed += 1
    return renamed

def get_check_enable_keys(check_id, connector):
    """Returns the settings in logmonitor.properties that must all be true for a check to run."""
    parent = CHECK_PARENT.get(check_id)
    keys = [CHECK_GLOBAL_ENABLE_KEY.get(parent or check_id)]
    if connector and (check_id in CONNECTOR_CHECK_IDS or parent):
        keys.append(f"{connector}.enabled")
        if parent:
            keys.append(f"{connector}.{parent}.enabled")
            keys.append(f"{connector}.{parent}.{check_id[len(parent) + 1:]}.enabled")
        elif check_id in CONNECTOR_CHECK_IDS:
            keys.append(f"{connector}.{check_id}.enabled")
    return [k for k in keys if k]

def log_run_only_check_selection(connector_names):
    """Logs what --run-only-check selected and warns about anything that will stop it from running."""
    install_checks = {"manager": (is_manager_installed, MANAGER_DIR_PATH),
                      "license": (is_manager_installed, MANAGER_DIR_PATH),
                      "heap": (is_manager_installed, MANAGER_DIR_PATH),
                      "arcmc": (is_arcmc_installed, ARCMC_DIR_PATH),
                      "logger": (is_logger_installed, LOGGER_DIR_PATH)}
    for key, check_ids, connector in RUN_ONLY_CHECK_NOTES:
        is_connector_scope = connector and any(c in CONNECTOR_CHECK_IDS or c in CHECK_PARENT for c in check_ids)
        scope = (f"connector '{connector}'" if is_connector_scope else f"'{connector}' only") if connector else ("all connectors" if any(c in CONNECTOR_CHECK_IDS or c in CHECK_PARENT for c in check_ids) else "this host")
        write_log(f"Check selection: --run-only-check {key} -> {', '.join(check_ids)} ({scope}). All other checks are skipped and keep their state.")
        for check_id in check_ids:
            if connector and check_id == "ping" and connector not in [label for label, _ in get_ping_targets()]:
                write_log(f"--run-only-check: '{connector}' is not listed in PingHosts, so nothing will be evaluated.", level="WARN")
            if connector and check_id in ("password", "account"):
                monitored = [u.strip() for u in get_cfg_val("MonitoredUsers", "").split(",") if u.strip()]
                if connector not in monitored:
                    write_log(f"--run-only-check: user '{connector}' is not listed in MonitoredUsers, so nothing will be evaluated.", level="WARN")
            for conn in ([connector] if connector else ([None] + connector_names if check_id in CONNECTOR_CHECK_IDS else [None])):
                for enable_key in get_check_enable_keys(check_id, conn):
                    if not get_cfg_bool(enable_key, "true"):
                        write_log(f"--run-only-check: {enable_key}=false in logmonitor.properties, so '{check_id}'"
                                  f"{' for ' + conn if conn else ''} will not be evaluated.", level="WARN")
            if check_id in install_checks and not install_checks[check_id][0]():
                write_log(f"--run-only-check: '{check_id}' only runs where {install_checks[check_id][1]} exists, which is not the case on this host.", level="WARN")
            if check_id == "logger" and is_manager_installed():
                write_log("--run-only-check: 'logger' is not run on a host where ESM Manager is installed.", level="WARN")

def resolve_check_ids(values):
    """
    Converts --run-only / --exclude-check values to a set of check ids.
    Accepts check ids or function numbers (e.g. raw_events or 16), comma separated
    and/or given several times. Raises ValueError for unknown values.
    """
    by_number = {}
    for check_id, func_no, _, _ in CHECK_DEFINITIONS:
        if func_no != "-" and check_id not in CHECK_PARENT:
            by_number[func_no] = check_id

    result = set()
    unknown = []
    for value in values or []:
        for item in str(value).split(","):
            key = item.strip().lower().replace("-", "_")
            if not key:
                continue
            if key.startswith("func") and key[4:].isdigit():
                key = key[4:]
            if key in CHECK_IDS:
                result.add(key)
            elif key in by_number:
                result.add(by_number[key])
            else:
                unknown.append(item.strip())
    if unknown:
        raise ValueError(f"Unknown check(s): {', '.join(unknown)}. Use --show-checks to list valid checks.")
    return result

def check_selected(check_id, connector=None):
    """
    True if a check should run according to --run-only, --exclude-check and --run-only-check.
    connector limits the question to one connector (for checks that run per connector).
    The settings in logmonitor.properties still decide whether a selected check is enabled.
    A check that is not selected is skipped completely: its state is kept unchanged and
    no ALARM, CLEAR or 'check disabled' message is generated for it.
    """
    if not _check_selected_by_id(check_id):
        return False
    if RUN_ONLY_CHECK_PAIRS:
        parent = CHECK_PARENT.get(check_id)
        related = {check_id} | ({parent} if parent else set()) | set(CHECK_GROUPS.get(check_id, []))
        return any(cid in related and (conn is None or connector is None or conn == connector)
                   for cid, conn in RUN_ONLY_CHECK_PAIRS)
    return True

def _check_selected_by_id(check_id):
    """
    True if a check should run according to --run-only / --exclude-check.
    The settings in logmonitor.properties still decide whether a selected check is enabled.
    A check that is not selected is skipped completely: its state is kept unchanged and
    no ALARM, CLEAR or 'check disabled' message is generated for it.
    """
    parent = CHECK_PARENT.get(check_id)
    children = CHECK_GROUPS.get(check_id, [])

    if check_id in EXCLUDED_CHECKS or (parent is not None and parent in EXCLUDED_CHECKS):
        return False
    if RUN_ONLY_CHECKS:
        return (check_id in RUN_ONLY_CHECKS
                or (parent is not None and parent in RUN_ONLY_CHECKS)
                or any(child in RUN_ONLY_CHECKS for child in children))
    return True

def show_check_list():
    print("=" * 120)
    print(" Available checks for --run-only / --exclude-check")
    print("=" * 120)
    print(f" {'Check ID':<26}{'Func':<6}{'Description':<44}Enabled by (logmonitor.properties)")
    print("-" * 120)
    for check_id, func_no, description, settings in CHECK_DEFINITIONS:
        id_col = ("  " + check_id) if check_id in CHECK_PARENT else check_id
        print(f" {id_col:<26}{func_no:<6}{description:<44}{settings}")
    print("-" * 120)
    print(" Values can be a check id or a function number (e.g. raw_events or 16). Several checks can be")
    print(" given comma separated or by repeating the option. 'agentstats' selects all AgentStats sub-checks.")
    print("")
    print(" Examples:")
    print("   python3 logmonitor.py --run-only raw_events -Debug")
    print("   python3 logmonitor.py --run-only agentstats_sent,drop_count -Debug")
    print("   python3 logmonitor.py -Check --exclude-check tls --exclude-check cpu")
    print("=" * 120)

def get_script_version():
    """Returns (version, date) from the VERSION and DATE lines in this script's header."""
    version, date = "unknown", ""
    try:
        with open(os.path.realpath(__file__), "r", encoding="utf-8") as f:
            for _ in range(80):
                line = f.readline()
                if not line:
                    break
                if line.startswith("VERSION") and ":" in line:
                    version = line.split(":", 1)[1].strip()
                elif line.startswith("DATE") and ":" in line:
                    date = line.split(":", 1)[1].strip()
                if version != "unknown" and date:
                    break
    except OSError:
        pass
    return version, date

def print_help_menu():
    version, _ = get_script_version()
    print("""
======================================================================
 ArcSight Log Monitoring Script (Linux) - version @@VERSION@@
======================================================================

DESCRIPTION:
  Executes health checks (Disk, CPU, RAM, Connector Log Activity,
  Connector Java Memory, Connector Raw Events, Connector Drop Count,
  Connector SLC Event Rate, Connector Receiver Status, ESM Manager Services,
  ESM Manager License Status, ESM Manager Java Heap Memory, ArcMC Services,
  ArcSight Logger Services, TLS Certificates, Error patterns, EPS, User
  Password Expiration, User Account Expiration, Test Alarm, Advanced AgentStats) based on logmonitor.properties.

PARAMETERS:
  -Check / --check
      Run monitoring checks against threshold settings in logmonitor.properties.

  -SendTest / --send-test
      Triggers a manual Test Alarm immediately without executing other checks.
      Automatically clears the test alarm on the subsequent check or execution.

  -SendTestClear / --SendTestClear / --send-test-clear
      Sends the CLEAR for the active test alarm (from -SendTest, or the daily scheduled
      one) right away, with the same StateKey. Does nothing if no test alarm is active.

  --ping   (alias -Ping)
      Runs only the ping check: pings every host in PingHosts (logmonitor.properties)
      and raises an ALARM per host that does not answer (check name PingCheck.<label>).
      The ping check also runs as part of every -Check. Implies -Check.

  -UpdateConfig / --update-config
      Scan connectors directory and update logmonitor.properties.
      With --copy-to-shared the resulting config is also copied to
      /shared/media/arcsight/alertlogs/scripts as logmonitor_<hostname>.properties.

  -CheckConfig / --check-config
      Compares current logmonitor.properties against default generated values.
      Displays settings in green if default, or red if customized/changed.

  -Global / --global
      Optional flag for -CheckConfig. Evaluates host configuration files located in
      /shared/media/arcsight/alertlogs/scripts instead of local files.

  -NonDefault / --non-default
      Optional flag for -CheckConfig. Filters output to show only non-default settings.

  -ResetMonitoring / --reset-monitoring
      Deletes local and central state and alert files (monitor_state.json,
      arcsightalerts.log, monitor_state_<hostname>.json). Combined with -Check
      to immediately run monitoring after reset.

  -ResetConfig / --reset-config
      Deletes local and central config files (logmonitor.properties,
      logmonitor_<hostname>.properties, update_<hostname>.flag) and executes -UpdateConfig.

  -Status / --status
      Prints a health overview. This host is read from the local state file
      (StateFilePath); other hosts from SharedLogMonitorPath.
      Each check is listed with its name and the setting that enables it, e.g.
      Check: [myconn.eps] | Setting: myconn.eps.enabled. The name can be used
      with --run-only / --run-only-check to run exactly that check.
      Other hosts must run -Check with --copy-to-shared to appear here.

  -Alert / --alert
      Optional filter used with -Status. Restricts output to show ALARM statuses only.

  -Local / --local
      Optional filter used with -Status. Restricts output to the current host only.

  -Message / --message
      Optional flag used with -Status. Displays the latest message for both ALARM and CLEAR.

  -Debug together with -Status
      Also shows when each check was last evaluated and the evidence it used: the log
      file, line number and log line(s), or a note such as a file modification time.

  --check-name <NAME>   (alias -CheckName)
      Optional filter used with -Status. Shows only the given check(s): an exact name
      (myconn.eps), a parent (myconn shows all checks of that connector), wildcards
      (myconn.*, *.eps, DiskCheck*), a setting key (myconn.eps.enabled, DiskCheckEnabled)
      or an old name (myconn_eps). Comma separated or repeated for several.

  --run-only <CHECK>   (alias -RunOnly)
      Run only the given check(s). Implies -Check. The check must still be enabled
      in logmonitor.properties. All other checks are skipped and keep their state.

  --exclude-check <CHECK>   (alias -ExcludeCheck)
      Skip the given check(s) even if enabled in logmonitor.properties and run
      everything else as usual. Implies -Check. Skipped checks keep their state.

      Both options accept a check id or a function number, comma separated or
      repeated, e.g. --run-only raw_events,drop_count or --exclude-check 13.

  --show-checks   (alias -ShowChecks)
      List the check ids that can be used with --run-only and --exclude-check.

  --run-only-check <NAME>   (alias -RunOnlyCheck)
      Run exactly one check, given by its name as shown by -Status (e.g.
      myconn.eps, DiskCheck.root, UserCheck.user1.password) or by its setting
      key as listed by -CheckConfig. Implies -Check. --run-only takes the same
      names. Per-connector names/keys limit the check to that connector:
        --run-only-check myconn.raw_events.enabled     raw event flow for 'myconn'
        --run-only-check myconn.agentstats.sent        AgentStats sent events for 'myconn'
        --run-only-check myconn.enabled                all checks for 'myconn'
        --run-only-check DiskCheckEnabled              disk check
        --run-only-check ConnectorRawEventCheckEnabled raw event flow for all connectors
      The '.enabled' suffix is optional. The check must still be enabled in
      logmonitor.properties; a warning tells which setting stops it otherwise.
      With -Debug each check prints the log file, line number and log line(s) it
      used for its decision, and the evaluated result.

  --copy-to-shared   (alias -CopyToShared)
      Copy logmonitor.properties and the state file to the shared directories
      (SharedLogMonitorPath and /shared/media/arcsight/alertlogs/scripts).
      Off by default: without this option nothing is written to the shared paths.
      -Status and -CheckConfig -Global only show hosts that run with this option.

  -ConnectorPath <Path>
      Optional. Limit execution or specify custom root directory for connectors.

  -Debug / --debug
      Optional. Enable console output (stdout) with color formatting.

  --version   (alias -Version)
      Show the script version.

  -h / --help
      Show this help menu.

LOG FILE HANDLING (logmonitor.log):
  - Operational script logs are written to:
    /opt/alertlogs/scripts/logmonitor/logmonitor.log (configurable via ScriptLogPath).
  - Rotation: When the log file exceeds 100MB (MaxScriptLogSizeBytes), the script
    automatically rotates it to 'logmonitor.log.1'.
  - If a 'logmonitor.log.1' file already exists during rotation, it is deleted
    before the current file is renamed, maintaining strictly one backup file.
  - Outbound Syslog CEF messages are also recorded directly in logmonitor.log with
    the log level [SYSLOG].

RUNNING AS SEVERAL USERS (e.g. root and a service user):
  - Runs that write state or configuration take an exclusive lock on logmonitor.lock
    next to the state file (when the user can open it) and on /tmp/logmonitor_<id>.lock,
    which every user can use. The lock files stay in place between runs; a run is
    active only while it holds the lock. A second run waits up to LockTimeoutSeconds
    (default 120) and is otherwise skipped with exit code 3.
  - When run as root, files and directories created by the script are given the owner
    in FileOwner (user or user:group), or the owner of the script directory when empty,
    so the other user can keep writing to them. Root-owned files are repaired too.
  - Example: root runs --run-only manager,license,heap and the service user runs
    -Check --exclude-check manager,license,heap.

ALERT FILE HANDLING (arcsightalerts.log):
  - Stateful alerts (ALARM and CLEAR state transitions) are logged to:
    /opt/alertlogs/arcsightalerts.log (configurable via AlertLogPath).
  - Format: <MM DD YY HH:MM:SS> <SEVERITY>|<STATE_KEY>|<EVENT_ID>|<MESSAGE>
  - Alerts are only generated on initial trigger (state transition to ALARM) and
    recovery (state transition to CLEAR). Unchanged states do not generate duplicate
    alert lines in arcsightalerts.log.

CENTRAL CONFIG SYNC (FLAG FILE):
  To trigger a remote/central configuration update on a specific host:
  1. Place the updated configuration file named 'logmonitor_<hostname>.properties'
     in the shared path (SharedLogMonitorPath, e.g., /shared/media/...).
  2. Create an empty trigger flag file named 'update_<hostname>.flag' in the
     same shared path.
  3. Next time logmonitor.py runs on <hostname> (e.g., via cron execution),
     it detects the flag file, copies 'logmonitor_<hostname>.properties' to replace
     the local 'logmonitor.properties', reloads the configuration, and automatically
     deletes the 'update_<hostname>.flag' file.
     This works with or without --copy-to-shared (it only reads from the shared path).

EXAMPLES:
  Version and help
    python3 logmonitor.py --version                              # show the script version
    python3 logmonitor.py -h                                     # this help

  Setup and configuration
    python3 logmonitor.py -UpdateConfig -Debug                  # create/update logmonitor.properties
    python3 logmonitor.py -UpdateConfig --copy-to-shared        # ...and publish it to the shared paths
    python3 logmonitor.py -CheckConfig                          # all settings, green = default
    python3 logmonitor.py -CheckConfig -NonDefault              # only changed settings
    python3 logmonitor.py -CheckConfig -Global -NonDefault      # changed settings on all hosts
    python3 logmonitor.py -ResetConfig -Debug                   # recreate the configuration

  Normal monitoring (cron)
    python3 logmonitor.py -Check                                # all enabled checks
    python3 logmonitor.py -Check --copy-to-shared               # ...and publish config + state
    python3 logmonitor.py -Check -Debug                         # print log, results and evidence

  Status
    python3 logmonitor.py -Status                               # all checks on all hosts
    python3 logmonitor.py -Status -Local                        # this host only
    python3 logmonitor.py -Status -Local -Alert                 # active alarms on this host
    python3 logmonitor.py -Status -Local -Alert -Message        # ...with the latest message
    python3 logmonitor.py -Status -Local -Alert -Message -Debug # ...and the log lines behind it
    python3 logmonitor.py -Status -Alert -Message               # active alarms on all hosts
    python3 logmonitor.py -Status -Local --check-name myconn.eps -Message -Debug  # one check
    python3 logmonitor.py -Status --check-name myconn -Message  # all checks of one connector
    python3 logmonitor.py -Status --check-name "*.eps" -Alert   # EPS alarms on all hosts

  Run one check or a few
    python3 logmonitor.py --show-checks                         # check types and their ids
    python3 logmonitor.py --run-only-check myconn.eps -Debug    # exactly one check, name from -Status
    python3 logmonitor.py --run-only myconn.eps.enabled -Debug  # same, setting key from -CheckConfig
    python3 logmonitor.py --run-only-check myconn.agentstats.sent -Debug
    python3 logmonitor.py --run-only-check myconn.enabled -Debug  # all checks for one connector
    python3 logmonitor.py --run-only-check DiskCheck.root       # one disk
    python3 logmonitor.py --run-only-check UserCheck.user1.password
    python3 logmonitor.py --run-only raw_events -Debug          # one check type, all connectors
    python3 logmonitor.py --run-only 16,17 -Debug               # check types by function number
    python3 logmonitor.py -Check --exclude-check tls,cpu        # everything except TLS and CPU

  Ping (PingHosts=10.0.0.1,gw=10.0.0.254 in logmonitor.properties)
    python3 logmonitor.py --ping -Debug                         # ping all hosts in PingHosts
    python3 logmonitor.py --run-only-check PingCheck.gw -Debug  # ping one host
    python3 logmonitor.py -Status -Local --check-name "PingCheck.*" -Message

  Root and a service user (same check list on both sides)
    python3 logmonitor.py --run-only manager,license,heap                  # as root
    python3 logmonitor.py -Check --exclude-check manager,license,heap      # as service user

  Test alarm and reset
    python3 logmonitor.py -SendTest -Debug                      # manual test alarm
    python3 logmonitor.py -SendTestClear -Debug                 # ...and clear it again right away
    python3 logmonitor.py -ResetMonitoring -Debug               # delete state and alert files
    python3 logmonitor.py -ResetMonitoring -Check               # ...and start monitoring again
======================================================================
""".replace("@@VERSION@@", version))

def parse_arguments():
    parser = argparse.ArgumentParser(
        description="ArcSight Log Monitoring Script for Linux",
        formatter_class=argparse.RawTextHelpFormatter,
        add_help=False
    )
    parser.add_argument("-h", "--help", action="store_true", help="Show this help menu.")
    parser.add_argument("-Version", "--version", dest="show_version", action="store_true", help="Show the script version.")
    parser.add_argument("-Check", "--check", action="store_true", help="Run monitoring checks against threshold settings in logmonitor.properties.")
    parser.add_argument("-SendTest", "--send-test", action="store_true", help="Trigger a manual Test Alarm immediately.")
    parser.add_argument("-SendTestClear", "--SendTestClear", "--send-test-clear", dest="send_test_clear", action="store_true", help="Clear the active test alarm (from -SendTest), if there is one.")
    parser.add_argument("-Ping", "--ping", dest="ping_only", action="store_true", help="Run only the ping check (PingHosts). Implies -Check.")
    parser.add_argument("-UpdateConfig", "--update-config", action="store_true", help="Scan connectors under connector path and update logmonitor.properties.")
    parser.add_argument("-CheckConfig", "--check-config", action="store_true", help="Compare current logmonitor.properties against default configuration values.")
    parser.add_argument("-Global", "--global", dest="global_config", action="store_true", help="Optional with -CheckConfig. Compares files under /shared/media/arcsight/alertlogs/scripts.")
    parser.add_argument("-NonDefault", "--non-default", action="store_true", help="Optional with -CheckConfig. Filters output to show only non-default settings.")
    parser.add_argument("-ResetMonitoring", "--reset-monitoring", action="store_true", help="Delete all local and central state and alert log files.")
    parser.add_argument("-ResetConfig", "--reset-config", action="store_true", help="Delete all local and central logmonitor.properties files and run -UpdateConfig.")
    parser.add_argument("-ConnectorPath", "--connector-path", type=str, default="", help="Optional. Specify custom directory or path to scan for connectors.")
    parser.add_argument("-Debug", "--debug", action="store_true", help="Optional. Enable console output (stdout) on screen.")
    parser.add_argument("-Status", "--status", action="store_true", help="Display status overview of checks across monitored hosts.")
    parser.add_argument("-Alert", "--alert", action="store_true", help="Filter -Status output to show only active ALARM entries.")
    parser.add_argument("-Local", "--local", action="store_true", help="Filter -Status output to show only checks for the current host.")
    parser.add_argument("-CheckName", "--check-name", dest="check_name", action="append", default=[], metavar="NAME", help="With -Status: show only the given check(s). Wildcards allowed, e.g. myconn.* or *.eps.")
    parser.add_argument("-Message", "--message", action="store_true", help="Optional with -Status. Includes the latest message for both ALARM and CLEAR.")

    parser.add_argument("-RunOnly", "--run-only", dest="run_only", action="append", default=[], metavar="CHECK", help="Run only the given check(s). Implies -Check. See --show-checks.")
    parser.add_argument("-ExcludeCheck", "--exclude-check", dest="exclude_check", action="append", default=[], metavar="CHECK", help="Skip the given check(s) even if enabled. Implies -Check. See --show-checks.")
    parser.add_argument("-ShowChecks", "--show-checks", dest="show_checks", action="store_true", help="List check ids for --run-only / --exclude-check.")
    parser.add_argument("-RunOnlyCheck", "--run-only-check", dest="run_only_check", action="append", default=[], metavar="SETTING", help="Run only the check behind a setting key from -CheckConfig, e.g. myconn.raw_events.enabled. Implies -Check.")
    parser.add_argument("-CopyToShared", "--copy-to-shared", dest="copy_to_shared", action="store_true", help="Copy config and state to the shared directories (off by default).")

    args, unknown = parser.parse_known_args()

    # --ping = --run-only ping
    if args.ping_only:
        args.run_only.append("ping")

    # --run-only / --exclude-check imply -Check when no other action is given
    if (args.run_only or args.exclude_check or args.run_only_check) and not (args.check or args.send_test or args.send_test_clear or args.update_config or args.status
                                                      or args.reset_monitoring or args.reset_config or args.check_config):
        args.check = True

    if args.show_version:
        version, date = get_script_version()
        print(f"logmonitor.py version {version}" + (f" ({date})" if date else ""))
        sys.exit(0)

    if args.help or len(sys.argv) == 1 or (not args.check and not args.show_checks and not args.send_test and not args.send_test_clear and not args.update_config and not args.status and not args.reset_monitoring and not args.reset_config and not args.check_config):
        print_help_menu()
        sys.exit(0)

    return args

# ----------------------------------------------------------------------
# Configuration Management
# ----------------------------------------------------------------------
SCRIPT_DIR = os.path.dirname(os.path.realpath(__file__))
CONFIG_FILE = os.path.join(SCRIPT_DIR, "logmonitor.properties")

existing_config = {}

def load_config():
    global existing_config
    existing_config = {}
    if os.path.exists(CONFIG_FILE):
        with open(CONFIG_FILE, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    key, val = line.split("=", 1)
                    existing_config[key.strip()] = val.strip()

def load_specific_config(file_path):
    cfg = {}
    if os.path.exists(file_path):
        with open(file_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    key, val = line.split("=", 1)
                    cfg[key.strip()] = val.strip()
    return cfg

def get_cfg_val(key, default_val):
    return existing_config.get(key, str(default_val))

def get_cfg_bool(key, default_val):
    val = get_cfg_val(key, default_val).lower()
    return val in ["true", "1", "yes"]

# ----------------------------------------------------------------------
# File Ownership & Run Lock
# (safe use when the script is run by several OS users, e.g. root and a service user)
# ----------------------------------------------------------------------
_file_owner_cache = None
_run_lock_handle = None

def get_target_file_owner():
    """
    When the script runs as root, files and directories it creates get this owner, so that
    a non-root user running the script afterwards can still write to them.
    FileOwner in logmonitor.properties (user or user:group) decides the owner; when empty,
    the owner of the script directory is used. Returns (uid, gid), or None when nothing
    should be changed (not running as root, or the target owner is root itself).
    """
    global _file_owner_cache
    if _file_owner_cache is None:
        owner = ()
        try:
            if hasattr(os, "geteuid") and os.geteuid() == 0:
                cfg_owner = get_cfg_val("FileOwner", "").strip()
                if cfg_owner:
                    import pwd
                    import grp
                    user_name, _, group_name = cfg_owner.partition(":")
                    pw_entry = pwd.getpwnam(user_name)
                    uid, gid = pw_entry.pw_uid, pw_entry.pw_gid
                    if group_name:
                        gid = grp.getgrnam(group_name).gr_gid
                else:
                    st = os.stat(SCRIPT_DIR)
                    uid, gid = st.st_uid, st.st_gid
                if uid != 0:
                    owner = (uid, gid)
        except (OSError, KeyError):
            owner = ()
        _file_owner_cache = owner
    return _file_owner_cache or None

def fix_owner(file_path):
    """Hands a root-owned file or directory to the target owner when running as root. Never raises."""
    owner = get_target_file_owner()
    if not owner:
        return
    try:
        if os.stat(file_path).st_uid == 0:
            os.chown(file_path, owner[0], owner[1])
    except OSError:
        pass  # e.g. a shared NFS path with root_squash

def make_dirs(dir_path):
    """Creates dir_path like os.makedirs with exist_ok, and hands newly created directories to the target owner."""
    dir_path = os.path.abspath(dir_path)
    missing = []
    current = dir_path
    while current and not os.path.exists(current):
        missing.append(current)
        parent = os.path.dirname(current)
        if parent == current:
            break
        current = parent
    os.makedirs(dir_path, exist_ok=True)
    for created in reversed(missing):
        fix_owner(created)

def acquire_run_lock():
    """
    Takes an exclusive lock (logmonitor.lock next to the state file and /tmp/logmonitor_<id>.lock)
    so that two runs never read and write the state file at the same time, e.g. a root cron job with --run-only and
    a service user's normal run starting in the same minute. Waits up to LockTimeoutSeconds
    (default 120) for another run to finish. Returns False if the lock could not be taken in
    time; True when the lock is held or locking is not available. The lock is released
    automatically when the process exits.
    """
    global _run_lock_handle
    try:
        import fcntl
    except ImportError:
        return True

    state_file_path = get_cfg_val("StateFilePath", "/opt/alertlogs/scripts/logmonitor/monitor_state.json")
    state_dir = os.path.dirname(os.path.abspath(state_file_path))
    try:
        timeout = float(get_cfg_val("LockTimeoutSeconds", "120"))
    except ValueError:
        timeout = 120.0

    # Two lock files are used, always in this order:
    #   1. logmonitor.lock next to the state file (if this user can open or create it)
    #   2. logmonitor_<id>.lock in the system temp directory (/tmp), shared by all users of the
    #      same state file (the id is derived from the state directory)
    # Every run locks each of them that it can open. The temp lock is always available, so all
    # users share at least one lock even when only some of them may create files in the state
    # directory (e.g. a directory created by root). The fixed order prevents deadlocks.
    import hashlib
    import tempfile
    state_dir_id = hashlib.md5(state_dir.encode("utf-8")).hexdigest()[:12]
    lock_candidates = [
        os.path.join(state_dir, "logmonitor.lock"),
        os.path.join(tempfile.gettempdir(), f"logmonitor_{state_dir_id}.lock"),
    ]

    handles = []
    for index, candidate in enumerate(lock_candidates):
        if index == 0:
            try:
                make_dirs(state_dir)
            except OSError:
                pass
        handle = None
        for mode in ("a", "r"):  # "r" is enough for flock on a lock file created by another user
            try:
                handle = open(candidate, mode)
                break
            except OSError:
                handle = None
        if handle is None:
            continue
        if index == 0:
            fix_owner(candidate)
        else:
            try:
                os.chmod(candidate, 0o666)  # let every user open the shared temp lock
            except OSError:
                pass
        handles.append((candidate, handle))

    if not handles:
        write_log("No lock file could be opened (state and temp directory not writable). Continuing without lock.", level="DEBUG")
        return True

    deadline = time.time() + timeout
    waiting_logged = False
    for lock_path, handle in handles:
        while True:
            try:
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                if time.time() >= deadline:
                    for _, h in handles:
                        h.close()
                    write_log(f"Another logmonitor run has held the lock '{lock_path}' for more than {timeout:.0f}s. Skipping this run.", level="WARN")
                    return False
                if not waiting_logged:
                    write_log(f"Another logmonitor run is active. Waiting for lock '{lock_path}' (max {timeout:.0f}s)...")
                    waiting_logged = True
                time.sleep(1)

    if waiting_logged:
        write_log("Lock acquired, continuing.")
    _run_lock_handle = [h for _, h in handles]
    return True

def sync_config_from_shared_if_flagged():
    sys_hostname = socket.gethostname()
    shared_dir_path = get_cfg_val("SharedLogMonitorPath", DEFAULT_SHARED_PATH)
    flag_file_path = os.path.join(shared_dir_path, f"update_{sys_hostname}.flag")
    shared_config_path = os.path.join(shared_dir_path, f"logmonitor_{sys_hostname}.properties")

    if os.path.exists(flag_file_path):
        write_log(f"Detected update flag file: {flag_file_path}")

        if os.path.exists(shared_config_path):
            try:
                shutil.copy2(shared_config_path, CONFIG_FILE)
                fix_owner(CONFIG_FILE)
                write_log(f"Successfully copied central config '{shared_config_path}' to local '{CONFIG_FILE}'")
                load_config()
            except Exception as e:
                write_log(f"Failed to copy central config '{shared_config_path}' to local '{CONFIG_FILE}': {e}", level="WARN")
        else:
            write_log(f"Flag file exists but central config '{shared_config_path}' was not found!", level="WARN")

        try:
            os.remove(flag_file_path)
            write_log(f"Removed flag file: {flag_file_path}")
        except Exception as e:
            write_log(f"Failed to remove flag file '{flag_file_path}': {e}", level="WARN")

def sync_config_to_shared():
    """Copies logmonitor.properties to SharedLogMonitorPath and CENTRAL_SCRIPTS_PATH (only with --copy-to-shared)."""
    if not COPY_TO_SHARED:
        write_log("Config not copied to shared paths (use --copy-to-shared to enable).", level="DEBUG")
        return

    sys_hostname = socket.gethostname()
    shared_dir_path = get_cfg_val("SharedLogMonitorPath", DEFAULT_SHARED_PATH)
    shared_config_path = os.path.join(shared_dir_path, f"logmonitor_{sys_hostname}.properties")

    if os.path.exists(CONFIG_FILE):
        try:
            make_dirs(shared_dir_path)
            shutil.copy2(CONFIG_FILE, shared_config_path)
            fix_owner(shared_config_path)
            write_log(f"Synced config file to shared path: {shared_config_path}", level="DEBUG")
        except Exception as e:
            write_log(f"Failed to copy config file to shared path '{shared_config_path}': {e}", level="WARN")

    try:
        make_dirs(CENTRAL_SCRIPTS_PATH)
        dest_scripts_path = os.path.join(CENTRAL_SCRIPTS_PATH, f"logmonitor_{sys_hostname}.properties")
        shutil.copy2(CONFIG_FILE, dest_scripts_path)
        fix_owner(dest_scripts_path)
        write_log(f"Copied config to central scripts path: {dest_scripts_path}", level="DEBUG")
    except Exception as e:
        write_log(f"Failed to copy config file to '{CENTRAL_SCRIPTS_PATH}': {e}", level="WARN")

# ----------------------------------------------------------------------
# Logging & State Management
# ----------------------------------------------------------------------
def write_log(message, level="INFO", console=True):
    script_log_path = get_cfg_val("ScriptLogPath", DEFAULT_SCRIPT_LOG_PATH)
    max_log_bytes = int(get_cfg_val("MaxScriptLogSizeBytes", "104857600"))

    make_dirs(os.path.dirname(script_log_path))

    if os.path.exists(script_log_path) and os.path.getsize(script_log_path) > max_log_bytes:
        rotate_path = script_log_path + ".1"
        if os.path.exists(rotate_path):
            os.remove(rotate_path)
        os.rename(script_log_path, rotate_path)

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    log_line = f"[{timestamp}] [{level}] {message}"

    if IS_DEBUG_MODE and console:
        COLOR_RESET = "\033[0m"
        COLOR_RED = "\033[91m"
        COLOR_GREEN = "\033[92m"
        COLOR_YELLOW = "\033[93m"
        COLOR_CYAN = "\033[96m"

        lvl_upper = level.upper()
        if lvl_upper in ["ALARM", "ALERT"]:
            color_prefix = COLOR_RED
        elif lvl_upper == "CLEAR":
            color_prefix = COLOR_GREEN
        elif lvl_upper == "WARN":
            color_prefix = COLOR_YELLOW
        elif lvl_upper == "SYSLOG":
            color_prefix = COLOR_CYAN
        elif lvl_upper == "EVIDENCE":
            color_prefix = "\033[95m"
        else:
            color_prefix = ""

        if color_prefix:
            print(f"{color_prefix}{log_line}{COLOR_RESET}")
        else:
            print(log_line)

    with open(script_log_path, "a", encoding="utf-8") as f:
        f.write(log_line + "\n")
    fix_owner(script_log_path)

previous_state = {}
current_state = {}

def load_state():
    global previous_state, current_state
    state_file_path = get_cfg_val("StateFilePath", "/opt/alertlogs/scripts/logmonitor/monitor_state.json")
    if os.path.exists(state_file_path):
        try:
            with open(state_file_path, "r", encoding="utf-8") as f:
                previous_state = json.load(f)
            renamed = migrate_state_names(previous_state)
            if renamed:
                write_log(f"Renamed {renamed} state entries to the check names used since v3.26.0 (status and stateKey kept).")
            current_state = json.loads(json.dumps(previous_state)) # Start with a copy of previous state
        except Exception:
            previous_state = {}
            current_state = {}
    else:
        previous_state = {}
        current_state = {}

def save_state():
    state_file_path = get_cfg_val("StateFilePath", "/opt/alertlogs/scripts/logmonitor/monitor_state.json")
    shared_dir_path = get_cfg_val("SharedLogMonitorPath", DEFAULT_SHARED_PATH)
    sys_hostname = socket.gethostname()
    shared_file_path = os.path.join(shared_dir_path, f"monitor_state_{sys_hostname}.json")

    make_dirs(os.path.dirname(state_file_path))
    try:
        with open(state_file_path, "w", encoding="utf-8") as f:
            json.dump(current_state, f, indent=4)
        fix_owner(state_file_path)
    except Exception as e:
        write_log(f"Failed to save local state file: {e}", level="WARN")

    if not COPY_TO_SHARED:
        write_log("State file not copied to shared path (use --copy-to-shared to enable).", level="DEBUG")
        return

    try:
        make_dirs(shared_dir_path)
        with open(shared_file_path, "w", encoding="utf-8") as f:
            json.dump(current_state, f, indent=4)
        fix_owner(shared_file_path)
        write_log(f"Synced state file to shared path: {shared_file_path}", level="DEBUG")
    except Exception as e:
        write_log(f"Failed to copy state file to shared path '{shared_file_path}': {e}", level="WARN")

def normalize_check_name_filter(pattern):
    """Turns a --check-name value (name, wildcard, setting key or old name) into a name pattern."""
    pattern = pattern.strip()
    if pattern.lower().endswith(".enabled"):
        pattern = pattern[:-len(".enabled")]
    elif pattern.endswith("Enabled") and pattern[:-len("Enabled")] in GLOBAL_CHECK_NAMES:
        pattern = pattern[:-len("Enabled")]
    return migrate_check_name(pattern).lower()

def check_name_matches(check_name, patterns):
    """True if the check name matches one of the patterns (exact, wildcard, or a parent such as 'myconn')."""
    import fnmatch
    name = check_name.lower()
    for pattern in patterns:
        if fnmatch.fnmatchcase(name, pattern) or name.startswith(pattern + "."):
            return True
    return False

def show_status(alerts_only=False, local_only=False, show_message=False, show_evidence=False, name_filters=None):
    load_config()
    shared_dir_path = get_cfg_val("SharedLogMonitorPath", DEFAULT_SHARED_PATH)
    current_hostname = socket.gethostname()

    COLOR_RESET = "\033[0m"
    COLOR_RED = "\033[91m"
    COLOR_GREEN = "\033[92m"
    COLOR_YELLOW = "\033[93m"

    # This host: always the local state file (up to date after every run, with or without
    # --copy-to-shared). Other hosts: their copies in the shared directory (only written by
    # hosts that run with --copy-to-shared).
    state_file_path = get_cfg_val("StateFilePath", "/opt/alertlogs/scripts/logmonitor/monitor_state.json")
    sources = []  # (host name, file path)
    if os.path.exists(state_file_path):
        sources.append((current_hostname, state_file_path))

    shared_exists = os.path.isdir(shared_dir_path)
    if not local_only and shared_exists:
        for shared_file in sorted(os.listdir(shared_dir_path)):
            if not (shared_file.startswith("monitor_state_") and shared_file.endswith(".json")):
                continue
            shared_host = shared_file[len("monitor_state_"):-len(".json")]
            if shared_host.lower() == current_hostname.lower() and sources:
                continue  # the local state file is newer than this host's shared copy
            sources.append((shared_host, os.path.join(shared_dir_path, shared_file)))

    if not sources:
        if local_only:
            print(f"No state file found for current host [{current_hostname}] ({state_file_path}). Run -Check first.")
        elif not shared_exists:
            print(f"No local state file ({state_file_path}) and shared status directory '{shared_dir_path}' does not exist.")
        else:
            print(f"No state files found ({state_file_path} or '{shared_dir_path}').")
        return

    scope_str = f"LOCAL HOST [{current_hostname}]" if local_only else "ALL HOSTS"
    filter_str = " (ACTIVE ALERTS ONLY)" if alerts_only else ""
    name_inputs = [p.strip() for value in (name_filters or []) for p in str(value).split(",") if p.strip()]
    name_patterns = [normalize_check_name_filter(p) for p in name_inputs]
    if name_patterns:
        filter_str += f" (CHECK: {', '.join(name_inputs)})"
    use_blocks = show_message or show_evidence

    print("=" * 80)
    print(f" ArcSight Monitor Status Overview - {scope_str}{filter_str}")
    print(f" Local state: {state_file_path}")
    if not local_only:
        print(f" Directory: {shared_dir_path}" + ("" if shared_exists else " (does not exist)"))
        print(" Other hosts are shown only if they run with --copy-to-shared.")
    print("=" * 80)

    found_entries = False

    for host_name, fpath in sources:
        fname = os.path.basename(fpath)

        try:
            with open(fpath, "r", encoding="utf-8") as f:
                data = json.load(f)

            if not isinstance(data, dict):
                continue

            migrate_state_names(data)  # other hosts may still run an older version
            for check_key in sorted(data.keys()):
                val = data[check_key]
                last_msg = ""
                is_disabled = False
                if isinstance(val, dict):
                    is_alarm = bool(val.get("isAlarm", False))
                    is_disabled = bool(val.get("disabled", False))
                    state_key = val.get("stateKey", "N/A")
                    last_msg = val.get("lastMessage", "")
                else:
                    is_alarm = bool(val)
                    state_key = "N/A"

                if alerts_only and not is_alarm:
                    continue
                if name_patterns and not check_name_matches(check_key, name_patterns):
                    continue

                if use_blocks and found_entries:
                    print("-" * 80)
                found_entries = True
                if is_disabled:
                    status_str = "DISABLED"
                    color_prefix = COLOR_YELLOW
                else:
                    status_str = "ALARM" if is_alarm else "CLEAR"
                    color_prefix = COLOR_RED if is_alarm else COLOR_GREEN

                header_line = f"Host: [{host_name}] | Check: [{check_key}] | Status: [{status_str}] | Setting: {setting_for_check_name(check_key)} | StateKey: {state_key}"
                output_line = ""

                if show_message and last_msg:
                    output_line += f"\n  Message  : {last_msg}"

                if show_evidence and isinstance(val, dict):
                    evidence = val.get("evidence") or {}
                    if evidence.get("evaluated"):
                        output_line += f"\n  Evaluated: {evidence['evaluated']}"
                    if evidence.get("note"):
                        output_line += f"\n  Evidence : {evidence['note']}"
                    total = evidence.get("total_lines", 0)
                    ev_lines = evidence.get("lines") or []
                    if total:
                        output_line += f"\n  Evidence : {total} log line(s) used" + (f", first and last {len(ev_lines) // 2} shown" if total > len(ev_lines) else "")
                    for idx, ev in enumerate(ev_lines):
                        if total > len(ev_lines) and idx == len(ev_lines) // 2:
                            output_line += f"\n    ... {total - len(ev_lines)} line(s) not shown ..."
                        where = f"{ev.get('file')}:{ev.get('line_no')}" if ev.get("file") else "unknown file"
                        output_line += f"\n    {where} | {ev.get('line', '')}"
                    if not evidence and not val.get("disabled"):
                        output_line += "\n  Evidence : not recorded (check last evaluated by a version before v3.27.0)"

                print(f"{color_prefix}{header_line}{COLOR_RESET}{output_line}")

        except Exception as e:
            print(f"[{host_name}] Error parsing state file {fname}: {e}")

    if not found_entries:
        if name_patterns:
            print(f"No check matches {', '.join(name_inputs)}" + (" with an active ALARM." if alerts_only else ".")
                  + " Use -Status -Local to list the check names.")
        elif alerts_only:
            print(f"{COLOR_GREEN}No active ALARM statuses found.{COLOR_RESET}")
        elif local_only:
            print(f"No state records found for current host [{current_hostname}].")

    print("=" * 80)

def generate_state_key():
    now = datetime.now()
    nanoseconds = int(now.microsecond * 1000)
    return now.strftime("%Y%m%d%H%M%S") + f"{nanoseconds:09d}"

# ----------------------------------------------------------------------
# Log Reading Helpers (newest-first across rotated files)
# ----------------------------------------------------------------------
LOG_TS_PATTERN = re.compile(r"^\[(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})")
_log_entries_cache = {}
_log_entries_meta = []

def read_log_entries(file_paths):
    """
    Reads all given log files (e.g. agent.log and agent.log.1) and returns a list of
    (datetime, has_own_timestamp, line) tuples sorted NEWEST FIRST by the timestamp
    of each line - regardless of which file the line came from.

    - Continuation lines without their own timestamp (e.g. stack traces) inherit
      the timestamp of the preceding line (has_own_timestamp=False).
    - Lines before the first timestamp in a file are ignored.
    - Lines with identical timestamps keep their original order (later line = newer).
    - Results are cached per run, keyed on file path, size and mtime.
    """
    if isinstance(file_paths, str):
        file_paths = [file_paths]

    existing = [p for p in file_paths if os.path.exists(p)]
    cache_key = []
    for p in existing:
        try:
            st = os.stat(p)
            cache_key.append((p, st.st_size, st.st_mtime))
        except OSError:
            pass
    cache_key = tuple(cache_key)
    if cache_key in _log_entries_cache:
        return _log_entries_cache[cache_key]

    # Read the oldest file first (agent.log.1 before agent.log). Every physical line gets a
    # running number (seq), which is used as tie-breaker for equal timestamps and to find the
    # file and line number of any line later on (locate_log_line), without a per-line index.
    ordered = sorted(existing, key=lambda p: os.path.getmtime(p))

    entries = []
    file_starts = []
    seq_base = 0
    for fpath in ordered:
        file_starts.append((seq_base, fpath))
        line_count = 0
        try:
            with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                current_dt = None
                for line_no, line in enumerate(f, 1):
                    line_count = line_no
                    m = LOG_TS_PATTERN.match(line)
                    if m:
                        try:
                            current_dt = datetime.strptime(m.group("ts"), "%Y-%m-%d %H:%M:%S")
                            has_ts = True
                        except ValueError:
                            has_ts = False
                    else:
                        has_ts = False
                    if current_dt is None:
                        continue
                    entries.append((current_dt, seq_base + line_no - 1, has_ts, line.rstrip("\r\n")))
        except Exception as e:
            write_log(f"Error reading log file {fpath}: {e}", level="WARN")
        seq_base += line_count

    entries.sort(key=lambda x: (x[0], x[1]), reverse=True)
    result = [(dt, has_ts, line) for dt, _, has_ts, line in entries]
    seqs = array.array("q", (seq for _, seq, _, _ in entries))
    neg_ts = array.array("d", (-dt.timestamp() for dt, _, _, _ in entries))
    _log_entries_cache[cache_key] = result
    _log_entries_meta.append((result, seqs, neg_ts, file_starts))
    return result

def locate_log_line(dt, line):
    """Returns (file path, line number) of a line returned by read_log_entries(), or None."""
    if dt is None or line is None:
        return None
    key = -dt.timestamp()
    for result, seqs, neg_ts, file_starts in _log_entries_meta:
        i = bisect.bisect_left(neg_ts, key)
        while i < len(result) and neg_ts[i] == key:
            if result[i][2] is line or result[i][2] == line:
                seq = seqs[i]
                starts = [start for start, _ in file_starts]
                start, fpath = file_starts[bisect.bisect_right(starts, seq) - 1]
                return fpath, seq - start + 1
            i += 1
    return None

def find_latest_log_line(file_paths, predicate):
    """
    Returns (datetime, line) of the NEWEST line (by timestamp, across all given files)
    for which predicate(line) is True, else (None, None). Continuation lines are
    matched too and carry the timestamp of the log entry they belong to.
    """
    for dt, has_ts, line in read_log_entries(file_paths):
        if predicate(line):
            return dt, line
    return None, None

# ----------------------------------------------------------------------
# Debug evidence (-Debug): which log file and log line a check used
# ----------------------------------------------------------------------
_evidence = {}
_check_evidence = {}
EVIDENCE_MAX_LINES = 10
EVIDENCE_MAX_LINE_LENGTH = 500

def record_evidence(scope, dt, line):
    """Remembers a log line used by a check."""
    if dt is not None and line is not None:
        _evidence.setdefault(scope, []).append((dt, line))

def pop_evidence(scope):
    items = _evidence.pop(scope, [])
    items.sort(key=lambda item: item[0])
    return items

def describe_log_line(dt, line):
    source = locate_log_line(dt, line)
    return f"{source[0]}:{source[1]}" if source else "unknown file"

def _shown_evidence(items, max_lines=EVIDENCE_MAX_LINES):
    """The first and last half of the lines, with None marking the lines left out."""
    half = max_lines // 2
    return items if len(items) <= max_lines else items[:half] + [None] + items[-half:]

def set_check_evidence(check_names, items=None, note=None):
    """Stores the evidence (log lines and/or a note) for one or more check names; saved in the state."""
    lines = []
    for item in _shown_evidence(items or []):
        if item is None:
            continue
        dt, line = item
        source = locate_log_line(dt, line)
        lines.append({"file": source[0] if source else None, "line_no": source[1] if source else None,
                      "line": line.strip()[:EVIDENCE_MAX_LINE_LENGTH]})
    evidence = {"total_lines": len(items or []), "lines": lines}
    if note:
        evidence["note"] = note
    for name in ([check_names] if isinstance(check_names, str) else check_names):
        _check_evidence[name] = evidence

_check_debug_lines = {}
DEBUG_BLOCK_WIDTH = 100

def _queue_debug_lines(label, block, check_names):
    """Writes evidence lines to the script log and keeps them for the check's -Debug block."""
    for text in block:
        write_log(f"{label}: {text.strip()}", level="EVIDENCE", console=not check_names)
    if check_names:
        for name in ([check_names] if isinstance(check_names, str) else check_names):
            _check_debug_lines.setdefault(name, []).extend(block)

def debug_log_lines(label, items, empty_text="no log line used", max_lines=EVIDENCE_MAX_LINES, check_names=None):
    """
    Stores the log lines a check used for its state entry. With -Debug the file, line number
    and text are printed in the check's block (see print_check_block).
    """
    if check_names:
        set_check_evidence(check_names, items, None if items else empty_text)
    if not IS_DEBUG_MODE:
        return
    block = []
    if not items:
        block.append(f"Evidence : {empty_text}")
    else:
        block.append(f"Evidence : {len(items)} log line(s) used"
                     + (f", first and last {max_lines // 2} shown" if len(items) > max_lines else ""))
        for item in _shown_evidence(items, max_lines):
            if item is None:
                block.append(f"  ... {len(items) - 2 * (max_lines // 2)} line(s) not shown ...")
                continue
            dt, line = item
            block.append(f"  {describe_log_line(dt, line)} | {line.strip()}")
    _queue_debug_lines(label, block, check_names)

def debug_log_line(label, dt, line, empty_text="no log line used", check_names=None):
    debug_log_lines(label, [(dt, line)] if line is not None else [], empty_text, check_names=check_names)

def debug_check_note(label, text, check_names):
    """Evidence that is not a log line (e.g. a file modification time)."""
    set_check_evidence(check_names, [], text)
    if IS_DEBUG_MODE:
        _queue_debug_lines(label, [f"Evidence : {text}"], check_names)

def print_check_block(check_name, status_word, message):
    """With -Debug: prints one readable block per evaluated check (header, setting, message, evidence)."""
    if not IS_DEBUG_MODE:
        _check_debug_lines.pop(check_name, None)
        return
    colors = {"ALARM": "\033[91m", "OK": "\033[92m", "DISABLED": "\033[93m"}
    color = colors.get(status_word, "\033[96m")
    print("=" * DEBUG_BLOCK_WIDTH)
    print(f"{color} CHECK  {check_name}  ->  {status_word}\033[0m")
    print(f" Setting  : {setting_for_check_name(check_name)}")
    if message:
        print(f" Message  : {message}")
    lines = _check_debug_lines.pop(check_name, [])
    for line in lines:
        print(f" {line}")
    if not lines and status_word in ("OK", "ALARM"):
        print(" Evidence : (no log file used by this check, see the message)")

def flush_check_blocks():
    """With -Debug: prints blocks for checks that collected evidence but were not evaluated, and a closing line."""
    if not IS_DEBUG_MODE:
        return
    for name in list(_check_debug_lines.keys()):
        print_check_block(name, "NOT EVALUATED", "evidence was collected, but the check was skipped (see the log lines above)")
    print("=" * DEBUG_BLOCK_WIDTH)

def get_log_entry_age_minutes(dt):
    """Returns the age in minutes of a log timestamp (datetime) relative to now."""
    return round((datetime.now() - dt).total_seconds() / 60.0, 1)

def get_latest_file_timestamp(file_paths):
    """Returns the newest timestamp found in any of the given files (string), or 'N/A'."""
    entries = read_log_entries(file_paths)
    for dt, has_ts, line in entries:
        if has_ts:
            return dt.strftime("%Y-%m-%d %H:%M:%S")
    return "N/A"

def build_default_config_map(target_paths, connector_path_arg):
    connectors_root_val = get_dynamic_connectors_path(connector_path_arg)
    default_syslog_ip = get_default_syslog_server()

    defaults = {
        "ConnectorsRootPath": "/opt/arcsight/connectors",
        "LogFileFilter": "agent.log*",
        "AlertLogPath": "/opt/alertlogs/arcsightalerts.log",
        "SharedLogMonitorPath": DEFAULT_SHARED_PATH,
        "SyslogEnabled": "false",
        "SyslogServer": default_syslog_ip,
        "SyslogPort": "514",
        "SyslogFacility": "16",
        "CefDeviceVendor": DEFAULT_CEF_VENDOR,
        "AlertEventID_Func1": "ARC021",
        "AlertEventID_Func2": "ARC022",
        "AlertEventID_Func3": "ARC023",
        "AlertEventID_Func4": "ARC024",
        "AlertEventID_Func5": "ARC025",
        "AlertEventID_Func6": "ARC026",
        "AlertEventID_Func7": "ARC027",
        "AlertEventID_Func8": "ARC028",
        "AlertEventID_Func9": "ARC029",
        "AlertEventID_Func10": "ARC030",
        "AlertEventID_Func11": "ARC031",
        "AlertEventID_Func12": "ARC032",
        "AlertEventID_Func13": "ARC033",
        "AlertEventID_Func14": "ARC034",
        "AlertEventID_Func15": "ARC035",
        "AlertEventID_Func16": "ARC036",
        "AlertEventID_Func17": "ARC037",
        "AlertEventID_Func18": "ARC038",
        "AlertEventID_Func19": "ARC039",
        "AlertEventID_TestAlarm": "ARC040",
        "AlertEventID_AgentStats_Missing": "ARC041",
        "AlertEventID_AgentStats_Cache": "ARC042",
        "AlertEventID_AgentStats_Threads": "ARC043",
        "AlertEventID_AgentStats_Sent": "ARC044",
        "AlertEventID_AgentStats_Throughput": "ARC045",
        "AlertEventID_Func21": "ARC046",
        "AlertSeverity_Func1": "WARN",
        "AlertSeverity_Func2": "WARN",
        "AlertSeverity_Func3": "WARN",
        "AlertSeverity_Func4": "WARN",
        "AlertSeverity_Func5": "WARN",
        "AlertSeverity_Func6": "WARN",
        "AlertSeverity_Func7": "WARN",
        "AlertSeverity_Func8": "WARN",
        "AlertSeverity_Func9": "WARN",
        "AlertSeverity_Func10": "WARN",
        "AlertSeverity_Func11": "WARN",
        "AlertSeverity_Func12": "WARN",
        "AlertSeverity_Func13": "WARN",
        "AlertSeverity_Func14": "WARN",
        "AlertSeverity_Func15": "WARN",
        "AlertSeverity_Func16": "WARN",
        "AlertSeverity_Func17": "WARN",
        "AlertSeverity_Func18": "WARN",
        "AlertSeverity_Func19": "WARN",
        "AlertSeverity_TestAlarm": "WARN",
        "AlertSeverity_AgentStats_Missing": "WARN",
        "AlertSeverity_AgentStats_Cache": "WARN",
        "AlertSeverity_AgentStats_Threads": "WARN",
        "AlertSeverity_AgentStats_Sent": "WARN",
        "AlertSeverity_AgentStats_Throughput": "WARN",
        "AlertSeverity_Func21": "WARN",
        "TestAlarmEnabled": "true",
        "TestAlarmTime": "06:00",
        "AgentStatsCheckEnabled": "true",
        "ScriptLogPath": DEFAULT_SCRIPT_LOG_PATH,
        "MaxScriptLogSizeBytes": "104857600",
        "StateFilePath": "/opt/alertlogs/scripts/logmonitor/monitor_state.json",
        "LockTimeoutSeconds": "120",
        "FileOwner": "",
        "PatternSearchEnabled": "true",
        "PatternString": "[ERROR],[FATAL]",
        "PatternThresholdCount": "100",
        "PatternLookbackMinutes": "15",
        "EpsSearchEnabled": "true",
        "EpsLookbackMinutes": "15",
        "ConnectorActivityCheckEnabled": "true",
        "ConnectorMaxLogAgeMinutes": "2",
        "DiskCheckEnabled": "true",
        "DefaultMinDiskFreePercentThreshold": "10.0",
        "RamCheckEnabled": "true",
        "MaxRamUsagePercentThreshold": "90.0",
        "CpuCheckEnabled": "true",
        "MaxCpuUsagePercentThreshold": "90.0",
        "UserCheckEnabled": "true",
        "MonitoredUsers": "",
        "PasswordExpireThresholdDays": "14",
        "AccountExpireThresholdDays": "14",
        "ManagerCheckEnabled": "true",
        "ArcMCCheckEnabled": "true",
        "LoggerCheckEnabled": "true",
        "ManagerLicenseCheckEnabled": "true",
        "TlsCertCheckEnabled": "true",
        "TlsCertDaysThreshold": "30",
        "ManagerHeapCheckEnabled": "true",
        "ManagerMinHeapFreePercentThreshold": "10.0",
        "ConnectorMemoryCheckEnabled": "true",
        "ConnectorMinMemoryFreePercentThreshold": "10.0",
        "ConnectorRawEventCheckEnabled": "true",
        "ConnectorDropCountCheckEnabled": "true",
        "ConnectorSlcRateCheckEnabled": "true",
        "ConnectorStatusCheckEnabled": "true",
        "MaxLogEntryAgeMinutes": "17",
        "RawEventLookbackMinutes": "15",
        "PingCheckEnabled": "true",
        "PingHosts": "",
        "PingCount": "3",
        "PingTimeoutSeconds": "2",
        "PingAlarmPacketLossPercent": "100",
        "PingMaxAvgRttMs": "0"
    }
    return defaults

def get_standard_default_for_key(key):
    """Return standard default value based on property suffix/type for global comparisons."""
    if key.endswith(".enabled"):
        return "true"
    elif key.endswith(".max_eps"):
        return "500"
    elif key.endswith(".min_eps"):
        return "0.01"
    return "<N/A (Custom Key)>"

def send_syslog_cef_tcp(message, status_type, configured_sev_str, active_state_key, event_id):
    syslog_enabled = get_cfg_bool("SyslogEnabled", "false")
    if not syslog_enabled:
        return

    default_syslog_ip = get_default_syslog_server()
    syslog_server = get_cfg_val("SyslogServer", default_syslog_ip)
    syslog_port = int(get_cfg_val("SyslogPort", "514"))
    syslog_facility = int(get_cfg_val("SyslogFacility", "16"))

    try:
        cef_severity = 2
        cs2_log_level = "CLEAR"

        if status_type == "ALERT":
            sev_upper = configured_sev_str.upper()
            if "CRIT" in sev_upper or "FATAL" in sev_upper:
                cef_severity = 10
                cs2_log_level = "CRIT"
            elif "ERR" in sev_upper:
                cef_severity = 8
                cs2_log_level = "ERROR"
            else:
                cef_severity = 7
                cs2_log_level = "WARN"

        syslog_sev = 4 if status_type == "ALERT" else 6
        pri = (syslog_facility * 8) + syslog_sev

        syslog_time = datetime.now().strftime("%b %d %H:%M:%S")
        hostname = socket.gethostname()
        epoch_time = int(time.time() * 1000)

        cat_map = {
            "ARC021": "Application/Error",
            "ARC022": "Resource/EPS",
            "ARC023": "System/ConnectorStatus",
            "ARC024": "System/Disk",
            "ARC025": "System/RAM",
            "ARC026": "System/CPU",
            "ARC027": "User/PasswordExpire",
            "ARC028": "User/AccountExpire",
            "ARC029": "System/ManagerServices",
            "ARC030": "System/ArcMCServices",
            "ARC031": "System/LoggerServices",
            "ARC032": "System/ManagerLicense",
            "ARC033": "System/TlsCertificate",
            "ARC034": "System/ManagerMemory",
            "ARC035": "System/ConnectorMemory",
            "ARC036": "System/ConnectorRawEvents",
            "ARC037": "System/ConnectorDropCount",
            "ARC038": "System/ConnectorEventRate",
            "ARC039": "System/ConnectorDestinationStatus",
            "ARC040": "System/TestAlarm",
            "ARC041": "System/AgentStatsMissing",
            "ARC042": "System/AgentStatsCache",
            "ARC043": "System/AgentStatsThreads",
            "ARC044": "System/AgentStatsSent",
            "ARC045": "System/AgentStatsThroughput",
            "ARC046": "System/Ping"
        }
        cef_category = cat_map.get(event_id, "System/Monitor")
        cef_name = f"{cef_category} {status_type}"

        cs2_timestamp = datetime.now().strftime("%m %d %y %H:%M:%S")
        custom_string_2 = f"{cs2_timestamp} {cs2_log_level}|{active_state_key}|{event_id}|{message}"

        def cef_escape_header(val):
            return str(val).replace("\\", "\\\\").replace("|", "\\|")

        def cef_escape_extension(val):
            return str(val).replace("\\", "\\\\").replace("=", "\\=")

        escaped_name = cef_escape_header(cef_name)
        escaped_msg = cef_escape_extension(message)
        escaped_cs2 = cef_escape_extension(custom_string_2)

        cef_extensions = f"msg={escaped_msg} cat={cef_category} cs1Label=StateKey cs1={active_state_key} cs2Label=AlertLine cs2={escaped_cs2} rt={epoch_time}"
        cef_vendor = cef_escape_header(get_cfg_val("CefDeviceVendor", DEFAULT_CEF_VENDOR))
        cef_header = f"CEF:0|{cef_vendor}|ArcSight SmartConnector Monitor|1.0|{event_id}|{escaped_name}|{cef_severity}|{cef_extensions}"
        syslog_packet = f"<{pri}>{syslog_time} {hostname} {cef_header}\n"

        write_log(f"Transmitting Syslog packet to {syslog_server}:{syslog_port} -> {syslog_packet.strip()}", level="SYSLOG")

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(3.0)
            s.connect((syslog_server, syslog_port))
            s.sendall(syslog_packet.encode("utf-8"))

    except Exception as e:
        write_log(f"Failed to send CEF TCP Syslog to {syslog_server}:{syslog_port} - {e}", level="WARN")

_evaluated_check_count = 0

def handle_alert_state(monitor_key, event_id, is_alarm, alarm_message, clear_message, configured_severity="WARN"):
    global _evaluated_check_count
    _evaluated_check_count += 1
    alert_log_path = get_cfg_val("AlertLogPath", "/opt/alertlogs/arcsightalerts.log")
    make_dirs(os.path.dirname(alert_log_path))

    if not os.path.exists(alert_log_path):
        open(alert_log_path, "a").close()
    fix_owner(alert_log_path)

    was_in_alarm = False
    saved_state_key = None
    is_first_run = monitor_key not in previous_state

    if not is_first_run:
        prev_val = previous_state[monitor_key]
        if isinstance(prev_val, dict):
            was_in_alarm = bool(prev_val.get("isAlarm", False))
            saved_state_key = prev_val.get("stateKey")
        else:
            was_in_alarm = bool(prev_val)

    if is_alarm:
        if not was_in_alarm:
            state_key = generate_state_key()
        else:
            state_key = saved_state_key if saved_state_key else generate_state_key()
    else:
        state_key = saved_state_key if saved_state_key else generate_state_key()

    existing_entry = current_state.get(monitor_key, {})
    if not isinstance(existing_entry, dict):
        existing_entry = {}

    active_msg = alarm_message if is_alarm else clear_message
    if IS_DEBUG_MODE:
        write_log(f"RESULT {monitor_key}: {'ALARM' if is_alarm else 'OK'} - {active_msg}", level="EVIDENCE", console=False)
        print_check_block(monitor_key, "ALARM" if is_alarm else "OK", active_msg)

    existing_entry["isAlarm"] = is_alarm
    existing_entry["stateKey"] = state_key
    existing_entry["lastMessage"] = active_msg
    evidence = dict(_check_evidence.pop(monitor_key, {}))
    evidence["evaluated"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    existing_entry["evidence"] = evidence
    # The check is being evaluated again -> it is (no longer) disabled
    if existing_entry.pop("disabled", None):
        write_log(f"Check {monitor_key} has been re-enabled in configuration.")
    current_state[monitor_key] = existing_entry

    log_timestamp = datetime.now().strftime("%m %d %y %H:%M:%S")

    if is_alarm:
        sev_str = configured_severity.upper() if configured_severity else "WARN"

        if not was_in_alarm:
            alert_line = f"{log_timestamp} {sev_str}|{state_key}|{event_id}|{alarm_message}"
            with open(alert_log_path, "a", encoding="utf-8") as f:
                f.write(alert_line + "\n")

            write_log(f"ALERT GENERATED: [{event_id}] (StateKey: {state_key}) {alarm_message}", level="ALARM")
            send_syslog_cef_tcp(alarm_message, "ALERT", configured_severity, state_key, event_id)
        else:
            write_log(f"Continued ALERT for {monitor_key} (StateKey: {state_key}, Unchanged status).", level="DEBUG", console=False)
    else:
        if is_first_run or was_in_alarm:
            clear_line = f"{log_timestamp} CLEAR|{state_key}|{event_id}|{clear_message}"
            with open(alert_log_path, "a", encoding="utf-8") as f:
                f.write(clear_line + "\n")

            write_log(f"CLEAR GENERATED: [{event_id}] (StateKey: {state_key}) {clear_message}", level="CLEAR")
            send_syslog_cef_tcp(clear_message, "CLEAR", "CLEAR", state_key, event_id)
        else:
            write_log(f"Unchanged OK status for {monitor_key}.", level="DEBUG", console=False)

def handle_check_disabled(monitor_key, event_id, label):
    """
    Called for every monitor key whose check is disabled in the configuration.

    A CLEAR stating that the check has been disabled is generated ONCE, at the
    run where the change is detected (i.e. the check was active in the previous
    run). The state entry is then flagged 'disabled' so subsequent runs stay
    silent. When the check is re-enabled, handle_alert_state() removes the flag.

    Keys that were never monitored before (not in the state file) are ignored.
    """
    if monitor_key not in previous_state:
        return

    prev_val = previous_state.get(monitor_key)
    if isinstance(prev_val, dict) and prev_val.get("disabled"):
        return  # Already reported as disabled in an earlier run
    curr_val = current_state.get(monitor_key)
    if isinstance(curr_val, dict) and curr_val.get("disabled"):
        return  # Already reported earlier in this run

    was_alarm = bool(prev_val.get("isAlarm", False)) if isinstance(prev_val, dict) else bool(prev_val)
    saved_skey = prev_val.get("stateKey") if isinstance(prev_val, dict) else None
    state_key = saved_skey if saved_skey else generate_state_key()

    prev_status_txt = "ALARM" if was_alarm else "OK"
    clear_msg = f"{label}: check has been disabled in configuration (previous status: {prev_status_txt})."

    entry = current_state.get(monitor_key, {})
    if not isinstance(entry, dict):
        entry = {}
    entry["isAlarm"] = False
    entry["stateKey"] = state_key
    entry["lastMessage"] = clear_msg
    entry["disabled"] = True
    entry.pop("evidence", None)
    current_state[monitor_key] = entry

    alert_log_path = get_cfg_val("AlertLogPath", "/opt/alertlogs/arcsightalerts.log")
    make_dirs(os.path.dirname(alert_log_path))
    log_timestamp = datetime.now().strftime("%m %d %y %H:%M:%S")
    with open(alert_log_path, "a", encoding="utf-8") as f:
        f.write(f"{log_timestamp} CLEAR|{state_key}|{event_id}|{clear_msg}\n")
    fix_owner(alert_log_path)

    print_check_block(monitor_key, "DISABLED", clear_msg)
    write_log(f"CLEAR GENERATED (Check disabled): [{event_id}] (StateKey: {state_key}) {clear_msg}", level="CLEAR")
    send_syslog_cef_tcp(clear_msg, "CLEAR", "CLEAR", state_key, event_id)

def handle_checks_disabled_by_filter(key_filter, event_id, label_func):
    """Applies handle_check_disabled() to every previously monitored key matching key_filter(key)."""
    for mon_key in sorted(previous_state.keys()):
        if key_filter(mon_key):
            handle_check_disabled(mon_key, event_id, label_func(mon_key))

def check_connector_memory(connector_path):
    log_files = [
        os.path.join(connector_path, "current/logs/agent.log"),
        os.path.join(connector_path, "current/logs/agent.log.1")
    ]

    pattern = re.compile(r"Memory Usage:\s*(?P<used>\d+)\s*Mb\s+out of\s+(?P<total>\d+)\s*Mb", re.IGNORECASE)

    def is_memory_line(line):
        if "Memory Usage:" not in line:
            return False
        m = pattern.search(line)
        return bool(m) and int(m.group("total")) > 0

    dt, line = find_latest_log_line(log_files, is_memory_line)
    record_evidence((connector_path, "memory"), dt, line)
    if dt is None:
        return False, 0, 0, 0.0, 0.0, get_latest_file_timestamp(log_files), "No Memory Usage entry found in agent.log (.1)"

    m = pattern.search(line)
    used_mb = int(m.group("used"))
    total_mb = int(m.group("total"))
    used_pct = (used_mb / total_mb) * 100.0
    free_pct = 100.0 - used_pct
    return True, used_mb, total_mb, used_pct, free_pct, dt.strftime("%Y-%m-%d %H:%M:%S"), None

def parse_latest_agent_stats(connector_path):
    """
    Parses agent.log looking for latest valid [logStatus]{...} lines, stepping back
    between 2 and 17 minutes to ensure logs have settled. Prioritizes ET=Up.
    """
    log_files = [
        os.path.join(connector_path, "current/logs/agent.log"),
        os.path.join(connector_path, "current/logs/agent.log.1")
    ]

    entries = []
    stat_pattern = re.compile(r"^\[(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),\d+\]\[.*?\]\s*\[logStatus\]\{(?P<content>[^\}]+)\}")

    # read_log_entries() returns lines from agent.log AND agent.log.1 sorted newest first
    for dt, has_ts, line in read_log_entries(log_files):
        if not has_ts or "[logStatus]" not in line or "ET=Down" in line:
            continue
        m = stat_pattern.search(line)
        if m:
            content = m.group("content")
            if "ET=" in content and "HT=" in content:
                entries.append((dt, content, line))

    if not entries:
        return None

    now = datetime.now()
    cutoff_end = now - timedelta(minutes=2)
    cutoff_start = now - timedelta(minutes=17)

    valid_up_entry = None
    any_recent_entry = None

    for dt, content, line in entries:
        if dt > cutoff_end:
            continue
        if dt < cutoff_start:
            break

        parsed = {}
        for part in content.split(","):
            if "=" in part:
                k, v = part.split("=", 1)
                parsed[k.strip()] = v.strip()

        et_val = parsed.get("ET", "")
        ht_val = parsed.get("HT", "")
        c_val = parsed.get("C", "")
        s_val = parsed.get("S", "")
        t_val = parsed.get("T", "")

        entry_dict = {
            "timestamp": dt.strftime("%Y-%m-%d %H:%M:%S"),
            "C": int(c_val) if c_val.isdigit() or (c_val.startswith("-") and c_val[1:].isdigit()) else 0,
            "ET": et_val,
            "HT": ht_val,
            "N": parsed.get("N", os.path.basename(connector_path)),
            "S": int(s_val) if s_val.isdigit() else 0,
            "T": float(t_val) if t_val.replace(".", "", 1).isdigit() or (t_val.startswith("-") and t_val[1:].replace(".", "", 1).isdigit()) else 0.0
        }

        entry_dict["dt"] = dt
        entry_dict["line"] = line

        if not any_recent_entry:
            any_recent_entry = entry_dict

        if et_val.lower() == "up":
            valid_up_entry = entry_dict
            break

    return valid_up_entry if valid_up_entry else any_recent_entry

def get_sent_event_samples_in_window(connector_path, window_start_min=17, window_end_min=2):
    """
    Returns a list of (datetime, S) from AgentStats [logStatus] lines (lines containing
    ET= and HT=, ET=Down lines excluded) in agent.log / agent.log.1 whose timestamp lies
    between `window_start_min` and `window_end_min` minutes ago, sorted OLDEST FIRST.

    If the connector logs several [logStatus] lines with different N= values, only lines
    with the same N as the newest line in the window are returned, so that counters of
    different destinations are never compared with each other.
    """
    stat_pattern = re.compile(r"\[logStatus\]\{(?P<content>[^\}]+)\}")
    now = datetime.now()
    cutoff_end = now - timedelta(minutes=window_end_min)
    cutoff_start = now - timedelta(minutes=window_start_min)

    samples = []
    ref_name = None
    try:
        for dt, has_ts, line in read_log_entries(get_connector_log_files(connector_path)):
            if dt > cutoff_end:
                continue
            if dt < cutoff_start:
                break
            if not has_ts or "[logStatus]" not in line or "ET=Down" in line:
                continue
            m = stat_pattern.search(line)
            if not m:
                continue
            content = m.group("content")
            if "ET=" not in content or "HT=" not in content:
                continue

            parsed = {}
            for part in content.split(","):
                if "=" in part:
                    k, v = part.split("=", 1)
                    parsed[k.strip()] = v.strip()

            s_val = parsed.get("S", "")
            if not s_val.isdigit():
                continue

            n_val = parsed.get("N", "")
            if ref_name is None:
                ref_name = n_val  # newest line in the window defines which counter we follow
            elif n_val != ref_name:
                continue

            samples.append((dt, int(s_val)))
            record_evidence((connector_path, "agentstats_sent"), dt, line)
    except Exception as e:
        write_log(f"Error collecting sent event samples for {connector_path}: {e}", level="WARN")

    samples.reverse()
    return samples

def parse_connector_log_status_line(line):
    """
    Parses a single primary [logStatus] line. Returns a dict with dest_status,
    status_exception, raw_event_count, raw_event_len, drop_count and slc_rate,
    or None if the line is not a usable primary [logStatus] line (secondary
    destination lines where hbstatus=Up and status=Down, and ET=Down lines are ignored).
    """
    if "[logStatus]" not in line:
        return None
    if ("hbstatus=Up" in line and "status=Down" in line) or "ET=Down" in line:
        return None

    parsed_data = {}

    if "ET=" in line and "HT=" in line:
        m_et = re.search(r"ET=([a-zA-Z]+)", line)
        et_val = m_et.group(1) if m_et else "Up"

        parsed_data["dest_status"] = "Up" if et_val.lower() == "up" else "Down"
        parsed_data["status_exception"] = None

        m_sent = re.search(r"S=(\d+)", line)
        parsed_data["raw_event_count"] = int(m_sent.group(1)) if m_sent else 0
        parsed_data["raw_event_len"] = None

        m_drop = re.search(r"C=(\d+)", line)
        parsed_data["drop_count"] = int(m_drop.group(1)) if m_drop else 0

        m_t = re.search(r"T=([\d\.]+)", line)
        parsed_data["slc_rate"] = float(m_t.group(1)) if m_t else 0.0

        return parsed_data

    if "desc=ArcSight Logger SmartMessage" in line or "desc=Logger SmartMessage" in line or "RawEventCount=" in line:
        m_raw_count = re.search(r"RawEventCount=(\d+)", line)
        parsed_data["raw_event_count"] = int(m_raw_count.group(1)) if m_raw_count else None

        m_raw_len = re.search(r"RawEventLen=(\d+)", line)
        parsed_data["raw_event_len"] = int(m_raw_len.group(1)) if m_raw_len else None

        m_drop = re.search(r"(?:Current Drop Count|TC\.dropcount)=(\d+)", line)
        parsed_data["drop_count"] = int(m_drop.group(1)) if m_drop else 0

        m_slc = re.search(r"(?:Post-Aggregation Events/Sec\(SLC\)|throughput\(SLC\))=([\d\.]+)", line)
        parsed_data["slc_rate"] = float(m_slc.group(1)) if m_slc else 0.0

        m_status = re.search(r"(?:,\s*|\{)status=([a-zA-Z0-9_-]+)", line)
        parsed_data["dest_status"] = m_status.group(1).strip() if m_status else "Up"

        m_exc = re.search(r"status\.exception=([^,\}]+)", line)
        parsed_data["status_exception"] = m_exc.group(1).strip() if m_exc else None

        return parsed_data

    return None

def get_connector_log_files(connector_path):
    return [
        os.path.join(connector_path, "current/logs/agent.log"),
        os.path.join(connector_path, "current/logs/agent.log.1")
    ]

def parse_latest_connector_log_status(connector_path):
    """
    Returns the parsed data of the NEWEST valid primary [logStatus] line found in
    agent.log or agent.log.1 (sorted by line timestamp), or None.
    log_time / log_dt is the timestamp of the line actually used.
    """
    try:
        for dt, has_ts, line in read_log_entries(get_connector_log_files(connector_path)):
            parsed_data = parse_connector_log_status_line(line)
            if parsed_data is not None:
                parsed_data["log_time"] = dt.strftime("%Y-%m-%d %H:%M:%S")
                parsed_data["log_dt"] = dt
                parsed_data["log_line"] = line
                return parsed_data
    except Exception as e:
        write_log(f"Error parsing logStatus for {connector_path}: {e}", level="WARN")

    return None

def get_raw_event_counts_in_window(connector_path, lookback_minutes):
    """
    Returns a list of (datetime, raw_event_count) from valid primary [logStatus] lines
    in agent.log / agent.log.1 within the last `lookback_minutes`, sorted OLDEST FIRST.
    """
    cutoff = datetime.now() - timedelta(minutes=lookback_minutes)
    samples = []
    try:
        for dt, has_ts, line in read_log_entries(get_connector_log_files(connector_path)):
            if dt < cutoff:
                break
            parsed_data = parse_connector_log_status_line(line)
            if parsed_data is not None and parsed_data.get("raw_event_count") is not None:
                samples.append((dt, parsed_data["raw_event_count"]))
                record_evidence((connector_path, "raw_events"), dt, line)
    except Exception as e:
        write_log(f"Error collecting raw event counts for {connector_path}: {e}", level="WARN")
    samples.reverse()
    return samples

def check_manager_services():
    init_script = "/etc/init.d/arcsight_services"
    if not os.path.exists(init_script):
        return False, f"Script {init_script} does not exist", 0, []

    try:
        res = subprocess.run([init_script, "status"],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=30)

        raw_lines = [line.strip() for line in res.stdout.splitlines() if line.strip()]
        line_count = len(raw_lines)
        non_matching = [line for line in raw_lines if not line.endswith("service is available")]

        if line_count < 8:
            return False, f"Insufficient output lines from {init_script} status (Found: {line_count}, Expected: >= 8)", line_count, non_matching

        if non_matching:
            return False, f"{len(non_matching)} service(s) not available", line_count, non_matching

        return True, "All services available", line_count, []

    except subprocess.TimeoutExpired:
        return False, f"Execution of {init_script} status timed out after 30s", 0, []
    except Exception as e:
        return False, f"Failed to execute {init_script} status: {e}", 0, []

def check_manager_license():
    log_files = [
        "/opt/arcsight/var/logs/manager/default/server.status.log",
        "/opt/arcsight/var/logs/manager/default/server.status.log.1"
    ]
    pattern = re.compile(r"Events Per Second \(EPS\)\|(?P<limit>[^|]+)\|(?P<current>[^|]+)\|(?P<status>[^,\]]+)")

    dt, line = find_latest_log_line(
        log_files,
        lambda l: "LicenseInfoSummary" in l and "Events Per Second (EPS)" in l and pattern.search(l) is not None
    )
    record_evidence(("manager", "license"), dt, line)
    if dt is None:
        return False, None, None, None, get_latest_file_timestamp(log_files), "No LicenseInfoSummary entry found in server.status.log (.1)"

    m = pattern.search(line)
    return True, m.group("limit").strip(), m.group("current").strip(), m.group("status").strip(), dt.strftime("%Y-%m-%d %H:%M:%S"), None

def check_manager_heap_memory():
    log_files = [
        "/opt/arcsight/var/logs/manager/default/server.status.log",
        "/opt/arcsight/var/logs/manager/default/server.status.log.1"
    ]
    pattern = re.compile(r"committed=(?P<committed>\d+),\s*init=(?P<init>\d+),\s*max=(?P<max>\d+),\s*used=(?P<used>\d+)")
    def is_heap_line(l):
        if "HeapMemoryUsage" not in l or "committed=" not in l:
            return False
        m = pattern.search(l)
        return bool(m) and int(m.group("max")) > 0

    dt, line = find_latest_log_line(log_files, is_heap_line)
    record_evidence(("manager", "heap"), dt, line)
    if dt is None:
        return False, 0, 0, 0, 0, 0.0, 0.0, get_latest_file_timestamp(log_files), "No HeapMemoryUsage entry found in server.status.log (.1)"

    m = pattern.search(line)
    committed = int(m.group("committed"))
    init_val = int(m.group("init"))
    max_val = int(m.group("max"))
    used = int(m.group("used"))
    used_pct = (used / max_val) * 100.0
    free_pct = 100.0 - used_pct
    return True, committed, init_val, max_val, used, used_pct, free_pct, dt.strftime("%Y-%m-%d %H:%M:%S"), None

def check_arcmc_services():
    init_script = "/etc/init.d/arcsight_arcmc"
    if not os.path.exists(init_script):
        return False, f"Script {init_script} does not exist", 0, []

    try:
        res = subprocess.run([init_script, "status"],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=30)

        raw_lines = [line.strip() for line in res.stdout.splitlines() if line.strip()]
        line_count = len(raw_lines)
        non_matching = [line for line in raw_lines if "OK" not in line]

        if line_count < 5:
            return False, f"Insufficient output lines from {init_script} status (Found: {line_count}, Expected: >= 5)", line_count, non_matching

        if non_matching:
            return False, f"{len(non_matching)} service(s) not OK", line_count, non_matching

        return True, "All ArcMC services OK", line_count, []

    except subprocess.TimeoutExpired:
        return False, f"Execution of {init_script} status timed out after 30s", 0, []
    except Exception as e:
        return False, f"Failed to execute {init_script} status: {e}", 0, []

def check_logger_services():
    init_script = "/etc/init.d/arcsight_logger"
    if not os.path.exists(init_script):
        return False, f"Script {init_script} does not exist", 0, []

    try:
        res = subprocess.run([init_script, "status"],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=30)

        raw_lines = [line.strip() for line in res.stdout.splitlines() if line.strip()]
        line_count = len(raw_lines)
        non_matching = [line for line in raw_lines if not line.lower().endswith("running")]

        if line_count < 12:
            return False, f"Insufficient output lines from {init_script} status (Found: {line_count}, Expected: >= 12)", line_count, non_matching

        if non_matching:
            return False, f"{len(non_matching)} service(s) not running", line_count, non_matching

        return True, "All Logger services running", line_count, []

    except subprocess.TimeoutExpired:
        return False, f"Execution of {init_script} status timed out after 30s", 0, []
    except Exception as e:
        return False, f"Failed to execute {init_script} status: {e}", 0, []

def get_tls_cert_expiration(port):
    try:
        pem_cert = ssl.get_server_certificate(("localhost", port))

        res = subprocess.run(
            ["openssl", "x509", "-noout", "-enddate"],
            input=pem_cert, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            universal_newlines=True, timeout=10
        )
        if res.returncode != 0:
            return None, None, f"Failed to parse certificate with openssl: {res.stderr.strip()}"

        out = res.stdout.strip()
        if not out.startswith("notAfter="):
            return None, None, f"Unexpected openssl output format: {out}"

        date_raw = out.split("=", 1)[1].strip()
        date_cleaned = re.sub(r"\s+", " ", date_raw).replace(" GMT", "").replace(" UTC", "").strip()

        exp_date = datetime.strptime(date_cleaned, "%b %d %H:%M:%S %Y")
        days_left = (exp_date - datetime.now()).days

        return days_left, exp_date.strftime("%Y-%m-%d %H:%M:%S"), None

    except Exception as e:
        return None, None, f"Error retrieving TLS cert from localhost:{port} - {e}"

def get_ping_targets():
    """
    Parses PingHosts: comma separated hosts, each 'address' or 'label=address', e.g.
    PingHosts=10.0.0.1,gw=10.0.0.254,logger01.example.local
    Returns a list of (label, address). The check name is PingCheck.<label>.
    """
    targets = []
    seen = set()
    for item in get_cfg_val("PingHosts", "").split(","):
        item = item.strip()
        if not item:
            continue
        if "=" in item:
            label, address = [part.strip() for part in item.split("=", 1)]
        else:
            label = address = item
        if label and address and label not in seen:
            seen.add(label)
            targets.append((label, address))
    return targets

def ping_host(address, count, timeout_seconds):
    """
    Pings address with the system ping command (iputils on RHEL).
    Returns a dict with transmitted, received, loss_pct, avg_rtt_ms, summary, command and error.
    """
    command = ["ping", "-c", str(count), "-W", str(timeout_seconds), "-i", "0.2", "-q", address]
    result = {"command": " ".join(command), "transmitted": 0, "received": 0, "loss_pct": 100.0,
              "avg_rtt_ms": None, "summary": "", "error": None}
    try:
        res = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
                             timeout=count * (timeout_seconds + 1) + 10)
    except FileNotFoundError:
        result["error"] = "ping command not found"
        return result
    except subprocess.TimeoutExpired:
        result["error"] = "ping did not finish in time"
        return result
    except Exception as e:
        result["error"] = f"ping failed: {e}"
        return result

    output = (res.stdout or "") + "\n" + (res.stderr or "")
    m_stats = re.search(r"(\d+) packets transmitted, (\d+) (?:packets )?received[^\n]*", output)
    if not m_stats:
        lines = [l.strip() for l in output.splitlines() if l.strip()]
        result["error"] = lines[-1] if lines else f"ping exit code {res.returncode}"
        return result

    transmitted, received = int(m_stats.group(1)), int(m_stats.group(2))
    result["transmitted"], result["received"] = transmitted, received
    result["loss_pct"] = round(100.0 * (transmitted - received) / transmitted, 1) if transmitted else 100.0
    summary = [m_stats.group(0).strip()]
    m_rtt = re.search(r"(?:rtt|round-trip) min/avg/max(?:/mdev)? = ([\d.]+)/([\d.]+)/([\d.]+)[^\n]*", output)
    if m_rtt:
        result["avg_rtt_ms"] = float(m_rtt.group(2))
        summary.append(m_rtt.group(0).strip())
    result["summary"] = "; ".join(summary)
    return result

def get_ram_usage_percent():
    try:
        mem = {}
        with open("/proc/meminfo", "r") as f:
            for line in f:
                parts = line.split(":")
                if len(parts) == 2:
                    key = parts[0].strip()
                    val = int(parts[1].split()[0])
                    mem[key] = val
        total = mem.get("MemTotal", 1)
        available = mem.get("MemAvailable", mem.get("MemFree", 0))
        return ((total - available) / total) * 100.0
    except Exception:
        return 0.0

def get_cpu_usage_percent():
    try:
        load1, _, _ = os.getloadavg()
        cpu_count = os.cpu_count() or 1
        return min((load1 / cpu_count) * 100.0, 100.0)
    except Exception:
        return 0.0

def get_user_expiration_info(username):
    try:
        res = subprocess.run(["chage", "-l", username],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
        if res.returncode != 0:
            return None, None, f"User '{username}' not found or chage failed: {res.stderr.strip()}"

        pwd_days_left = None
        account_days_left = None
        now = datetime.now()

        for line in res.stdout.splitlines():
            line_str = line.strip()
            if line_str.startswith("Password expires"):
                val = line_str.split(":", 1)[1].strip()
                if val.lower() != "never":
                    try:
                        exp_date = datetime.strptime(val, "%b %d, %Y")
                        pwd_days_left = (exp_date - now).days + 1
                    except ValueError:
                        pass
            elif line_str.startswith("Account expires"):
                val = line_str.split(":", 1)[1].strip()
                if val.lower() != "never":
                    try:
                        exp_date = datetime.strptime(val, "%b %d, %Y")
                        account_days_left = (exp_date - now).days + 1
                    except ValueError:
                        pass

        return pwd_days_left, account_days_left, None

    except Exception as e:
        return None, None, f"Error running chage for '{username}': {e}"

def main():
    global IS_DEBUG_MODE, previous_state, current_state, RUN_ONLY_CHECKS, EXCLUDED_CHECKS, COPY_TO_SHARED
    global RUN_ONLY_CHECK_PAIRS, RUN_ONLY_CHECK_NOTES
    args = parse_arguments()
    IS_DEBUG_MODE = args.debug
    COPY_TO_SHARED = args.copy_to_shared

    if args.show_checks:
        show_check_list()
        sys.exit(0)

    try:
        # --run-only takes check types (e.g. eps, 16) and also exact check names / setting keys
        # (e.g. myconn.eps or myconn.eps.enabled); the latter are handled like --run-only-check.
        RUN_ONLY_CHECKS = set()
        for value in args.run_only:
            for item in str(value).split(","):
                if not item.strip():
                    continue
                try:
                    RUN_ONLY_CHECKS |= resolve_check_ids([item])
                except ValueError:
                    args.run_only_check.append(item.strip())
        EXCLUDED_CHECKS = resolve_check_ids(args.exclude_check)
    except ValueError as e:
        print(str(e), file=sys.stderr)
        sys.exit(1)

    if args.status:
        show_status(alerts_only=args.alert, local_only=args.local, show_message=args.message, show_evidence=args.debug,
                    name_filters=args.check_name)
        sys.exit(0)

    load_config()

    # Serialize runs that read/write state or config (e.g. root --run-only and a service user's -Check)
    if args.check or args.send_test or args.send_test_clear or args.update_config or args.reset_monitoring or args.reset_config:
        if not acquire_run_lock():
            sys.exit(3)

    if args.reset_config:
        write_log("Executing -ResetConfig: Deleting local and central configuration files...")
        shared_dir_path = get_cfg_val("SharedLogMonitorPath", DEFAULT_SHARED_PATH)
        sys_hostname = socket.gethostname()

        shared_config_path = os.path.join(shared_dir_path, f"logmonitor_{sys_hostname}.properties")
        central_scripts_config_path = os.path.join(CENTRAL_SCRIPTS_PATH, f"logmonitor_{sys_hostname}.properties")
        flag_file_path = os.path.join(shared_dir_path, f"update_{sys_hostname}.flag")

        if os.path.exists(CONFIG_FILE):
            try:
                os.remove(CONFIG_FILE)
                write_log(f"Deleted local config file: {CONFIG_FILE}")
            except Exception as e:
                write_log(f"Failed to delete local config file '{CONFIG_FILE}': {e}", level="WARN")

        if os.path.exists(shared_config_path):
            try:
                os.remove(shared_config_path)
                write_log(f"Deleted central config file: {shared_config_path}")
            except Exception as e:
                write_log(f"Failed to delete central config file '{shared_config_path}': {e}", level="WARN")

        if os.path.exists(central_scripts_config_path):
            try:
                os.remove(central_scripts_config_path)
                write_log(f"Deleted central scripts config file: {central_scripts_config_path}")
            except Exception as e:
                write_log(f"Failed to delete central scripts config file '{central_scripts_config_path}': {e}", level="WARN")

        if os.path.exists(flag_file_path):
            try:
                os.remove(flag_file_path)
                write_log(f"Deleted update flag file: {flag_file_path}")
            except Exception as e:
                write_log(f"Failed to delete flag file '{flag_file_path}': {e}", level="WARN")

        load_config()
        args.update_config = True

    if args.reset_monitoring:
        write_log("Executing -ResetMonitoring: Deleting local and central monitoring state and alert log files...")

        state_file_path = get_cfg_val("StateFilePath", "/opt/alertlogs/scripts/logmonitor/monitor_state.json")
        alert_log_path = get_cfg_val("AlertLogPath", "/opt/alertlogs/arcsightalerts.log")
        shared_dir_path = get_cfg_val("SharedLogMonitorPath", DEFAULT_SHARED_PATH)
        sys_hostname = socket.gethostname()
        shared_state_path = os.path.join(shared_dir_path, f"monitor_state_{sys_hostname}.json")

        if os.path.exists(state_file_path):
            try:
                os.remove(state_file_path)
                write_log(f"Deleted local state file: {state_file_path}")
            except Exception as e:
                write_log(f"Failed to delete local state file '{state_file_path}': {e}", level="WARN")

        if os.path.exists(alert_log_path):
            try:
                os.remove(alert_log_path)
                write_log(f"Deleted local alert log file: {alert_log_path}")
            except Exception as e:
                write_log(f"Failed to delete local alert log file '{alert_log_path}': {e}", level="WARN")

        if os.path.exists(shared_state_path):
            try:
                os.remove(shared_state_path)
                write_log(f"Deleted central state file: {shared_state_path}")
            except Exception as e:
                write_log(f"Failed to delete central state file '{shared_state_path}': {e}", level="WARN")

        previous_state = {}
        current_state = {}

        if not args.check and not args.send_test:
            write_log("Reset complete. Exiting (run with -Check to execute monitoring checks).")
            sys.exit(0)

    sync_config_from_shared_if_flagged()
    sync_config_to_shared()

    connectors_base = get_dynamic_connectors_path(args.connector_path)
    target_paths = []

    if os.path.exists(connectors_base):
        if os.path.exists(os.path.join(connectors_base, "current/user/agent/agent.properties")):
            target_paths.append(connectors_base)
        else:
            for entry in os.listdir(connectors_base):
                full_path = os.path.join(connectors_base, entry)
                if os.path.isdir(full_path):
                    prop_path = os.path.join(full_path, "current/user/agent/agent.properties")
                    if os.path.exists(prop_path):
                        target_paths.append(full_path)

    if args.run_only_check:
        try:
            RUN_ONLY_CHECK_PAIRS, RUN_ONLY_CHECK_NOTES = resolve_run_only_check(
                args.run_only_check, [os.path.basename(p) for p in target_paths])
        except ValueError as e:
            print(str(e), file=sys.stderr)
            sys.exit(1)

    if args.check_config:
        COLOR_RESET = "\033[0m"
        COLOR_GREEN = "\033[92m"
        COLOR_RED = "\033[91m"

        if args.global_config:
            if not os.path.exists(CENTRAL_SCRIPTS_PATH):
                print(f"Central scripts directory '{CENTRAL_SCRIPTS_PATH}' does not exist.")
                sys.exit(1)

            prop_files = [f for f in os.listdir(CENTRAL_SCRIPTS_PATH) if f.startswith("logmonitor_") and f.endswith(".properties")]
            if not prop_files:
                print(f"No host properties files found in '{CENTRAL_SCRIPTS_PATH}'.")
                sys.exit(1)

            print("=" * 120)
            print(f" ArcSight Log Monitor - Global Configuration Comparison Overview")
            print(f" Directory: {CENTRAL_SCRIPTS_PATH}")
            if args.non_default:
                print(" Filter: Non-Default Settings Only")
            print("=" * 120)

            for pf in sorted(prop_files):
                h_name = pf[11:-11]
                f_path = os.path.join(CENTRAL_SCRIPTS_PATH, pf)
                host_cfg = load_specific_config(f_path)
                defaults_map = build_default_config_map([], args.connector_path)

                print(f"\nHost: [{h_name}] | File: {pf}")
                print("-" * 120)

                max_key_len = max(len(k) for k in list(host_cfg.keys()) + list(defaults_map.keys())) if (host_cfg or defaults_map) else 40
                max_key_len = max(max_key_len, 25)

                header_fmt = f"{{:<{max_key_len}}} | {{:<25}} | {{:<25}} | {{:<10}}"
                print(header_fmt.format("Setting Key", "Current Value", "Default Value", "Status"))
                print("-" * (max_key_len + 68))

                diff_count = 0
                for key in sorted(host_cfg.keys()):
                    curr_val = host_cfg.get(key)

                    if key in defaults_map:
                        def_val = defaults_map[key]
                    else:
                        def_val = get_standard_default_for_key(key)

                    is_default = (curr_val == def_val)

                    if args.non_default and is_default:
                        continue

                    if is_default:
                        status_str = "DEFAULT"
                        color_prefix = COLOR_GREEN
                    else:
                        status_str = "CUSTOM"
                        color_prefix = COLOR_RED
                        diff_count += 1

                    line_str = f"{key:<{max_key_len}} | {curr_val:<25} | {def_val:<25} | {status_str:<10}"
                    print(f"{color_prefix}{line_str}{COLOR_RESET}")

                print(f"Custom/Non-Default Settings for [{h_name}]: {diff_count}")
                print("-" * 120)

            print("=" * 120)
            sys.exit(0)

        else:
            if not os.path.exists(CONFIG_FILE):
                print(f"Configuration file {CONFIG_FILE} does not exist. Run -UpdateConfig first.")
                sys.exit(1)

            load_config()
            defaults_map = build_default_config_map(target_paths, args.connector_path)

            print("=" * 105)
            print(f" ArcSight Log Monitor - Configuration Comparison Overview")
            print(f" File: {CONFIG_FILE}")
            if args.non_default:
                print(" Filter: Non-Default Settings Only")
            print(" Color Legend: [GREEN] = Matches Default | [RED] = Custom / Differs from Default")
            print("=" * 105)

            max_key_len = max(len(k) for k in list(existing_config.keys()) + list(defaults_map.keys())) if (existing_config or defaults_map) else 40
            max_key_len = max(max_key_len, 25)

            header_fmt = f"{{:<{max_key_len}}} | {{:<25}} | {{:<25}} | {{:<10}}"
            print(header_fmt.format("Setting Key", "Current Value", "Default Value", "Status"))
            print("-" * (max_key_len + 68))

            diff_count = 0
            all_keys = sorted(list(set(existing_config.keys()) | set(defaults_map.keys())))

            for key in all_keys:
                curr_val = existing_config.get(key, "<MISSING>")
                if key in defaults_map:
                    def_val = defaults_map[key]
                else:
                    def_val = get_standard_default_for_key(key)

                is_default = (curr_val == def_val)

                if args.non_default and is_default:
                    continue

                if is_default:
                    status_str = "DEFAULT"
                    color_prefix = COLOR_GREEN
                else:
                    status_str = "CUSTOM"
                    color_prefix = COLOR_RED
                    diff_count += 1

                line_str = f"{key:<{max_key_len}} | {curr_val:<25} | {def_val:<25} | {status_str:<10}"
                print(f"{color_prefix}{line_str}{COLOR_RESET}")

            print("=" * 105)
            print(f"Total Settings Analyzed: {len(all_keys)} | Custom/Non-Default Settings: {diff_count}")
            print("=" * 105)
            sys.exit(0)

    if args.send_test:
        if not os.path.exists(CONFIG_FILE):
            print(f"Could not find {CONFIG_FILE}. Please run script with -UpdateConfig first.", file=sys.stderr)
            sys.exit(1)

        load_state()
        write_log("Executing -SendTest: Sending manual Test Alarm...")

        test_evid = get_cfg_val("AlertEventID_TestAlarm", "ARC040")
        test_sev = get_cfg_val("AlertSeverity_TestAlarm", "WARN")
        now_ts_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        test_msg = f"Manual test alarm triggered via -SendTest at {now_ts_str}."
        clear_msg = f"Manual test alarm cleared at {now_ts_str}."

        mon_key = "TestAlarm"

        today_str = datetime.now().strftime("%Y-%m-%d")
        if mon_key not in current_state:
            current_state[mon_key] = {}
        current_state[mon_key]["lastSentDate"] = today_str
        current_state[mon_key]["manualTrigger"] = True

        handle_alert_state(
            monitor_key=mon_key,
            event_id=test_evid,
            is_alarm=True,
            alarm_message=test_msg,
            clear_message=clear_msg,
            configured_severity=test_sev
        )
        save_state()
        write_log("Manual test alarm successfully sent. It will clear on the next execution of -Check or with -SendTestClear.")
        sys.exit(0)

    if args.send_test_clear:
        if not os.path.exists(CONFIG_FILE):
            print(f"Could not find {CONFIG_FILE}. Please run script with -UpdateConfig first.", file=sys.stderr)
            sys.exit(1)

        load_state()
        write_log("Executing -SendTestClear: Clearing the active test alarm...")
        mon_key = "TestAlarm"
        prev_entry = previous_state.get(mon_key)
        if not (isinstance(prev_entry, dict) and prev_entry.get("isAlarm")):
            msg = "No active test alarm to clear (TestAlarm is not in ALARM state). Nothing was sent."
            write_log(msg)
            print(msg)
            sys.exit(0)

        was_manual = bool(prev_entry.get("manualTrigger"))
        now_ts_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        kind = "Manual" if was_manual else "Scheduled"
        clear_msg = f"{kind} test alarm cleared via -SendTestClear at {now_ts_str}."
        handle_alert_state(
            monitor_key=mon_key,
            event_id=get_cfg_val("AlertEventID_TestAlarm", "ARC040"),
            is_alarm=False,
            alarm_message=prev_entry.get("lastMessage", ""),
            clear_message=clear_msg,
            configured_severity=get_cfg_val("AlertSeverity_TestAlarm", "WARN")
        )
        current_state[mon_key]["manualTrigger"] = False
        save_state()
        write_log(f"Test alarm cleared (StateKey: {current_state[mon_key].get('stateKey')}).")
        print(f"{clear_msg} StateKey: {current_state[mon_key].get('stateKey')}")
        sys.exit(0)

    if not target_paths and not args.update_config and not is_manager_installed() and not is_arcmc_installed() and not is_logger_installed():
        print(f"No valid connectors found under {connectors_base}.", file=sys.stderr)
        sys.exit(1)

    if args.update_config:
        write_log(f"Starting configuration update in: {CONFIG_FILE}")
        if args.connector_path:
            write_log(f"CONFIG UPDATE: Using custom connector path -> {args.connector_path}")

        old_configured_connectors = set()

        sub_check_suffixes = [
            ".pattern.enabled", ".eps.enabled", ".activity.enabled",
            ".memory.enabled", ".raw_events.enabled", ".drop_count.enabled",
            ".slc_rate.enabled", ".status.enabled", ".agentstats.enabled",
            ".agentstats.missing.enabled", ".agentstats.cache.enabled",
            ".agentstats.threads.enabled", ".agentstats.sent.enabled",
            ".agentstats.throughput.enabled"
        ]

        for k in existing_config.keys():
            if k.endswith(".enabled") and not k.startswith("service.") and not k in [
                "PatternSearchEnabled", "EpsSearchEnabled", "ConnectorActivityCheckEnabled",
                "ConnectorMemoryCheckEnabled", "ConnectorRawEventCheckEnabled",
                "ConnectorDropCountCheckEnabled", "ConnectorSlcRateCheckEnabled",
                "ConnectorStatusCheckEnabled", "DiskCheckEnabled", "RamCheckEnabled", "CpuCheckEnabled",
                "UserCheckEnabled", "ManagerCheckEnabled", "ManagerLicenseCheckEnabled",
                "ManagerHeapCheckEnabled", "ArcMCCheckEnabled", "LoggerCheckEnabled", "TlsCertCheckEnabled",
                "SharedLogMonitorPath", "SyslogEnabled", "EventLogEnabled", "TestAlarmEnabled", "AgentStatsCheckEnabled"
            ]:
                if not any(k.endswith(s) for s in sub_check_suffixes):
                    conn_name = k[:-8]
                    old_configured_connectors.add(conn_name)

        def process_cfg_setting(key, default_val):
            val = get_cfg_val(key, default_val)
            if key in existing_config:
                if val != str(default_val):
                    write_log(f"CONFIG UPDATE: Setting '{key}'='{val}' differs from default ('{default_val}')")
                else:
                    write_log(f"CONFIG UPDATE: Retaining existing setting '{key}'='{val}'")
            else:
                write_log(f"CONFIG UPDATE: Added missing setting '{key}'='{val}' (default)")
            return val

        connectors_root_val = get_dynamic_connectors_path(args.connector_path)
        process_cfg_setting('ConnectorsRootPath', connectors_root_val)

        config_lines = [
            "# Log Monitoring Configuration",
            "",
            "# Root directory to search for connector log files",
            f"ConnectorsRootPath={connectors_root_val}",
            f"LogFileFilter={process_cfg_setting('LogFileFilter', 'agent.log*')}",
            "",
            "# Alert Output Settings (File & Syslog)",
            f"AlertLogPath={process_cfg_setting('AlertLogPath', '/opt/alertlogs/arcsightalerts.log')}",
            f"SharedLogMonitorPath={process_cfg_setting('SharedLogMonitorPath', DEFAULT_SHARED_PATH)}",
            f"SyslogEnabled={process_cfg_setting('SyslogEnabled', 'false')}",
            f"SyslogServer={process_cfg_setting('SyslogServer', get_default_syslog_server())}",
            f"SyslogPort={process_cfg_setting('SyslogPort', '514')}",
            f"SyslogFacility={process_cfg_setting('SyslogFacility', '16')}",
            f"CefDeviceVendor={process_cfg_setting('CefDeviceVendor', DEFAULT_CEF_VENDOR)}",
            "",
            "# ArcSight Event IDs per Function",
            f"AlertEventID_Func1={process_cfg_setting('AlertEventID_Func1', 'ARC021')}",
            f"AlertEventID_Func2={process_cfg_setting('AlertEventID_Func2', 'ARC022')}",
            f"AlertEventID_Func3={process_cfg_setting('AlertEventID_Func3', 'ARC023')}",
            f"AlertEventID_Func4={process_cfg_setting('AlertEventID_Func4', 'ARC024')}",
            f"AlertEventID_Func5={process_cfg_setting('AlertEventID_Func5', 'ARC025')}",
            f"AlertEventID_Func6={process_cfg_setting('AlertEventID_Func6', 'ARC026')}",
            f"AlertEventID_Func7={process_cfg_setting('AlertEventID_Func7', 'ARC027')}",
            f"AlertEventID_Func8={process_cfg_setting('AlertEventID_Func8', 'ARC028')}",
            f"AlertEventID_Func9={process_cfg_setting('AlertEventID_Func9', 'ARC029')}",
            f"AlertEventID_Func10={process_cfg_setting('AlertEventID_Func10', 'ARC030')}",
            f"AlertEventID_Func11={process_cfg_setting('AlertEventID_Func11', 'ARC031')}",
            f"AlertEventID_Func12={process_cfg_setting('AlertEventID_Func12', 'ARC032')}",
            f"AlertEventID_Func13={process_cfg_setting('AlertEventID_Func13', 'ARC033')}",
            f"AlertEventID_Func14={process_cfg_setting('AlertEventID_Func14', 'ARC034')}",
            f"AlertEventID_Func15={process_cfg_setting('AlertEventID_Func15', 'ARC035')}",
            f"AlertEventID_Func16={process_cfg_setting('AlertEventID_Func16', 'ARC036')}",
            f"AlertEventID_Func17={process_cfg_setting('AlertEventID_Func17', 'ARC037')}",
            f"AlertEventID_Func18={process_cfg_setting('AlertEventID_Func18', 'ARC038')}",
            f"AlertEventID_Func19={process_cfg_setting('AlertEventID_Func19', 'ARC039')}",
            f"AlertEventID_TestAlarm={process_cfg_setting('AlertEventID_TestAlarm', 'ARC040')}",
            f"AlertEventID_AgentStats_Missing={process_cfg_setting('AlertEventID_AgentStats_Missing', 'ARC041')}",
            f"AlertEventID_AgentStats_Cache={process_cfg_setting('AlertEventID_AgentStats_Cache', 'ARC042')}",
            f"AlertEventID_AgentStats_Threads={process_cfg_setting('AlertEventID_AgentStats_Threads', 'ARC043')}",
            f"AlertEventID_AgentStats_Sent={process_cfg_setting('AlertEventID_AgentStats_Sent', 'ARC044')}",
            f"AlertEventID_AgentStats_Throughput={process_cfg_setting('AlertEventID_AgentStats_Throughput', 'ARC045')}",
            f"AlertEventID_Func21={process_cfg_setting('AlertEventID_Func21', 'ARC046')}",
            "",
            "# ArcSight Alert Severity per Function (WARN or CRIT)",
            f"AlertSeverity_Func1={process_cfg_setting('AlertSeverity_Func1', 'WARN')}",
            f"AlertSeverity_Func2={process_cfg_setting('AlertSeverity_Func2', 'WARN')}",
            f"AlertSeverity_Func3={process_cfg_setting('AlertSeverity_Func3', 'WARN')}",
            f"AlertSeverity_Func4={process_cfg_setting('AlertSeverity_Func4', 'WARN')}",
            f"AlertSeverity_Func5={process_cfg_setting('AlertSeverity_Func5', 'WARN')}",
            f"AlertSeverity_Func6={process_cfg_setting('AlertSeverity_Func6', 'WARN')}",
            f"AlertSeverity_Func7={process_cfg_setting('AlertSeverity_Func7', 'WARN')}",
            f"AlertSeverity_Func8={process_cfg_setting('AlertSeverity_Func8', 'WARN')}",
            f"AlertSeverity_Func9={process_cfg_setting('AlertSeverity_Func9', 'WARN')}",
            f"AlertSeverity_Func10={process_cfg_setting('AlertSeverity_Func10', 'WARN')}",
            f"AlertSeverity_Func11={process_cfg_setting('AlertSeverity_Func11', 'WARN')}",
            f"AlertSeverity_Func12={process_cfg_setting('AlertSeverity_Func12', 'WARN')}",
            f"AlertSeverity_Func13={process_cfg_setting('AlertSeverity_Func13', 'WARN')}",
            f"AlertSeverity_Func14={process_cfg_setting('AlertSeverity_Func14', 'WARN')}",
            f"AlertSeverity_Func15={process_cfg_setting('AlertSeverity_Func15', 'WARN')}",
            f"AlertSeverity_Func16={process_cfg_setting('AlertSeverity_Func16', 'WARN')}",
            f"AlertSeverity_Func17={process_cfg_setting('AlertSeverity_Func17', 'WARN')}",
            f"AlertSeverity_Func18={process_cfg_setting('AlertSeverity_Func18', 'WARN')}",
            f"AlertSeverity_Func19={process_cfg_setting('AlertSeverity_Func19', 'WARN')}",
            f"AlertSeverity_TestAlarm={process_cfg_setting('AlertSeverity_TestAlarm', 'WARN')}",
            f"AlertSeverity_AgentStats_Missing={process_cfg_setting('AlertSeverity_AgentStats_Missing', 'WARN')}",
            f"AlertSeverity_AgentStats_Cache={process_cfg_setting('AlertSeverity_AgentStats_Cache', 'WARN')}",
            f"AlertSeverity_AgentStats_Threads={process_cfg_setting('AlertSeverity_AgentStats_Threads', 'WARN')}",
            f"AlertSeverity_AgentStats_Sent={process_cfg_setting('AlertSeverity_AgentStats_Sent', 'WARN')}",
            f"AlertSeverity_AgentStats_Throughput={process_cfg_setting('AlertSeverity_AgentStats_Throughput', 'WARN')}",
            f"AlertSeverity_Func21={process_cfg_setting('AlertSeverity_Func21', 'WARN')}",
            "",
            "# Test Alarm Configuration",
            f"TestAlarmEnabled={process_cfg_setting('TestAlarmEnabled', 'true')}",
            f"TestAlarmTime={process_cfg_setting('TestAlarmTime', '06:00')}",
            "",
            "# AgentStats Check Configuration",
            f"AgentStatsCheckEnabled={process_cfg_setting('AgentStatsCheckEnabled', 'true')}",
            "",
            "# Script Operational Logging Settings",
            f"ScriptLogPath={process_cfg_setting('ScriptLogPath', DEFAULT_SCRIPT_LOG_PATH)}",
            f"MaxScriptLogSizeBytes={process_cfg_setting('MaxScriptLogSizeBytes', '104857600')}",
            "",
            "# State Management File",
            f"StateFilePath={process_cfg_setting('StateFilePath', '/opt/alertlogs/scripts/logmonitor/monitor_state.json')}",
            "",
            "# Run lock & file ownership (when the script is run by several OS users, e.g. root and a service user)",
            "# LockTimeoutSeconds: max seconds to wait for another running instance; after that the run is skipped (exit code 3)",
            "# FileOwner: owner (user or user:group) of files created when running as root. Empty = owner of the script directory",
            f"LockTimeoutSeconds={process_cfg_setting('LockTimeoutSeconds', '120')}",
            f"FileOwner={process_cfg_setting('FileOwner', '')}",
            "",
            "# Function 1 Configuration: String Pattern Occurrence Threshold",
            f"PatternSearchEnabled={process_cfg_setting('PatternSearchEnabled', 'true')}",
            f"PatternString={process_cfg_setting('PatternString', '[ERROR],[FATAL]')}",
            f"PatternThresholdCount={process_cfg_setting('PatternThresholdCount', '100')}",
            f"PatternLookbackMinutes={process_cfg_setting('PatternLookbackMinutes', '15')}",
            "",
            "# Function 2 Configuration: Average EPS Threshold Check",
            f"EpsSearchEnabled={process_cfg_setting('EpsSearchEnabled', 'true')}",
            f"EpsLookbackMinutes={process_cfg_setting('EpsLookbackMinutes', '15')}",
            "",
            "# Function 3 Configuration: Connector Activity / Log Freshness Check",
            f"ConnectorActivityCheckEnabled={process_cfg_setting('ConnectorActivityCheckEnabled', 'true')}",
            f"ConnectorMaxLogAgeMinutes={process_cfg_setting('ConnectorMaxLogAgeMinutes', '2')}",
            "",
            "# Function 4 Configuration: Disk Free Space Check",
            f"DiskCheckEnabled={process_cfg_setting('DiskCheckEnabled', 'true')}",
            f"DefaultMinDiskFreePercentThreshold={process_cfg_setting('DefaultMinDiskFreePercentThreshold', '10.0')}",
            "",
            "# Function 5 Configuration: RAM Memory Usage Check",
            f"RamCheckEnabled={process_cfg_setting('RamCheckEnabled', 'true')}",
            f"MaxRamUsagePercentThreshold={process_cfg_setting('MaxRamUsagePercentThreshold', '90.0')}",
            "",
            "# Function 6 Configuration: CPU Usage Check",
            f"CpuCheckEnabled={process_cfg_setting('CpuCheckEnabled', 'true')}",
            f"MaxCpuUsagePercentThreshold={process_cfg_setting('MaxCpuUsagePercentThreshold', '90.0')}",
            "",
            "# Function 7 & 8 Configuration: User Password & Account Expiration Check",
            "# MonitoredUsers: comma separated list of local accounts, e.g. user1,user2",
            f"UserCheckEnabled={process_cfg_setting('UserCheckEnabled', 'true')}",
            f"MonitoredUsers={process_cfg_setting('MonitoredUsers', '')}",
            f"PasswordExpireThresholdDays={process_cfg_setting('PasswordExpireThresholdDays', '14')}",
            f"AccountExpireThresholdDays={process_cfg_setting('AccountExpireThresholdDays', '14')}",
            "",
            "# Function 9 Configuration: ESM Manager Services Check (/etc/init.d/arcsight_services)",
            f"ManagerCheckEnabled={process_cfg_setting('ManagerCheckEnabled', 'true')}",
            "",
            "# Function 10 Configuration: ArcMC Services Check (/etc/init.d/arcsight_arcmc)",
            f"ArcMCCheckEnabled={process_cfg_setting('ArcMCCheckEnabled', 'true')}",
            "",
            "# Function 11 Configuration: ArcSight Logger Services Check (/etc/init.d/arcsight_logger)",
            f"LoggerCheckEnabled={process_cfg_setting('LoggerCheckEnabled', 'true')}",
            "",
            "# Function 12 Configuration: ESM Manager License EPS Check (server.status.log)",
            f"ManagerLicenseCheckEnabled={process_cfg_setting('ManagerLicenseCheckEnabled', 'true')}",
            "",
            "# Function 13 Configuration: TLS Certificate Expiration Check",
            f"TlsCertCheckEnabled={process_cfg_setting('TlsCertCheckEnabled', 'true')}",
            f"TlsCertDaysThreshold={process_cfg_setting('TlsCertDaysThreshold', '30')}",
            "",
            "# Function 14 Configuration: ESM Manager Java Heap Memory Check (server.status.log)",
            f"ManagerHeapCheckEnabled={process_cfg_setting('ManagerHeapCheckEnabled', 'true')}",
            f"ManagerMinHeapFreePercentThreshold={process_cfg_setting('ManagerMinHeapFreePercentThreshold', '10.0')}",
            "",
            "# Function 15 Configuration: SmartConnector Java Memory Check (agent.log)",
            f"ConnectorMemoryCheckEnabled={process_cfg_setting('ConnectorMemoryCheckEnabled', 'true')}",
            f"ConnectorMinMemoryFreePercentThreshold={process_cfg_setting('ConnectorMinMemoryFreePercentThreshold', '10.0')}",
            "",
            "# Function 16-19 Configuration: SmartConnector Logger SmartMessage Checks ([logStatus])",
            f"ConnectorRawEventCheckEnabled={process_cfg_setting('ConnectorRawEventCheckEnabled', 'true')}",
            f"ConnectorDropCountCheckEnabled={process_cfg_setting('ConnectorDropCountCheckEnabled', 'true')}",
            f"ConnectorSlcRateCheckEnabled={process_cfg_setting('ConnectorSlcRateCheckEnabled', 'true')}",
            f"ConnectorStatusCheckEnabled={process_cfg_setting('ConnectorStatusCheckEnabled', 'true')}",
            "",
            "# Max age (minutes) of the newest matching log line (agent.log / agent.log.1) used by",
            "# Function 15-19. Older entries are not evaluated (prevents alarms on outdated log lines).",
            f"MaxLogEntryAgeMinutes={process_cfg_setting('MaxLogEntryAgeMinutes', '17')}",
            "",
            "# Function 16: Raw event flow is evaluated over the log lines of the last N minutes.",
            "# Alarm if the raw event counter has not increased at all within the window.",
            f"RawEventLookbackMinutes={process_cfg_setting('RawEventLookbackMinutes', '15')}",
            "",
            "# Function 21 Configuration: Ping Check",
            "# PingHosts: comma separated hosts to ping, 'address' or 'label=address',",
            "#            e.g. PingHosts=10.0.0.1,gw=10.0.0.254,logger01.example.local",
            "#            Each host is a separate check named PingCheck.<label>.",
            "# PingAlarmPacketLossPercent: alarm when packet loss is at least this (100 = no reply at all)",
            "# PingMaxAvgRttMs: alarm when the average round trip time is above this (0 = off)",
            f"PingCheckEnabled={process_cfg_setting('PingCheckEnabled', 'true')}",
            f"PingHosts={process_cfg_setting('PingHosts', '')}",
            f"PingCount={process_cfg_setting('PingCount', '3')}",
            f"PingTimeoutSeconds={process_cfg_setting('PingTimeoutSeconds', '2')}",
            f"PingAlarmPacketLossPercent={process_cfg_setting('PingAlarmPacketLossPercent', '100')}",
            f"PingMaxAvgRttMs={process_cfg_setting('PingMaxAvgRttMs', '0')}",
            "",
            "# ======================================================================",
            "# Per-Connector Configuration Overrides",
            "# ======================================================================"
        ]

        current_connector_names = set()
        for path in target_paths:
            connector_name = os.path.basename(path)
            current_connector_names.add(connector_name)

            conn_enabled_key = f"{connector_name}.enabled"
            conn_pattern_enabled_key = f"{connector_name}.pattern.enabled"
            conn_eps_enabled_key = f"{connector_name}.eps.enabled"
            conn_min_eps_key = f"{connector_name}.min_eps"
            conn_max_eps_key = f"{connector_name}.max_eps"
            conn_activity_enabled_key = f"{connector_name}.activity.enabled"
            conn_memory_enabled_key = f"{connector_name}.memory.enabled"
            conn_raw_events_enabled_key = f"{connector_name}.raw_events.enabled"
            conn_drop_count_enabled_key = f"{connector_name}.drop_count.enabled"
            conn_slc_rate_enabled_key = f"{connector_name}.slc_rate.enabled"
            conn_status_enabled_key = f"{connector_name}.status.enabled"
            conn_agentstats_enabled_key = f"{connector_name}.agentstats.enabled"
            conn_astats_missing_key = f"{connector_name}.agentstats.missing.enabled"
            conn_astats_cache_key = f"{connector_name}.agentstats.cache.enabled"
            conn_astats_threads_key = f"{connector_name}.agentstats.threads.enabled"
            conn_astats_sent_key = f"{connector_name}.agentstats.sent.enabled"
            conn_astats_throughput_key = f"{connector_name}.agentstats.throughput.enabled"

            enabled_val = process_cfg_setting(conn_enabled_key, "true")
            pattern_enabled_val = process_cfg_setting(conn_pattern_enabled_key, "true")
            eps_enabled_val = process_cfg_setting(conn_eps_enabled_key, "true")
            min_eps_val = process_cfg_setting(conn_min_eps_key, "0.01")
            max_eps_val = process_cfg_setting(conn_max_eps_key, "500")
            activity_enabled_val = process_cfg_setting(conn_activity_enabled_key, "true")
            memory_enabled_val = process_cfg_setting(conn_memory_enabled_key, "true")
            raw_events_enabled_val = process_cfg_setting(conn_raw_events_enabled_key, "true")
            drop_count_enabled_val = process_cfg_setting(conn_drop_count_enabled_key, "true")
            slc_rate_enabled_val = process_cfg_setting(conn_slc_rate_enabled_key, "true")
            status_enabled_val = process_cfg_setting(conn_status_enabled_key, "true")
            agentstats_enabled_val = process_cfg_setting(conn_agentstats_enabled_key, "true")
            astats_missing_val = process_cfg_setting(conn_astats_missing_key, "true")
            astats_cache_val = process_cfg_setting(conn_astats_cache_key, "true")
            astats_threads_val = process_cfg_setting(conn_astats_threads_key, "true")
            astats_sent_val = process_cfg_setting(conn_astats_sent_key, "true")
            astats_throughput_val = process_cfg_setting(conn_astats_throughput_key, "true")

            config_lines.append("")
            config_lines.append(f"# --- Connector: {connector_name} ---")
            config_lines.append(f"{conn_enabled_key}={enabled_val}")
            config_lines.append(f"{conn_pattern_enabled_key}={pattern_enabled_val}")
            config_lines.append(f"{conn_eps_enabled_key}={eps_enabled_val}")
            config_lines.append(f"{conn_min_eps_key}={min_eps_val}")
            config_lines.append(f"{conn_max_eps_key}={max_eps_val}")
            config_lines.append(f"{conn_activity_enabled_key}={activity_enabled_val}")
            config_lines.append(f"{conn_memory_enabled_key}={memory_enabled_val}")
            config_lines.append(f"{conn_raw_events_enabled_key}={raw_events_enabled_val}")
            config_lines.append(f"{conn_drop_count_enabled_key}={drop_count_enabled_val}")
            config_lines.append(f"{conn_slc_rate_enabled_key}={slc_rate_enabled_val}")
            config_lines.append(f"{conn_status_enabled_key}={status_enabled_val}")
            config_lines.append(f"{conn_agentstats_enabled_key}={agentstats_enabled_val}")
            config_lines.append(f"{conn_astats_missing_key}={astats_missing_val}")
            config_lines.append(f"{conn_astats_cache_key}={astats_cache_val}")
            config_lines.append(f"{conn_astats_threads_key}={astats_threads_val}")
            config_lines.append(f"{conn_astats_sent_key}={astats_sent_val}")
            config_lines.append(f"{conn_astats_throughput_key}={astats_throughput_val}")

        removed_connectors = old_configured_connectors - current_connector_names
        for r_conn in sorted(removed_connectors):
            write_log(f"CONFIG UPDATE: Removed connector '{r_conn}' (no longer detected in connector root path)")

        with open(CONFIG_FILE, "w", encoding="utf-8") as f:
            f.write("\n".join(config_lines) + "\n")
        fix_owner(CONFIG_FILE)

        write_log(f"Configuration successfully saved to: {CONFIG_FILE}")
        load_config()
        sync_config_to_shared()

    overall_has_errors = False

    if args.check:
        if not os.path.exists(CONFIG_FILE):
            print(f"Could not find {CONFIG_FILE}. Please run script with -UpdateConfig first.", file=sys.stderr)
            sys.exit(1)

        load_state()
        write_log(f"Starting monitoring checks against {CONFIG_FILE}")
        if RUN_ONLY_CHECKS:
            write_log(f"Check selection: --run-only {', '.join(sorted(RUN_ONLY_CHECKS))} (all other checks skipped, their state is kept)")
        if EXCLUDED_CHECKS:
            write_log(f"Check selection: --exclude-check {', '.join(sorted(EXCLUDED_CHECKS))} (skipped, their state is kept)")
        if RUN_ONLY_CHECK_NOTES:
            log_run_only_check_selection([os.path.basename(p) for p in target_paths])
        if (RUN_ONLY_CHECKS or RUN_ONLY_CHECK_PAIRS) and not [c for c in CHECK_IDS if check_selected(c)]:
            write_log("Check selection: every --run-only check is also excluded. Nothing to run.", level="WARN")

        # Max allowed age of the newest matching log line before a value is considered outdated
        try:
            max_log_entry_age_min = float(get_cfg_val("MaxLogEntryAgeMinutes", "17"))
        except ValueError:
            max_log_entry_age_min = 17.0

        # --- Test Alarm Check (Scheduled daily at TestAlarmTime, fires once then clears) ---
        if check_selected("testalarm") and get_cfg_bool("TestAlarmEnabled", "true"):
            test_evid = get_cfg_val("AlertEventID_TestAlarm", "ARC040")
            test_sev = get_cfg_val("AlertSeverity_TestAlarm", "WARN")
            target_time_str = get_cfg_val("TestAlarmTime", "06:00")

            mon_key = "TestAlarm"
            now = datetime.now()
            today_str = now.strftime("%Y-%m-%d")
            now_ts_str = now.strftime("%Y-%m-%d %H:%M:%S")

            try:
                t_parts = target_time_str.split(":")
                target_hour = int(t_parts[0])
                target_min = int(t_parts[1])
            except Exception:
                target_hour, target_min = 6, 0

            target_time_today = now.replace(hour=target_hour, minute=target_min, second=0, microsecond=0)

            prev_test_entry = previous_state.get(mon_key, {})
            last_sent_date = prev_test_entry.get("lastSentDate") if isinstance(prev_test_entry, dict) else None
            was_fired = prev_test_entry.get("fired", False) if isinstance(prev_test_entry, dict) else False
            is_manual = prev_test_entry.get("manualTrigger", False) if isinstance(prev_test_entry, dict) else False
            alarm_timestamp_str = prev_test_entry.get("alarmTimestamp", now_ts_str) if isinstance(prev_test_entry, dict) else now_ts_str

            is_test_alarm = False

            if is_manual:
                is_test_alarm = False
                current_state[mon_key] = {"manualTrigger": False, "fired": True, "lastSentDate": today_str}
            elif last_sent_date != today_str:
                if now >= target_time_today:
                    is_test_alarm = True
                    alarm_timestamp_str = now_ts_str
                    current_state[mon_key] = {"fired": True, "lastSentDate": today_str, "alarmTimestamp": alarm_timestamp_str}
                else:
                    current_state[mon_key] = {"fired": False, "lastSentDate": today_str}
            else:
                was_in_alarm = prev_test_entry.get("isAlarm", False) if isinstance(prev_test_entry, dict) else False
                if was_in_alarm:
                    is_test_alarm = False
                    current_state[mon_key] = {"fired": True, "lastSentDate": today_str, "alarmTimestamp": alarm_timestamp_str}
                else:
                    is_test_alarm = False
                    current_state[mon_key] = {"fired": True, "lastSentDate": today_str, "alarmTimestamp": alarm_timestamp_str}

            alarm_text = f"Scheduled daily test alarm triggered for {today_str} at {target_time_str} (Timestamp: {alarm_timestamp_str})."
            clear_text = f"Scheduled daily test alarm cleared (Timestamp: {now_ts_str})."

            if not (last_sent_date == today_str and was_fired and not prev_test_entry.get("isAlarm", False)):
                handle_alert_state(
                    monitor_key=mon_key,
                    event_id=test_evid,
                    is_alarm=is_test_alarm,
                    alarm_message=alarm_text,
                    clear_message=clear_text,
                    configured_severity=test_sev
                )

        # --- Function 20: Advanced AgentStats ([logStatus]) Separate Alarms with Granular Sub-checks ---
        global_agentstats_enabled = get_cfg_bool("AgentStatsCheckEnabled", "true")

        evid_missing = get_cfg_val("AlertEventID_AgentStats_Missing", "ARC041")
        sev_missing = get_cfg_val("AlertSeverity_AgentStats_Missing", "WARN")

        evid_cache = get_cfg_val("AlertEventID_AgentStats_Cache", "ARC042")
        sev_cache = get_cfg_val("AlertSeverity_AgentStats_Cache", "WARN")

        evid_threads = get_cfg_val("AlertEventID_AgentStats_Threads", "ARC043")
        sev_threads = get_cfg_val("AlertSeverity_AgentStats_Threads", "WARN")

        evid_sent = get_cfg_val("AlertEventID_AgentStats_Sent", "ARC044")
        sev_sent = get_cfg_val("AlertSeverity_AgentStats_Sent", "WARN")

        evid_t = get_cfg_val("AlertEventID_AgentStats_Throughput", "ARC045")
        sev_t = get_cfg_val("AlertSeverity_AgentStats_Throughput", "WARN")

        agentstats_paths = [p for p in target_paths if check_selected("agentstats", os.path.basename(p))]
        if agentstats_paths:
            write_log("--- CHECK (Func 20): Advanced AgentStats Separate Checks ---")

        for path in agentstats_paths:
            connector_name = os.path.basename(path)

            key_missing = f"{connector_name}.agentstats.missing"
            key_cache = f"{connector_name}.agentstats.cache"
            key_threads = f"{connector_name}.agentstats.threads"
            key_sent = f"{connector_name}.agentstats.sent"
            key_t = f"{connector_name}.agentstats.throughput"

            # Generates a one-time CLEAR when an AgentStats sub-check has been disabled since the last run
            def clear_disabled_agentstats_check(mon_key, evid):
                sub_label = mon_key[len(connector_name) + len(".agentstats."):]
                if not check_selected(f"agentstats_{sub_label}", connector_name):
                    return  # skipped via --run-only / --exclude-check
                handle_check_disabled(mon_key, evid, f"Connector [{connector_name}]: agentstats {sub_label}")

            # Check whether AgentStats is disabled globally, per connector, or for a specific sub-check
            connector_enabled = get_cfg_bool(f"{connector_name}.enabled", "true")
            conn_agentstats_master = get_cfg_bool(f"{connector_name}.agentstats.enabled", "true")

            if not connector_enabled or not global_agentstats_enabled or not conn_agentstats_master:
                clear_disabled_agentstats_check(key_missing, evid_missing)
                clear_disabled_agentstats_check(key_cache, evid_cache)
                clear_disabled_agentstats_check(key_threads, evid_threads)
                clear_disabled_agentstats_check(key_sent, evid_sent)
                clear_disabled_agentstats_check(key_t, evid_t)
                continue

            sub_missing_en = check_selected("agentstats_missing", connector_name) and get_cfg_bool(f"{connector_name}.agentstats.missing.enabled", "true")
            sub_cache_en = check_selected("agentstats_cache", connector_name) and get_cfg_bool(f"{connector_name}.agentstats.cache.enabled", "true")
            sub_threads_en = check_selected("agentstats_threads", connector_name) and get_cfg_bool(f"{connector_name}.agentstats.threads.enabled", "true")
            sub_sent_en = check_selected("agentstats_sent", connector_name) and get_cfg_bool(f"{connector_name}.agentstats.sent.enabled", "true")
            sub_throughput_en = check_selected("agentstats_throughput", connector_name) and get_cfg_bool(f"{connector_name}.agentstats.throughput.enabled", "true")

            # Disabled sub-checks are handled up front so they are reported even if no log line is found below
            if not sub_missing_en:
                clear_disabled_agentstats_check(key_missing, evid_missing)
            if not sub_cache_en:
                clear_disabled_agentstats_check(key_cache, evid_cache)
            if not sub_threads_en:
                clear_disabled_agentstats_check(key_threads, evid_threads)
            if not sub_sent_en:
                clear_disabled_agentstats_check(key_sent, evid_sent)
            if not sub_throughput_en:
                clear_disabled_agentstats_check(key_t, evid_t)

            stats = parse_latest_agent_stats(path)
            conn_name_val = stats["N"] if stats else connector_name
            log_ts_str = f" (Log time: {stats['timestamp']})" if stats else " (Log time: N/A)"
            if sub_missing_en or sub_cache_en or sub_threads_en or sub_throughput_en:
                debug_log_line(f"Connector [{connector_name}] agentstats (missing/cache/threads/throughput)",
                               stats.get("dt") if stats else None, stats.get("line") if stats else None,
                               empty_text="no [logStatus] line with ET/HT (ET=Down excluded) between 2 and 17 min ago in agent.log/agent.log.1",
                               check_names=[key_missing, key_cache, key_threads, key_t])

            if sub_missing_en:
                if not stats:
                    fallback_missing_ts = get_latest_file_timestamp([os.path.join(path, "current/logs/agent.log"), os.path.join(path, "current/logs/agent.log.1")])
                    fallback_str = f" (Log time: {fallback_missing_ts})"
                    handle_alert_state(
                        monitor_key=key_missing,
                        event_id=evid_missing,
                        is_alarm=True,
                        alarm_message=f"Connector [{conn_name_val}]: log line missing (connector may have stopped or is overloaded).{fallback_str}",
                        clear_message=f"Connector [{conn_name_val}]: log line detected.{fallback_str}",
                        configured_severity=sev_missing
                    )
                    overall_has_errors = True
                    continue
                else:
                    handle_alert_state(
                        monitor_key=key_missing,
                        event_id=evid_missing,
                        is_alarm=False,
                        alarm_message=f"Connector [{conn_name_val}]: log line missing.{log_ts_str}",
                        clear_message=f"Connector [{conn_name_val}]: log line detected.{log_ts_str}",
                        configured_severity=sev_missing
                    )
            else:
                clear_disabled_agentstats_check(key_missing, evid_missing)

            if not stats:
                continue

            # 1. Cache (C)
            if sub_cache_en:
                c_val = stats["C"]
                is_c_alarm = c_val > 0
                handle_alert_state(
                    monitor_key=key_cache,
                    event_id=evid_cache,
                    is_alarm=is_c_alarm,
                    alarm_message=f"Connector [{conn_name_val}]: cache (C) exceeds 0 (Current: {c_val}).{log_ts_str}",
                    clear_message=f"Connector [{conn_name_val}]: cache (C) returned to 0.{log_ts_str}",
                    configured_severity=sev_cache
                )
                if is_c_alarm:
                    overall_has_errors = True
            else:
                clear_disabled_agentstats_check(key_cache, evid_cache)

            # 2 & 3. Threads (ET/HT)
            if sub_threads_en:
                et_val = stats["ET"]
                ht_val = stats["HT"]
                is_both_down = (et_val.lower() == "down" and ht_val.lower() == "down")
                is_up_up = (et_val.lower() == "up" and ht_val.lower() == "up")
                is_thread_bad = not is_both_down and not is_up_up

                thread_alarm_needed = is_thread_bad or is_both_down
                thread_msg_detail = f"both Event Thread (ET) and Heartbeat Thread (HT) are Down" if is_both_down else f"thread state abnormal (ET={et_val}, HT={ht_val})"

                handle_alert_state(
                    monitor_key=key_threads,
                    event_id=evid_threads,
                    is_alarm=thread_alarm_needed,
                    alarm_message=f"Connector [{conn_name_val}]: {thread_msg_detail}.{log_ts_str}",
                    clear_message=f"Connector [{conn_name_val}]: thread state healthy (ET=Up, HT=Up).{log_ts_str}",
                    configured_severity=sev_threads
                )
                if thread_alarm_needed:
                    overall_has_errors = True
            else:
                clear_disabled_agentstats_check(key_threads, evid_threads)

            # 4. Sent events (S) - evaluated purely from the log lines 2-17 minutes back.
            #    The newest value in the window is compared with the earlier values in the window:
            #      newest > any earlier value  -> OK (events are being sent)
            #      newest < any earlier value  -> OK (counter reset = connector restarted)
            #      newest == all earlier values -> ALARM (no change during the whole window)
            #    Independent of previous script runs. A CLEAR is generated automatically by
            #    handle_alert_state() when the previous status was ALARM.
            if sub_sent_en:
                # Remove legacy state fields from the old run-to-run comparison
                legacy_s_entry = current_state.get(key_sent)
                if isinstance(legacy_s_entry, dict):
                    legacy_s_entry.pop("lastS", None)
                    legacy_s_entry.pop("lastChangeTime", None)

                s_samples = get_sent_event_samples_in_window(path, 17, 2)
                debug_log_lines(f"Connector [{connector_name}] agentstats sent (S)", pop_evidence((path, "agentstats_sent")),
                                empty_text="no [logStatus] line with S= between 2 and 17 min ago in agent.log/agent.log.1", check_names=key_sent)

                if len(s_samples) < 2:
                    write_log(f"Connector [{conn_name_val}]: only {len(s_samples)} sent event (S) sample(s) in window 2-17 min ago. Skipping sent events evaluation.", level="DEBUG")
                else:
                    newest_dt, newest_s = s_samples[-1]
                    oldest_dt, oldest_s = s_samples[0]
                    earlier_values = [v for _, v in s_samples[:-1]]

                    has_increased = any(newest_s > v for v in earlier_values)
                    has_restarted = any(newest_s < v for v in earlier_values)
                    is_s_alarm = not has_increased and not has_restarted

                    s_window_str = f"Window: {oldest_dt.strftime('%H:%M:%S')}-{newest_dt.strftime('%H:%M:%S')}, {len(s_samples)} samples"
                    s_ts_str = f" (Log time: {newest_dt.strftime('%Y-%m-%d %H:%M:%S')})"

                    if has_restarted and not has_increased:
                        s_ok_detail = f"counter decreased from {max(earlier_values)} to {newest_s} (connector restart detected)"
                    else:
                        s_ok_detail = f"increased from {min(earlier_values)} to {newest_s}"

                    handle_alert_state(
                        monitor_key=key_sent,
                        event_id=evid_sent,
                        is_alarm=is_s_alarm,
                        alarm_message=f"Connector [{conn_name_val}]: sent events (S) have not changed during the window 2-17 min ago (Stuck at {newest_s}, {s_window_str}).{s_ts_str}",
                        clear_message=f"Connector [{conn_name_val}]: sent events (S) OK - {s_ok_detail} ({s_window_str}).{s_ts_str}",
                        configured_severity=sev_sent
                    )
                    if is_s_alarm:
                        overall_has_errors = True
            else:
                clear_disabled_agentstats_check(key_sent, evid_sent)

            # 5. Throughput (T) == 0.0
            if sub_throughput_en:
                t_val = stats["T"]
                is_t_alarm = (t_val == 0.0)
                handle_alert_state(
                    monitor_key=key_t,
                    event_id=evid_t,
                    is_alarm=is_t_alarm,
                    alarm_message=f"Connector [{conn_name_val}]: throughput (T) is 0.0 EPS.{log_ts_str}",
                    clear_message=f"Connector [{conn_name_val}]: throughput (T) recovered (Current: {t_val} EPS).{log_ts_str}",
                    configured_severity=sev_t
                )
                if is_t_alarm:
                    overall_has_errors = True
            else:
                clear_disabled_agentstats_check(key_t, evid_t)

        # --- Function 1: Pattern Search Check ---
        global_pattern_enabled = get_cfg_bool("PatternSearchEnabled", "true")
        raw_pattern_str = get_cfg_val("PatternString", "[ERROR],[FATAL]")
        pattern_list = [p.strip() for p in raw_pattern_str.split(",") if p.strip()]
        pattern_thresh = int(get_cfg_val("PatternThresholdCount", "100"))
        lookback_min = int(get_cfg_val("PatternLookbackMinutes", "15"))
        cutoff_time = datetime.now() - timedelta(minutes=lookback_min)
        event_id_f1 = get_cfg_val("AlertEventID_Func1", "ARC021")
        severity_f1 = get_cfg_val("AlertSeverity_Func1", "WARN")

        pattern_paths = [p for p in target_paths if check_selected("pattern", os.path.basename(p))]
        if pattern_paths:
            write_log(f"--- CHECK (Func 1): Pattern Search ---")

        for path in pattern_paths:
            connector_name = os.path.basename(path)
            mon_key = f"{connector_name}.pattern"
            is_check_active = global_pattern_enabled and get_cfg_bool(f"{connector_name}.enabled", "true") and get_cfg_bool(f"{connector_name}.pattern.enabled", "true")

            if not is_check_active:
                handle_check_disabled(mon_key, event_id_f1, f"{connector_name}: pattern search")
                continue

            agent_log_path = os.path.join(path, "current/logs/agent.log")
            if not os.path.exists(agent_log_path):
                continue

            pattern_log_files = [agent_log_path, os.path.join(path, "current/logs/agent.log.1")]
            pattern_counts = {p: 0 for p in pattern_list}
            total_match_count = 0
            latest_log_ts = get_latest_file_timestamp(pattern_log_files)

            # Entries from agent.log AND agent.log.1, newest first. Stop as soon as we
            # pass the lookback cutoff - only lines within the window are counted.
            for log_time, has_ts, line in read_log_entries(pattern_log_files):
                if log_time < cutoff_time:
                    break
                if not has_ts:
                    continue
                for p in pattern_list:
                    if p in line:
                        pattern_counts[p] += 1
                        total_match_count += 1
                        record_evidence((path, "pattern"), log_time, line)

            is_pattern_alarm = total_match_count >= pattern_thresh
            debug_log_lines(f"{connector_name} pattern", pop_evidence((path, "pattern")),
                            empty_text=f"no line matching {pattern_list} in the last {lookback_min} min of agent.log/agent.log.1", check_names=mon_key)
            ts_str = f" (Log time: {latest_log_ts})"

            details_str = ", ".join([f"'{p}': {pattern_counts[p]}" for p in pattern_list])

            handle_alert_state(
                monitor_key=mon_key,
                event_id=event_id_f1,
                is_alarm=is_pattern_alarm,
                alarm_message=f"{connector_name}: pattern threshold exceeded! Total matches: {total_match_count} ({details_str}) in the last {lookback_min} min (Threshold: {pattern_thresh})!{ts_str}",
                clear_message=f"{connector_name}: pattern search OK. Total matches: {total_match_count} ({details_str}).{ts_str}",
                configured_severity=severity_f1
            )
            if is_pattern_alarm:
                overall_has_errors = True

        # --- Function 2: Connector EPS Check (Lookback 2 to 17 min) ---
        global_eps_enabled = get_cfg_bool("EpsSearchEnabled", "true")
        eps_lookback_start = timedelta(minutes=17)
        eps_lookback_end = timedelta(minutes=2)
        now_dt = datetime.now()
        cutoff_start = now_dt - eps_lookback_start
        cutoff_end = now_dt - eps_lookback_end

        event_id_f2 = get_cfg_val("AlertEventID_Func2", "ARC022")
        severity_f2 = get_cfg_val("AlertSeverity_Func2", "WARN")

        eps_paths = [p for p in target_paths if check_selected("eps", os.path.basename(p))]
        if eps_paths:
            write_log(f"--- CHECK (Func 2): Connector EPS (Window: 2-17 min ago) ---")

        for path in eps_paths:
            connector_name = os.path.basename(path)
            mon_key = f"{connector_name}.eps"
            is_check_active = global_eps_enabled and get_cfg_bool(f"{connector_name}.enabled", "true") and get_cfg_bool(f"{connector_name}.eps.enabled", "true")

            if not is_check_active:
                handle_check_disabled(mon_key, event_id_f2, f"{connector_name}: EPS")
                continue

            agent_log_path = os.path.join(path, "current/logs/agent.log")
            if not os.path.exists(agent_log_path):
                continue

            min_eps = float(get_cfg_val(f"{connector_name}.min_eps", "0.01"))
            max_eps = float(get_cfg_val(f"{connector_name}.max_eps", "500"))

            eps_log_files = [agent_log_path, os.path.join(path, "current/logs/agent.log.1")]
            eps_values = []
            latest_log_ts = get_latest_file_timestamp(eps_log_files)

            # Entries from agent.log AND agent.log.1, newest first, limited to the 2-17 min window.
            for log_time, has_ts, line in read_log_entries(eps_log_files):
                if log_time > cutoff_end:
                    continue
                if log_time < cutoff_start:
                    break
                if not has_ts or "[logStatus]" not in line:
                    continue
                eps_match = re.search(r"Eps=([\d\.]+)", line)
                if eps_match:
                    try:
                        eps_values.append(float(eps_match.group(1)))
                        record_evidence((path, "eps"), log_time, line)
                    except ValueError:
                        pass

            avg_eps = round(sum(eps_values) / len(eps_values), 2) if eps_values else 1.0
            debug_log_lines(f"{connector_name} EPS", pop_evidence((path, "eps")),
                            empty_text="no [logStatus] line with Eps= between 2 and 17 min ago (average defaults to 1.0)", check_names=mon_key)
            is_eps_alarm = (avg_eps < min_eps) or (max_eps != -1 and avg_eps > max_eps)
            ts_str = f" (Log time: {latest_log_ts})"

            handle_alert_state(
                monitor_key=mon_key,
                event_id=event_id_f2,
                is_alarm=is_eps_alarm,
                alarm_message=f"{connector_name}: abnormal average EPS! Avg-EPS={avg_eps} over window 2-17 min ago (Limits Min:{min_eps}, Max:{max_eps}).{ts_str}",
                clear_message=f"{connector_name}: EPS OK. Avg-EPS={avg_eps} over window 2-17 min ago.{ts_str}",
                configured_severity=severity_f2
            )

            if is_eps_alarm:
                overall_has_errors = True

        # --- Function 3: Connector Activity Check ---
        global_act_enabled = get_cfg_bool("ConnectorActivityCheckEnabled", "true")
        max_age_min = float(get_cfg_val("ConnectorMaxLogAgeMinutes", "2"))
        max_age_sec = max_age_min * 60.0
        event_id_f3 = get_cfg_val("AlertEventID_Func3", "ARC023")
        severity_f3 = get_cfg_val("AlertSeverity_Func3", "WARN")

        activity_paths = [p for p in target_paths if check_selected("activity", os.path.basename(p))]
        if activity_paths:
            write_log(f"--- CHECK (Func 3): Connector Activity Check (agent.log modified <= {max_age_min} min) ---")

        for path in activity_paths:
            connector_name = os.path.basename(path)
            mon_key = f"{connector_name}.activity"
            is_check_active = global_act_enabled and get_cfg_bool(f"{connector_name}.enabled", "true") and get_cfg_bool(f"{connector_name}.activity.enabled", "true")

            if not is_check_active:
                handle_check_disabled(mon_key, event_id_f3, f"{connector_name}: activity")
                continue

            agent_log_path = os.path.join(path, "current/logs/agent.log")
            latest_log_ts = get_latest_file_timestamp(agent_log_path)
            ts_str = f" (Log time: {latest_log_ts})"

            if not os.path.exists(agent_log_path):
                debug_check_note(f"{connector_name} activity", f"{agent_log_path} does not exist", mon_key)
                is_inactive_alarm = True
                alarm_msg = f"{connector_name}: is inactive! Log file missing: {agent_log_path}.{ts_str}"
                clear_msg = f"{connector_name}: log file detected and active.{ts_str}"
            else:
                try:
                    last_mod_time = os.path.getmtime(agent_log_path)
                    age_seconds = time.time() - last_mod_time
                    age_minutes = round(age_seconds / 60.0, 1)
                    debug_check_note(f"{connector_name} activity",
                                     f"{agent_log_path} last modified {datetime.fromtimestamp(last_mod_time).strftime('%Y-%m-%d %H:%M:%S')} ({age_minutes} min ago)",
                                     mon_key)

                    is_inactive_alarm = age_seconds > max_age_sec
                    alarm_msg = f"{connector_name}: is inactive! agent.log was last updated {age_minutes} minutes ago (Threshold: <= {max_age_min} min).{ts_str}"
                    clear_msg = f"{connector_name}: is active (agent.log updated {age_minutes} minutes ago).{ts_str}"
                except Exception as e:
                    is_inactive_alarm = True
                    alarm_msg = f"{connector_name}: Error reading file mtime: {e}{ts_str}"
                    clear_msg = f"{connector_name}: file read status recovered.{ts_str}"

            handle_alert_state(
                monitor_key=mon_key,
                event_id=event_id_f3,
                is_alarm=is_inactive_alarm,
                alarm_message=alarm_msg,
                clear_message=clear_msg,
                configured_severity=severity_f3
            )

            if is_inactive_alarm:
                overall_has_errors = True

        # --- Disabled global checks: one-time CLEAR when a check has been switched off since the last run ---
        global_disable_rules = [
            ("TestAlarmEnabled", "AlertEventID_TestAlarm", "ARC040", lambda k: k == "TestAlarm", lambda k: "Test alarm"),
            ("DiskCheckEnabled", "AlertEventID_Func4", "ARC024", lambda k: k.startswith("DiskCheck."), lambda k: f"Disk check [{k[len('DiskCheck.'):]}]"),
            ("RamCheckEnabled", "AlertEventID_Func5", "ARC025", lambda k: k == "RamCheck", lambda k: "RAM check"),
            ("CpuCheckEnabled", "AlertEventID_Func6", "ARC026", lambda k: k == "CpuCheck", lambda k: "CPU check"),
            ("UserCheckEnabled", "AlertEventID_Func7", "ARC027", lambda k: k.startswith("UserCheck.") and k.endswith(".password"), lambda k: f"User [{k[len('UserCheck.'):-len('.password')]}] password expiration"),
            ("UserCheckEnabled", "AlertEventID_Func8", "ARC028", lambda k: k.startswith("UserCheck.") and k.endswith(".account"), lambda k: f"User [{k[len('UserCheck.'):-len('.account')]}] account expiration"),
            ("ManagerCheckEnabled", "AlertEventID_Func9", "ARC029", lambda k: k == "ManagerCheck", lambda k: "ArcSight Manager services"),
            ("ArcMCCheckEnabled", "AlertEventID_Func10", "ARC030", lambda k: k == "ArcMCCheck", lambda k: "ArcMC services"),
            ("LoggerCheckEnabled", "AlertEventID_Func11", "ARC031", lambda k: k == "LoggerCheck", lambda k: "ArcSight Logger services"),
            ("ManagerLicenseCheckEnabled", "AlertEventID_Func12", "ARC032", lambda k: k == "ManagerLicenseCheck", lambda k: "ArcSight Manager license"),
            ("TlsCertCheckEnabled", "AlertEventID_Func13", "ARC033", lambda k: k.startswith("TlsCertCheck."), lambda k: f"TLS certificate [{k[len('TlsCertCheck.'):]}]"),
            ("ManagerHeapCheckEnabled", "AlertEventID_Func14", "ARC034", lambda k: k == "ManagerHeapCheck", lambda k: "ArcSight Manager Java heap"),
            ("PingCheckEnabled", "AlertEventID_Func21", "ARC046", lambda k: k.startswith("PingCheck."), lambda k: f"Ping [{k[len('PingCheck.'):]}]"),
        ]
        disable_rule_check_ids = {
            "AlertEventID_TestAlarm": "testalarm", "AlertEventID_Func4": "disk", "AlertEventID_Func5": "ram",
            "AlertEventID_Func6": "cpu", "AlertEventID_Func7": "password", "AlertEventID_Func8": "account",
            "AlertEventID_Func9": "manager", "AlertEventID_Func10": "arcmc", "AlertEventID_Func11": "logger",
            "AlertEventID_Func12": "license", "AlertEventID_Func13": "tls", "AlertEventID_Func14": "heap",
            "AlertEventID_Func21": "ping",
        }
        for cfg_key, evid_key, evid_default, key_filter, label_func in global_disable_rules:
            if not check_selected(disable_rule_check_ids[evid_key]):
                continue
            if not get_cfg_bool(cfg_key, "true"):
                handle_checks_disabled_by_filter(key_filter, get_cfg_val(evid_key, evid_default), label_func)

        # Hosts removed from PingHosts are treated as disabled checks
        if check_selected("ping") and get_cfg_bool("PingCheckEnabled", "true"):
            active_ping_labels = set(label for label, _ in get_ping_targets())
            handle_checks_disabled_by_filter(
                lambda k: k.startswith("PingCheck.") and k[len("PingCheck."):] not in active_ping_labels,
                get_cfg_val("AlertEventID_Func21", "ARC046"), lambda k: f"Ping [{k[len('PingCheck.'):]}] (removed from PingHosts)")

        # Users removed from MonitoredUsers are treated as disabled checks as well
        if get_cfg_bool("UserCheckEnabled", "true"):
            active_users = set(u.strip() for u in get_cfg_val("MonitoredUsers", "").split(",") if u.strip())
            handle_checks_disabled_by_filter(
                lambda k: check_selected("password") and k.startswith("UserCheck.") and k.endswith(".password") and k[len("UserCheck."):-len(".password")] not in active_users,
                get_cfg_val("AlertEventID_Func7", "ARC027"), lambda k: f"User [{k[len('UserCheck.'):-len('.password')]}] password expiration")
            handle_checks_disabled_by_filter(
                lambda k: check_selected("account") and k.startswith("UserCheck.") and k.endswith(".account") and k[len("UserCheck."):-len(".account")] not in active_users,
                get_cfg_val("AlertEventID_Func8", "ARC028"), lambda k: f"User [{k[len('UserCheck.'):-len('.account')]}] account expiration")

        # --- Function 4: Disk Check ---
        if check_selected("disk") and get_cfg_bool("DiskCheckEnabled", "true"):
            min_disk_free = float(get_cfg_val("DefaultMinDiskFreePercentThreshold", "10.0"))
            mount_points = ["/"]
            if os.path.exists("/opt"):
                mount_points.append("/opt")
            mount_points = list(set(mount_points))

            for mount in mount_points:
                if not check_selected("disk", mount.replace("/", "_").strip("_") or "root"):
                    continue
                try:
                    total, used, free = shutil.disk_usage(mount)
                    free_pct = (free / total) * 100.0
                    is_disk_low = free_pct < min_disk_free
                    event_id = get_cfg_val("AlertEventID_Func4", "ARC024")
                    severity = get_cfg_val("AlertSeverity_Func4", "WARN")

                    clean_mount_id = mount.replace("/", "_").strip("_") or "root"
                    handle_alert_state(
                        monitor_key=f"DiskCheck.{clean_mount_id}",
                        event_id=event_id,
                        is_alarm=is_disk_low,
                        alarm_message=f"Low disk space on {mount}! Free: {round(free_pct, 1)}% (Required: >= {min_disk_free}%)",
                        clear_message=f"Disk space on {mount} OK. Free: {round(free_pct, 1)}%.",
                        configured_severity=severity
                    )

                    if is_disk_low:
                        overall_has_errors = True
                except Exception as e:
                    write_log(f"Could not check disk space for {mount}: {e}", level="WARN")

        # --- Function 5: RAM Check ---
        if check_selected("ram") and get_cfg_bool("RamCheckEnabled", "true"):
            max_ram_usage = float(get_cfg_val("MaxRamUsagePercentThreshold", "90.0"))
            used_ram_pct = get_ram_usage_percent()
            event_id = get_cfg_val("AlertEventID_Func5", "ARC025")
            severity = get_cfg_val("AlertSeverity_Func5", "WARN")
            is_ram_high = used_ram_pct > max_ram_usage

            handle_alert_state(
                monitor_key="RamCheck",
                event_id=event_id,
                is_alarm=is_ram_high,
                alarm_message=f"High RAM usage on system! Usage: {round(used_ram_pct, 1)}% (Limit: {max_ram_usage}%)",
                clear_message=f"RAM usage OK. Usage: {round(used_ram_pct, 1)}%.",
                configured_severity=severity
            )

            if is_ram_high:
                overall_has_errors = True

        # --- Function 6: CPU Check (Requires 2 consecutive high readings) ---
        if check_selected("cpu") and get_cfg_bool("CpuCheckEnabled", "true"):
            max_cpu_usage = float(get_cfg_val("MaxCpuUsagePercentThreshold", "90.0"))
            cpu_load = get_cpu_usage_percent()
            event_id = get_cfg_val("AlertEventID_Func6", "ARC026")
            severity = get_cfg_val("AlertSeverity_Func6", "WARN")

            is_cpu_exceeded = cpu_load > max_cpu_usage

            prev_cpu_entry = previous_state.get("CpuCheck", {})
            prev_consecutive = 0
            if isinstance(prev_cpu_entry, dict):
                prev_consecutive = prev_cpu_entry.get("consecutiveCount", 0)

            if is_cpu_exceeded:
                consecutive_count = prev_consecutive + 1
            else:
                consecutive_count = 0

            is_cpu_alarm = consecutive_count >= 2

            cpu_state_entry = current_state.get("CpuCheck", {})
            if not isinstance(cpu_state_entry, dict):
                cpu_state_entry = {}
            cpu_state_entry["consecutiveCount"] = consecutive_count
            current_state["CpuCheck"] = cpu_state_entry

            handle_alert_state(
                monitor_key="CpuCheck",
                event_id=event_id,
                is_alarm=is_cpu_alarm,
                alarm_message=f"High CPU usage on system! Load: {round(cpu_load, 1)}% for 2 consecutive checks (Limit: {max_cpu_usage}%)",
                clear_message=f"CPU usage OK. Load: {round(cpu_load, 1)}%.",
                configured_severity=severity
            )

            if is_cpu_alarm:
                overall_has_errors = True

        # --- Functions 7 & 8: User Expiration Checks ---
        if (check_selected("password") or check_selected("account")) and get_cfg_bool("UserCheckEnabled", "true"):
            raw_users = get_cfg_val("MonitoredUsers", "")
            monitored_users = [u.strip() for u in raw_users.split(",") if u.strip()]

            pwd_thresh_days = int(get_cfg_val("PasswordExpireThresholdDays", "14"))
            acct_thresh_days = int(get_cfg_val("AccountExpireThresholdDays", "14"))

            pwd_event_id = get_cfg_val("AlertEventID_Func7", "ARC027")
            pwd_severity = get_cfg_val("AlertSeverity_Func7", "WARN")
            acct_event_id = get_cfg_val("AlertEventID_Func8", "ARC028")
            acct_severity = get_cfg_val("AlertSeverity_Func8", "WARN")

            for username in monitored_users:
                pwd_days, acct_days, err_msg = get_user_expiration_info(username)
                if err_msg:
                    continue

                is_pwd_alarm = (pwd_days is not None) and (pwd_days <= pwd_thresh_days)
                pwd_status_txt = "Password never expires" if pwd_days is None else (f"Password expired {abs(pwd_days)} days ago" if pwd_days <= 0 else f"Password expires in {pwd_days} days")

                if check_selected("password", username):
                    handle_alert_state(
                        monitor_key=f"UserCheck.{username}.password",
                        event_id=pwd_event_id,
                        is_alarm=is_pwd_alarm,
                        alarm_message=f"User [{username}] password expiration warning! {pwd_status_txt} (Threshold: {pwd_thresh_days} days).",
                        clear_message=f"User [{username}] password status OK. {pwd_status_txt}.",
                        configured_severity=pwd_severity
                    )
                    if is_pwd_alarm:
                        overall_has_errors = True

                is_acct_alarm = (acct_days is not None) and (acct_days <= acct_thresh_days)
                acct_status_txt = "Account never expires" if acct_days is None else (f"Account expired {abs(acct_days)} days ago" if acct_days <= 0 else f"Account expires in {acct_days} days")

                if check_selected("account", username):
                    handle_alert_state(
                        monitor_key=f"UserCheck.{username}.account",
                        event_id=acct_event_id,
                        is_alarm=is_acct_alarm,
                        alarm_message=f"User [{username}] account expiration warning! {acct_status_txt} (Threshold: {acct_thresh_days} days).",
                        clear_message=f"User [{username}] account status OK. {acct_status_txt}.",
                        configured_severity=acct_severity
                    )
                    if is_acct_alarm:
                        overall_has_errors = True

        # --- Function 9: ESM Manager Services Check ---
        if check_selected("manager") and is_manager_installed() and get_cfg_bool("ManagerCheckEnabled", "true"):
            mgr_event_id = get_cfg_val("AlertEventID_Func9", "ARC029")
            mgr_severity = get_cfg_val("AlertSeverity_Func9", "WARN")
            mgr_ok, mgr_err_msg, line_count, non_matching = check_manager_services()
            is_mgr_alarm = not mgr_ok

            alarm_msg = f"ArcSight Manager service health check failed! {mgr_err_msg}." + (f" Unavailable services: [{'; '.join(non_matching)}] (Total lines: {line_count})." if non_matching else "") if is_mgr_alarm else ""
            clear_msg = f"ArcSight Manager services healthy. All {line_count} services are available."

            handle_alert_state(
                monitor_key="ManagerCheck",
                event_id=mgr_event_id,
                is_alarm=is_mgr_alarm,
                alarm_message=alarm_msg,
                clear_message=clear_msg,
                configured_severity=mgr_severity
            )
            if is_mgr_alarm:
                overall_has_errors = True

        # --- Function 10: ArcMC Services Check ---
        if check_selected("arcmc") and is_arcmc_installed() and get_cfg_bool("ArcMCCheckEnabled", "true"):
            arcmc_event_id = get_cfg_val("AlertEventID_Func10", "ARC030")
            arcmc_severity = get_cfg_val("AlertSeverity_Func10", "WARN")
            arcmc_ok, arcmc_err_msg, line_count, non_matching = check_arcmc_services()
            is_arcmc_alarm = not arcmc_ok

            alarm_msg = f"ArcMC service health check failed! {arcmc_err_msg}." + (f" Failing lines: [{'; '.join(non_matching)}] (Total lines: {line_count})." if non_matching else "") if is_arcmc_alarm else ""
            clear_msg = f"ArcMC services healthy. All {line_count} services reported OK."

            handle_alert_state(
                monitor_key="ArcMCCheck",
                event_id=arcmc_event_id,
                is_alarm=is_arcmc_alarm,
                alarm_message=alarm_msg,
                clear_message=clear_msg,
                configured_severity=arcmc_severity
            )
            if is_arcmc_alarm:
                overall_has_errors = True

        # --- Function 11: ArcSight Logger Services Check ---
        if check_selected("logger") and is_logger_installed() and get_cfg_bool("LoggerCheckEnabled", "true") and not is_manager_installed():
            logger_event_id = get_cfg_val("AlertEventID_Func11", "ARC031")
            logger_severity = get_cfg_val("AlertSeverity_Func11", "WARN")
            logger_ok, logger_err_msg, line_count, non_matching = check_logger_services()
            is_logger_alarm = not logger_ok

            alarm_msg = f"ArcSight Logger service health check failed! {logger_err_msg}." + (f" Failing lines: [{'; '.join(non_matching)}] (Total lines: {line_count})." if non_matching else "") if is_logger_alarm else ""
            clear_msg = f"ArcSight Logger services healthy. All {line_count} services are running."

            handle_alert_state(
                monitor_key="LoggerCheck",
                event_id=logger_event_id,
                is_alarm=is_logger_alarm,
                alarm_message=alarm_msg,
                clear_message=clear_msg,
                configured_severity=logger_severity
            )
            if is_logger_alarm:
                overall_has_errors = True

        # --- Function 12: ESM Manager License EPS Check ---
        if check_selected("license") and is_manager_installed() and get_cfg_bool("ManagerLicenseCheckEnabled", "true"):
            lic_event_id = get_cfg_val("AlertEventID_Func12", "ARC032")
            lic_severity = get_cfg_val("AlertSeverity_Func12", "WARN")
            found, limit_val, current_eps_val, status_str, log_ts, err_msg = check_manager_license()
            debug_log_lines("ESM Manager license", pop_evidence(("manager", "license")),
                            empty_text="no LicenseInfoSummary line found in server.status.log/server.status.log.1", check_names="ManagerLicenseCheck")
            ts_str = f" (Log time: {log_ts})"

            if not found:
                is_lic_alarm = True
                alarm_msg = f"ArcSight Manager license status check failed! {err_msg}.{ts_str}"
                clear_msg = f"ArcSight Manager license status check operational.{ts_str}"
            else:
                is_lic_alarm = (status_str.upper() != "OK")
                alarm_msg = f"ArcSight Manager EPS License Alert! Status: [{status_str}], Current EPS: {current_eps_val}, License Limit: {limit_val}.{ts_str}"
                clear_msg = f"ArcSight Manager EPS License OK. Status: [{status_str}], Current EPS: {current_eps_val}, License Limit: {limit_val}.{ts_str}"

            handle_alert_state(
                monitor_key="ManagerLicenseCheck",
                event_id=lic_event_id,
                is_alarm=is_lic_alarm,
                alarm_message=alarm_msg,
                clear_message=clear_msg,
                configured_severity=lic_severity
            )
            if is_lic_alarm:
                overall_has_errors = True

        # --- Function 13: TLS Certificate Expiration Check ---
        if check_selected("tls") and get_cfg_bool("TlsCertCheckEnabled", "true"):
            tls_thresh_days = int(get_cfg_val("TlsCertDaysThreshold", "30"))
            tls_event_id = get_cfg_val("AlertEventID_Func13", "ARC033")
            tls_severity = get_cfg_val("AlertSeverity_Func13", "WARN")

            tls_targets = []
            if is_manager_installed():
                tls_targets.append(("ESM Manager", 8443, "TlsCertCheck.manager"))
            if is_arcmc_installed():
                tls_targets.append(("ArcMC", 443, "TlsCertCheck.arcmc"))
            if is_logger_installed() and not is_manager_installed():
                tls_targets.append(("ArcSight Logger", 443, "TlsCertCheck.logger"))

            for component_name, port, mon_key in tls_targets:
                if not check_selected("tls", mon_key.split(".", 1)[1]):
                    continue
                days_left, exp_date_str, err_msg = get_tls_cert_expiration(port)
                if err_msg:
                    is_cert_alarm = True
                    alarm_msg = f"TLS certificate check failed for {component_name} on https://localhost:{port}! {err_msg}."
                    clear_msg = f"TLS certificate check recovered for {component_name} on https://localhost:{port}."
                else:
                    is_cert_alarm = days_left <= tls_thresh_days
                    cert_status_txt = f"Certificate EXPIRED {abs(days_left)} days ago (Expiry date: {exp_date_str})" if days_left <= 0 else f"Certificate expires in {days_left} days (Expiry date: {exp_date_str})"
                    alarm_msg = f"TLS certificate expiration warning for {component_name} on https://localhost:{port}! {cert_status_txt} (Threshold: {tls_thresh_days} days)."
                    clear_msg = f"TLS certificate status OK for {component_name} on https://localhost:{port}. {cert_status_txt}."

                handle_alert_state(
                    monitor_key=mon_key,
                    event_id=tls_event_id,
                    is_alarm=is_cert_alarm,
                    alarm_message=alarm_msg,
                    clear_message=clear_msg,
                    configured_severity=tls_severity
                )
                if is_cert_alarm:
                    overall_has_errors = True

        # --- Function 14: ESM Manager Java Heap Memory Check ---
        if check_selected("heap") and is_manager_installed() and get_cfg_bool("ManagerHeapCheckEnabled", "true"):
            heap_event_id = get_cfg_val("AlertEventID_Func14", "ARC034")
            heap_severity = get_cfg_val("AlertSeverity_Func14", "WARN")
            min_heap_free_pct = float(get_cfg_val("ManagerMinHeapFreePercentThreshold", "10.0"))
            found, committed, init_val, max_val, used, used_pct, free_pct, log_ts, err_msg = check_manager_heap_memory()
            debug_log_lines("ESM Manager heap", pop_evidence(("manager", "heap")),
                            empty_text="no HeapMemoryUsage line found in server.status.log/server.status.log.1", check_names="ManagerHeapCheck")
            ts_str = f" (Log time: {log_ts})"

            if not found:
                is_heap_alarm = True
                alarm_msg = f"ArcSight Manager Java Heap check failed! {err_msg}.{ts_str}"
                clear_msg = f"ArcSight Manager Java Heap check operational.{ts_str}"
            else:
                is_heap_alarm = (free_pct < min_heap_free_pct)
                used_gb = round(used / 1073741824.0, 2)
                max_gb = round(max_val / 1073741824.0, 2)
                alarm_msg = f"Low ArcSight Manager Java Heap Memory! Free Heap: {round(free_pct, 1)}% (Used: {used_gb} GB / {max_gb} GB). Threshold: >= {min_heap_free_pct}% free.{ts_str}"
                clear_msg = f"ArcSight Manager Java Heap Memory OK. Free Heap: {round(free_pct, 1)}% (Used: {used_gb} GB / {max_gb} GB).{ts_str}"

            handle_alert_state(
                monitor_key="ManagerHeapCheck",
                event_id=heap_event_id,
                is_alarm=is_heap_alarm,
                alarm_message=alarm_msg,
                clear_message=clear_msg,
                configured_severity=heap_severity
            )
            if is_heap_alarm:
                overall_has_errors = True

        # --- Function 21: Ping Check (hosts from PingHosts) ---
        if check_selected("ping") and get_cfg_bool("PingCheckEnabled", "true"):
            ping_targets = [(label, address) for label, address in get_ping_targets() if check_selected("ping", label)]
            if ping_targets:
                ping_evid = get_cfg_val("AlertEventID_Func21", "ARC046")
                ping_sev = get_cfg_val("AlertSeverity_Func21", "WARN")
                try:
                    ping_count = max(1, int(get_cfg_val("PingCount", "3")))
                    ping_timeout = max(1, int(get_cfg_val("PingTimeoutSeconds", "2")))
                    loss_threshold = float(get_cfg_val("PingAlarmPacketLossPercent", "100"))
                    max_avg_rtt = float(get_cfg_val("PingMaxAvgRttMs", "0"))
                except ValueError as e:
                    write_log(f"Invalid ping setting in logmonitor.properties: {e}. Using defaults.", level="WARN")
                    ping_count, ping_timeout, loss_threshold, max_avg_rtt = 3, 2, 100.0, 0.0

                write_log(f"--- CHECK (Func 21): Ping {len(ping_targets)} host(s) ---")
                import concurrent.futures
                with concurrent.futures.ThreadPoolExecutor(max_workers=min(16, len(ping_targets))) as pool:
                    ping_results = list(pool.map(lambda target: ping_host(target[1], ping_count, ping_timeout), ping_targets))

                for (label, address), res in zip(ping_targets, ping_results):
                    mon_key = f"PingCheck.{label}"
                    target_str = label if label == address else f"{label} ({address})"
                    debug_check_note(f"Ping {label}", f"{res['command']} -> {res['error'] or res['summary']}", mon_key)

                    if res["error"]:
                        is_ping_alarm = True
                        alarm_msg = f"Ping {target_str} failed! {res['error']}."
                        clear_msg = f"Ping {target_str} OK."
                    else:
                        rtt_str = f", avg {res['avg_rtt_ms']} ms" if res["avg_rtt_ms"] is not None else ""
                        loss_alarm = res["loss_pct"] >= loss_threshold
                        rtt_alarm = max_avg_rtt > 0 and res["avg_rtt_ms"] is not None and res["avg_rtt_ms"] > max_avg_rtt
                        is_ping_alarm = loss_alarm or rtt_alarm
                        reasons = []
                        if loss_alarm:
                            reasons.append(f"{res['loss_pct']:g}% packet loss (alarm at >= {loss_threshold:g}%)")
                        if rtt_alarm:
                            reasons.append(f"avg round trip {res['avg_rtt_ms']} ms (alarm above {max_avg_rtt:g} ms)")
                        alarm_msg = (f"Ping {target_str} failed! {res['received']}/{res['transmitted']} replies"
                                     f"{rtt_str}: {', '.join(reasons)}.")
                        clear_msg = (f"Ping {target_str} OK. {res['received']}/{res['transmitted']} replies, "
                                     f"{res['loss_pct']:g}% packet loss{rtt_str}.")

                    handle_alert_state(mon_key, ping_evid, is_ping_alarm, alarm_msg, clear_msg, ping_sev)
                    if is_ping_alarm:
                        overall_has_errors = True

        # --- Function 15: SmartConnector Java Memory Check ---
        global_conn_mem_enabled = get_cfg_bool("ConnectorMemoryCheckEnabled", "true")
        min_mem_free_pct = float(get_cfg_val("ConnectorMinMemoryFreePercentThreshold", "10.0"))
        conn_mem_event_id = get_cfg_val("AlertEventID_Func15", "ARC035")
        conn_mem_severity = get_cfg_val("AlertSeverity_Func15", "WARN")

        for path in [p for p in target_paths if check_selected("memory", os.path.basename(p))]:
            connector_name = os.path.basename(path)
            mon_key = f"{connector_name}.memory"
            is_check_active = global_conn_mem_enabled and get_cfg_bool(f"{connector_name}.enabled", "true") and get_cfg_bool(f"{connector_name}.memory.enabled", "true")

            if not is_check_active:
                handle_check_disabled(mon_key, conn_mem_event_id, f"{connector_name}: memory")
                continue

            found, used_mb, total_mb, used_pct, free_pct, log_ts, err_msg = check_connector_memory(path)
            debug_log_lines(f"{connector_name} memory", pop_evidence((path, "memory")),
                            empty_text="no 'Memory Usage' line found in agent.log/agent.log.1", check_names=mon_key)
            if not found:
                continue

            # Never evaluate an outdated Memory Usage line (e.g. from a stopped connector)
            try:
                mem_age_min = get_log_entry_age_minutes(datetime.strptime(log_ts, "%Y-%m-%d %H:%M:%S"))
            except ValueError:
                mem_age_min = None
            if mem_age_min is not None and mem_age_min > max_log_entry_age_min:
                write_log(f"{connector_name}: newest Memory Usage entry is {mem_age_min} min old (Log time: {log_ts}, limit: {max_log_entry_age_min} min). Skipping memory evaluation.", level="WARN")
                continue

            is_mem_alarm = (free_pct < min_mem_free_pct)
            ts_str = f" (Log time: {log_ts})"
            alarm_msg = f"Low Memory on {connector_name}! Free Memory: {round(free_pct, 1)}% (Used: {used_mb} Mb / {total_mb} Mb). Threshold: >= {min_mem_free_pct}% free.{ts_str}"
            clear_msg = f"{connector_name} Memory OK. Free Memory: {round(free_pct, 1)}% (Used: {used_mb} Mb / {total_mb} Mb).{ts_str}"

            handle_alert_state(
                monitor_key=mon_key,
                event_id=conn_mem_event_id,
                is_alarm=is_mem_alarm,
                alarm_message=alarm_msg,
                clear_message=clear_msg,
                configured_severity=conn_mem_severity
            )
            if is_mem_alarm:
                overall_has_errors = True

        # --- Functions 16-19: Logger SmartMessage Checks ---
        global_f16_en = get_cfg_bool("ConnectorRawEventCheckEnabled", "true")
        global_f17_en = get_cfg_bool("ConnectorDropCountCheckEnabled", "true")
        global_f18_en = get_cfg_bool("ConnectorSlcRateCheckEnabled", "true")
        global_f19_en = get_cfg_bool("ConnectorStatusCheckEnabled", "true")

        f16_evid = get_cfg_val("AlertEventID_Func16", "ARC036")
        f17_evid = get_cfg_val("AlertEventID_Func17", "ARC037")
        f18_evid = get_cfg_val("AlertEventID_Func18", "ARC038")
        f19_evid = get_cfg_val("AlertEventID_Func19", "ARC039")

        raw_lookback_min = int(get_cfg_val("RawEventLookbackMinutes", "15"))

        for path in target_paths:
            connector_name = os.path.basename(path)
            connector_enabled = get_cfg_bool(f"{connector_name}.enabled", "true")

            sel16 = check_selected("raw_events", connector_name)
            sel17 = check_selected("drop_count", connector_name)
            sel18 = check_selected("slc_rate", connector_name)
            sel19 = check_selected("status", connector_name)
            if not (sel16 or sel17 or sel18 or sel19):
                continue

            f16_active = sel16 and connector_enabled and global_f16_en and get_cfg_bool(f"{connector_name}.raw_events.enabled", "true")
            f17_active = sel17 and connector_enabled and global_f17_en and get_cfg_bool(f"{connector_name}.drop_count.enabled", "true")
            f18_active = sel18 and connector_enabled and global_f18_en and get_cfg_bool(f"{connector_name}.slc_rate.enabled", "true")
            f19_active = sel19 and connector_enabled and global_f19_en and get_cfg_bool(f"{connector_name}.status.enabled", "true")

            # Generate a one-time CLEAR for every sub-check that has been disabled since the last run
            if sel16 and not f16_active:
                handle_check_disabled(f"{connector_name}.raw_events", f16_evid, f"{connector_name}: raw event flow")
            if sel17 and not f17_active:
                handle_check_disabled(f"{connector_name}.drop_count", f17_evid, f"{connector_name}: drop count")
            if sel18 and not f18_active:
                handle_check_disabled(f"{connector_name}.slc_rate", f18_evid, f"{connector_name}: SLC event rate")
            if sel19 and not f19_active:
                handle_check_disabled(f"{connector_name}.status", f19_evid, f"{connector_name}: receiver status")

            if not (f16_active or f17_active or f18_active or f19_active):
                continue

            status_info = parse_latest_connector_log_status(path)
            if not status_info:
                continue

            log_time = status_info["log_time"]
            ts_str = f" (Log time: {log_time})"

            # Never evaluate an outdated [logStatus] line (e.g. from a stopped connector or an old agent.log.1)
            status_age_min = get_log_entry_age_minutes(status_info["log_dt"])
            if status_age_min > max_log_entry_age_min:
                write_log(f"{connector_name}: newest valid [logStatus] entry is {status_age_min} min old{ts_str} (limit: {max_log_entry_age_min} min). Skipping Func 16-19 evaluation.", level="WARN")
                continue

            # Function 16: Raw Event Flow - evaluated purely from the log lines of the last
            # RawEventLookbackMinutes (default 15). Independent of previous script runs, so
            # running -Check several times in a row gives the same result.
            if f16_active and status_info["raw_event_count"] is not None:
                m_key_f16 = f"{connector_name}.raw_events"

                # Remove legacy state fields from the old run-to-run comparison
                legacy_entry = current_state.get(m_key_f16)
                if isinstance(legacy_entry, dict):
                    for legacy_field in ("last_raw_count", "lastExecTime", "lastLogTs"):
                        legacy_entry.pop(legacy_field, None)

                samples = get_raw_event_counts_in_window(path, raw_lookback_min)
                debug_log_lines(f"{connector_name} raw_events", pop_evidence((path, "raw_events")),
                                empty_text=f"no [logStatus] line with a raw event counter in the last {raw_lookback_min} min", check_names=m_key_f16)

                if len(samples) < 2:
                    write_log(f"{connector_name}: only {len(samples)} raw event sample(s) in the last {raw_lookback_min} min. Skipping raw event flow evaluation.", level="DEBUG")
                else:
                    first_dt, first_cnt = samples[0]
                    last_dt, last_cnt = samples[-1]
                    has_increase = any(curr > prev for (_, prev), (_, curr) in zip(samples, samples[1:]))
                    has_reset = any(curr < prev for (_, prev), (_, curr) in zip(samples, samples[1:]))
                    is_raw_alarm = not has_increase

                    raw_len = status_info["raw_event_len"]
                    raw_cnt = status_info["raw_event_count"]
                    avg_len_bytes = round(raw_len / raw_cnt, 2) if (raw_len is not None and raw_cnt > 0) else 0.0
                    window_str = f"{first_dt.strftime('%H:%M:%S')}-{last_dt.strftime('%H:%M:%S')}, {len(samples)} samples"
                    reset_str = " Counter reset (connector restart) detected in window." if has_reset else ""

                    alarm_msg = f"{connector_name}: raw event flow stalled! Count has not increased during the last {raw_lookback_min} min (First: {first_cnt}, Last: {last_cnt}, Window: {window_str}).{reset_str}{ts_str}"
                    clear_msg = f"{connector_name}: raw event flow OK (Count {first_cnt} -> {last_cnt} during the last {raw_lookback_min} min). Avg Event Length: {avg_len_bytes} bytes.{reset_str}{ts_str}"

                    handle_alert_state(m_key_f16, f16_evid, is_raw_alarm, alarm_msg, clear_msg, get_cfg_val("AlertSeverity_Func16", "WARN"))
                    if is_raw_alarm:
                        overall_has_errors = True

            # Function 17
            if f17_active:
                debug_log_line(f"{connector_name} drop_count", status_info["log_dt"], status_info.get("log_line"), check_names=f"{connector_name}.drop_count")
                drop_cnt = status_info["drop_count"]
                if drop_cnt is not None:
                    is_drop_alarm = (drop_cnt > 0)
                    handle_alert_state(
                        f"{connector_name}.drop_count", f17_evid, is_drop_alarm,
                        f"{connector_name}: dropping events! Current Drop Count: {drop_cnt}.{ts_str}",
                        f"{connector_name}: Drop Count OK (0 dropped).{ts_str}",
                        get_cfg_val("AlertSeverity_Func17", "WARN")
                    )
                    if is_drop_alarm:
                        overall_has_errors = True

            # Function 18
            if f18_active:
                debug_log_line(f"{connector_name} slc_rate", status_info["log_dt"], status_info.get("log_line"), check_names=f"{connector_name}.slc_rate")
                slc_rate = status_info["slc_rate"]
                if slc_rate is not None:
                    is_slc_alarm = (slc_rate == 0.0)
                    handle_alert_state(
                        f"{connector_name}.slc_rate", f18_evid, is_slc_alarm,
                        f"{connector_name}: SLC event rate is zero!{ts_str}",
                        f"{connector_name}: SLC event rate OK ({slc_rate} events/sec).{ts_str}",
                        get_cfg_val("AlertSeverity_Func18", "WARN")
                    )
                    if is_slc_alarm:
                        overall_has_errors = True

            # Function 19
            if f19_active:
                debug_log_line(f"{connector_name} status", status_info["log_dt"], status_info.get("log_line"), check_names=f"{connector_name}.status")
                dest_status = status_info["dest_status"]
                status_exc = status_info["status_exception"]
                is_dest_alarm = (dest_status.lower() != "up")
                exc_str = f" Exception: [{status_exc}]." if status_exc else ""

                handle_alert_state(
                    f"{connector_name}.status", f19_evid, is_dest_alarm,
                    f"{connector_name}: receiver status DOWN! Status: [{dest_status}].{exc_str}{ts_str}",
                    f"{connector_name}: receiver status UP.{ts_str}",
                    get_cfg_val("AlertSeverity_Func19", "WARN")
                )
                if is_dest_alarm:
                    overall_has_errors = True

        flush_check_blocks()

        if RUN_ONLY_CHECK_PAIRS and _evaluated_check_count == 0:
            write_log("--run-only-check: no check was evaluated. Check the name with -Status -Local or -CheckConfig, "
                      "and the warnings above.", level="WARN")

        save_state()

    if overall_has_errors:
        sys.exit(2)
    else:
        sys.exit(0)

if __name__ == "__main__":
    main()
