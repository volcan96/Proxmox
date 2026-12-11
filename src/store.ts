import crypto from "node:crypto";
import { EventEmitter } from "node:events";

export type TargetType = "host" | "lxc" | "vm" | "external";

export interface TargetError {
  code: string;
  message: string;
}

export interface BackupStatus {
  status: "verified" | "expired" | "unknown";
  verified_at: string | null;
  verified_by: string | null;
  reference: string;
  age_seconds: number | null;
}

export interface TargetRecord {
  id: string;
  type: TargetType;
  transport: string;
  name: string;
  node: string | null;
  status: string;
  reachable: boolean | null;
  os: string | null;
  os_version?: string | null;
  updater: string | null;
  updates: { available: number | null };
  normal_updates?: number | null;
  security_updates?: number | null;
  security_split_supported?: boolean;
  reboot_required: boolean | null;
  last_check: string | null;
  check_status: string;
  last_update?: { status: string; timestamp?: string } | null;
  error: TargetError | string | null;
  tags?: string[];
  updateable?: boolean;
  check_stale?: boolean;
}

export interface ExternalTargetConfig {
  id: string;
  host: string;
  user: string;
  port: number;
  identity_file: string;
  transport: "ssh";
}

export interface InternalSshOverride {
  host?: string;
  user?: string;
  port?: number;
  identity_file?: string;
  enabled?: boolean;
}

export interface JobRecord {
  unit: string;
  target: string;
  state: "running" | "completed" | "completed_with_warnings" | "failed" | "cancelled" | "interrupted";
  started_at: string;
  finished_at: string | null;
  exit_code: number | null;
  type: "check" | "update" | "reboot" | "selfupdate";
  source: string | null;
  owner_node: string | null;
  remote: boolean;
  interactive: boolean;
  socket_available: boolean;
  attached: boolean;
  logLines: string[];
  chunks: Array<{ seq: number; data: Buffer }>;
  nextSeq: number;
  cancelled?: boolean;
  attachmentId?: string | null;
  attachmentOwner?: string | null;
}

export interface ScheduleRecord {
  id: string;
  name: string;
  type: "check-all" | "check-selected" | "update-all" | "update-selected";
  days: string[];
  month_days: number[];
  time: string;
  enabled: boolean;
  targets: string[];
}

export interface TargetSelection {
  schema_version: 1;
  check: Record<string, "only" | "exclude">;
  update: Record<string, "only" | "exclude">;
}

export interface ExternalFilterSettings {
  ONLY_UPDATE_CHECK: string;
  EXCLUDE_UPDATE_CHECK: string;
  ONLY: string;
  EXCLUDE: string;
}

export const CONFIG_BOOLEAN_KEYS = new Set([
  "CHECK_WITH_HOST", "CHECK_WITH_LXC", "CHECK_WITH_VM",
  "CHECK_RUNNING_CONTAINER", "CHECK_STOPPED_CONTAINER",
  "CHECK_RUNNING_VM", "CHECK_STOPPED_VM", "CHECK_PAUSED_VM",
  "WITH_HOST", "WITH_LXC", "WITH_VM", "RUNNING_CONTAINER",
  "STOPPED_CONTAINER", "RUNNING_VM", "STOPPED_VM",
  "REBOOT_IF_NEEDED", "EXIT_ON_ERROR", "DEBUG", "SNAPSHOT", "BACKUP",
  "BACKUP_LXC_MP", "EMAIL_DAILY_CHECK", "EMAIL_SINGLE_RUNS", "EMAIL_NO_UPDATES",
  "USE_INTERNAL_TARGET_SELECTION",
  "EMAIL_ONLY_SECURITY", "EMAIL_ONLY_ERROR", "VERSION_CHECK",
  "FREEBSD_UPDATES", "INCLUDE_PHASED_UPDATES", "INCLUDE_FSTRIM",
  "FSTRIM_WITH_MOUNTPOINT", "INCLUDE_HELPER_SCRIPTS", "EXTRA_GLOBAL",
  "IN_HEADLESS_MODE", "PIHOLE", "IOBROKER", "PTERODACTYL", "OCTOPRINT",
  "DOCKER_COMPOSE", "UNIFI",
]);

export const CONFIG_INTEGER_KEYS = new Set([
  "SSH_PORT", "LXC_START_DELAY", "VM_START_DELAY", "KEEP_SNAPSHOTS",
]);

export const CONFIG_STRING_KEYS = new Set([
  "ONLY_UPDATE_CHECK", "EXCLUDE_UPDATE_CHECK", "ONLY", "EXCLUDE",
  "BACKUP_MODE", "BACKUP_STORAGE",
  "EMAIL_USER", "EMAIL_SENDER", "EXE_FOR_INTERNET_CHECK",
  "URL_FOR_INTERNET_CHECK", "PACMAN_ENVIRONMENT", "COMPOSE_PATH",
]);

export const CONFIG_ENUMS: Record<string, Set<string>> = {
  BACKUP_MODE: new Set(["stop", "suspend", "snapshot"]),
};

export const CONFIG_KEYS = new Set<string>([
  ...CONFIG_BOOLEAN_KEYS,
  ...CONFIG_INTEGER_KEYS,
  ...CONFIG_STRING_KEYS,
]);

export const EXTERNAL_SETTING_KEYS = [
  "ONLY_UPDATE_CHECK",
  "EXCLUDE_UPDATE_CHECK",
  "ONLY",
  "EXCLUDE",
] as const;

export const SCHEDULER_DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"] as const;
export const SCHEDULER_TYPES = new Set([
  "check-all",
  "check-selected",
  "update-all",
  "update-selected",
]);

export const TARGET_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]*$/;
export const JOB_RE = /^ultimate-updater-(?:update|check|reboot)-[A-Za-z0-9_.-]+$/;
export const HOST_RE = /^[A-Za-z0-9_.:-]+$/;
export const USER_RE = /^[A-Za-z_][A-Za-z0-9_.-]*$/;
export const INTERNAL_ID_RE = /^[A-Za-z0-9_.:-]+$/;
export const SCHEDULER_ID_RE = /^[a-f0-9]{12}$/;
export const SCHEDULER_NAME_RE = /^[^\x00-\x1f\x7f]{1,80}$/;
export const SCHEDULER_TIME_RE = /^(?:[01]\d|2[0-3]):[0-5]\d$/;
export const SCHEDULER_TARGET_RE = /^[A-Za-z0-9_.:-]{1,160}$/;

const ANSI_ESCAPE_RE = /\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\))/g;

export function stripAnsi(text: string): string {
  return text.replace(ANSI_ESCAPE_RE, "");
}

export function normalizeOsDisplay(osName?: string | null, osVersion?: string | null): string {
  const raw = String(osName ?? "").replace(/\s+/g, " ").trim().replace(/^(?:operating system|system|name)\s*:\s*/i, "");
  const version = String(osVersion ?? "").replace(/\s+/g, " ").trim();
  const source = [raw, version].filter(Boolean).join(" ");
  const lower = source.toLowerCase();

  const numbers = (pattern: RegExp): RegExpMatchArray | null => source.match(pattern);

  if (lower.includes("freebsd") || lower.includes("pfsense")) {
    const found = numbers(/\b(\d+)(?:\.(\d+))?/i);
    if (!found) return "FreeBSD";
    const [, major, minor] = found;
    return !minor || minor === "0" ? `FreeBSD ${major}` : `FreeBSD ${major}.${minor}`;
  }
  if (lower.includes("ubuntu")) {
    const found = numbers(/\b(\d+)(?:\.(\d+))?/i);
    return found && found[2] ? `Ubuntu ${found[1]}.${found[2]}` : "Ubuntu";
  }
  if (lower.includes("debian")) {
    const found = numbers(/\b(\d+)/i);
    return found ? `Debian ${found[1]}` : "Debian";
  }
  if (["", "unknown", "none", "null"].includes(raw.toLowerCase())) {
    return "Unknown";
  }
  if (lower.includes("windows")) {
    return raw;
  }
  return raw || "Unknown";
}

export function normalizeOsDetail(osName?: string | null, osVersion?: string | null): string {
  const raw = String(osName ?? "").replace(/\s+/g, " ").trim();
  const version = String(osVersion ?? "").replace(/\s+/g, " ").trim();
  const source = [raw, version].filter(Boolean).join(" ");
  const lower = source.toLowerCase();
  if (!lower.includes("freebsd") && !lower.includes("pfsense")) {
    return raw || "Unknown";
  }
  const versionMatch = source.match(/\b(?:freebsd\s+)?(\d+(?:\.\d+)?)(?:-(current|release)(?:-p\d+)?)?/i);
  if (versionMatch) {
    let freebsd = `FreeBSD ${versionMatch[1]}`;
    if (versionMatch[2]) {
      freebsd += `-${versionMatch[2].toUpperCase()}`;
    }
    return lower.includes("pfsense") ? `pfSense / ${freebsd}` : freebsd;
  }
  return lower.includes("pfsense") ? "pfSense" : "FreeBSD";
}

export function deriveHealthState(target: TargetRecord): "unknown" | "attention" | "known" {
  const checkStatus = target.check_status;
  if (checkStatus === "error" || checkStatus === "offline") return "attention";
  if (!checkStatus || ["unknown", "not_checked", "skipped", "stopped"].includes(checkStatus)) return "unknown";
  if (checkStatus !== "ok" && checkStatus !== "updates_available") return "known";
  if (target.reachable === false) return "attention";
  if (target.reachable !== true || !target.last_check) return "unknown";
  if (!target.updates || typeof target.updates.available !== "number") return "unknown";
  const splitSupported =
    typeof target.security_split_supported === "boolean"
      ? target.security_split_supported
      : target.updater === "apt" || target.normal_updates !== undefined || target.security_updates !== undefined;
  if (splitSupported && (typeof target.normal_updates !== "number" || typeof target.security_updates !== "number")) {
    return "unknown";
  }
  return "known";
}

function minutesAgoIso(minutes: number): string {
  return new Date(Date.now() - minutes * 60_000).toISOString().replace(/\.\d{3}Z$/, "Z");
}

function hoursAgoIso(hours: number): string {
  return new Date(Date.now() - hours * 3600_000).toISOString().replace(/\.\d{3}Z$/, "Z");
}

export class AppStore {
  public readonly jobEvents = new EventEmitter();

  public config: Record<string, string | number | boolean> = {
    DEBUG: false,
    VERSION_CHECK: true,
    SSH_PORT: 22,
    EXE_FOR_INTERNET_CHECK: "ping",
    URL_FOR_INTERNET_CHECK: "google.com",
    LXC_START_DELAY: 5,
    VM_START_DELAY: 45,
    EMAIL_USER: "root",
    EMAIL_SENDER: "root",
    EMAIL_DAILY_CHECK: true,
    EMAIL_SINGLE_RUNS: false,
    EMAIL_NO_UPDATES: false,
    EMAIL_ONLY_SECURITY: false,
    EMAIL_ONLY_ERROR: false,
    USE_INTERNAL_TARGET_SELECTION: false,
    EXIT_ON_ERROR: false,
    WITH_HOST: true,
    WITH_LXC: true,
    WITH_VM: true,
    STOPPED_CONTAINER: true,
    RUNNING_CONTAINER: true,
    STOPPED_VM: true,
    RUNNING_VM: true,
    REBOOT_IF_NEEDED: true,
    FREEBSD_UPDATES: false,
    INCLUDE_PHASED_UPDATES: false,
    INCLUDE_FSTRIM: false,
    FSTRIM_WITH_MOUNTPOINT: true,
    PACMAN_ENVIRONMENT: "",
    INCLUDE_HELPER_SCRIPTS: true,
    ONLY: "",
    EXCLUDE: "",
    SNAPSHOT: true,
    KEEP_SNAPSHOTS: 3,
    BACKUP: false,
    BACKUP_LXC_MP: true,
    BACKUP_MODE: "stop",
    BACKUP_STORAGE: "",
    EXTRA_GLOBAL: true,
    IN_HEADLESS_MODE: false,
    PIHOLE: true,
    IOBROKER: true,
    PTERODACTYL: true,
    OCTOPRINT: true,
    DOCKER_COMPOSE: true,
    UNIFI: true,
    COMPOSE_PATH: "/home",
    CHECK_WITH_HOST: true,
    CHECK_WITH_LXC: true,
    CHECK_WITH_VM: true,
    CHECK_STOPPED_CONTAINER: true,
    CHECK_RUNNING_CONTAINER: true,
    CHECK_STOPPED_VM: true,
    CHECK_PAUSED_VM: true,
    CHECK_RUNNING_VM: true,
    ONLY_UPDATE_CHECK: "",
    EXCLUDE_UPDATE_CHECK: "",
  };

  public targetSelection: TargetSelection = {
    schema_version: 1,
    check: {},
    update: {},
  };

  public targets: Map<string, TargetRecord> = new Map();
  public externalTargets: Map<string, ExternalTargetConfig> = new Map();
  public externalSettings: Map<string, ExternalFilterSettings> = new Map();
  public backupVerifications: Map<string, { verified_at: string; verified_by: string; reference: string }> = new Map();
  public internalSshOverrides: Map<string, InternalSshOverride> = new Map();
  public nodeHosts: Map<string, string> = new Map([
    ["pve-node-1", "192.168.10.101"],
    ["pve-node-2", "192.168.10.102"],
    ["pve-node-3", "192.168.10.103"],
  ]);
  public readonly localNode = "pve-node-1";

  public jobs: Map<string, JobRecord> = new Map();
  public schedules: Map<string, ScheduleRecord> = new Map();

  public generatedAt: string = minutesAgoIso(18);
  public updaterVersion = {
    state: "ok",
    branch: "master",
    installed: "5.1.3",
    available: "5.1.3",
    commit: "9b4f2e18c3a7d5e6f10248b9c3d4e5f6a7b8c9d0",
    available_commit: "9b4f2e18c3a7d5e6f10248b9c3d4e5f6a7b8c9d0",
    tag: "v5.1.3",
    beta: null as number | null,
    available_beta: null as number | null,
    update_available: false,
    update_state: "up_to_date",
    checked_at: minutesAgoIso(5),
    components: [
      { name: "Updater", local: "5.1.3", server: "5.1.3", installed: "5.1.3", available: "5.1.3" },
      { name: "Extras", local: "5.1.3", server: "5.1.3", installed: "5.1.3", available: "5.1.3" },
      { name: "Config", local: "2.1", server: "2.1", installed: "2.1", available: "2.1" },
      { name: "Welcome", local: "5.1.3", server: "5.1.3", installed: "5.1.3", available: "5.1.3" },
      { name: "Check", local: "5.1.3", server: "5.1.3", installed: "5.1.3", available: "5.1.3" },
    ],
  };

  constructor() {
    this.seedInitialData();
  }

  private seedInitialData(): void {
    const initialTargets: TargetRecord[] = [
      {
        id: "host:pve-node-1",
        type: "host",
        transport: "local",
        name: "pve-node-1",
        node: "pve-node-1",
        status: "online",
        reachable: true,
        os: "Debian GNU/Linux 12 (bookworm)",
        os_version: "12.9",
        updater: "apt",
        updates: { available: 3 },
        normal_updates: 2,
        security_updates: 1,
        security_split_supported: true,
        reboot_required: false,
        last_check: minutesAgoIso(18),
        check_status: "updates_available",
        last_update: { status: "ok", timestamp: hoursAgoIso(72) },
        error: null,
      },
      {
        id: "host:pve-node-2",
        type: "host",
        transport: "ssh",
        name: "pve-node-2",
        node: "pve-node-2",
        status: "online",
        reachable: true,
        os: "Debian GNU/Linux 12 (bookworm)",
        os_version: "12.9",
        updater: "apt",
        updates: { available: 0 },
        normal_updates: 0,
        security_updates: 0,
        security_split_supported: true,
        reboot_required: true,
        last_check: minutesAgoIso(18),
        check_status: "ok",
        last_update: { status: "ok", timestamp: hoursAgoIso(4) },
        error: null,
      },
      {
        id: "host:pve-node-3",
        type: "host",
        transport: "ssh",
        name: "pve-node-3",
        node: "pve-node-3",
        status: "online",
        reachable: true,
        os: "Debian GNU/Linux 12 (bookworm)",
        os_version: "12.9",
        updater: "apt",
        updates: { available: 4 },
        normal_updates: 4,
        security_updates: 0,
        security_split_supported: true,
        reboot_required: false,
        last_check: minutesAgoIso(18),
        check_status: "updates_available",
        last_update: { status: "ok", timestamp: hoursAgoIso(96) },
        error: null,
      },
      {
        id: "100",
        type: "lxc",
        transport: "pct",
        name: "reverse-proxy",
        node: "pve-node-1",
        status: "running",
        reachable: true,
        os: "Debian GNU/Linux 12 (bookworm)",
        updater: "apt",
        updates: { available: 5 },
        normal_updates: 3,
        security_updates: 2,
        security_split_supported: true,
        reboot_required: false,
        last_check: minutesAgoIso(18),
        check_status: "updates_available",
        last_update: { status: "ok", timestamp: hoursAgoIso(50) },
        error: null,
        tags: ["infra", "network"],
      },
      {
        id: "101",
        type: "lxc",
        transport: "pct",
        name: "pihole-dns",
        node: "pve-node-1",
        status: "running",
        reachable: true,
        os: "Ubuntu 24.04.1 LTS",
        updater: "apt",
        updates: { available: 0 },
        normal_updates: 0,
        security_updates: 0,
        security_split_supported: true,
        reboot_required: false,
        last_check: minutesAgoIso(18),
        check_status: "ok",
        last_update: { status: "ok", timestamp: hoursAgoIso(12) },
        error: null,
        tags: ["infra", "dns"],
      },
      {
        id: "102",
        type: "lxc",
        transport: "pct",
        name: "alpine-wireguard",
        node: "pve-node-1",
        status: "running",
        reachable: true,
        os: "Alpine Linux 3.20",
        updater: "apk",
        updates: { available: 4 },
        security_split_supported: false,
        reboot_required: false,
        last_check: minutesAgoIso(18),
        check_status: "updates_available",
        last_update: { status: "ok", timestamp: hoursAgoIso(40) },
        error: null,
        tags: ["network"],
      },
      {
        id: "103",
        type: "vm",
        transport: "qga",
        name: "docker-apps",
        node: "pve-node-1",
        status: "running",
        reachable: true,
        os: "Ubuntu 24.04.1 LTS",
        updater: "apt",
        updates: { available: 6 },
        normal_updates: 5,
        security_updates: 1,
        security_split_supported: true,
        reboot_required: true,
        last_check: minutesAgoIso(18),
        check_status: "updates_available",
        last_update: { status: "ok", timestamp: hoursAgoIso(26) },
        error: null,
        tags: ["apps", "docker"],
      },
      {
        id: "104",
        type: "vm",
        transport: "ssh",
        name: "pfsense-fw",
        node: "pve-node-1",
        status: "running",
        reachable: true,
        os: "pfSense 2.7.2-RELEASE (FreeBSD 14.0-CURRENT)",
        updater: "pkg",
        updates: { available: 2 },
        security_split_supported: false,
        reboot_required: false,
        last_check: minutesAgoIso(18),
        check_status: "updates_available",
        last_update: { status: "ok", timestamp: hoursAgoIso(120) },
        error: null,
        tags: ["network", "firewall"],
      },
      {
        id: "201",
        type: "lxc",
        transport: "pct",
        name: "media-server",
        node: "pve-node-2",
        status: "running",
        reachable: true,
        os: "Debian GNU/Linux 12 (bookworm)",
        updater: "apt",
        updates: { available: 0 },
        normal_updates: 0,
        security_updates: 0,
        security_split_supported: true,
        reboot_required: false,
        last_check: minutesAgoIso(18),
        check_status: "ok",
        last_update: { status: "ok", timestamp: hoursAgoIso(6) },
        error: null,
        tags: ["media"],
      },
      {
        id: "202",
        type: "vm",
        transport: "qga",
        name: "rocky-db",
        node: "pve-node-2",
        status: "running",
        reachable: true,
        os: "Rocky Linux 9.4",
        updater: "dnf",
        updates: { available: 7 },
        security_split_supported: false,
        reboot_required: false,
        last_check: minutesAgoIso(18),
        check_status: "updates_available",
        last_update: { status: "ok", timestamp: hoursAgoIso(64) },
        error: null,
        tags: ["database"],
      },
      {
        id: "203",
        type: "lxc",
        transport: "pct",
        name: "arch-build",
        node: "pve-node-2",
        status: "stopped",
        reachable: true,
        os: "Arch Linux",
        updater: "pacman",
        updates: { available: 12 },
        security_split_supported: false,
        reboot_required: false,
        last_check: minutesAgoIso(18),
        check_status: "updates_available",
        last_update: { status: "ok", timestamp: hoursAgoIso(80) },
        error: null,
        tags: ["dev"],
      },
      {
        id: "301",
        type: "lxc",
        transport: "pct",
        name: "monitoring-stack",
        node: "pve-node-3",
        status: "running",
        reachable: true,
        os: "Debian GNU/Linux 12 (bookworm)",
        updater: "apt",
        updates: { available: 1 },
        normal_updates: 1,
        security_updates: 0,
        security_split_supported: true,
        reboot_required: false,
        last_check: minutesAgoIso(18),
        check_status: "updates_available",
        last_update: { status: "ok", timestamp: hoursAgoIso(36) },
        error: null,
        tags: ["monitoring"],
      },
      {
        id: "302",
        type: "vm",
        transport: "ssh",
        name: "legacy-app",
        node: "pve-node-3",
        status: "running",
        reachable: true,
        os: "Debian GNU/Linux 11 (bullseye)",
        updater: "apt",
        updates: { available: null },
        normal_updates: null,
        security_updates: null,
        security_split_supported: true,
        reboot_required: false,
        last_check: minutesAgoIso(18),
        check_status: "error",
        last_update: { status: "failed", timestamp: hoursAgoIso(15) },
        error: {
          code: "APT_LOCKED",
          message: "Could not get lock /var/lib/dpkg/lock-frontend (unattended-upgrades active).",
        },
        tags: ["legacy"],
      },
      {
        id: "nas-backup",
        type: "external",
        transport: "ssh",
        name: "nas-backup",
        node: null,
        status: "online",
        reachable: true,
        os: "Debian GNU/Linux 12 (bookworm)",
        updater: "apt",
        updates: { available: 3 },
        normal_updates: 2,
        security_updates: 1,
        security_split_supported: true,
        reboot_required: false,
        last_check: minutesAgoIso(18),
        check_status: "updates_available",
        last_update: { status: "ok", timestamp: hoursAgoIso(48) },
        error: null,
      },
      {
        id: "rpi-home",
        type: "external",
        transport: "ssh",
        name: "rpi-home",
        node: null,
        status: "online",
        reachable: true,
        os: "Ubuntu 24.04.1 LTS",
        updater: "apt",
        updates: { available: 0 },
        normal_updates: 0,
        security_updates: 0,
        security_split_supported: true,
        reboot_required: false,
        last_check: minutesAgoIso(18),
        check_status: "ok",
        last_update: { status: "ok", timestamp: hoursAgoIso(20) },
        error: null,
      },
    ];

    for (const item of initialTargets) {
      this.targets.set(item.id, item);
    }

    this.externalTargets.set("nas-backup", {
      id: "nas-backup",
      host: "192.168.10.50",
      user: "root",
      port: 22,
      identity_file: "/root/.ssh/id_ed25519",
      transport: "ssh",
    });
    this.externalTargets.set("rpi-home", {
      id: "rpi-home",
      host: "192.168.10.62",
      user: "ubuntu",
      port: 22,
      identity_file: "/root/.ssh/id_ed25519",
      transport: "ssh",
    });

    this.externalSettings.set("nas-backup", {
      ONLY_UPDATE_CHECK: "",
      EXCLUDE_UPDATE_CHECK: "",
      ONLY: "",
      EXCLUDE: "",
    });
    this.externalSettings.set("rpi-home", {
      ONLY_UPDATE_CHECK: "",
      EXCLUDE_UPDATE_CHECK: "",
      ONLY: "",
      EXCLUDE: "",
    });

    this.backupVerifications.set("nas-backup", {
      verified_at: hoursAgoIso(2),
      verified_by: "root",
      reference: "pbs-nas-2026-daily",
    });

    this.internalSshOverrides.set("vm:104", {
      host: "192.168.10.1",
      user: "admin",
      port: 22,
      identity_file: "/root/.ssh/pfsense_key",
      enabled: true,
    });
    this.internalSshOverrides.set("vm:302", {
      host: "192.168.10.142",
      user: "root",
      port: 22,
      identity_file: "",
      enabled: true,
    });

    const initialCheckUnit = "ultimate-updater-check-all-systems-20261211093500";
    this.jobs.set(initialCheckUnit, {
      unit: initialCheckUnit,
      target: "all-systems",
      state: "completed_with_warnings",
      started_at: minutesAgoIso(20),
      finished_at: minutesAgoIso(18),
      exit_code: 0,
      type: "check",
      source: "scheduler",
      owner_node: null,
      remote: false,
      interactive: false,
      socket_available: false,
      attached: false,
      logLines: [
        "[Ultimate Updater] Starting read-only cluster check (all-systems)",
        "[pve-node-1] Host check: 2 normal, 1 security updates available (apt)",
        "[pve-node-1] LXC 100 (reverse-proxy): 3 normal, 2 security updates available",
        "[pve-node-1] LXC 101 (pihole-dns): Up to date",
        "[pve-node-1] LXC 102 (alpine-wireguard): 4 updates available (apk)",
        "[pve-node-1] VM 103 (docker-apps): 5 normal, 1 security updates available · reboot required",
        "[pve-node-1] VM 104 (pfsense-fw): 2 updates available (pkg)",
        "[pve-node-2] Host check: Up to date · reboot required",
        "[pve-node-2] LXC 201 (media-server): Up to date",
        "[pve-node-2] VM 202 (rocky-db): 7 updates available (dnf)",
        "[pve-node-2] LXC 203 (arch-build): Temporarily started for check → 12 updates available (pacman) → restored stopped state",
        "[pve-node-3] Host check: 4 normal, 0 security updates available",
        "[pve-node-3] LXC 301 (monitoring-stack): 1 normal update available",
        "[pve-node-3] VM 302 (legacy-app): WARNING APT_LOCKED - Could not get lock /var/lib/dpkg/lock-frontend",
        "[external] nas-backup: 2 normal, 1 security updates available",
        "[external] rpi-home: Up to date",
        "[Ultimate Updater] Cluster check finished with 1 warning. Status written.",
      ],
      chunks: [],
      nextSeq: 1,
    });

    const initialUpdateUnit = "ultimate-updater-update-201-20261211031500";
    this.jobs.set(initialUpdateUnit, {
      unit: initialUpdateUnit,
      target: "201",
      state: "completed",
      started_at: hoursAgoIso(6),
      finished_at: hoursAgoIso(6),
      exit_code: 0,
      type: "update",
      source: "web-ui",
      owner_node: "pve-node-2",
      remote: true,
      interactive: true,
      socket_available: false,
      attached: false,
      logLines: [
        "[Ultimate Updater] Starting update for LXC 201 (media-server) on pve-node-2",
        "[Safety] Creating pre-update snapshot uu-20261211-031500 (retention: keep 3)...",
        "[Safety] Snapshot created successfully.",
        "[apt] Reading package lists... Done",
        "[apt] Building dependency tree... Done",
        "[apt] Upgrading 4 packages: curl libcurl4 openssl libssl3",
        "[apt] Setting up libssl3 (3.0.15-1~deb12u1) ...",
        "[apt] Setting up openssl (3.0.15-1~deb12u1) ...",
        "[apt] Setting up libcurl4 (7.88.1-10+deb12u8) ...",
        "[apt] Setting up curl (7.88.1-10+deb12u8) ...",
        "[Post-check] Refreshing target status: 0 updates available, reboot_required=false",
        "[Ultimate Updater] Update for 201 completed successfully.",
      ],
      chunks: [],
      nextSeq: 1,
    });

    this.schedules.set("a1b2c3d4e5f6", {
      id: "a1b2c3d4e5f6",
      name: "Nightly Cluster Check",
      type: "check-all",
      days: ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"],
      month_days: [],
      time: "03:00",
      enabled: true,
      targets: [],
    });
    this.schedules.set("b2c3d4e5f6a1", {
      id: "b2c3d4e5f6a1",
      name: "Weekly Infrastructure Update",
      type: "update-selected",
      days: ["Sun"],
      month_days: [],
      time: "04:30",
      enabled: false,
      targets: ["100", "101", "201"],
    });
  }

  public getExternalBackupStatus(targetId: string, maxAgeSeconds = 86400): BackupStatus {
    const rec = this.backupVerifications.get(targetId);
    if (!rec) {
      return {
        status: "unknown",
        verified_at: null,
        verified_by: null,
        reference: "",
        age_seconds: null,
      };
    }
    const ts = Date.parse(rec.verified_at);
    const age = Number.isNaN(ts) ? null : Math.max(0, Math.floor((Date.now() - ts) / 1000));
    const status = age !== null && age <= maxAgeSeconds ? "verified" : "expired";
    return {
      status,
      verified_at: rec.verified_at,
      verified_by: rec.verified_by,
      reference: rec.reference,
      age_seconds: age,
    };
  }

  public getStatusPayload() {
    const projectedTargets = Array.from(this.targets.values())
      .filter((item) => item.type !== "external" || this.externalTargets.has(item.id))
      .map((item) => {
        const copy: Record<string, unknown> = {
          ...item,
          health_state: deriveHealthState(item),
          os_display: normalizeOsDisplay(item.os, item.os_version),
          os_detail_display: normalizeOsDetail(item.os, item.os_version),
        };
        if (item.type === "external") {
          copy.backup_status = this.getExternalBackupStatus(item.id);
        }
        return copy;
      });

    return {
      schema_version: 2,
      generated_at: this.generatedAt,
      targets: projectedTargets,
    };
  }

  public getSchedulerTargets() {
    const typeLabels: Record<TargetType, string> = {
      host: "Proxmox Node",
      vm: "Virtual Machine",
      lxc: "LXC Container",
      external: "External System",
    };
    const order: Record<TargetType, number> = { host: 0, vm: 1, lxc: 2, external: 3 };
    const result = Array.from(this.targets.values())
      .filter((item) => item.type !== "external" || this.externalTargets.has(item.id))
      .map((item) => ({
        id: item.id,
        node: item.node || "-",
        status: item.status || item.check_status || "unknown",
        name: item.name || item.id,
        type: item.type,
        type_label: typeLabels[item.type],
      }));

    result.sort((a, b) => {
      const oa = order[a.type as TargetType] ?? 9;
      const ob = order[b.type as TargetType] ?? 9;
      if (oa !== ob) return oa - ob;
      const nodeCmp = String(a.node).localeCompare(String(b.node));
      if (nodeCmp !== 0) return nodeCmp;
      const aNum = /^\d+$/.test(a.id);
      const bNum = /^\d+$/.test(b.id);
      if (aNum && bNum) return Number(a.id) - Number(b.id);
      return a.id.localeCompare(b.id);
    });
    return result;
  }

  public getInternalSshCatalog() {
    const configured: Array<Record<string, unknown>> = [];
    const available: Array<Record<string, unknown>> = [];

    const nodes = Array.from(this.targets.values())
      .filter((t) => t.type === "host")
      .map((t) => t.name)
      .sort();

    for (const node of nodes) {
      const section = `node:${node}`;
      const override = this.internalSshOverrides.get(section);
      configured.push({
        kind: "node",
        id: node,
        name: node,
        local: node === this.localNode,
        host: override?.host ?? this.nodeHosts.get(node) ?? node,
        user: override?.user ?? "root",
        port: override?.port ?? 22,
        identity_file: override?.identity_file ?? "",
        enabled: override?.enabled ?? true,
        source: override ? "Internal SSH override" : "Cluster/default",
        override: Boolean(override),
        has_legacy_profile: false,
      });
    }

    const guests = Array.from(this.targets.values())
      .filter((t) => t.type === "vm" || t.type === "lxc")
      .sort((a, b) => Number(a.id) - Number(b.id));

    for (const guest of guests) {
      const kind = guest.type;
      const section = `${kind}:${guest.id}`;
      const override = this.internalSshOverrides.get(section);
      const entry: Record<string, unknown> = {
        kind,
        id: guest.id,
        name: guest.name,
        node: guest.node,
        host: override?.host ?? "",
        user: override?.user ?? "root",
        port: override?.port ?? 22,
        identity_file: override?.identity_file ?? "",
        enabled: override?.enabled ?? true,
        source: override ? "Internal SSH override" : "QGA/default",
        override: Boolean(override),
        has_legacy_profile: false,
      };
      if (override) {
        configured.push(entry);
      } else {
        entry.unconfigured = true;
        available.push(entry);
      }
    }

    return { targets: configured, available };
  }

  public computeFilterPreview(
    scope: "check" | "update",
    onlyOverride?: string | null,
    excludeOverride?: string | null,
  ) {
    const status = this.getStatusPayload();
    const targets = status.targets as Array<Record<string, unknown>>;
    const onlyKey = scope === "update" ? "ONLY" : "ONLY_UPDATE_CHECK";
    const excludeKey = scope === "update" ? "EXCLUDE" : "EXCLUDE_UPDATE_CHECK";

    const only = String(onlyOverride ?? this.config[onlyKey] ?? "").trim();
    const exclude = String(excludeOverride ?? this.config[excludeKey] ?? "").trim();

    const tokenize = (val: string) => val.split(/[\s,;|]+/).map((t) => t.trim()).filter(Boolean);
    const onlyTokens = tokenize(only);
    const excludeTokens = tokenize(exclude);

    const externalIds = new Set(Array.from(this.externalTargets.keys()).map((id) => id.toLowerCase()));

    const resolveTokens = (tokens: string[]) => {
      const matchedIds = new Set<string>();
      const unknown: string[] = [];
      for (const token of tokens) {
        let matched = false;
        const lower = token.toLowerCase();
        if (externalIds.has(lower)) {
          matchedIds.add(lower);
          matched = true;
        }
        for (const t of targets) {
          const idStr = String(t.id ?? "");
          const tags = Array.isArray(t.tags) ? (t.tags as string[]) : [];
          if (idStr === token || idStr.toLowerCase() === lower) {
            matchedIds.add(idStr);
            matched = true;
          } else if (tags.some((tag) => tag.toLowerCase() === lower)) {
            matchedIds.add(idStr);
            matched = true;
          }
        }
        if (!matched) {
          unknown.push(token);
        }
      }
      return { matchedIds, unknown };
    };

    const onlyRes = resolveTokens(onlyTokens);
    const excludeRes = resolveTokens(excludeTokens);
    const onlyActive = onlyRes.matchedIds.size > 0;

    const internalRules = this.targetSelection[scope] || {};
    const internalEnabled = this.config.USE_INTERNAL_TARGET_SELECTION === true;

    let included: Array<Record<string, unknown>> = [];
    let excluded: Array<Record<string, unknown>> = [];
    let mode = "none";

    if (internalEnabled) {
      const internalId = (item: Record<string, unknown>) => {
        const kind = String(item.type ?? "").toLowerCase();
        const identifier = String(item.id ?? "");
        if (kind === "host") return identifier.startsWith("host:") ? identifier : `host:${identifier}`;
        if (kind === "external") return identifier.startsWith("external:") ? identifier : `external:${identifier}`;
        return identifier;
      };
      const onlyInternal = new Set(Object.entries(internalRules).filter(([, v]) => v === "only").map(([k]) => k));
      const excludeInternal = new Set(Object.entries(internalRules).filter(([, v]) => v === "exclude").map(([k]) => k));
      const activeInternal = onlyInternal.size > 0;
      included = targets.filter((t) => (!activeInternal || onlyInternal.has(internalId(t))) && !excludeInternal.has(internalId(t)));
      excluded = targets.filter((t) => !included.includes(t));
      mode = activeInternal ? "internal-only" : excludeInternal.size > 0 ? "internal-exclude" : "internal-all";
    } else {
      const filterable = (item: Record<string, unknown>) => {
        const kind = String(item.type ?? "").toLowerCase();
        return ((kind === "lxc" || kind === "vm") && /^\d+$/.test(String(item.id ?? ""))) || kind === "external";
      };
      const isSelected = (item: Record<string, unknown>) => {
        const idStr = String(item.id ?? "");
        const lower = idStr.toLowerCase();
        const inOnly = !onlyActive || onlyRes.matchedIds.has(idStr) || onlyRes.matchedIds.has(lower);
        const inExclude = excludeRes.matchedIds.has(idStr) || excludeRes.matchedIds.has(lower);
        return inOnly && !inExclude;
      };
      if (onlyActive) {
        included = targets.filter((t) => !filterable(t) || isSelected(t));
        excluded = targets.filter((t) => filterable(t) && !isSelected(t));
        mode = "only";
      } else if (exclude) {
        included = targets.filter((t) => !filterable(t) || isSelected(t));
        excluded = targets.filter((t) => filterable(t) && !isSelected(t));
        mode = "exclude";
      } else {
        included = targets;
        excluded = [];
        mode = "none";
      }
    }

    const publicItem = (item: Record<string, unknown>) => {
      const kind = String(item.type ?? "").toLowerCase();
      let label = String(item.name || item.id || "").replace(/^host:/, "");
      if ((kind === "lxc" || kind === "vm") && item.name) {
        label = `${item.id} · ${item.name}`;
      }
      if (item.reachable === false) {
        label = `${label} · offline`;
      }
      return { label, type: kind };
    };

    return {
      mode,
      only_configured: only,
      only_matches: onlyRes.matchedIds.size,
      only_active: onlyActive,
      effective_selection: onlyActive ? "only-matches" : "all-eligible",
      included: included.map(publicItem),
      excluded: excluded.map(publicItem),
      unknown: [...onlyRes.unknown, ...excludeRes.unknown],
      only_unknown: onlyRes.unknown,
      exclude_unknown: excludeRes.unknown,
      inventory_available: targets.length > 0,
      generated_at: this.generatedAt,
    };
  }

  public computeScheduleNextRun(schedule: ScheduleRecord): string | null {
    if (!schedule.enabled) return null;
    const [hourStr, minuteStr] = schedule.time.split(":");
    const hour = Number(hourStr);
    const minute = Number(minuteStr);
    if (Number.isNaN(hour) || Number.isNaN(minute)) return null;

    const dayNames = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const now = new Date();
    const candidate = new Date(now.getTime());
    candidate.setSeconds(0, 0);
    candidate.setHours(hour, minute, 0, 0);
    if (candidate <= now) {
      candidate.setDate(candidate.getDate() + 1);
    }

    const useMonthDays = schedule.month_days.length > 0;
    for (let i = 0; i < 370; i++) {
      const matches = useMonthDays
        ? schedule.month_days.includes(candidate.getDate())
        : schedule.days.includes(dayNames[candidate.getDay()]);
      if (matches) {
        return candidate.toISOString();
      }
      candidate.setDate(candidate.getDate() + 1);
    }
    return null;
  }

  public projectSchedule(schedule: ScheduleRecord) {
    const jobType = schedule.type.startsWith("check") ? "check" : "update";
    const matchingJobs = Array.from(this.jobs.values())
      .filter((j) => j.source === "scheduler" && j.type === jobType)
      .sort((a, b) => b.started_at.localeCompare(a.started_at));
    const latest = matchingJobs[0];
    return {
      ...schedule,
      next_run: this.computeScheduleNextRun(schedule),
      last_run: latest
        ? { timestamp: latest.started_at, result: latest.state, job: latest.unit }
        : null,
    };
  }

  public listJobs() {
    const rows = Array.from(this.jobs.values())
      .sort((a, b) => b.started_at.localeCompare(a.started_at))
      .slice(0, 20)
      .map((j) => ({
        unit: j.unit,
        target: j.target,
        state: j.state,
        started_at: j.started_at,
        finished_at: j.finished_at,
        exit_code: j.exit_code,
        type: j.type,
        source: j.source,
        owner_node: j.owner_node,
        remote: j.remote,
        interactive: j.interactive,
        socket_available: j.socket_available,
        attached: j.attached,
      }));
    return rows;
  }

  public isJobRunningForTarget(target: string): boolean {
    for (const job of this.jobs.values()) {
      if (job.state === "running" && job.target === target) {
        return true;
      }
    }
    return false;
  }

  public startSimulatedJob(opts: {
    type: "check" | "update" | "reboot" | "selfupdate";
    target: string;
    scopeTargets: TargetRecord[];
    interactive: boolean;
    source?: string;
    ownerNode?: string | null;
  }): JobRecord {
    const safeTarget = opts.target.replace(/[^A-Za-z0-9_.-]/g, "-");
    const stamp = new Date().toISOString().replace(/[-:TZ.]/g, "").slice(0, 14) + "-" + crypto.randomBytes(2).toString("hex");
    const unitKind = opts.type === "selfupdate" ? "update" : opts.type;
    const unit = `ultimate-updater-${unitKind}-${safeTarget}-${stamp}`;

    const job: JobRecord = {
      unit,
      target: opts.target,
      state: "running",
      started_at: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
      finished_at: null,
      exit_code: null,
      type: opts.type,
      source: opts.source ?? "web-ui",
      owner_node: opts.ownerNode ?? null,
      remote: Boolean(opts.ownerNode && opts.ownerNode !== this.localNode),
      interactive: opts.interactive,
      socket_available: opts.interactive,
      attached: false,
      logLines: [],
      chunks: [],
      nextSeq: 1,
    };

    this.jobs.set(unit, job);
    this.runJobSimulation(job, opts.scopeTargets);
    return job;
  }

  public appendJobOutput(job: JobRecord, line: string): void {
    job.logLines.push(stripAnsi(line));
    const data = Buffer.from(line.endsWith("\r\n") ? line : `${line}\r\n`, "utf-8");
    const seq = job.nextSeq++;
    job.chunks.push({ seq, data });
    if (job.chunks.length > 500) {
      job.chunks.shift();
    }
    this.jobEvents.emit(`output:${job.unit}`, { seq, data });
  }

  public finishJob(job: JobRecord, state: JobRecord["state"], exitCode: number): void {
    if (job.state !== "running") return;
    job.state = state;
    job.exit_code = exitCode;
    job.finished_at = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
    job.socket_available = false;
    job.attached = false;
    this.jobEvents.emit(`closed:${job.unit}`);
  }

  private runJobSimulation(job: JobRecord, scopeTargets: TargetRecord[]): void {
    const steps: string[] = [];

    if (job.type === "check") {
      steps.push(`\x1b[36m[Ultimate Updater]\x1b[0m Starting read-only check for ${job.target}...`);
      for (const t of scopeTargets) {
        const label = t.type === "host" ? `Host ${t.name}` : t.type === "external" ? `External ${t.name}` : `${t.type.toUpperCase()} ${t.id} (${t.name})`;
        if (t.check_status === "error") {
          steps.push(`  \x1b[33m[WARN]\x1b[0m ${label}: refreshing package metadata (clearing transient lock)...`);
        } else {
          const count = t.updates?.available ?? 0;
          steps.push(`  \x1b[32m[OK]\x1b[0m ${label} [${t.updater ?? "apt"}]: ${count} update(s) available`);
        }
      }
      steps.push(`\x1b[32m[Ultimate Updater]\x1b[0m Check completed for ${job.target}. Status synchronized.`);
    } else if (job.type === "update") {
      steps.push(`\x1b[36m[Ultimate Updater]\x1b[0m Starting update run for ${job.target}...`);
      if (this.config.SNAPSHOT === true) {
        steps.push(`\x1b[34m[Safety]\x1b[0m Pre-update snapshot policy active (keep ${this.config.KEEP_SNAPSHOTS}).`);
      }
      for (const t of scopeTargets) {
        const label = t.type === "host" ? `Host ${t.name}` : t.type === "external" ? `External ${t.name}` : `${t.type.toUpperCase()} ${t.id} (${t.name})`;
        const count = t.updates?.available ?? 0;
        if (count > 0 || t.check_status === "error") {
          steps.push(`  -> Updating ${label} via ${t.updater ?? "apt"} (${count || 1} package(s))...`);
          steps.push(`     \x1b[32m[DONE]\x1b[0m ${label}: packages upgraded cleanly.`);
        } else {
          steps.push(`  -> ${label}: already up to date.`);
        }
      }
      steps.push(`\x1b[32m[Ultimate Updater]\x1b[0m Update finished for ${job.target}. Post-update status refreshed.`);
    } else if (job.type === "reboot") {
      steps.push(`\x1b[33m[Ultimate Updater]\x1b[0m Initiating graceful reboot for ${job.target}...`);
      steps.push(`  -> Draining active connections and sending reboot signal...`);
      steps.push(`  -> Waiting for ${job.target} to return online...`);
      steps.push(`\x1b[32m[Ultimate Updater]\x1b[0m Target ${job.target} is back online. Reboot-required flag cleared.`);
    } else {
      steps.push(`\x1b[36m[Ultimate Updater]\x1b[0m Checking branch ${this.updaterVersion.branch} for self-update...`);
      steps.push(`  -> Verifying local files and build metadata...`);
      steps.push(`\x1b[32m[Ultimate Updater]\x1b[0m Ultimate Updater is up to date (${this.updaterVersion.installed}).`);
    }

    let index = 0;
    const tick = () => {
      if (job.state !== "running") return;
      if (job.cancelled) {
        this.appendJobOutput(job, "\x1b[31m[Ultimate Updater]\x1b[0m Job cancelled by user request.");
        this.finishJob(job, "cancelled", 143);
        return;
      }
      if (index < steps.length) {
        this.appendJobOutput(job, steps[index]);
        index += 1;
        setTimeout(tick, 450);
        return;
      }

      // Apply simulated state updates when the job completes
      const nowIso = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
      this.generatedAt = nowIso;

      if (job.type === "check") {
        for (const t of scopeTargets) {
          t.last_check = nowIso;
          if (t.check_status === "error") {
            t.check_status = "updates_available";
            t.error = null;
            t.updates = { available: 2 };
            t.normal_updates = 1;
            t.security_updates = 1;
          }
        }
      } else if (job.type === "update") {
        for (const t of scopeTargets) {
          t.last_check = nowIso;
          t.last_update = { status: "ok", timestamp: nowIso };
          t.error = null;
          t.updates = { available: 0 };
          if (t.security_split_supported !== false && t.updater === "apt") {
            t.normal_updates = 0;
            t.security_updates = 0;
          }
          t.check_status = "ok";
        }
      } else if (job.type === "reboot") {
        for (const t of scopeTargets) {
          t.reboot_required = false;
          t.reachable = true;
          t.last_check = nowIso;
        }
      }

      this.finishJob(job, "completed", 0);
    };

    setTimeout(tick, 250);
  }
}
