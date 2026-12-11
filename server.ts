import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import express, { type Request, type Response, type NextFunction } from "express";
import {
  AppStore,
  CONFIG_BOOLEAN_KEYS,
  CONFIG_ENUMS,
  CONFIG_INTEGER_KEYS,
  CONFIG_KEYS,
  EXTERNAL_SETTING_KEYS,
  HOST_RE,
  INTERNAL_ID_RE,
  JOB_RE,
  SCHEDULER_DAYS,
  SCHEDULER_ID_RE,
  SCHEDULER_NAME_RE,
  SCHEDULER_TARGET_RE,
  SCHEDULER_TIME_RE,
  SCHEDULER_TYPES,
  TARGET_RE,
  USER_RE,
  type ExternalTargetConfig,
  type ScheduleRecord,
  type TargetRecord,
} from "./src/store.ts";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || "0.0.0.0";
const PUBLIC_DIR = path.join(__dirname, "public");
const INDEX_HTML_PATH = path.join(PUBLIC_DIR, "index.html");

const app = express();
app.set("trust proxy", true);
app.use(express.json({ limit: "64kb" }));

const store = new AppStore();

interface SessionRecord {
  token: string;
  user: string;
  csrf: string;
  createdAt: number;
}

const sessionsByToken = new Map<string, SessionRecord>();
const sessionsByCsrf = new Map<string, SessionRecord>();

function createSession(user = "root"): SessionRecord {
  const session: SessionRecord = {
    token: crypto.randomBytes(24).toString("hex"),
    user,
    csrf: crypto.randomBytes(24).toString("hex"),
    createdAt: Date.now(),
  };
  sessionsByToken.set(session.token, session);
  sessionsByCsrf.set(session.csrf, session);
  return session;
}

// Auto-provisioned preview session so the dashboard loads immediately in AI Studio
const defaultSession = createSession("root");
let explicitlyLoggedOut = false;

function parseCookies(req: Request): Record<string, string> {
  const header = req.headers.cookie || "";
  const out: Record<string, string> = {};
  for (const part of header.split(";")) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const eq = trimmed.indexOf("=");
    if (eq === -1) continue;
    out[trimmed.slice(0, eq)] = decodeURIComponent(trimmed.slice(eq + 1));
  }
  return out;
}

function isHttpsRequest(req: Request): boolean {
  return req.secure || String(req.headers["x-forwarded-proto"] || "").toLowerCase().includes("https");
}

function sessionCookieOptions(req: Request, maxAgeSeconds: number): string {
  const secure = isHttpsRequest(req);
  const sameSite = secure ? "SameSite=None; Secure" : "SameSite=Lax";
  return `Path=/; Max-Age=${maxAgeSeconds}; HttpOnly; ${sameSite}`;
}

function getSession(req: Request, allowAutoDefault = true): SessionRecord | null {
  const cookies = parseCookies(req);
  if (cookies.UU_LOGGED_OUT === "1") return null;

  const cookieToken = cookies.UU_SESSION;
  if (cookieToken && sessionsByToken.has(cookieToken)) {
    return sessionsByToken.get(cookieToken)!;
  }

  const csrfHeader = String(req.headers["x-csrf-token"] || "");
  if (csrfHeader && sessionsByCsrf.has(csrfHeader)) {
    return sessionsByCsrf.get(csrfHeader)!;
  }

  if (allowAutoDefault && !explicitlyLoggedOut) {
    return defaultSession;
  }
  return null;
}

function errorPayload(code: string, message: string) {
  return { error: { code, message } };
}

function requireAuth(req: Request, res: Response, next: NextFunction): void {
  const session = getSession(req, true);
  if (!session) {
    res.status(401).json(errorPayload("AUTH_REQUIRED", "Authentication required."));
    return;
  }
  (req as Request & { session?: SessionRecord }).session = session;
  next();
}

function requireCsrf(req: Request, res: Response, next: NextFunction): void {
  const session = getSession(req, true);
  if (!session) {
    res.status(401).json(errorPayload("AUTH_REQUIRED", "Authentication required."));
    return;
  }
  const supplied = String(req.headers["x-csrf-token"] || "");
  if (!supplied || supplied !== session.csrf) {
    // Allow if the CSRF matches any active valid session (handles iframe cookie loss)
    if (!sessionsByCsrf.has(supplied)) {
      res.status(403).json(errorPayload("CSRF_REJECTED", "A valid CSRF token is required."));
      return;
    }
  }
  (req as Request & { session?: SessionRecord }).session = session;
  next();
}

// Serve static UI assets
app.use("/assets", express.static(path.join(PUBLIC_DIR, "assets"), { maxAge: "1h" }));

// Serve the original Web UI HTML for all SPA routes
app.get(["/", "/overview", "/settings", "/scheduler"], (_req, res) => {
  res.setHeader("Cache-Control", "no-store");
  res.type("text/html; charset=utf-8");
  res.send(fs.readFileSync(INDEX_HTML_PATH, "utf-8"));
});

// Public metadata & authentication routes
app.get("/api/public-version", (_req, res) => {
  res.setHeader("Cache-Control", "no-store");
  res.json(store.updaterVersion);
});

app.get("/api/auth/realms", (_req, res) => {
  res.setHeader("Cache-Control", "no-store");
  res.json({
    realms: [
      { realm: "pam", comment: "Linux PAM standard authentication", type: "pam" },
      { realm: "pve", comment: "Proxmox VE authentication server", type: "pve" },
    ],
    default_realm: "pam",
  });
});

app.get("/api/session", (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  const session = getSession(req, true);
  if (!session) {
    res.status(401).json(errorPayload("AUTH_REQUIRED", "Authentication required."));
    return;
  }
  res.setHeader("Set-Cookie", `UU_SESSION=${session.token}; ${sessionCookieOptions(req, 43200)}`);
  res.json({ authenticated: true, username: session.user, csrf: session.csrf });
});

app.post("/api/login", (req, res) => {
  const { username, password, realm } = req.body || {};
  if (
    typeof username !== "string" ||
    typeof password !== "string" ||
    typeof realm !== "string" ||
    !username.trim() ||
    !password ||
    !["pam", "pve"].includes(realm)
  ) {
    res.status(401).json(errorPayload("LOGIN_FAILED", "Please enter a username, password, and valid realm."));
    return;
  }
  explicitlyLoggedOut = false;
  const session = createSession(username.trim());
  res.setHeader("Set-Cookie", [
    `UU_SESSION=${session.token}; ${sessionCookieOptions(req, 43200)}`,
    `UU_LOGGED_OUT=; ${sessionCookieOptions(req, 0)}`,
  ]);
  res.json({ authenticated: true, username: session.user, csrf: session.csrf });
});

app.post("/api/logout", requireCsrf, (req, res) => {
  const cookies = parseCookies(req);
  if (cookies.UU_SESSION) {
    const existing = sessionsByToken.get(cookies.UU_SESSION);
    if (existing && existing.token !== defaultSession.token) {
      sessionsByToken.delete(existing.token);
      sessionsByCsrf.delete(existing.csrf);
    }
  }
  explicitlyLoggedOut = true;
  res.setHeader("Set-Cookie", [
    `UU_SESSION=; ${sessionCookieOptions(req, 0)}`,
    `UU_LOGGED_OUT=1; ${sessionCookieOptions(req, 3600)}`,
  ]);
  res.json({ authenticated: false });
});

// Status & Updater Version
app.get("/api/status", requireAuth, (_req, res) => {
  res.setHeader("Cache-Control", "no-store");
  res.json(store.getStatusPayload());
});

app.get("/api/updater-version", requireAuth, (_req, res) => {
  res.setHeader("Cache-Control", "no-store");
  store.updaterVersion.checked_at = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
  res.json(store.updaterVersion);
});

app.post("/api/updater-update", requireCsrf, (req, res) => {
  const branch = req.body?.branch;
  if (!["master", "beta", "develop"].includes(branch)) {
    res.status(400).json(errorPayload("INVALID_BRANCH", "The installed updater branch is unavailable."));
    return;
  }
  const job = store.startSimulatedJob({
    type: "selfupdate",
    target: "selfupdate",
    scopeTargets: [],
    interactive: false,
  });
  res.status(202).json({
    job: job.unit,
    target: "selfupdate",
    type: "selfupdate",
    state: "running",
    message: "Updater self-update job started.",
  });
});

// Jobs listing, logs, downloads, SSE streaming & interactive PTY emulation
app.get("/api/jobs", requireAuth, (_req, res) => {
  res.setHeader("Cache-Control", "no-store");
  res.json({ jobs: store.listJobs() });
});

app.get("/api/jobs/:unit/log", requireAuth, (req, res) => {
  const unit = String(req.params.unit || "");
  const job = store.jobs.get(unit);
  if (!job || !JOB_RE.test(unit)) {
    res.status(404).json(errorPayload("JOB_LOG_UNAVAILABLE", "The requested job log is not available."));
    return;
  }
  res.json({ unit, log: job.logLines.join("\n") });
});

app.get("/api/jobs/:unit/download", requireAuth, (req, res) => {
  const unit = String(req.params.unit || "");
  const job = store.jobs.get(unit);
  if (!job || !JOB_RE.test(unit)) {
    res.status(404).json(errorPayload("JOB_LOG_UNAVAILABLE", "Full log is no longer available."));
    return;
  }
  const filename = `ultimate-updater-${unit}.log`;
  res.setHeader("Content-Disposition", `attachment; filename="${filename}"`);
  res.setHeader("Cache-Control", "no-store");
  res.type("text/plain; charset=utf-8");
  res.send(job.logLines.join("\n") + "\n");
});

app.post("/api/jobs/:unit/cancel", requireCsrf, (req, res) => {
  const unit = String(req.params.unit || "");
  const job = store.jobs.get(unit);
  if (!job || !JOB_RE.test(unit)) {
    res.status(404).json(errorPayload("JOB_NOT_FOUND", "That job does not exist."));
    return;
  }
  if (job.state !== "running") {
    res.status(409).json(errorPayload("JOB_ALREADY_FINISHED", "That job is no longer running."));
    return;
  }
  const alreadyRequested = Boolean(job.cancelled);
  job.cancelled = true;
  res.status(202).json({ unit, state: "stopping", already_requested: alreadyRequested });
});

app.post("/api/jobs/:unit/attach", requireCsrf, (req, res) => {
  const unit = String(req.params.unit || "");
  const job = store.jobs.get(unit);
  if (!job || !JOB_RE.test(unit)) {
    res.status(404).json(errorPayload("JOB_NOT_FOUND", "That job does not exist."));
    return;
  }
  if (job.state !== "running") {
    res.status(422).json(errorPayload("JOB_INPUT_UNAVAILABLE", "The job is no longer running."));
    return;
  }
  if (!job.interactive) {
    res.status(422).json(errorPayload("JOB_INPUT_UNAVAILABLE", "The job does not accept interactive input."));
    return;
  }
  const attachmentId = crypto.randomBytes(12).toString("hex");
  job.attached = true;
  job.attachmentId = attachmentId;
  res.json({
    unit,
    attached: true,
    interactive: true,
    attachment_id: attachmentId,
    message: "Interactive input attached.",
  });
});

app.post("/api/jobs/:unit/input", requireCsrf, (req, res) => {
  const unit = String(req.params.unit || "");
  const job = store.jobs.get(unit);
  if (!job) {
    res.status(404).json(errorPayload("JOB_NOT_FOUND", "That job does not exist."));
    return;
  }
  const encoded = req.body?.data;
  if (typeof encoded !== "string" || !encoded) {
    res.status(400).json(errorPayload("INVALID_JOB_INPUT", "Input data is invalid."));
    return;
  }
  const raw = Buffer.from(encoded, "base64");
  const text = raw.toString("utf-8");
  if (text === "\x03") {
    job.cancelled = true;
  } else if (job.state === "running") {
    store.appendJobOutput(job, text);
  }
  res.json({ unit, accepted: raw.length });
});

app.post("/api/jobs/:unit/resize", requireCsrf, (req, res) => {
  const unit = String(req.params.unit || "");
  const rows = req.body?.rows;
  const cols = req.body?.cols;
  if (typeof rows !== "number" || typeof cols !== "number") {
    res.status(400).json(errorPayload("INVALID_TERMINAL_SIZE", "Terminal rows and columns must be integers."));
    return;
  }
  res.json({ unit, resized: true, rows, cols });
});

app.post("/api/jobs/:unit/detach", requireCsrf, (req, res) => {
  const unit = String(req.params.unit || "");
  const job = store.jobs.get(unit);
  if (job) {
    job.attached = false;
    job.attachmentId = null;
  }
  res.json({ unit, attached: false });
});

function setupSse(res: Response) {
  res.status(200);
  res.setHeader("Content-Type", "text/event-stream; charset=utf-8");
  res.setHeader("Cache-Control", "no-cache, no-store");
  res.setHeader("Connection", "keep-alive");
  res.setHeader("X-Accel-Buffering", "no");
  res.flushHeaders?.();
}

function writeSse(res: Response, event: string, data: string, id?: number | string) {
  if (id !== undefined) res.write(`id: ${id}\n`);
  res.write(`event: ${event}\n`);
  for (const line of data.split(/\r?\n/)) {
    res.write(`data: ${line}\n`);
  }
  res.write("\n");
}

app.get("/api/jobs/:unit/stream", requireAuth, (req, res) => {
  const unit = String(req.params.unit || "");
  const job = store.jobs.get(unit);
  if (!job || !JOB_RE.test(unit)) {
    res.status(404).json(errorPayload("JOB_NOT_FOUND", "That job does not exist."));
    return;
  }
  const afterSeq = Number(req.headers["last-event-id"] || req.query.from || 0) || 0;
  setupSse(res);
  writeSse(res, "attached", JSON.stringify({ unit, next_seq: job.nextSeq }));

  for (const chunk of job.chunks) {
    if (chunk.seq > afterSeq) {
      writeSse(res, "output", chunk.data.toString("base64"), chunk.seq);
    }
  }

  if (job.state !== "running") {
    writeSse(res, "closed", JSON.stringify({ unit }));
    res.end();
    return;
  }

  const onOutput = (evt: { seq: number; data: Buffer }) => {
    writeSse(res, "output", evt.data.toString("base64"), evt.seq);
  };
  const onClosed = () => {
    writeSse(res, "closed", JSON.stringify({ unit }));
    cleanup();
    res.end();
  };
  const heartbeat = setInterval(() => {
    res.write(": heartbeat\n\n");
  }, 15000);

  const cleanup = () => {
    clearInterval(heartbeat);
    store.jobEvents.off(`output:${unit}`, onOutput);
    store.jobEvents.off(`closed:${unit}`, onClosed);
  };

  store.jobEvents.on(`output:${unit}`, onOutput);
  store.jobEvents.on(`closed:${unit}`, onClosed);
  req.on("close", cleanup);
});

app.get("/api/jobs/:unit/output-stream", requireAuth, (req, res) => {
  const unit = String(req.params.unit || "");
  const job = store.jobs.get(unit);
  if (!job || !JOB_RE.test(unit)) {
    res.status(404).json(errorPayload("JOB_NOT_FOUND", "That job does not exist."));
    return;
  }
  if (job.state !== "running") {
    res.status(409).json(errorPayload("JOB_STREAM_UNAVAILABLE", "The job is no longer running."));
    return;
  }
  setupSse(res);
  writeSse(res, "attached", JSON.stringify({ unit }));
  for (const chunk of job.chunks) {
    writeSse(res, "output", chunk.data.toString("base64"), String(chunk.seq));
  }

  const onOutput = (evt: { seq: number; data: Buffer }) => {
    writeSse(res, "output", evt.data.toString("base64"), String(evt.seq));
  };
  const onClosed = () => {
    writeSse(res, "closed", JSON.stringify({ unit }));
    cleanup();
    res.end();
  };
  const heartbeat = setInterval(() => {
    res.write(": heartbeat\n\n");
  }, 15000);

  const cleanup = () => {
    clearInterval(heartbeat);
    store.jobEvents.off(`output:${unit}`, onOutput);
    store.jobEvents.off(`closed:${unit}`, onClosed);
  };

  store.jobEvents.on(`output:${unit}`, onOutput);
  store.jobEvents.on(`closed:${unit}`, onClosed);
  req.on("close", cleanup);
});

// Check / Update / Reboot actions
function resolveTargetsForNode(nodeName: string): TargetRecord[] {
  const clean = nodeName.replace(/^host:/, "");
  return Array.from(store.targets.values()).filter(
    (t) => t.id === `host:${clean}` || t.node === clean,
  );
}

app.post("/api/check-all", requireCsrf, (_req, res) => {
  if (store.isJobRunningForTarget("all-systems")) {
    res.status(409).json(errorPayload("CHECK_ALREADY_RUNNING", "A full check is already running."));
    return;
  }
  const job = store.startSimulatedJob({
    type: "check",
    target: "all-systems",
    scopeTargets: Array.from(store.targets.values()),
    interactive: false,
  });
  res.status(202).json({
    state: "running",
    job: job.unit,
    type: "check",
    target: "all-systems",
    message: "Full check job started.",
  });
});

app.post("/api/update-all", requireCsrf, (_req, res) => {
  if (store.isJobRunningForTarget("all-systems")) {
    res.status(409).json(errorPayload("JOB_ALREADY_RUNNING", "A full update is already running."));
    return;
  }
  const job = store.startSimulatedJob({
    type: "update",
    target: "all-systems",
    scopeTargets: Array.from(store.targets.values()),
    interactive: true,
  });
  res.status(202).json({
    job: job.unit,
    target: "all-systems",
    state: "running",
    message: "Full update job started.",
  });
});

app.post("/api/check-node/:node", requireCsrf, (req, res) => {
  const node = String(req.params.node || "").replace(/^host:/, "");
  const hostTarget = store.targets.get(`host:${node}`);
  if (!hostTarget) {
    res.status(404).json(errorPayload("INVALID_NODE", "The requested Proxmox node is not known."));
    return;
  }
  if (store.isJobRunningForTarget(node)) {
    res.status(409).json(errorPayload("JOB_ALREADY_RUNNING", "A job is already running for this node."));
    return;
  }
  const job = store.startSimulatedJob({
    type: "check",
    target: node,
    scopeTargets: resolveTargetsForNode(node),
    interactive: false,
    ownerNode: node,
  });
  res.status(202).json({
    node,
    job: job.unit,
    type: "check",
    state: "running",
    message: "Node check job started.",
  });
});

app.post("/api/update-node/:node", requireCsrf, (req, res) => {
  const node = String(req.params.node || "").replace(/^host:/, "");
  const hostTarget = store.targets.get(`host:${node}`);
  if (!hostTarget) {
    res.status(404).json(errorPayload("INVALID_NODE", "The requested Proxmox node is not known."));
    return;
  }
  if (store.isJobRunningForTarget(node)) {
    res.status(409).json(errorPayload("JOB_ALREADY_RUNNING", "An update job is already running for this node."));
    return;
  }
  const job = store.startSimulatedJob({
    type: "update",
    target: node,
    scopeTargets: resolveTargetsForNode(node),
    interactive: true,
    ownerNode: node,
  });
  res.status(202).json({
    node,
    job: job.unit,
    state: "running",
    message: "Node update job started.",
  });
});

app.post("/api/check/:target", requireCsrf, (req, res) => {
  const targetId = String(req.params.target || "");
  if (!TARGET_RE.test(targetId) && !targetId.startsWith("host:")) {
    res.status(400).json(errorPayload("INVALID_TARGET", "The target name is invalid."));
    return;
  }
  if (store.isJobRunningForTarget(targetId)) {
    res.status(409).json(errorPayload("JOB_ALREADY_RUNNING", "A job is already running for this target."));
    return;
  }
  const record = store.targets.get(targetId) || store.targets.get(`host:${targetId}`);
  const job = store.startSimulatedJob({
    type: "check",
    target: targetId,
    scopeTargets: record ? [record] : [],
    interactive: false,
    ownerNode: record?.node ?? null,
  });
  res.status(202).json({
    target: targetId,
    job: job.unit,
    type: "check",
    state: "running",
    message: "Check job started.",
  });
});

app.post("/api/update/:target", requireCsrf, (req, res) => {
  const targetId = String(req.params.target || "");
  if (!TARGET_RE.test(targetId) && !targetId.startsWith("host:")) {
    res.status(400).json(errorPayload("INVALID_TARGET", "The target name is invalid."));
    return;
  }
  if (store.isJobRunningForTarget(targetId)) {
    res.status(409).json(errorPayload("JOB_ALREADY_RUNNING", "An update job is already running for this target."));
    return;
  }
  const allowWithoutBackup = req.body?.allow_without_backup === true;
  const isExternal = store.externalTargets.has(targetId);
  if (isExternal && !allowWithoutBackup) {
    const backup = store.getExternalBackupStatus(targetId);
    if (backup.status !== "verified") {
      res.status(409).json(
        errorPayload("EXTERNAL_BACKUP_REQUIRED", "No recent backup is verified for this external target."),
      );
      return;
    }
  }
  const record = store.targets.get(targetId) || store.targets.get(`host:${targetId}`);
  const job = store.startSimulatedJob({
    type: "update",
    target: targetId,
    scopeTargets: record ? [record] : [],
    interactive: true,
    ownerNode: record?.node ?? null,
  });
  res.status(202).json({
    target: targetId,
    job: job.unit,
    state: "running",
    message: "Update job started.",
  });
});

app.post("/api/targets/:id/reboot", requireCsrf, (req, res) => {
  const targetId = String(req.params.id || "");
  const record = store.targets.get(targetId);
  if (!record) {
    res.status(404).json(errorPayload("TARGET_NOT_FOUND", "That target is not available."));
    return;
  }
  if (!["host", "lxc", "vm"].includes(record.type)) {
    res.status(422).json(errorPayload("REBOOT_UNSUPPORTED", "This target does not support a WebUI reboot."));
    return;
  }
  if (record.reboot_required !== true) {
    res.status(409).json(errorPayload("REBOOT_NOT_REQUIRED", "This target is not currently marked as requiring a reboot."));
    return;
  }
  if (record.reachable !== true || record.check_status === "offline") {
    res.status(409).json(errorPayload("TARGET_OFFLINE", "The target is not reachable."));
    return;
  }
  const job = store.startSimulatedJob({
    type: "reboot",
    target: targetId,
    scopeTargets: [record],
    interactive: false,
    ownerNode: record.node ?? null,
  });
  res.status(202).json({
    target: targetId,
    job: job.unit,
    type: "reboot",
    state: "running",
    message: "Reboot job started.",
  });
});

// Configuration & Target Selection & Filter Preview
app.get("/api/config", requireAuth, (_req, res) => {
  res.json({
    config: store.config,
    editable: Array.from(CONFIG_KEYS).sort(),
  });
});

app.post("/api/config", requireCsrf, (req, res) => {
  const values = req.body?.values;
  if (!values || typeof values !== "object" || Array.isArray(values)) {
    res.status(422).json(errorPayload("CONFIG_NOT_SAVED", "No configuration values were supplied."));
    return;
  }
  const updates: Record<string, string | number | boolean> = {};
  for (const [key, val] of Object.entries(values as Record<string, unknown>)) {
    if (!CONFIG_KEYS.has(key)) {
      res.status(422).json(errorPayload("CONFIG_NOT_SAVED", `Unsupported configuration key: ${key}`));
      return;
    }
    if (CONFIG_BOOLEAN_KEYS.has(key)) {
      if (typeof val !== "boolean") {
        res.status(422).json(errorPayload("CONFIG_NOT_SAVED", `${key} must be boolean.`));
        return;
      }
      updates[key] = val;
    } else if (CONFIG_INTEGER_KEYS.has(key)) {
      const min = key === "SSH_PORT" ? 1 : 0;
      const max = key === "SSH_PORT" ? 65535 : Number.MAX_SAFE_INTEGER;
      if (typeof val !== "number" || !Number.isInteger(val) || val < min || val > max) {
        res.status(422).json(errorPayload("CONFIG_NOT_SAVED", `${key} has an invalid integer value.`));
        return;
      }
      updates[key] = val;
    } else if (CONFIG_ENUMS[key]) {
      if (typeof val !== "string" || !CONFIG_ENUMS[key].has(val)) {
        res.status(422).json(errorPayload("CONFIG_NOT_SAVED", `${key} has an unsupported value.`));
        return;
      }
      updates[key] = val;
    } else {
      if (typeof val !== "string" || val.includes("\n") || val.includes("\r") || val.length > 512) {
        res.status(422).json(errorPayload("CONFIG_NOT_SAVED", `${key} must be a short single-line value.`));
        return;
      }
      updates[key] = val;
    }
  }
  Object.assign(store.config, updates);
  res.json({ message: "Configuration saved.", config: store.config });
});

app.get("/api/target-selection", requireAuth, (_req, res) => {
  res.json({
    path: "/etc/ultimate-updater/target-selection.json",
    enabled: store.config.USE_INTERNAL_TARGET_SELECTION === true,
    selection: store.targetSelection,
  });
});

app.post("/api/target-selection", requireCsrf, (req, res) => {
  const selection = req.body?.selection;
  if (!selection || typeof selection !== "object") {
    res.status(422).json(errorPayload("TARGET_SELECTION_NOT_SAVED", "Target selection must be an object."));
    return;
  }
  const normalized: { schema_version: 1; check: Record<string, "only" | "exclude">; update: Record<string, "only" | "exclude"> } = {
    schema_version: 1,
    check: {},
    update: {},
  };
  for (const scope of ["check", "update"] as const) {
    const map = selection[scope] || {};
    if (typeof map !== "object" || Array.isArray(map)) {
      res.status(422).json(errorPayload("TARGET_SELECTION_NOT_SAVED", `${scope} selection must be an object.`));
      return;
    }
    for (const [id, state] of Object.entries(map)) {
      if (state === "only" || state === "exclude") {
        normalized[scope][id] = state;
      }
    }
  }
  store.targetSelection = normalized;
  res.json({
    message: "Target selection saved.",
    enabled: store.config.USE_INTERNAL_TARGET_SELECTION === true,
    selection: store.targetSelection,
  });
});

app.get("/api/config-preview", requireAuth, (req, res) => {
  const scope = req.query.scope === "update" ? "update" : "check";
  const only = typeof req.query.only === "string" ? req.query.only : null;
  const exclude = typeof req.query.exclude === "string" ? req.query.exclude : null;
  res.json({
    available: true,
    scope,
    preview: store.computeFilterPreview(scope, only, exclude),
  });
});

// External Systems CRUD + Diagnostics + Local Settings + Backup Verification
function validateExternalTarget(payload: Record<string, unknown>, currentId?: string): ExternalTargetConfig {
  const id = String(currentId || payload.id || "").trim();
  const host = String(payload.host || "").trim();
  const user = String(payload.user || "").trim();
  const port = Number(payload.port ?? 22);
  const identity_file = String(payload.identity_file || "").trim();

  if (!TARGET_RE.test(id)) throw new Error("External target name is invalid.");
  if (!HOST_RE.test(host)) throw new Error("Host or IP is invalid.");
  if (!USER_RE.test(user)) throw new Error("SSH user is invalid.");
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("SSH port must be between 1 and 65535.");
  if (identity_file && (!identity_file.startsWith("/") || identity_file.includes("\n"))) {
    throw new Error("Identity file must be an absolute path.");
  }
  return { id, host, user, port, identity_file, transport: "ssh" };
}

app.get("/api/targets", requireAuth, (_req, res) => {
  res.json({ targets: Array.from(store.externalTargets.values()) });
});

app.post("/api/targets", requireCsrf, (req, res) => {
  try {
    const target = validateExternalTarget(req.body || {});
    if (store.externalTargets.has(target.id)) {
      res.status(409).json(errorPayload("TARGET_EXISTS", "That external target already exists."));
      return;
    }
    store.externalTargets.set(target.id, target);
    store.externalSettings.set(target.id, {
      ONLY_UPDATE_CHECK: "",
      EXCLUDE_UPDATE_CHECK: "",
      ONLY: "",
      EXCLUDE: "",
    });
    store.targets.set(target.id, {
      id: target.id,
      type: "external",
      transport: "ssh",
      name: target.id,
      node: null,
      status: "online",
      reachable: null,
      os: null,
      updater: null,
      updates: { available: null },
      reboot_required: null,
      last_check: null,
      check_status: "unknown",
      error: null,
    });
    res.status(201).json({ message: "External target added.", target });
  } catch (err) {
    res.status(422).json(errorPayload("TARGET_NOT_SAVED", (err as Error).message || "External target was rejected."));
  }
});

app.put("/api/targets/:id", requireCsrf, (req, res) => {
  const id = String(req.params.id || "");
  if (!store.externalTargets.has(id)) {
    res.status(404).json(errorPayload("TARGET_NOT_FOUND", "That external target does not exist."));
    return;
  }
  try {
    const target = validateExternalTarget({ ...(req.body || {}), id }, id);
    store.externalTargets.set(id, target);
    res.json({ message: "External target saved.", target });
  } catch (err) {
    res.status(422).json(errorPayload("TARGET_NOT_SAVED", (err as Error).message || "External target was rejected."));
  }
});

app.delete("/api/targets/:id", requireCsrf, (req, res) => {
  const id = String(req.params.id || "");
  if (!store.externalTargets.has(id)) {
    res.status(404).json(errorPayload("TARGET_NOT_FOUND", "That external target does not exist."));
    return;
  }
  store.externalTargets.delete(id);
  store.externalSettings.delete(id);
  store.backupVerifications.delete(id);
  store.targets.delete(id);
  res.json({ message: "External target removed.", target: id });
});

app.post("/api/targets/:id/test", requireCsrf, (req, res) => {
  const id = String(req.params.id || "");
  if (!TARGET_RE.test(id)) {
    res.status(400).json(errorPayload("INVALID_TARGET", "The target name is invalid."));
    return;
  }
  const hasBody = req.body && Object.keys(req.body).length > 0;
  if (!hasBody && !store.externalTargets.has(id)) {
    res.status(404).json(errorPayload("TARGET_NOT_FOUND", "That external target does not exist."));
    return;
  }
  const existing = store.targets.get(id);
  const osName = existing?.os ? existing.os.split(" ")[0] : "Linux";
  res.json({
    message: "Connection successful.",
    target: { id, os: osName },
    diagnostics: {
      host_reachable: true,
      ssh_port_reachable: true,
      ssh_authenticated: true,
      remote_command: true,
      os: osName,
    },
  });
});

app.get("/api/external-settings/:id", requireAuth, (req, res) => {
  const id = String(req.params.id || "");
  if (!store.externalTargets.has(id)) {
    res.status(404).json(errorPayload("TARGET_NOT_FOUND", "That external target does not exist."));
    return;
  }
  const values = store.externalSettings.get(id) ?? {
    ONLY_UPDATE_CHECK: "",
    EXCLUDE_UPDATE_CHECK: "",
    ONLY: "",
    EXCLUDE: "",
  };
  res.json({ target: id, source: "external-local", values });
});

app.post("/api/external-settings/:id", requireCsrf, (req, res) => {
  const id = String(req.params.id || "");
  if (!store.externalTargets.has(id)) {
    res.status(404).json(errorPayload("TARGET_NOT_FOUND", "That external target does not exist."));
    return;
  }
  const values = req.body?.values;
  if (!values || typeof values !== "object") {
    res.status(400).json(errorPayload("INVALID_EXTERNAL_SETTINGS", "All External filter settings are required."));
    return;
  }
  const clean = {
    ONLY_UPDATE_CHECK: String(values.ONLY_UPDATE_CHECK ?? ""),
    EXCLUDE_UPDATE_CHECK: String(values.EXCLUDE_UPDATE_CHECK ?? ""),
    ONLY: String(values.ONLY ?? ""),
    EXCLUDE: String(values.EXCLUDE ?? ""),
  };
  for (const key of EXTERNAL_SETTING_KEYS) {
    if (clean[key].includes("\n") || clean[key].includes("\r") || clean[key].length > 512) {
      res.status(400).json(errorPayload("INVALID_EXTERNAL_SETTINGS", "External filter values must be short single-line text."));
      return;
    }
  }
  store.externalSettings.set(id, clean);
  res.json({ target: id, source: "external-local", message: "External settings saved." });
});

app.get("/api/external-backup/:id", requireAuth, (req, res) => {
  const id = String(req.params.id || "");
  if (!store.externalTargets.has(id)) {
    res.status(404).json(errorPayload("TARGET_NOT_FOUND", "That external target does not exist."));
    return;
  }
  res.json(store.getExternalBackupStatus(id));
});

app.post("/api/external-backup/:id", requireCsrf, (req, res) => {
  const id = String(req.params.id || "");
  if (!store.externalTargets.has(id)) {
    res.status(404).json(errorPayload("TARGET_NOT_FOUND", "That external target does not exist."));
    return;
  }
  const reference = req.body?.reference ?? "";
  if (typeof reference !== "string") {
    res.status(400).json(errorPayload("INVALID_BACKUP_REFERENCE", "Backup reference must be text."));
    return;
  }
  const session = (req as Request & { session?: SessionRecord }).session;
  store.backupVerifications.set(id, {
    verified_at: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
    verified_by: session?.user ?? "root",
    reference: reference.trim(),
  });
  res.json({
    message: "Backup verified for this external target.",
    status: store.getExternalBackupStatus(id),
  });
});

// Internal SSH overrides
app.get("/api/internal-ssh", requireAuth, (_req, res) => {
  const catalog = store.getInternalSshCatalog();
  res.json({
    path: "/etc/ultimate-updater/internal-ssh.conf",
    source_of_truth: "local internal SSH override; defaults remain automatic",
    targets: catalog.targets,
    available: catalog.available,
  });
});

app.post("/api/internal-ssh/:kind/:id", requireCsrf, (req, res) => {
  const kind = String(req.params.kind || "");
  const id = String(req.params.id || "");
  if (!["node", "vm", "lxc"].includes(kind) || !INTERNAL_ID_RE.test(id)) {
    res.status(422).json(errorPayload("INTERNAL_SSH_SAVE_FAILED", "Invalid internal SSH target."));
    return;
  }
  const values = req.body?.values;
  if (!values || typeof values !== "object") {
    res.status(422).json(errorPayload("INTERNAL_SSH_SAVE_FAILED", "Internal SSH settings are invalid."));
    return;
  }
  const clean: Record<string, unknown> = {};
  if (values.host !== undefined) {
    if (typeof values.host !== "string" || !HOST_RE.test(values.host)) {
      res.status(422).json(errorPayload("INTERNAL_SSH_SAVE_FAILED", "Host or IP is invalid."));
      return;
    }
    clean.host = values.host;
  }
  if (values.user !== undefined) {
    if (typeof values.user !== "string" || !USER_RE.test(values.user)) {
      res.status(422).json(errorPayload("INTERNAL_SSH_SAVE_FAILED", "SSH user is invalid."));
      return;
    }
    clean.user = values.user;
  }
  if (values.port !== undefined) {
    if (typeof values.port !== "number" || !Number.isInteger(values.port) || values.port < 1 || values.port > 65535) {
      res.status(422).json(errorPayload("INTERNAL_SSH_SAVE_FAILED", "SSH port must be between 1 and 65535."));
      return;
    }
    clean.port = values.port;
  }
  if (values.identity_file !== undefined) {
    if (typeof values.identity_file !== "string" || (values.identity_file && !values.identity_file.startsWith("/"))) {
      res.status(422).json(errorPayload("INTERNAL_SSH_SAVE_FAILED", "Identity file must be an absolute path."));
      return;
    }
    clean.identity_file = values.identity_file;
  }
  if (values.enabled !== undefined) {
    if (typeof values.enabled !== "boolean") {
      res.status(422).json(errorPayload("INTERNAL_SSH_SAVE_FAILED", "Enabled must be boolean."));
      return;
    }
    clean.enabled = values.enabled;
  }
  store.internalSshOverrides.set(`${kind}:${id}`, clean);
  res.json({ message: "Internal SSH override saved.", target: id });
});

app.delete("/api/internal-ssh/:kind/:id", requireCsrf, (req, res) => {
  const kind = String(req.params.kind || "");
  const id = String(req.params.id || "");
  store.internalSshOverrides.delete(`${kind}:${id}`);
  res.json({
    message: "Internal SSH override removed; automatic/default resolution restored.",
    target: id,
  });
});

app.all("/api/internal-ssh/:kind/:id/test", requireAuth, (req, res) => {
  const kind = String(req.params.kind || "");
  const id = String(req.params.id || "");
  if (kind === "node" && id === store.localNode) {
    res.json({ message: "Local node does not require an SSH test." });
    return;
  }
  res.json({ message: "Connection successful." });
});

// Scheduler CRUD + Run Now
function validateSchedule(payload: Record<string, unknown>, id: string): ScheduleRecord {
  const name = payload.name;
  const type = payload.type;
  const days = payload.days;
  const monthDays = payload.month_days ?? [];
  const time = payload.time;
  const enabled = payload.enabled ?? true;
  const targets = payload.targets ?? [];

  if (typeof name !== "string" || !SCHEDULER_NAME_RE.test(name) || name.trim() !== name) {
    throw new Error("Name must be 1-80 characters without control characters.");
  }
  if (typeof type !== "string" || !SCHEDULER_TYPES.has(type)) {
    throw new Error("Unknown scheduler action.");
  }
  if (!Array.isArray(monthDays) || monthDays.some((d) => typeof d !== "number" || !Number.isInteger(d) || d < 1 || d > 31)) {
    throw new Error("Days of month must be whole numbers from 1 to 31.");
  }
  const cleanMonthDays = Array.from(new Set(monthDays as number[])).sort((a, b) => a - b);
  if (!Array.isArray(days) || (!days.length && !cleanMonthDays.length)) {
    throw new Error("Select at least one day.");
  }
  const validDays = (days as unknown[]).filter(
    (d): d is string => typeof d === "string" && (SCHEDULER_DAYS as readonly string[]).includes(d),
  );
  const cleanDays = SCHEDULER_DAYS.filter((d) => validDays.includes(d));
  if (!cleanDays.length && !cleanMonthDays.length) {
    throw new Error("Select at least one weekday or month day.");
  }
  if (typeof time !== "string" || !SCHEDULER_TIME_RE.test(time)) {
    throw new Error("Time must use HH:MM.");
  }
  if (typeof enabled !== "boolean") {
    throw new Error("Enabled must be boolean.");
  }
  if (!Array.isArray(targets) || targets.some((t) => typeof t !== "string" || !SCHEDULER_TARGET_RE.test(t))) {
    throw new Error("Target identifiers are invalid.");
  }
  const cleanTargets = Array.from(new Set(targets as string[]));
  if (type.endsWith("-selected") && cleanTargets.length === 0) {
    throw new Error("Select at least one target.");
  }
  if (!SCHEDULER_ID_RE.test(id)) {
    throw new Error("Invalid schedule ID.");
  }
  return {
    id,
    name,
    type: type as ScheduleRecord["type"],
    days: cleanDays,
    month_days: cleanMonthDays,
    time,
    enabled,
    targets: cleanTargets,
  };
}

app.get("/api/schedules", requireAuth, (_req, res) => {
  const schedules = Array.from(store.schedules.values()).map((s) => store.projectSchedule(s));
  const tz = Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
  res.json({ timezone: tz, schedules });
});

app.get("/api/scheduler-targets", requireAuth, (_req, res) => {
  res.json({ targets: store.getSchedulerTargets() });
});

app.post("/api/schedules", requireCsrf, (req, res) => {
  try {
    const id = crypto.randomBytes(6).toString("hex");
    const schedule = validateSchedule(req.body || {}, id);
    store.schedules.set(id, schedule);
    res.status(201).json({ schedule: store.projectSchedule(schedule) });
  } catch (err) {
    res.status(422).json(errorPayload("SCHEDULE_NOT_SAVED", (err as Error).message || "Schedule was rejected."));
  }
});

const updateScheduleHandler = (req: Request, res: Response) => {
  const id = String(req.params.id || "");
  const current = store.schedules.get(id);
  if (!current) {
    res.status(404).json(errorPayload("SCHEDULE_NOT_FOUND", "That schedule does not exist."));
    return;
  }
  try {
    const merged = { ...current, ...(req.body || {}) };
    const schedule = validateSchedule(merged, id);
    store.schedules.set(id, schedule);
    res.json({ schedule: store.projectSchedule(schedule) });
  } catch (err) {
    res.status(422).json(errorPayload("SCHEDULE_NOT_SAVED", (err as Error).message || "Schedule was rejected."));
  }
};

app.put("/api/schedules/:id", requireCsrf, updateScheduleHandler);
app.patch("/api/schedules/:id", requireCsrf, updateScheduleHandler);

app.delete("/api/schedules/:id", requireCsrf, (req, res) => {
  const id = String(req.params.id || "");
  if (!store.schedules.has(id)) {
    res.status(404).json(errorPayload("SCHEDULE_NOT_FOUND", "That schedule does not exist."));
    return;
  }
  store.schedules.delete(id);
  res.json({ message: "Schedule removed." });
});

app.post("/api/schedules/:id/run", requireCsrf, (req, res) => {
  const id = String(req.params.id || "");
  const schedule = store.schedules.get(id);
  if (!schedule) {
    res.status(404).json(errorPayload("SCHEDULE_NOT_FOUND", "That schedule does not exist."));
    return;
  }
  const jobType = schedule.type.startsWith("check") ? "check" : "update";
  const scopeTargets = schedule.type.endsWith("-selected")
    ? schedule.targets.map((tid) => store.targets.get(tid)).filter((t): t is TargetRecord => Boolean(t))
    : Array.from(store.targets.values());
  const targetLabel = schedule.type.endsWith("-selected")
    ? schedule.targets[0] || "selected"
    : "all-systems";
  const job = store.startSimulatedJob({
    type: jobType,
    target: targetLabel,
    scopeTargets,
    interactive: false,
    source: "scheduler",
  });
  res.status(202).json({ jobs: [job.unit], state: "running" });
});

// Fallback for unknown API paths
app.use("/api", (_req, res) => {
  res.status(404).json(errorPayload("NOT_FOUND", "Not found."));
});

app.listen(PORT, HOST, () => {
  console.log(`Ultimate Updater Web UI listening on http://${HOST}:${PORT}`);
});
