// team-git T3 Code extension — server side (apiVersion 6, node:* imports only, no internal host APIs).
//
// Responsibilities:
//   1. Bridge RPC handlers to the `team-git ... --json` CLI (structured envelopes; timeouts/errors never throw raw text).
//   2. Drive the 60 s publish cooldown while T3 runs: a new change merges into the pending entry and resets the
//      timer; undo inside the window sends nothing; on expiry exactly one `team-git stage --now --trigger auto`
//      runs (the Python core re-runs every gate and auto-publish rule). Clock, timers and CLI runner are injectable
//      for Node unit tests.

import { execFile } from "node:child_process";
import process from "node:process";

export const PLUGIN_VERSION = "1.4.0";
export const DEFAULT_COOLDOWN_MS = 60_000;
// Above the worst case of one publish in the core (lock 30 s + ls-remote 45 s + fetch 180 s + scans + push 180 s +
// ls-remote 45 s, see git_sync/plumbing.py): the CLI reports its own network timeouts, killing it is the last resort.
export const CLI_TIMEOUT_MS = 900_000;
const THREAD_ID_RE = /^[A-Za-z0-9][A-Za-z0-9:%._\-]{0,299}$/;
const ID_RE = /^[A-Za-z0-9][A-Za-z0-9._\-]{0,127}$/;
const SLUG_RE = /^[a-z0-9][a-z0-9._\-]{0,62}$/;
const BRANCH_RE = /^members\/[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/;
const ALLOWED_SOURCES = new Set(["t3", "claude_code", "codex", "antigravity"]);
const ALLOWED_BINARY_POLICIES = new Set(["confirm", "auto"]);

export function resolveCli(env = process.env) {
  const v = typeof env.TEAM_GIT_BIN === "string" ? env.TEAM_GIT_BIN.trim() : "";
  return v || "team-git";
}

function envelope(status, data = {}, errorCode = null, retryable = false) {
  return { status, data, error_code: errorCode, retryable, request_id: null };
}

/**
 * Run `team-git --json --include-t3 <args>`; always resolves to a ResponseEnvelope-shaped object.
 *
 * Every call from here originates in T3, which may push a thread before its project is registered: `--include-t3`
 * is the explicit per-command opt-in that lets the core read T3 while no project enables it yet (PRD §1.3 #5).
 * MCP tools never carry it.
 */
export function runCli(args, { bin = resolveCli(), timeoutMs = CLI_TIMEOUT_MS, exec = execFile } = {}) {
  return new Promise((resolve) => {
    exec(
      bin,
      ["--json", "--include-t3", ...args],
      { timeout: timeoutMs, maxBuffer: 32 * 1024 * 1024, windowsHide: true, encoding: "utf8" },
      (error, stdout) => {
        const text = typeof stdout === "string" ? stdout.trim() : "";
        const last = text.split("\n").filter(Boolean).pop() || "";
        if (last) {
          try {
            const parsed = JSON.parse(last);
            if (parsed && typeof parsed === "object" && typeof parsed.status === "string") {
              resolve(parsed);
              return;
            }
          } catch {
            /* fall through */
          }
        }
        if (error && error.killed) {
          resolve(envelope("error", {}, "cli_timeout", true));
        } else if (error && error.code === "ENOENT") {
          resolve(envelope("error", {}, "cli_unavailable", false));
        } else {
          resolve(envelope("error", {}, "cli_bad_output", true));
        }
      },
    );
  });
}

function str(v) {
  return typeof v === "string" ? v.trim() : "";
}

function requireId(v, re = ID_RE) {
  const s = str(v);
  if (!s || v !== s || !re.test(s)) throw new Error("invalid_id");
  return s;
}

function requireSafeValue(v) {
  const s = str(v);
  if (s !== v || !/^[^-\x00-\x1f\x7f][^\x00-\x1f\x7f]{0,4095}$/.test(s)) throw new Error("invalid_id");
  return s;
}

async function queryStatus(run, ...args) {
  const result = await run(["thread-status", ...args]);
  if (["cli_bad_output", "invalid_argument"].includes(result.error_code)) {
    const probe = await run(["doctor"]);
    if (probe.status === "ok") return envelope("error", {}, "cli_outdated");
  }
  return result;
}

/** Server-side cooldown controller (one pending entry per thread). */
export class CooldownController {
  constructor({
    run,
    now = () => Date.now(),
    setTimer = (fn, ms) => setTimeout(fn, ms),
    clearTimer = (h) => clearTimeout(h),
    cooldownMs = DEFAULT_COOLDOWN_MS,
  } = {}) {
    if (typeof run !== "function") throw new Error("run is required");
    this.run = run;
    this.now = now;
    this.setTimer = setTimer;
    this.clearTimer = clearTimer;
    this.cooldownMs = cooldownMs;
    this.pending = new Map();
    this.checks = new Map();
    this.publishing = new Map();
    this.outcomes = new Map();
    this.sent = 0;
  }

  _arm(id, entry, delayMs) {
    entry.handle = this.setTimer(() => {
      if (this.pending.get(id) === entry) return this.fire(id).catch(() => {});
    }, Math.max(0, delayMs));
  }

  async schedule(threadId, reason = "turn", { signal } = {}) {
    const id = requireId(threadId, THREAD_ID_RE);
    requireId(reason, /^[a-z][a-z0-9_-]{0,63}$/);
    // A newer turn, lock or undo can supersede the probe before it resolves.
    const prev = this.pending.get(id) || this.checks.get(id);
    if (prev?.handle != null) this.clearTimer(prev.handle);
    this.pending.delete(id);
    const check = { reasons: [...new Set([...(prev?.reasons || []), reason])], merged: prev ? prev.merged + 1 : 0 };
    this.checks.set(id, check);
    let result;
    try {
      result = await queryStatus(this.run, "--thread", id);
      if (signal?.aborted || this.checks.get(id) !== check) return { pending: false, skipped: true, reason: "superseded" };
    } finally {
      if (this.checks.get(id) === check) this.checks.delete(id);
    }
    const status = result.data;
    if (result.status !== "ok" || status?.share_state !== "unlocked" || status.auto_sync !== true) {
      const reason = result.error_code || status?.reason || (status?.share_state === "locked" ? "thread_locked" : "not_auto_publishable");
      return { pending: false, skipped: true, reason };
    }
    if (status.generation != null && (!Number.isSafeInteger(status.generation) || status.generation < 0)) {
      return { pending: false, skipped: true, reason: "cli_bad_output" };
    }
    const entry = {
      threadId: id,
      dueAt: this.now() + this.cooldownMs,
      ...check,
      generation: status.generation,
      handle: null,
    };
    this.outcomes.delete(id);
    this._arm(id, entry, this.cooldownMs);
    this.pending.set(id, entry);
    return this.statusOf(id);
  }

  cancel(threadId) {
    const id = str(threadId);
    const entry = this.pending.get(id);
    const checking = this.checks.delete(id);
    if (!entry) return { cancelled: checking, threadId: id };
    this.clearTimer(entry.handle);
    this.pending.delete(id);
    return { cancelled: true, threadId: id };
  }

  statusOf(threadId) {
    const entry = this.pending.get(threadId);
    const lastOutcome = this.outcomes.get(threadId) || null;
    if (!entry) return { pending: false, publishing: this.publishing.has(threadId), threadId, lastOutcome };
    return {
      pending: true,
      threadId,
      dueAt: entry.dueAt,
      generation: entry.generation,
      remainingMs: Math.max(0, entry.dueAt - this.now()),
      totalMs: this.cooldownMs,
      merged: entry.merged,
      reasons: entry.reasons,
      lastOutcome,
    };
  }

  status(threadId) {
    if (str(threadId)) return this.statusOf(str(threadId));
    return { items: Array.from(this.pending.keys()).map((id) => this.statusOf(id)) };
  }

  async fire(threadId) {
    const entry = this.pending.get(threadId);
    if (!entry) return null;
    const remaining = entry.dueAt - this.now();
    if (remaining > 0) {
      // Early fire (clock skew / host timer drift): re-arm for the remainder instead of leaving the entry stuck.
      this.clearTimer(entry.handle);
      this._arm(threadId, entry, remaining);
      return null;
    }
    this.pending.delete(threadId);
    this.publishing.set(threadId, entry);
    this.sent += 1;
    let res;
    try {
      const args = ["stage", "--thread", threadId, "--now", "--trigger", "auto", "--actor", "t3x"];
      if (entry.generation != null) args.push("--expect-generation", String(entry.generation));
      res = await this.run(args);
    } catch {
      res = envelope("error", {}, "plugin_error", true);
    }
    if (this.publishing.get(threadId) !== entry) return res;
    this.publishing.delete(threadId);
    const data = res && typeof res.data === "object" && res.data ? res.data : {};
    this.outcomes.set(threadId, {
      status: str(res?.status) || "error",
      error_code: res?.error_code || null,
      pending_confirm_files: Array.isArray(data.pending_confirm_files) ? data.pending_confirm_files : [],
      blocked_files: Array.isArray(data.blocked_files) ? data.blocked_files : [],
      scanner_unavailable: Boolean(data.scanner_unavailable),
      offline_discarded: Number(data.offline_discarded) || 0,
      unchanged: Boolean(data.unchanged),
      pushed: Boolean(data.pushed),
      request_id: res?.request_id || null,
      retryable: Boolean(res?.retryable),
      thread_status: data.thread_status || null,
      at: this.now(),
    });
    return res;
  }

  dispose() {
    for (const entry of this.pending.values()) this.clearTimer(entry.handle);
    this.pending.clear();
    this.checks.clear();
    this.publishing.clear();
    this.outcomes.clear();
  }
}

/** Build all RPC handlers (exported for tests). */
export function createHandlers({ run = (args) => runCli(args), controller } = {}) {
  const ctl = controller || new CooldownController({ run });
  const thread = (req) => requireId(req?.threadId, THREAD_ID_RE);
  const optId = (flag, v, re) => (v == null || v === "" ? [] : [flag, requireId(v, re)]);
  const turns = (v) => optId("--turns", v, /^[1-9]\d{0,8}(?:-[1-9]\d{0,8})?$/);
  const stageOptions = (req) => [
    ...(req.confirmBinary || []).flatMap((p) => ["--confirm-binary", requireSafeValue(p)]),
    ...turns(req.turns),
    ...optId("--request-id", req.requestId),
  ];

  const handlers = {
    threadStatus: async (req) => queryStatus(run, "--thread", thread(req)),
    previouslyShared: async () => queryStatus(run, "--previously-shared"),
    unlockThread: async (req = {}) => {
      const via = req.via === undefined ? "unlock" : req.via;
      if (via !== "unlock" && via !== "resume") throw new Error("invalid_id");
      return run(["unlock", "--thread", thread(req), "--via", via]);
    },
    lockThread: async (req) => {
      const tid = thread(req);
      ctl.cancel(tid);
      return run(["lock", "--thread", tid]);
    },
    unprivate: async (req) => {
      if (req?.confirm !== true) throw new Error("invalid_id");
      return run(["unprivate", "--thread", thread(req), "--confirm"]);
    },
    registerAndUnlock: async (req) => {
      const threadId = thread(req);
      const registered = await handlers.register(req);
      if (registered.status !== "ok") return registered;
      const unlocked = await handlers.unlockThread({ threadId });
      return { ...unlocked, data: { ...registered.data, ...unlocked.data, registered: true } };
    },
    status: async () => ({ version: PLUGIN_VERSION, doctor: await run(["doctor"]) }),
    feed: async (req = {}) =>
      run(["feed", ...optId("--project", req.project, SLUG_RE), ...optId("--author", req.author), ...(req.unread ? ["--unread"] : [])]),
    search: async (req = {}) => {
      if (req.query !== undefined && typeof req.query !== "string") throw new Error("invalid_id");
      const q = str(req.query);
      if (!q) return envelope("ok", { hits: [] });
      return run([
        "search",
        requireSafeValue(q),
        ...optId("--project", req.project, SLUG_RE),
        ...optId("--author", req.author),
        ...optId("--share", req.shareId),
        ...optId("--rev", req.revisionId),
      ]);
    },
    read: async (req = {}) =>
      run(["read", requireId(req.shareId), ...optId("--rev", req.revisionId), ...optId("--since", req.sinceRevisionId)]),
    markRead: async (req = {}) => {
      const branch = requireId(req.branch, BRANCH_RE);
      return run(["mark-read", branch, requireId(req.shareId), requireId(req.revisionId)]);
    },
    // User-clicked offline export into the managed export dir chosen by the CLI (never opened automatically).
    exportRevision: async (req = {}) =>
      run(["export", requireId(req.shareId), ...optId("--rev", req.revisionId)]),
    fork: async (req = {}) =>
      run([
        "fork",
        requireId(req.shareId),
        ...optId("--rev", req.revisionId),
        ...(req.mode === "dev" ? ["--dev"] : req.mode === "relay" ? ["--relay"] : []),
        ...(req.confirmGaps ? ["--confirm-gaps"] : []),
        ...optId("--request-id", req.requestId),
      ]),
    stage: async (req = {}) =>
      run(["stage", "--thread", thread(req), "--trigger", "turn", "--actor", "t3x", ...stageOptions(req)]),
    push: async (req = {}) => {
      const tid = thread(req);
      const args = ["stage", "--thread", tid, "--now", "--trigger", "manual", "--actor", "t3x"];
      // Confirmation retries inherit the original request's grant intent.
      if (req.unlock === true && !str(req.turns) && !str(req.requestId)) args.push("--unlock");
      args.push(...stageOptions(req));
      ctl.cancel(tid);
      return run(args);
    },
    pull: async () => run(["sync", "--pull"]),
    sync: async () => run(["sync"]),
    private: async (req = {}) => {
      const tid = thread(req);
      ctl.cancel(tid);
      return run(["private", "--thread", tid]);
    },
    unshare: async (req = {}) => run(["unshare", requireId(req.shareId), ...optId("--rev", req.revisionId)]),
    projects: async () => run(["projects", "--include-t3"]),
    register: async (req = {}) => {
      const args = ["register", requireId(req.slug, SLUG_RE)];
      for (const id of req.t3ProjectIds || []) {
        args.push("--t3-project-id", requireId(id, THREAD_ID_RE));
      }
      for (const root of req.roots || []) {
        args.push("--root", requireSafeValue(root));
      }
      const sources = req.sources && req.sources.length > 0 ? req.sources : req.replace !== true ? ["t3"] : [];
      for (const src of sources) {
        if (!ALLOWED_SOURCES.has(src)) throw new Error("invalid_id");
        args.push("--source", src);
      }
      if (req.binaryPolicy !== undefined) args.push("--binary-policy", req.binaryPolicy);
      if (req.replace === true) args.push("--replace");
      return run(args);
    },
    unregister: async (req = {}) => run(["unregister", requireId(req.slug, SLUG_RE)]),
    // Opening the tab looks for new sessions first (metadata only); a failing source must not hide the known ones.
    triageList: async () => {
      await run(["discover"]).catch(() => {});
      return run(["triage", "list"]);
    },
    triageApprove: async (req = {}) =>
      run([
        "triage",
        "approve",
        requireId(req.conversationId),
        "--project",
        requireId(req.project, SLUG_RE),
        ...(req.follow === true ? ["--follow"] : req.follow === false ? ["--no-follow"] : []),
        ...turns(req.turns),
      ]),
    triageDismiss: async (req = {}) => run(["triage", "dismiss", requireId(req.conversationId)]),
    cooldownStatus: async (req = {}) => ctl.status(req.threadId === undefined ? undefined : thread(req)),
    cooldownSchedule: async (req = {}) => ctl.schedule(thread(req), req.reason),
    cooldownCancel: async (req = {}) => ctl.cancel(thread(req)),
    // Undo also covers the scheduled sync: it leaves the thread alone until it changes again.
    undoPublish: async (req = {}) => {
      const tid = thread(req);
      const node_cancelled = ctl.cancel(tid).cancelled;
      let core;
      try {
        core = await run(["cancel", "thread:" + tid]);
      } catch {
        core = envelope("error", {}, "plugin_error");
      }
      const data = {
        node_cancelled,
        core_cancelled: core.status === "ok" ? Number(core.data?.cancelled || 0) : 0,
        already_sent: core.data?.already_sent === true,
        core_error: core.status === "ok" ? null : core.error_code || "plugin_error",
      };
      return { status: "ok", data, ...data, cancelled: node_cancelled || data.core_cancelled > 0 };
    },
  };

  // Uniform error envelope: invalid input never reaches the CLI.
  const wrapped = {};
  for (const [name, fn] of Object.entries(handlers)) {
    wrapped[name] = async (req) => {
      try {
        if (req !== undefined && (!req || typeof req !== "object" || Array.isArray(req))) throw new Error("invalid_id");
        for (const key of ["confirmBinary", "t3ProjectIds", "roots", "sources"]) {
          if (req?.[key] !== undefined && !Array.isArray(req[key])) throw new Error("invalid_id");
        }
        for (const key of ["unread", "replace", "unlock", "confirmGaps", "follow"]) {
          if (req?.[key] !== undefined && typeof req[key] !== "boolean") throw new Error("invalid_id");
        }
        if (req?.mode !== undefined && !["relay", "dev"].includes(req.mode)) throw new Error("invalid_id");
        if (req?.binaryPolicy !== undefined && !ALLOWED_BINARY_POLICIES.has(req.binaryPolicy)) throw new Error("invalid_id");
        return await fn(req);
      } catch (err) {
        return envelope("error", {}, err?.message === "invalid_id" ? "invalid_argument" : "plugin_error");
      }
    };
  }
  return { handlers: wrapped, controller: ctl };
}

export function activate(t3x) {
  const { handlers, controller } = createHandlers();
  for (const [name, fn] of Object.entries(handlers)) {
    t3x.handle(name, fn);
  }
  return () => controller.dispose();
}
