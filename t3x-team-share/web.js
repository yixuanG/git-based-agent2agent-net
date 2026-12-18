// team-git T3 Code extension — renderer side v1.4.0 (apiVersion 6, stable public host APIs only, no internal host APIs).
// Runs inside `function (host) { ... }`.
//
// Zero-trust rendering: every teammate string (titles, messages, tool summaries, file names) is rendered as a React
// text node through host.h(...). No raw-HTML injection APIs, no inline scripts, no external links, no SVG/img tags,
// nothing is opened automatically — every action is an explicit user click.

const { React, h } = host;
const { useState, useEffect, useRef, useCallback, useMemo } = React;

const SLUG_RE = /^[a-z0-9][a-z0-9._\-]{0,62}$/;
const SILENT_AUTO_HOLDS = new Set(["unregistered_t3_project", "private", "not_auto_publishable", "thread_locked", "no_new_content"]);
const statusRequests = new Map();

const TABS = [
  ["delta", "变更", "Delta"],
  ["transcript", "完整对话", "Transcript"],
  ["files", "文件", "Files"],
  ["sources", "来源", "Sources"],
  ["triage", "待归拢", "Triage"],
];

const TYPE_LABEL = {
  user_message: ["用户", "User"],
  assistant_final: ["助手", "Assistant"],
  assistant_progress: ["进度", "Progress"],
  tool_summary: ["工具", "Tool"],
  attachment: ["附件", "Attachment"],
  system_notification: ["系统", "System"],
};

const CHANGE_LABEL = {
  added: ["新增", "Added"],
  updated_version: ["更新", "Updated"],
  availability_changed: ["可用性", "Availability"],
  concurrent_conflict: ["冲突", "Conflict"],
  removed: ["移除", "Removed"],
};

const FOLDED = new Set(["assistant_progress", "tool_summary", "system_notification"]);

const ICON_PARTS = {
  push: ["p1", "p2", "p3"],
  pull: ["p1", "p2", "p3"],
  fork: ["p1", "p2", "p3", "p4", "p5"],
  team: ["p1", "p2", "p3", "p4"],
  private: ["p1", "p2"],
  unlocked: ["p1", "p2"],
  collapse: ["p1"],
  projects: ["p1", "p2"],
  undo: ["p1", "p2"],
  close: ["p1", "p2"],
  search: ["p1", "p2"],
  "lock-sm": ["p1", "p2"],
  check: ["p1"],
  "folder-lg": ["p1", "p2"],
};

// Public storage hooks keep the settings view and overlay in sync. Older hosts use local storage.
const prefListeners = new Set();
function usePref(key) {
  if (typeof host.storage?.use === "function") return host.storage.use(key, null);
  const [, refresh] = useState(0);
  useEffect(() => {
    prefListeners.add(refresh);
    return () => prefListeners.delete(refresh);
  }, []);
  try { return window.localStorage?.getItem("t3x.team-share." + key); } catch { return null; }
}

function writePref(key, value) {
  if (typeof host.storage?.set === "function") return host.storage.set(key, value);
  try { window.localStorage?.setItem("t3x.team-share." + key, value ? "1" : "0"); } catch { /* unavailable */ }
  for (const refresh of prefListeners) refresh((n) => n + 1);
}

function useShowRailLabels() {
  const value = usePref("showRailLabels");
  const legacy = usePref("hideRailLabels");
  const migrate = value == null && (legacy === false || legacy === "0");
  useEffect(() => {
    if (migrate) writePref("showRailLabels", true);
  }, [migrate]);
  return value === true || value === "1" || migrate;
}

function tr(zh, en) {
  return typeof host.t === "function" ? host.t(zh, en) : en;
}

async function call(name, payload = {}) {
  try {
    const res = await host.server.call(name, payload);
    return res && typeof res === "object" ? res : { status: "error", error_code: "bad_response", data: {} };
  } catch {
    return { status: "error", error_code: "bridge_unavailable", data: {} };
  }
}

function asText(v) {
  if (v === null || v === undefined) return "";
  return typeof v === "string" ? v : String(v);
}

function resolveThread(threadKey, environmentId, threads) {
  const raw = typeof threadKey === "string" ? threadKey.trim() : "";
  const list = Array.isArray(threads) ? threads : [];
  if (!raw) return { threadId: "", child: false, ready: true, item: null };
  const matched = list.find(
    (it) =>
      it.threadId === raw ||
      `${it.environmentId}:${it.threadId}` === raw ||
      `${it.environmentId}/${it.threadId}` === raw ||
      `${it.environmentId}\n${it.threadId}` === raw,
  );
  if (matched) return { threadId: matched.threadId, child: Boolean(matched.child), ready: true, item: matched };
  if (list.length === 0) return { threadId: "", child: false, ready: false, item: null };
  let candidate = raw;
  if (environmentId) {
    for (const sep of [":", "/", "\n"]) {
      if (raw.startsWith(`${environmentId}${sep}`)) {
        candidate = raw.slice(environmentId.length + 1);
        break;
      }
    }
  }
  if (!candidate || /[\n\r]/.test(candidate)) return { threadId: "", child: false, ready: false, item: null };
  return { threadId: candidate, child: false, ready: true, item: null };
}

function isRunning(item) {
  if (!item || typeof item !== "object") return null;
  if (typeof item.running === "boolean") return item.running;
  if (typeof item.isRunning === "boolean") return item.isRunning;
  const s = typeof item.status === "string" ? item.status : typeof item.state === "string" ? item.state : "";
  if (!s) return null;
  return /running|working|streaming|pending|starting/i.test(s);
}

function fmtSeconds(ms) {
  return Math.max(0, Math.ceil((ms || 0) / 1000));
}

function fmtCountdown(ms) {
  const s = fmtSeconds(ms);
  return `${String(Math.floor(s / 60)).padStart(2, "0")}:${String(s % 60).padStart(2, "0")}`;
}

function fmtRelativeTime(iso) {
  const raw = asText(iso).trim();
  if (!raw) return "";
  const t = Date.parse(raw);
  if (!Number.isFinite(t)) return raw.slice(0, 10);
  const diff = Math.max(0, Math.floor((Date.now() - t) / 1000));
  if (diff < 60) return tr("刚刚", "now");
  if (diff < 3600) return tr(`${Math.floor(diff / 60)} 分钟前`, `${Math.floor(diff / 60)}m`);
  if (diff < 86400) return tr(`${Math.floor(diff / 3600)} 小时前`, `${Math.floor(diff / 3600)}h`);
  return tr(`${Math.floor(diff / 86400)} 天前`, `${Math.floor(diff / 86400)}d`);
}

function fmtBytes(n) {
  const num = Number(n);
  if (!Number.isFinite(num) || num < 0) return asText(n);
  if (num < 1024) return `${num} B`;
  if (num < 1024 * 1024) return `${(num / 1024).toFixed(1)} KB`;
  return `${(num / (1024 * 1024)).toFixed(1)} MB`;
}

function splitPath(logicalPath) {
  const p = asText(logicalPath);
  const idx = p.lastIndexOf("/");
  if (idx < 0) return { name: p, dir: "" };
  return { name: p.slice(idx + 1) || p, dir: p.slice(0, idx) };
}

const reasons = {
  before_enabled_at: ["对话早于项目登记时间。请手动推送以确认共享历史。", "This thread predates registration. Push manually to approve its history."],
  unregistered_t3_project: ["请先登记当前对话所属的项目。", "Register this thread’s project first."],
  thread_locked: ["对话已上锁，解锁后才能自动同步。", "Unlock this thread to resume automatic sync."],
  merged_thread_locked: ["合并的对话中仍有上锁的来源，请逐一检查。", "Review the locked threads in this merged conversation."],
  content_changed_since_request: ["申请后内容已改变，请先检查再重新推送。", "Content changed since the request. Review it and push again."],
  grant_stale: ["共享权限已变更，请检查锁定状态。", "Sharing permissions changed. Check the padlock."],
  cli_outdated: ["请将本机 team-git 升级到 1.4.0 或更高版本。", "Upgrade the local team-git CLI to 1.4.0 or later."],
  branch_diverged: ["分支历史已分叉，请联系管理员核对。", "Branch histories diverged. Ask an administrator to review them."],
  attempts_exhausted: ["已达到重试上限。请检查网络后重新推送。", "Retry limit reached. Check your connection and push again."],
  signing_key_missing: ["找不到设备签名密钥，请检查本机配置。", "Device signing key missing. Check this device’s configuration."],
  mcp_requires_user_approval: ["模型的发布申请正在等待你点「推送」确认。", "The agent’s request needs your approval. Click Push to approve."],
  conversation_private: ["对话已设为私密。如需共享，请先解除私密。", "This thread is private. Remove privacy before sharing."],
  remote_not_configured: ["请先配置团队远端仓库。", "Configure a team remote first."],
  push_failed: ["推送失败，请检查网络和仓库权限后重试。", "Push failed. Check network and repository access, then retry."],
  cli_timeout: ["处理超时，请先检查发布状态再重试。", "The command timed out. Check publish status before retrying."],
  cli_unavailable: ["找不到 team-git，请检查安装或 TEAM_GIT_BIN。", "Cannot find team-git. Check installation or TEAM_GIT_BIN."],
  cli_bad_output: ["无法读取命令结果，请运行 team-git doctor。", "Unexpected CLI response. Run team-git doctor."],
  source_required: ["请明确选择至少一个数据源后再登记项目。", "Select at least one source before registering this project."],
  history_scope_required: ["历史会话必须指定共享轮次（--turns 或 --all-turns）。", "Historical sessions require an explicit turn scope (--turns or --all-turns)."],
  history_follow_refused: ["历史会话不支持持续跟进，请改用单次共享。", "Continuous follow is not allowed for historical sessions. Approve one-shot instead."],
  not_initialized: ["请先运行 team-git init 完成本机初始化。", "Run team-git init on this device first."],
  config_invalid: ["配置无效，请运行 team-git doctor。", "Invalid configuration. Run team-git doctor."],
  invalid_argument: ["输入无效，请检查所填内容。", "Check the values you entered."],
  thread_not_found: ["找不到此对话，请重新打开。", "Thread not found. Reopen it and try again."],
  t3_unavailable: ["无法读取 T3 数据，请检查本机数据源。", "T3 data is unavailable. Check the local source."],
  forbidden_root: ["此目录禁止共享，请改用独立项目目录。", "Sharing is forbidden here. Use a dedicated project folder."],
  paused: ["已暂停共享，请检查对话的发布设置。", "Sharing paused. Check this thread’s publishing settings."],
  no_new_content: ["内容无新变化", "No new content"],
  not_auto_publishable: ["未启用自动同步，可手动推送。", "Automatic sync is off. Push manually."],
  change_time_unknown: ["无法确认内容更新时间，请检查数据源。", "Update time unknown. Check the data source."],
  gate_held: ["安全检查发现敏感内容，未共享。可在项目根目录的 .teamshareignore 里加一行排除这些文件，或只推部分轮次。",
    "Safety checks found sensitive content, so nothing was shared. Add a line to .teamshareignore in the project root to exclude these files, or push only some turns."],
  scanner_unavailable: ["安全扫描暂时不可用，未共享。请运行 team-git doctor。", "The secret scanner is unavailable, so nothing was shared. Run team-git doctor."],
  conversation_split: ["这条对话刚从原对话拆分出来，请确认内容后再点一次推送。", "This thread was just split from its parent. Review it and push again."],
  offline_revisions_discarded: ["离线时保存的版本已作废，请重新推送", "Versions saved without a remote were discarded. Push again."],
  unsent_revisions: ["本机仍有离线时保存的版本，本次未推送，请重试。", "Versions saved without a remote are still on this device, so nothing was pushed. Try again."],
  confirm_required: ["二进制原件需确认后才能上传。", "Confirm the original binary files before upload."],
  gaps_require_confirmation: ["部分文件缺失，请确认是否继续接力。", "Some files are missing. Confirm before relaying."],
  team_toml_unverified: ["成员清单签名未通过，请联系管理员。", "Member list signature rejected. Contact the administrator."],
  not_in_team_toml: ["请联系管理员登记设备公钥。", "Ask an administrator to register this device’s public key."],
  restricted_cross_thread_ref: ["对话引用了私密、跨项目或已删除的对话，无法共享。请核对被引用的对话。", "This thread cites a private, cross-project or deleted thread. Check the cited thread."],
  inherited_private_context: ["对话继承了私密对话的上下文，无法共享。请先解除来源对话的私密。", "This thread inherits context from a private thread. Remove privacy on the source first."],
  unverified_origin: ["来源未经验证，无法共享。请核对原始对话。", "Source unverified. Check the original thread."],
  share_not_found: ["找不到此共享，请重新拉取。", "Share unavailable. Pull again."],
  project_not_found: ["找不到项目，请检查登记信息。", "Project missing. Check its registration."],
  project_exists: ["项目标识已存在，请检查项目登记。", "Project slug already exists. Review registration."],
  already_queued_by_user: ["你的发布申请已在队列中。", "Your publish request is already queued."],
  bridge_unavailable: ["无法连接扩展服务，请重新加载扩展。", "Cannot reach Team Share. Reload the extension."],
  held: ["发布已暂停，请检查共享权限和内容。", "Publishing held. Check sharing permissions and content."],
  cancelled: ["已取消待发。", "Pending publish cancelled."],
};
const aliases = {
  private: "conversation_private", conversation_paused: "paused", no_remote: "remote_not_configured",
  source_unavailable: "t3_unavailable", bad_response: "cli_bad_output", plugin_error: "bridge_unavailable",
  revision_not_found: "share_not_found", unregistered_project: "project_not_found", scope_denied: "forbidden_root",
  binary_confirmation_required: "confirm_required", gitleaks_missing: "gate_held", gate_blocked: "gate_held",
  publishing_paused: "paused",
};

const triageReasons = {
  pending_triage_approval: ["等待你批准", "Awaiting your approval"],
  unknown_explicit_project: ["指定的项目未登记", "The selected project is not registered"],
  ambiguous_cwd_attribution: ["工作目录匹配多个项目", "The working directory matches multiple projects"],
  unattributed: ["未找到匹配的项目", "No matching project"],
  forbidden_root: reasons.forbidden_root,
  mid_session_cwd_escape: ["会话中途切换到了允许范围外的目录", "The session moved outside the allowed folders"],
  cwd_outside_allowed_roots: ["工作目录不在允许范围内", "The working directory is outside the allowed folders"],
  source_not_enabled: ["项目未启用此来源", "This source is disabled for the project"],
  before_enabled_at: ["会话早于项目登记时间", "The session predates project registration"],
  change_time_unknown: ["无法确认会话时间", "Session date unknown"],
  matched_by_cwd: ["已按工作目录匹配项目", "Project matched by working directory"],
  matched_by_explicit: ["已指定项目", "Project selected manually"],
  ambiguous_workspace: ["会话包含多个项目的工作区", "The session spans multiple projects"],
  workspace_unverified: ["部分工作区无法验证", "Some workspaces could not be verified"],
  no_transcript: ["未找到可读的对话转录", "No readable transcript found"],
  source_gap: ["原始转录缺失，无法发布", "Source transcript missing"],
};
const omissionReasons = {
  missing: ["原文件缺失", "Original missing"],
  file_too_large: ["超出单个文件大小限制", "File size limit exceeded"],
  bundle_limit: ["超出版本总大小限制", "Bundle size limit exceeded"],
  reference_only: ["仅保留引用", "Reference only"],
};

function reasonLabel(labels, reason, fallback) {
  const label = labels[asText(reason).split(":", 1)[0]];
  return Array.isArray(label) ? tr(...label) : fallback;
}

function errorText(res) {
  // stage reports e.g. "forbidden_root:<detail>"; the prefix is the code.
  const code = String(res?.error_code || res?.status || "").split(":", 1)[0];
  const msg = reasons[aliases[code] || code];
  if (Array.isArray(msg)) return tr(...msg);
  return res?.status === "held" ? tr(...reasons.held) : tr("操作失败，请重试或运行 team-git doctor。", "Action failed. Retry or run team-git doctor.");
}

// blocked_files: the files behind a gate_held answer of stage. Names never leave this device.
function fileNames(list, max = 3) {
  const names = (Array.isArray(list) ? list : []).map((f) => splitPath(f?.path).name).filter(Boolean);
  if (!names.length) return "";
  const shown = names.slice(0, max).join(", ");
  return names.length > max ? tr(`${shown} 等 ${names.length} 个`, `${shown} and ${names.length - max} more`) : shown;
}

// offline_discarded: conversations whose versions were saved without a remote and dropped once there was one.
function withDiscarded(out, data) {
  const n = Number(data.offline_discarded) || 0;
  if (!n) return out;
  return { ...out, tone: out.tone === "success" ? "warn" : out.tone, text: out.text + tr(
    `。有 ${n} 个对话离线时保存的版本已作废，请重新推送`,
    `. Versions saved without a remote were discarded for ${n} thread${n === 1 ? "" : "s"}. Push again.`) };
}

function result(res, okText = tr("已完成", "Done")) {
  const data = res?.data || {};
  if (res?.status === "published") {
    if (data.unchanged) return withDiscarded({ tone: "success", text: tr(...reasons.no_new_content) }, data);
    if (data.pushed) return withDiscarded({ tone: "success", text: tr("已推送到团队", "Pushed to the team") }, data);
    return withDiscarded({ tone: "warn", text: data.has_remote
      ? tr("已保存到本机，尚未推送。", "Saved locally. Push still pending.")
      : tr("已保存到本机（未配置远端）", "Saved locally (no remote configured)") }, data);
  }
  if (res?.status === "queued") return withDiscarded({ tone: "warn", text: tr("离线/重试排队中", "Queued for offline sync or retry") }, data);
  if (["ok", "prepared", "launched"].includes(res?.status)) return { tone: "success", text: okText };
  const blocked = res?.error_code === "gate_held" ? fileNames(data.blocked_files) : "";
  // The final scan can find the scanner gone too (final_scan_failed), so this is no property of gate_held.
  const text = (data.scanner_unavailable ? tr(...reasons.scanner_unavailable) : errorText(res))
    + (blocked ? tr(`（涉及：${blocked}）`, ` (files: ${blocked})`) : "");
  // Held results carry the discard count too: dropping it here would mark it as told without showing it.
  return withDiscarded({ tone: res?.status === "held" ? "warn" : "error", text }, data);
}

// A ref closes the gap between the click and React committing the busy state.
function useActions(notify) {
  const busy = useRef(new Set());
  const timers = useRef(new Map());
  const [states, setStates] = useState({});
  useEffect(() => () => {
    for (const id of timers.current.values()) clearTimeout(id);
    busy.current.clear();
  }, []);
  const run = async (name, task, anchor) => {
    if (busy.current.has(name)) return;
    busy.current.add(name);
    clearTimeout(timers.current.get(name));
    const mark = (tone) => setStates((prev) => ({ ...prev, [name]: tone }));
    mark("pending");
    let outcome;
    try { outcome = await task(); } catch { outcome = result({ error_code: "plugin_error" }); }
    if (!busy.current.delete(name)) return;
    mark(outcome?.tone);
    if (outcome?.tone) timers.current.set(name, setTimeout(() => mark(undefined), 1500));
    if (outcome?.text) notify(outcome, anchor);
    return outcome;
  };
  const props = (name, task) => ({
    "aria-busy": String(states[name] === "pending"),
    "data-result": states[name],
    onClick: (event) => run(name, task, event?.currentTarget?.getBoundingClientRect?.()),
  });
  return { run, props, states };
}

function validateSlug(slug) {
  const s = asText(slug).trim();
  if (!s) return tr("请输入项目标识", "Slug is required");
  if (!SLUG_RE.test(s)) {
    return tr("仅允许小写字母、数字及 . _ -，且须以字母或数字开头", "Lowercase a-z, 0-9, . _ -, starting with a-z or 0-9");
  }
  return "";
}

function forbiddenLabel(reason) {
  const r = asText(reason);
  const map = {
    home_dir: ["主目录不可登记", "Home directory is forbidden"],
    downloads_dir: ["下载目录不可登记", "Downloads directory is forbidden"],
    desktop_dir: ["桌面目录不可登记", "Desktop directory is forbidden"],
    documents_dir: ["文稿根目录不可登记", "Documents root is forbidden"],
    codex_documents_dir: ["Codex 自动目录不可登记", "Codex auto folder is forbidden"],
    codex_date_dir: ["Codex 日期目录不可登记", "Codex dated folder is forbidden"],
    temp_dir: ["临时目录不可登记", "Temp directory is forbidden"],
    sensitive_dir: ["凭据或敏感目录不可登记", "Sensitive directory is forbidden"],
    system_root: ["系统目录不可登记", "System root is forbidden"],
    filesystem_root: ["磁盘根目录不可登记", "Filesystem root is forbidden"],
    ancestor_of_home: ["用户主目录的上级目录不可登记", "Ancestor of home is forbidden"],
  };
  return Array.isArray(map[r]) ? tr(...map[r]) : tr("受限目录", "Restricted root");
}

function CssIcon({ name, className = "" }) {
  const parts = ICON_PARTS[name] || [];
  return h(
    "span",
    { className: `t3x-ts-ico t3x-ts-ico-${name}${className ? " " + className : ""}`, "aria-hidden": "true" },
    parts.map((cls) => h("span", { key: cls, className: cls })),
  );
}

// ---------------------------------------------------------------------------
// Detail views (Delta, Transcript, Files, Sources, Triage)
// ---------------------------------------------------------------------------

function HandoffBox({ detail }) {
  const [open, setOpen] = useState(false);
  const text = asText(detail?.handoff);
  if (!text) return null;
  return h(
    "div",
    { className: "t3x-ts-handoff" },
    h(
      "button",
      { type: "button", className: "t3x-ts-evhead", onClick: () => setOpen(!open) },
      `${open ? "▾" : "▸"} ${tr("交接卡", "Handoff")}`,
    ),
    open ? h("pre", { className: "t3x-ts-text" }, text) : null,
  );
}

function DeltaView({ detail }) {
  const d = detail?.delta || {};
  const s = d.summary || {};
  if (d.up_to_date) {
    return h(
      "div",
      { className: "t3x-ts-delta" },
      h(HandoffBox, { detail }),
      h("div", { className: "t3x-ts-empty" }, tr("已是最新，无新变更。", "Up to date.")),
    );
  }
  const turns = d.new_turns || {};
  const stats = [
    [
      tr("新增轮次", "New turns"),
      `${s.new_turns || 0}（${tr("主", "main")} ${turns.main || 0} · ${tr("侧", "side")} ${turns.sidechat || 0} · ${tr("子", "sub")} ${turns.subagent || 0}）`,
    ],
    [tr("补充终答", "Late finals"), asText(s.supplements || 0)],
    [tr("新增 / 更新文件", "Added / Updated"), `${asText(s.added || 0)} / ${asText(s.updated_version || 0)}`],
    [tr("可用性 / 冲突", "Avail / Conflict"), `${asText(s.availability_changed || 0)} / ${asText(s.concurrent_conflict || 0)}`],
  ];
  return h(
    "div",
    { className: "t3x-ts-delta" },
    h(HandoffBox, { detail }),
    d.first_view ? h("div", { className: "t3x-ts-badge" }, tr("首次查看", "First view")) : null,
    h(
      "div",
      { className: "t3x-ts-stats" },
      stats.map(([k, v]) =>
        h(
          "div",
          { key: k, className: "t3x-ts-stat" },
          h("span", { className: "t3x-ts-stat-k" }, k),
          h("span", { className: "t3x-ts-stat-v" }, v),
        ),
      ),
    ),
    (d.files || []).length
      ? h(
          "ul",
          { className: "t3x-ts-files" },
          (d.files || []).map((f) => {
            const chg = asText(f.change);
            const chgLabel = CHANGE_LABEL[chg] ? tr(...CHANGE_LABEL[chg]) : chg;
            return h(
              "li",
              { key: `${f.logical_path}:${chg}`, className: "t3x-ts-file-diff" },
              h("span", { className: `t3x-ts-chg ${chg}` }, chgLabel),
              h("code", null, asText(f.logical_path)),
              f.from_version || f.to_version
                ? h("span", { className: "t3x-ts-meta" }, `v${asText(f.from_version || "∅")} → v${asText(f.to_version || "∅")}`)
                : null,
            );
          }),
        )
      : null,
  );
}

function EventItem({ ev }) {
  const [open, setOpen] = useState(!FOLDED.has(ev.type));
  const label = TYPE_LABEL[ev.type] ? tr(...TYPE_LABEL[ev.type]) : asText(ev.type);
  const text =
    ev.type === "attachment"
      ? `${asText(ev.file_ref?.logical_path || ev.file_ref?.display_name)} v${asText(ev.file_ref?.file_version || "?")} · ${asText(ev.file_ref?.availability || ev.file_ref?.mode)}`
      : asText(ev.text);
  return h(
    "div",
    { className: `t3x-ts-ev ${asText(ev.type)}` },
    h(
      "button",
      { type: "button", className: "t3x-ts-evhead", onClick: () => setOpen(!open) },
      FOLDED.has(ev.type) ? (open ? "▾ " : "▸ ") : "",
      label,
      (ev.flags || []).includes("inferred") ? tr("（推断）", " (inferred)") : "",
    ),
    open ? h("pre", { className: "t3x-ts-text" }, text) : null,
  );
}

function TranscriptView({ detail }) {
  const streams = detail?.manifest?.streams || [];
  const events = detail?.events || [];
  const [expanded, setExpanded] = useState({});
  const byStream = useMemo(() => {
    const m = {};
    for (const e of events) (m[e.stream_id] = m[e.stream_id] || []).push(e);
    return m;
  }, [events]);
  const order = { main: 0, sidechat: 1, subagent: 2 };
  const sorted = [...streams].sort((a, b) => (order[a.kind] ?? 9) - (order[b.kind] ?? 9));
  return h(
    "div",
    { className: "t3x-ts-transcript" },
    h(HandoffBox, { detail }),
    sorted.map((s) => {
      const isMain = s.kind === "main";
      const open = isMain || expanded[s.stream_id];
      const head = isMain
        ? tr("主对话", "Main")
        : `${s.kind === "sidechat" ? tr("侧聊", "Side chat") : tr("子任务", "Subagent")} · ${asText(s.title || s.stream_id)}`;
      return h(
        "section",
        { key: s.stream_id, className: `t3x-ts-stream ${asText(s.kind)}` },
        isMain
          ? h("h4", { className: "t3x-ts-stream-title" }, head)
          : h(
              "button",
              {
                type: "button",
                className: "t3x-ts-streamhead",
                onClick: () => setExpanded({ ...expanded, [s.stream_id]: !open }),
              },
              `${open ? "▾" : "▸"} ${head}`,
            ),
        open ? (byStream[s.stream_id] || []).map((e) => h(EventItem, { key: e.event_id, ev: e })) : null,
      );
    }),
    detail?.total_events > events.length
      ? h("div", { className: "t3x-ts-empty" }, tr(`仅显示前 ${events.length} 条`, `Showing first ${events.length}`))
      : null,
  );
}

function FilesView({ detail, exportProps }) {
  const files = detail?.files || [];
  if (!files.length) return h("div", { className: "t3x-ts-empty" }, tr("此版本没有文件。", "No files."));
  const hasAvailable = files.some((f) => f.available);
  return h(
    "div",
    { className: "t3x-ts-files-wrap" },
    h(
      "div",
      { className: "t3x-ts-section-head" },
      h("span", { className: "t3x-ts-section-title" }, tr(`共 ${files.length} 个文件`, `${files.length} files`)),
      hasAvailable && exportProps
        ? h(
            "button",
            {
              type: "button",
              className: "t3x-ts-btn-ghost sm",
              "data-action": "export-revision",
              ...exportProps,
              title: tr("导出离线只读副本（不会自动打开）", "Export an offline read-only copy (never opened automatically)"),
            },
            tr("离线导出", "Export"),
          )
        : null,
    ),
    h(
      "ul",
      { className: "t3x-ts-file-rows" },
      files.map((f) => {
        const { name, dir } = splitPath(f.logical_path);
        const modeText = f.available
          ? asText(f.mode)
          : reasonLabel(omissionReasons, f.omit_reason, tr("原文件不可用", "Original unavailable"));
        return h(
          "li",
          { key: f.logical_path, className: "t3x-ts-file-row" },
          h(
            "div",
            { className: "t3x-ts-file-info" },
            dir
              ? h(
                  React.Fragment,
                  null,
                  h("span", { className: "t3x-ts-file-name" }, name),
                  h("code", { className: "t3x-ts-file-path" }, asText(f.logical_path)),
                )
              : h("code", { className: "t3x-ts-file-name t3x-ts-mono" }, asText(f.logical_path)),
          ),
          h(
            "div",
            { className: "t3x-ts-file-meta" },
            h("span", null, `v${asText(f.file_version)}`),
            h("span", null, modeText),
            h("span", null, fmtBytes(f.bytes)),
          ),
        );
      }),
    ),
  );
}

function SourcesView({ detail }) {
  const m = detail?.manifest || {};
  const v = detail?.verification || {};
  const ff = m.forked_from;
  const rows = [
    [tr("校验", "Verified"), v.verified ? tr("✓ 签名 / 血缘 / 完整性已通过", "✓ signature / lineage / integrity") : tr("未验证", "Unverified"), false],
    [tr("作者 / 设备", "Author / device"), `${asText(m.author)} / ${asText(m.device_id)}`, true],
    [tr("项目", "Project"), asText(m.project), true],
    [tr("版本", "Revision"), `${asText(m.revision_id)} ← ${asText(m.parent_revision_id || "∅")}`, true],
    [tr("来源端", "Surfaces"), `${(m.surfaces || []).map(asText).join(", ")} · ${asText(m.completeness)}`, false],
    [tr("类型", "Kind"), asText(m.kind), false],
    [tr("代码基线", "Code ref"), m.code_ref ? `${asText(m.code_ref.repo_alias)} @ ${asText(m.code_ref.commit_sha)}` : "—", true],
    [tr("接力自", "Forked from"), ff ? `${asText(ff.author)} · ${asText(ff.share_id)}/${asText(ff.revision_id)}` : "—", true],
    [tr("团队提交", "Team commit"), asText(v.commit), true],
  ];
  return h(
    "div",
    { className: "t3x-ts-kv" },
    rows.map(([k, val, mono]) =>
      h(
        "div",
        { key: k, className: "t3x-ts-kv-row" },
        h("span", { className: "t3x-ts-kv-k" }, k),
        h("span", { className: `t3x-ts-kv-v${mono ? " mono" : ""}` }, val),
      ),
    ),
  );
}

function TriageView({ actions }) {
  const [items, setItems] = useState([]);
  const [choice, setChoice] = useState({});
  const load = useCallback(async () => {
    const res = await call("triageList");
    setItems(Array.isArray(res?.data?.items) ? res.data.items : []);
  }, []);
  useEffect(() => {
    load();
  }, [load]);
  const act = async (name, payload) => {
    const res = await call(name, payload);
    load();
    return result(res);
  };
  if (!items.length) {
    return h("div", { className: "t3x-ts-empty" }, tr("没有待归拢的 CLI / Desktop 会话。", "Nothing to triage."));
  }
  return h(
    "ul",
    { className: "t3x-ts-triage" },
    items.map((it) => {
      const project = choice[it.conversation_id] ?? asText(it.suggested_project);
      const reason = reasonLabel(triageReasons, it.reason, tr("需要审核", "Needs review"));
      return h(
        "li",
        { key: it.conversation_id },
        h("div", { className: "t3x-ts-title" }, asText(it.title || tr("（无标题）", "(untitled)"))),
        h("div", { className: "t3x-ts-meta" }, `${asText(it.adapter)} · ${asText(it.surface)} · ${reason}`),
        h(
          "div",
          { className: "t3x-ts-row" },
          h("input", {
            className: "t3x-ts-input sm mono",
            value: project,
            placeholder: tr("项目 slug", "project slug"),
            onChange: (e) => setChoice({ ...choice, [it.conversation_id]: e.target.value }),
          }),
          h(
            "button",
            {
              type: "button",
              className: "t3x-ts-btn-primary sm",
              disabled: !project,
              ...actions.props("approve:" + it.conversation_id, () =>
                act("triageApprove", { conversationId: it.conversation_id, project, follow: false }),
              ),
            },
            tr("批准分享", "Approve"),
          ),
          it.origin !== "history"
            ? h(
                "button",
                {
                  type: "button",
                  className: "t3x-ts-btn-ghost sm",
                  disabled: !project,
                  ...actions.props("approve-follow:" + it.conversation_id, () =>
                    act("triageApprove", { conversationId: it.conversation_id, project, follow: true }),
                  ),
                },
                tr("批准并跟发", "Approve & follow"),
              )
            : null,
          h(
            "button",
            {
              type: "button",
              className: "t3x-ts-btn-ghost sm",
              ...actions.props("dismiss:" + it.conversation_id, () => act("triageDismiss", { conversationId: it.conversation_id })),
            },
            tr("忽略", "Dismiss"),
          ),
        ),
      );
    }),
  );
}

// ---------------------------------------------------------------------------
// Entry B: Shared ProjectManager (used in Drawer Projects workspace & SettingsView)
// ---------------------------------------------------------------------------

function projectRowKey(it) {
  return asText(it.t3_project_id || `cfg:${it.slug}`);
}

function ProjectManager({ inSettings = false, onToast, onChanged, refreshKey = 0 }) {
  const [items, setItems] = useState([]);
  const [loading, setLoading] = useState(true);
  const [loadErr, setLoadErr] = useState("");
  const [query, setQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState("all");
  const [draftChecked, setDraftChecked] = useState({});
  const [draftSlugs, setDraftSlugs] = useState({});
  const [rowErrors, setRowErrors] = useState({});
  const actions = useActions((outcome) => onToast?.(outcome.text));
  const applying = actions.states.apply === "pending";

  const load = useCallback(async () => {
    setLoading(true);
    setLoadErr("");
    const res = await call("projects");
    setLoading(false);
    if (res?.status === "ok" && Array.isArray(res?.data?.items)) {
      setItems(res.data.items);
    } else {
      setLoadErr(errorText(res));
    }
  }, []);

  useEffect(() => {
    load();
  }, [load, refreshKey]);

  const effectiveChecked = (it) => {
    const key = projectRowKey(it);
    return key in draftChecked ? Boolean(draftChecked[key]) : Boolean(it.registered);
  };

  const effectiveSlug = (it) => {
    const key = projectRowKey(it);
    return key in draftSlugs ? asText(draftSlugs[key]) : asText(it.slug || it.suggested_slug);
  };

  const toggleRow = (it) => {
    if (!it.can_register && !it.registered) return;
    const key = projectRowKey(it);
    const next = !effectiveChecked(it);
    setDraftChecked((prev) => {
      const copy = { ...prev };
      if (next === Boolean(it.registered)) delete copy[key];
      else copy[key] = next;
      return copy;
    });
    if (next && !it.registered && !(key in draftSlugs)) {
      setDraftSlugs((prev) => ({ ...prev, [key]: asText(it.suggested_slug) }));
    }
    setRowErrors((prev) => {
      if (!(key in prev)) return prev;
      const copy = { ...prev };
      delete copy[key];
      return copy;
    });
  };

  const stagedAdds = [];
  const stagedRemovals = [];
  for (const it of items) {
    const key = projectRowKey(it);
    const next = effectiveChecked(it);
    if (!it.registered && next) stagedAdds.push({ it, key, slug: effectiveSlug(it).trim() });
    if (it.registered && !next) stagedRemovals.push({ it, key, slug: asText(it.slug) });
  }

  // Validate pending slugs & detect collisions among kept + added slugs.
  const keptRegisteredSlugs = new Set();
  for (const it of items) {
    if (it.registered && effectiveChecked(it)) keptRegisteredSlugs.add(asText(it.slug));
  }
  const slugCounts = new Map();
  for (const slug of keptRegisteredSlugs) {
    slugCounts.set(slug, (slugCounts.get(slug) || 0) + 1);
  }
  for (const add of stagedAdds) {
    if (add.slug) slugCounts.set(add.slug, (slugCounts.get(add.slug) || 0) + 1);
  }
  const slugValidation = {};
  for (const add of stagedAdds) {
    const fmtErr = validateSlug(add.slug);
    if (fmtErr) slugValidation[add.key] = fmtErr;
    else if ((slugCounts.get(add.slug) || 0) > 1) {
      slugValidation[add.key] = tr("项目标识重复，请修改", "Duplicate project slug");
    }
  }
  const hasInvalidDraft = Object.keys(slugValidation).length > 0;
  const hasChanges = stagedAdds.length > 0 || stagedRemovals.length > 0;

  const discard = () => {
    setDraftChecked({});
    setDraftSlugs({});
    setRowErrors({});
  };

  const applyChanges = async () => {
    if (!hasChanges || hasInvalidDraft || applying) return;
    const nextChecked = { ...draftChecked };
    const nextSlugs = { ...draftSlugs };
    const nextErrors = {};
    let succeeded = 0;

    // Group removals by slug so multi-T3-project bindings sharing a slug never double-unregister (L-2).
    const removalsBySlug = new Map();
    for (const rem of stagedRemovals) {
      if (!removalsBySlug.has(rem.slug)) removalsBySlug.set(rem.slug, []);
      removalsBySlug.get(rem.slug).push(rem);
    }
    for (const [slug, group] of removalsBySlug.entries()) {
      const kept = items.filter((it) => it.registered && asText(it.slug) === slug && effectiveChecked(it));
      let res;
      if (kept.length === 0) {
        res = await call("unregister", { slug });
      } else {
        const t3ProjectIds = Array.from(new Set(kept.map((x) => asText(x.t3_project_id)).filter(Boolean)));
        const replacement = { slug, t3ProjectIds, replace: true };
        // Each row carries the entire binding's allowlist, including manually added paths.
        const allowed = kept[0].allowed_roots;
        if (Array.isArray(allowed) && allowed.length) {
          const exclusive = new Set(group.map(({ it }) => it.workspace_root).filter(Boolean));
          for (const it of kept) exclusive.delete(it.workspace_root);
          const roots = allowed.filter((root) => !exclusive.has(root));
          if (!roots.length) {
            // An empty array sends no --root flags, which preserves the old list.
            const msg = tr("无法在此移除最后一个允许的目录。请先在项目配置中调整允许的目录。",
              "Cannot remove the last allowed root here. Update the project's allowed roots first.");
            for (const rem of group) nextErrors[rem.key] = msg;
            continue;
          }
          if (roots.length !== allowed.length) replacement.roots = roots;
        }
        res = await call("register", replacement);
      }
      if (res?.status === "ok") {
        for (const rem of group) {
          delete nextChecked[rem.key];
          delete nextSlugs[rem.key];
        }
        succeeded += group.length;
      } else {
        const msg = errorText(res);
        for (const rem of group) nextErrors[rem.key] = msg;
      }
    }

    for (const add of stagedAdds) {
      const payload = {
        slug: add.slug,
        t3ProjectIds: add.it.t3_project_id ? [asText(add.it.t3_project_id)] : [],
        roots: add.it.workspace_root ? [asText(add.it.workspace_root)] : [],
      };
      const res = await call("register", payload);
      if (res?.status === "ok") {
        delete nextChecked[add.key];
        delete nextSlugs[add.key];
        succeeded += 1;
      } else {
        nextErrors[add.key] = errorText(res);
      }
    }

    setDraftChecked(nextChecked);
    setDraftSlugs(nextSlugs);
    setRowErrors(nextErrors);
    await load();
    if (succeeded > 0 && typeof onChanged === "function") onChanged();
    const failCount = Object.keys(nextErrors).length;
    return failCount === 0
      ? { tone: "success", text: tr(`已应用 ${succeeded} 项项目变更`, `Applied ${succeeded} project change(s)`) }
      : { tone: "warn", text: tr(`完成 ${succeeded} 项，${failCount} 项失败，请查看行内提示`, `${succeeded} applied, ${failCount} failed`) };
  };

  const registeredCount = items.filter((it) => it.registered).length;
  const q = query.trim().toLowerCase();
  const visible = items.filter((it) => {
    const forbidden = Boolean(it.forbidden_reason || !it.can_register);
    if (statusFilter === "registered" && !it.registered) return false;
    if (statusFilter === "unregistered" && (it.registered || forbidden)) return false;
    if (statusFilter === "forbidden" && !forbidden) return false;
    if (!q) return true;
    return (
      asText(it.title).toLowerCase().includes(q) ||
      asText(it.workspace_root).toLowerCase().includes(q) ||
      asText(it.slug || it.suggested_slug).toLowerCase().includes(q)
    );
  });

  const summaryParts = [];
  if (stagedAdds.length) summaryParts.push(tr(`登记 ${stagedAdds.length} 个项目`, `register ${stagedAdds.length}`));
  if (stagedRemovals.length) {
    summaryParts.push(tr(`取消登记 ${stagedRemovals.length} 个项目`, `unregister ${stagedRemovals.length}`));
  }
  const summaryText = summaryParts.length ? tr(`将${summaryParts.join("，")}`, `Will ${summaryParts.join(", ")}`) : "";

  return h(
    "div",
    { className: `t3x-ts-pm${inSettings ? " in-settings" : ""}` },
    h(
      "div",
      { className: "t3x-ts-pm-head" },
      h("h3", { className: "t3x-ts-pm-title" }, tr("项目管理", "Projects")),
      h(
        "span",
        { className: "t3x-ts-pm-count" },
        tr(`${registeredCount} / ${items.length} 已登记`, `${registeredCount} / ${items.length} registered`),
      ),
    ),
    h(
      "p",
      { className: "t3x-ts-pm-sub" },
      tr(
        "登记仅限定项目范围，每条对话仍需单独解锁。取消登记仅停止后续发布，不会删除已发布的历史共享。",
        "Registration sets project scope. Unlock each thread separately. Unregistering stops future publishes without deleting published history.",
      ),
    ),
    h(
      "div",
      { className: "t3x-ts-pm-bar" },
      h(
        "div",
        { className: "t3x-ts-searchbox" },
        h(CssIcon, { name: "search" }),
        h("input", {
          className: "t3x-ts-input",
          "data-field": "project-search",
          value: query,
          placeholder: tr("搜索本机项目…", "Search local projects…"),
          onChange: (e) => setQuery(e.target.value),
        }),
      ),
      h(
        "div",
        { className: "t3x-ts-selwrap" },
        h(
          "select",
          {
            className: `t3x-ts-sel${statusFilter !== "all" ? " active" : ""}`,
            "data-field": "project-filter",
            "aria-label": tr("按登记状态筛选", "Filter projects by status"),
            value: statusFilter,
            onChange: (e) => setStatusFilter(e.target.value),
          },
          h("option", { value: "all" }, tr("全部状态", "All statuses")),
          h("option", { value: "registered" }, tr("已登记", "Registered")),
          h("option", { value: "unregistered" }, tr("未登记", "Unregistered")),
          h("option", { value: "forbidden" }, tr("禁区目录", "Restricted")),
        ),
      ),
    ),
    loading
      ? h(
          "div",
          { className: "t3x-ts-skel-list" },
          [1, 2, 3].map((n) => h("div", { key: String(n), className: "t3x-ts-skel-row" })),
        )
      : loadErr
        ? h(
            "div",
            { className: "t3x-ts-empty-stage" },
            h("p", { className: "t3x-ts-empty-title" }, tr("暂时无法读取本机项目", "Could not load local projects")),
            h("p", { className: "t3x-ts-empty-desc" }, loadErr),
            h("button", { type: "button", className: "t3x-ts-btn-ghost", onClick: load }, tr("重试", "Retry")),
          )
        : visible.length === 0
          ? h(
              "div",
              { className: "t3x-ts-empty-stage" },
              h(
                "p",
                { className: "t3x-ts-empty-desc" },
                items.length === 0
                  ? tr("本机暂未检测到 T3 项目。", "No local T3 projects detected.")
                  : tr("没有符合筛选条件的项目。", "No matching projects."),
              ),
              items.length > 0
                ? h(
                    "button",
                    {
                      type: "button",
                      className: "t3x-ts-btn-ghost sm",
                      onClick: () => {
                        setQuery("");
                        setStatusFilter("all");
                      },
                    },
                    tr("清除筛选", "Clear filters"),
                  )
                : null,
            )
          : h(
              "ul",
              { className: "t3x-ts-pm-list" },
              visible.map((it) => {
                const key = projectRowKey(it);
                const forbidden = Boolean(it.forbidden_reason || !it.can_register);
                const checked = effectiveChecked(it);
                const stagedAdd = !it.registered && checked;
                const stagedRemove = it.registered && !checked;
                const staged = stagedAdd || stagedRemove;
                const err = slugValidation[key] || rowErrors[key] || "";
                const slugVal = effectiveSlug(it);
                return h(
                  "li",
                  {
                    key,
                    className: `t3x-ts-pm-row${staged ? " staged" : ""}${forbidden ? " forbidden" : ""}`,
                  },
                  h(
                    "div",
                    { className: "t3x-ts-pm-left" },
                    h(
                      "button",
                      {
                        type: "button",
                        role: "checkbox",
                        "aria-checked": String(checked),
                        "aria-label": `${tr("选择项目", "Toggle project")} ${asText(it.title)}`,
                        "data-project-key": key,
                        className: `t3x-ts-check${checked ? " checked" : ""}`,
                        disabled: forbidden && !it.registered,
                        onClick: () => toggleRow(it),
                      },
                      checked ? h(CssIcon, { name: "check" }) : null,
                    ),
                    h(
                      "div",
                      { className: "t3x-ts-pm-info" },
                      h("span", { className: "t3x-ts-pm-name" }, asText(it.title)),
                      h(
                        "span",
                        { className: "t3x-ts-pm-path", title: asText(it.workspace_root) },
                        forbidden
                          ? `${asText(it.workspace_root)} · ${forbiddenLabel(it.forbidden_reason)}`
                          : asText(it.workspace_root || it.t3_project_id),
                      ),
                      err ? h("span", { className: "t3x-ts-field-err" }, err) : null,
                    ),
                  ),
                  h(
                    "div",
                    { className: "t3x-ts-pm-right" },
                    forbidden && !it.registered
                      ? h("span", { className: "t3x-ts-pill danger" }, tr("禁区目录", "Restricted"))
                      : stagedAdd
                        ? h(
                            React.Fragment,
                            null,
                            h("input", {
                              className: `t3x-ts-input sm mono t3x-ts-pm-slug-edit${err ? " invalid" : ""}`,
                              "data-slug-for": key,
                              "aria-label": `${tr("项目标识", "Slug")} ${asText(it.title)}`,
                              value: slugVal,
                              onChange: (e) => {
                                setDraftSlugs((prev) => ({ ...prev, [key]: e.target.value }));
                                setRowErrors((prev) => {
                                  if (!(key in prev)) return prev;
                                  const copy = { ...prev };
                                  delete copy[key];
                                  return copy;
                                });
                              },
                            }),
                            h("span", { className: "t3x-ts-pill ok" }, tr("待登记", "To register")),
                          )
                        : stagedRemove
                          ? h(
                              React.Fragment,
                              null,
                              h("span", { className: "t3x-ts-pill warn" }, tr("将取消登记", "Will unregister")),
                              h("span", { className: "t3x-ts-meta t3x-ts-mono" }, asText(it.slug)),
                            )
                          : it.registered
                            ? h(
                                React.Fragment,
                                null,
                                h("span", { className: "t3x-ts-pill ok" }, tr("已登记", "Registered")),
                                h("span", { className: "t3x-ts-meta t3x-ts-mono" }, asText(it.slug)),
                              )
                            : h(
                                "span",
                                { className: "t3x-ts-pill priv" },
                                h(CssIcon, { name: "lock-sm" }),
                                tr("未登记 · 私密", "Private"),
                              ),
                  ),
                );
              }),
            ),
    hasChanges
      ? h(
          "footer",
          { className: "t3x-ts-pm-foot" },
          h("span", { className: "t3x-ts-pm-summary" }, summaryText),
          h(
            "div",
            { className: "t3x-ts-pm-btns" },
            h(
              "button",
              {
                type: "button",
                className: "t3x-ts-btn-ghost sm",
                "data-action": "projects-discard",
                disabled: applying,
                onClick: discard,
              },
              tr("放弃", "Discard"),
            ),
            h(
              "button",
              {
                type: "button",
                className: "t3x-ts-btn-primary sm",
                "data-action": "projects-apply",
                disabled: applying || hasInvalidDraft,
                ...actions.props("apply", applyChanges),
              },
              applying ? tr("应用中…", "Applying…") : tr("应用更改", "Apply changes"),
            ),
          ),
        )
      : null,
  );
}

// ---------------------------------------------------------------------------
// Entry A never infers a project from the list of local workspaces.
function RegisterProjectPopover({ candidate, inherited, submit, busy, onClose, top }) {
  const [slug, setSlug] = useState(asText(candidate.suggested_slug || candidate.slug));
  const forbidden = candidate.forbidden_reason || candidate.can_register === false;
  const invalid = validateSlug(slug);
  const apply = () => {
    if (!forbidden && !invalid && !busy) return submit({
      slug: slug.trim(), t3ProjectIds: [candidate.t3_project_id], roots: [candidate.workspace_root],
    });
  };
  return h("section", { className: "t3x-ts-popover", role: "dialog", style: { top }, "aria-label": tr("登记项目", "Register project") },
    h("h3", { className: "t3x-ts-pop-title" }, tr("登记项目", "Register project")),
    h("div", { className: "t3x-ts-pop-proj" },
      h("span", { className: "t3x-ts-pop-proj-name" }, asText(candidate.name || candidate.title)),
      h("span", { className: "t3x-ts-pop-proj-path" }, asText(candidate.workspace_root))),
    forbidden ? h("div", { className: "t3x-ts-callout-danger" }, tr("该目录属于安全禁区，无法登记。", "Registration is forbidden here.")) :
      h("label", { className: "t3x-ts-field" }, tr("项目标识", "Project slug"),
        h("input", { className: "t3x-ts-input mono", "data-field": "register-slug", value: slug, disabled: busy,
          onChange: (e) => setSlug(e.target.value), onKeyDown: (e) => { if (e.key === "Enter") apply(); } }),
        invalid ? h("span", { className: "t3x-ts-field-err" }, invalid) : null,
        inherited ? inheritedWarning() : tr("只解锁当前对话，不会立即发送。", "Unlock only this thread. Nothing will be sent now.")),
    h("div", { className: "t3x-ts-pop-foot" },
      h("button", { type: "button", className: "t3x-ts-btn-ghost sm", "data-action": "register-cancel", onClick: onClose }, tr("取消", "Cancel")),
      forbidden ? null : h("button", { type: "button", className: "t3x-ts-btn-primary sm", "data-action": "register-and-unlock",
        disabled: busy || !!invalid, "aria-busy": String(busy), onClick: apply }, tr("登记并解锁", "Register and unlock"))));
}

function RestoreBanner({ actions, onStatus, refreshKey }) {
  const [items, setItems] = useState([]);
  const [selected, setSelected] = useState([]);
  const [dismissed, setDismissed] = useState(false);
  useEffect(() => {
    if (dismissed) return;
    let alive = true;
    call("previouslyShared").then((res) => {
      if (!alive || res.status !== "ok" || !Array.isArray(res.data?.items)) return;
      const rows = res.data.items;
      setItems(rows);
      setSelected(rows.filter((it) => it.had_manual_publish === true).map((it) => it.thread_id));
    });
    return () => { alive = false; };
  }, [dismissed, refreshKey]);
  if (dismissed || !items.length) return null;
  const pending = actions.states.restore === "pending";
  const resume = async () => {
    let failure;
    const restored = new Set();
    for (const threadId of selected) {
      const res = await call("unlockThread", { threadId, via: "resume" });
      onStatus(threadId, res.data?.thread_status);
      if (res.status === "ok") restored.add(threadId);
      else failure = res;
    }
    setItems((rows) => rows.filter((it) => !restored.has(it.thread_id)));
    setSelected((ids) => ids.filter((id) => !restored.has(id)));
    const n = restored.size;
    const text = tr(`已恢复 ${n} 条对话，尚未发送。`, `Resumed ${n} threads. Nothing sent yet.`);
    return failure ? { tone: "warn", text: text + " " + errorText(failure) } : { tone: "success", text };
  };
  return h("section", { className: "t3x-ts-restore" },
    h("strong", null, tr(`发现 ${items.length} 条此前共享的对话已暂停自动同步`, `Auto-sync paused for ${items.length} previously shared threads`)),
    items.map((it) => h("label", { key: it.thread_id },
      h("input", { type: "checkbox", checked: selected.includes(it.thread_id), disabled: pending,
        onChange: (e) => {
          const checked = e.target.checked;
          setSelected((ids) => checked ? [...ids, it.thread_id] : ids.filter((id) => id !== it.thread_id));
        } }), asText(it.project_slug), " · ", asText(it.title || it.thread_id))),
    h("button", { className: "t3x-ts-btn-primary sm", type: "button", "data-action": "restore", disabled: !selected.length || pending,
      ...actions.props("restore", resume) }, tr("恢复所选", "Restore selected")),
    h("button", { className: "t3x-ts-btn-ghost sm", type: "button", "data-action": "dismiss-restore", disabled: pending,
      onClick: () => setDismissed(true) }, tr("暂不恢复", "Not now")));
}

function TeamDrawer({
  workspace,
  onWorkspace,
  relayPick,
  compact,
  onClose,
  onToast,
  onUnread,
  pullProps,
  pushProps,
  actions,
  onStatus,
  canPush,
  unread,
  refreshKey,
  projectsRefreshKey,
  onProjectsChanged,
}) {
  const showLabels = useShowRailLabels();
  const [tab, setTab] = useState("delta");
  const [feed, setFeed] = useState([]);
  const [loadingFeed, setLoadingFeed] = useState(true);
  const [feedErr, setFeedErr] = useState("");
  const [registeredCount, setRegisteredCount] = useState(null);
  const [filters, setFilters] = useState({ project: "", author: "" });
  const [query, setQuery] = useState("");
  const [hits, setHits] = useState(null);
  const [selected, setSelected] = useState(null);
  const [detail, setDetail] = useState(null);
  const [busy, setBusy] = useState(false);
  const [compare, setCompare] = useState("");
  const readSeq = useRef(0);

  const loadFeed = useCallback(async () => {
    setLoadingFeed(true);
    setFeedErr("");
    const res = await call("feed", filters);
    setLoadingFeed(false);
    if (res?.status === "ok" && res?.data) {
      const items = Array.isArray(res.data.items) ? res.data.items : [];
      setFeed(items);
      onUnread(Number(res.data.unread || 0));
    } else {
      setFeedErr(errorText(res));
    }
  }, [filters, onUnread]);

  const loadProjectsSummary = useCallback(async () => {
    const res = await call("projects");
    if (res?.status === "ok" && res?.data && typeof res.data.registered_count === "number") {
      setRegisteredCount(res.data.registered_count);
    }
  }, []);

  useEffect(() => {
    loadFeed();
  }, [loadFeed, refreshKey]);

  useEffect(() => {
    loadProjectsSummary();
  }, [loadProjectsSummary, refreshKey, projectsRefreshKey]);

  const selectedShareRef = useRef("");

  const open = useCallback(
    async (item, revisionId, sinceRevisionId) => {
      const seq = ++readSeq.current; // late responses of earlier clicks never overwrite a newer selection
      const targetShare = asText(item.share_id);
      const targetRev = asText(revisionId || item.revision_id);
      const switchingShare = selectedShareRef.current !== targetShare;
      selectedShareRef.current = targetShare;
      let effectiveSince = switchingShare ? "" : asText(sinceRevisionId);
      if (effectiveSince && effectiveSince === targetRev) effectiveSince = "";
      if (switchingShare || effectiveSince !== asText(sinceRevisionId)) setCompare(effectiveSince);
      setSelected(item);
      setBusy(true);
      const req = { shareId: targetShare, revisionId: targetRev };
      if (effectiveSince) req.sinceRevisionId = effectiveSince;
      const res = await call("read", req);
      if (seq !== readSeq.current) return;
      setBusy(false);
      setDetail(res?.status === "ok" ? res.data : null);
      if (res?.status !== "ok") onToast(errorText(res));
    },
    [onToast],
  );

  const exportRevision = async () => {
    if (!detail) return;
    const res = await call("exportRevision", { shareId: detail.share_id, revisionId: detail.revision_id });
    return result(res, tr(`已导出离线副本：${asText(res.data?.dir)}`, `Exported to ${asText(res.data?.dir)}`));
  };

  const runSearch = async () => {
    if (!query.trim()) return setHits(null);
    const res = await call("search", { query: query.trim(), ...filters });
    setHits(Array.isArray(res?.data?.hits) ? res.data.hits : []);
  };

  const clearSearchAndFilters = () => {
    setQuery("");
    setHits(null);
    setFilters({ project: "", author: "" });
  };

  const markRead = async () => {
    if (!detail) return;
    const res = await call("markRead", { branch: detail.branch, shareId: detail.share_id, revisionId: detail.revision_id });
    if (res.status === "ok") loadFeed();
    return result(res, tr("已标为已读", "Marked read"));
  };

  const unshare = async () => {
    if (!detail || !await host.confirm(tr("撤回此版本？其他版本将保留。", "Withdraw this revision and keep the others?"))) return;
    const res = await call("unshare", { shareId: detail.share_id, revisionId: detail.revision_id });
    if (res.status === "ok" || res.status === "published") {
      setDetail(null);
      setSelected(null);
      setHits(null);
      loadFeed();
      return { tone: "success", text: tr("已撤回此版本", "Revision withdrawn") };
    }
    return result(res);
  };

  const fork = async () => {
    if (!detail) return;
    let res = await call("fork", { shareId: detail.share_id, revisionId: detail.revision_id });
    if (res?.status === "held" && res?.error_code === "gaps_require_confirmation") {
      const gaps = (res.data?.gaps || []).map((g) => asText(g.logical_path)).join("\n");
      const ok = await host.confirm(
        tr(`以下文件未随包提供，仍然接力？\n${gaps}`, `These files are unavailable. Continue?\n${gaps}`),
      );
      if (!ok) return;
      res = await call("fork", { shareId: detail.share_id, revisionId: detail.revision_id, confirmGaps: true });
    }
    if (["prepared", "launched"].includes(res.status)) loadFeed();
    return result(res, res.status === "launched"
      ? tr("已在审批模式下新建接力线程", "Relay thread launched (approval-required)")
      : tr("资料已就绪（未自动启动模型）。请新建线程继续。", "Files prepared (no model started). Start a new thread to continue."));
  };

  const filterOpts = (key) => Array.from(new Set(feed.map((f) => asText(f[key])).filter(Boolean))).sort();
  const listItems = hits || feed;
  const hasFilterOrSearch = Boolean(hits !== null || filters.project || filters.author);

  const renderTeamBody = () => {
    if (loadingFeed && feed.length === 0 && tab !== "triage") {
      return h(
        "div",
        { className: "t3x-ts-skel-list" },
        [1, 2, 3, 4].map((n) => h("div", { key: String(n), className: "t3x-ts-skel-row" })),
      );
    }
    if (feedErr && feed.length === 0 && tab !== "triage") {
      return h(
        "div",
        { className: "t3x-ts-empty-stage" },
        h("h3", { className: "t3x-ts-empty-title" }, tr("暂时无法读取团队动态", "Unable to load team feed")),
        h("p", { className: "t3x-ts-empty-desc" }, feedErr),
        h(
          "div",
          { className: "t3x-ts-empty-actions" },
          h("button", { type: "button", className: "t3x-ts-btn-primary", onClick: loadFeed }, tr("重试", "Retry")),
        ),
      );
    }
    // State 1: First run (0 registered projects, 0 shares) — merged single-canvas onboarding!
    if (registeredCount === 0 && feed.length === 0 && !hasFilterOrSearch && tab !== "triage") {
      return h(
        "div",
        { className: "t3x-ts-empty-stage", "data-empty": "first-run" },
        h("div", { className: "t3x-ts-emblem" }, h(CssIcon, { name: "folder-lg" })),
        h("h3", { className: "t3x-ts-empty-title" }, tr("从一个项目开始协作", "Start collaborating from a project")),
        h(
          "p",
          { className: "t3x-ts-empty-desc" },
          tr(
            "先登记本机项目，再点锁图标解锁要共享的对话。",
            "Register a local project, then unlock each thread you want to share.",
          ),
        ),
        h(
          "div",
          { className: "t3x-ts-empty-actions" },
          h(
            "button",
            {
              type: "button",
              className: "t3x-ts-btn-primary",
              "data-action": "empty-manage-projects",
              onClick: () => onWorkspace("projects"),
            },
            tr("管理项目", "Manage projects"),
          ),
          h(
            "button",
            { type: "button", className: "t3x-ts-btn-ghost", "data-action": "empty-pull", ...pullProps },
            tr("拉取团队动态", "Pull team feed"),
          ),
        ),
        h(
          "button",
          {
            type: "button",
            className: "t3x-ts-btn-link",
            "data-action": "empty-triage",
            onClick: () => setTab("triage"),
          },
          tr("查看待归拢会话", "Open triage queue"),
        ),
      );
    }
    // State 2: Registered projects (or unknown), 0 shares yet — merged clean empty state!
    if (feed.length === 0 && !hasFilterOrSearch && tab !== "triage") {
      return h(
        "div",
        { className: "t3x-ts-empty-stage", "data-empty": "no-shares" },
        h("div", { className: "t3x-ts-emblem" }, h(CssIcon, { name: "team" })),
        h("h3", { className: "t3x-ts-empty-title" }, tr("团队还没有共享内容", "No shared sessions yet")),
        h(
          "p",
          { className: "t3x-ts-empty-desc" },
          tr(
            "拉取队友的最新更新，或推送当前会话发起第一条团队接力。",
            "Pull updates from teammates, or push this conversation to start the first relay.",
          ),
        ),
        h(
          "div",
          { className: "t3x-ts-empty-actions" },
          h(
            "button",
            { type: "button", className: "t3x-ts-btn-primary", "data-action": "empty-pull", ...pullProps },
            tr("拉取最新动态", "Pull latest"),
          ),
          canPush
            ? h(
                "button",
                { type: "button", className: "t3x-ts-btn-ghost", "data-action": "empty-push", ...pushProps },
                tr("推送当前会话", "Push current chat"),
              )
            : null,
        ),
        h(
          "button",
          {
            type: "button",
            className: "t3x-ts-btn-link",
            "data-action": "empty-triage",
            onClick: () => setTab("triage"),
          },
          tr("查看待归拢会话", "Open triage queue"),
        ),
      );
    }

    const toolbar = h(
      "div",
      { className: "t3x-ts-toolbar" },
      h(
        "div",
        { className: "t3x-ts-searchbox" },
        h(CssIcon, { name: "search" }),
        h("input", {
          className: "t3x-ts-input",
          value: query,
          placeholder: tr("搜索共享、成员或内容…", "Search shares, members, or content…"),
          onChange: (e) => {
            setQuery(e.target.value);
            if (!e.target.value.trim()) setHits(null);
          },
          onKeyDown: (e) => {
            if (e.key === "Enter") runSearch();
          },
        }),
      ),
      ["project", "author"].map((key) =>
        h(
          "div",
          { key, className: "t3x-ts-selwrap" },
          h(
            "select",
            {
              className: `t3x-ts-sel${filters[key] ? " active" : ""}`,
              "aria-label": key === "project" ? tr("按项目筛选", "Filter by project") : tr("按成员筛选", "Filter by member"),
              value: filters[key],
              onChange: (e) => setFilters({ ...filters, [key]: e.target.value }),
            },
            h("option", { value: "" }, key === "project" ? tr("全部项目", "All projects") : tr("全部成员", "All members")),
            filterOpts(key).map((v) => h("option", { key: v, value: v }, v)),
          ),
        ),
      ),
    );

    // State 4: Search / filter returned 0 hits
    if (listItems.length === 0 && hasFilterOrSearch && tab !== "triage") {
      return h(
        React.Fragment,
        null,
        toolbar,
        h(
          "div",
          { className: "t3x-ts-empty-stage", "data-empty": "no-results" },
          h("h3", { className: "t3x-ts-empty-title" }, tr("没有找到匹配的共享", "No matching shares")),
          h(
            "p",
            { className: "t3x-ts-empty-desc" },
            tr("尝试换个关键词，或清除当前的项目与成员筛选。", "Try another query or clear your active filters."),
          ),
          h(
            "button",
            {
              type: "button",
              className: "t3x-ts-btn-ghost",
              "data-action": "clear-filters",
              onClick: clearSearchAndFilters,
            },
            tr("清除搜索与筛选", "Clear search & filters"),
          ),
        ),
      );
    }

    const detailContent =
      tab === "triage"
        ? h(TriageView, { actions })
        : !detail
          ? h(
              "div",
              { className: "t3x-ts-empty-stage", "data-empty": "pick-share" },
              h(
                "h3",
                { className: "t3x-ts-empty-title" },
                busy
                  ? tr("正在加载共享详情…", "Loading share…")
                  : relayPick
                    ? tr("选择一条共享以接力", "Select a share to relay")
                    : tr("选择一条共享查看变更", "Select a share to inspect delta"),
              ),
              !busy
                ? h(
                    "p",
                    { className: "t3x-ts-empty-desc" },
                    unread > 0
                      ? tr(`当前有 ${unread} 条未读更新，点击左侧任意共享查看变更与文件。`, `${unread} unread update(s). Pick any share on the left.`)
                      : tr("点击左侧任意共享查看增量变更、完整对话与附件。", "Pick any share on the left to review changes, transcript, and files."),
                  )
                : null,
              !busy
                ? h(
                    "button",
                    { type: "button", className: "t3x-ts-btn-link", onClick: () => setTab("triage") },
                    tr("查看待归拢会话", "Open triage queue"),
                  )
                : null,
            )
          : tab === "delta"
            ? h(DeltaView, { detail })
            : tab === "transcript"
              ? h(TranscriptView, { detail })
              : tab === "files"
                ? h(FilesView, { detail, exportProps: actions.props("export", exportRevision) })
                : h(SourcesView, { detail });

    return h(
      React.Fragment,
      null,
      toolbar,
      h(
        "div",
        { className: `t3x-ts-split${selected || tab === "triage" ? " has-detail" : ""}` },
        h(
          "div",
          { className: "t3x-ts-list-col" },
          h(
            "ul",
            { className: "t3x-ts-list" },
            listItems.map((it) => {
              const key = `${asText(it.share_id)}:${asText(it.revision_id)}:${asText(it.doc_key || "")}`;
              const delta = it.delta || {};
              const isUnread = !hits && !it.is_own && !delta.up_to_date;
              const isSel = selected && selected.share_id === it.share_id;
              return h(
                "li",
                { key, className: isSel ? "sel" : "" },
                h(
                  "button",
                  {
                    type: "button",
                    className: "t3x-ts-list-btn",
                    "data-share-id": asText(it.share_id),
                    "aria-current": isSel ? "true" : undefined,
                    onClick: () => {
                      if (tab === "triage") setTab("delta");
                      setCompare("");
                      open(it, it.revision_id, "");
                    },
                  },
                  h(
                    "span",
                    { className: "t3x-ts-list-top" },
                    isUnread ? h("span", { className: "t3x-ts-unread-dot", "aria-hidden": "true" }) : null,
                    h("span", { className: "t3x-ts-title" }, asText(it.title || it.snippet || it.share_id)),
                    it.created_at ? h("span", { className: "t3x-ts-time" }, fmtRelativeTime(it.created_at)) : null,
                  ),
                  h(
                    "span",
                    { className: "t3x-ts-list-sub" },
                    h("span", { className: "t3x-ts-list-author" }, `${asText(it.author)} · ${asText(it.project)}`),
                    isUnread
                      ? h("span", { className: "t3x-ts-new" }, delta.first_view ? tr("首次", "new") : `+${asText(delta.new_turns || 0)}`)
                      : null,
                  ),
                ),
              );
            }),
          ),
          h(
            "div",
            { className: "t3x-ts-list-foot" },
            h(
              "button",
              {
                type: "button",
                className: "t3x-ts-btn-link",
                "data-action": "list-triage",
                onClick: () => setTab("triage"),
              },
              tr("待归拢队列", "Triage queue"),
            ),
          ),
        ),
        h(
          "div",
          { className: "t3x-ts-main" },
          !detail && tab === "triage"
            ? h(
                "div",
                { className: "t3x-ts-triage-mobile-bar" },
                h(
                  "button",
                  {
                    type: "button",
                    className: "t3x-ts-btn-link t3x-ts-mobile-back",
                    "data-action": "triage-back",
                    onClick: () => setTab("delta"),
                  },
                  tr("← 返回列表", "← Back"),
                ),
              )
            : null,
          detail && tab !== "triage"
            ? (() => {
                const dm = detail.manifest || {};
                const dTitle = asText(dm.title || selected?.title || detail.share_id);
                const dAuthor = asText(dm.author || selected?.author);
                const dProject = asText(dm.project || selected?.project);
                const dCreated = asText(dm.created_at || selected?.created_at);
                return h(
                  "div",
                  { className: "t3x-ts-detail-head" },
                  h(
                    "div",
                    { className: "t3x-ts-detail-top" },
                    h(
                      "button",
                      {
                        type: "button",
                        className: "t3x-ts-btn-link t3x-ts-mobile-back",
                        onClick: () => {
                          selectedShareRef.current = "";
                          setSelected(null);
                          setDetail(null);
                          setCompare("");
                        },
                      },
                      tr("← 返回列表", "← Back"),
                    ),
                    h("h3", { className: "t3x-ts-detail-title" }, dTitle),
                  ),
                  h(
                    "div",
                    { className: "t3x-ts-detail-meta" },
                    h("span", null, `${dAuthor} · ${dProject}`),
                    dCreated ? h("span", null, fmtRelativeTime(dCreated)) : null,
                    h("span", { className: "t3x-ts-mono" }, asText(detail.revision_id)),
                  ),
                  Array.isArray(detail.revisions) && detail.revisions.length > 1
                    ? h(
                        "div",
                        { className: "t3x-ts-rev-controls" },
                        h(
                          "div",
                          { className: "t3x-ts-selwrap" },
                          h(
                            "select",
                            {
                              className: "t3x-ts-sel sm",
                              value: asText(detail.revision_id),
                              title: tr("切换版本", "Revision"),
                              "aria-label": tr("切换版本", "Revision"),
                              onChange: (e) => {
                                const nextRev = e.target.value;
                                const nextSince = nextRev === compare ? "" : compare;
                                if (nextSince !== compare) setCompare(nextSince);
                                open(selected || detail, nextRev, nextSince);
                              },
                            },
                            detail.revisions.map((r) =>
                              h("option", { key: r.revision_id, value: r.revision_id }, `${asText(r.revision_id)} · ${asText(r.created_at)}`),
                            ),
                          ),
                        ),
                        h(
                          "div",
                          { className: "t3x-ts-selwrap" },
                          h(
                            "select",
                            {
                              className: `t3x-ts-sel sm${compare ? " active" : ""}`,
                              value: compare,
                              title: tr("对比基准", "Compare against"),
                              "aria-label": tr("对比基准", "Compare against"),
                              onChange: (e) => {
                                setCompare(e.target.value);
                                open(selected || detail, detail.revision_id, e.target.value);
                              },
                            },
                            h("option", { value: "" }, tr("对比：已读基线", "vs. last read")),
                            detail.revisions
                              .filter((r) => r.revision_id !== detail.revision_id)
                              .map((r) => h("option", { key: r.revision_id, value: r.revision_id }, `${tr("对比", "vs")} ${asText(r.revision_id)}`)),
                          ),
                        ),
                      )
                    : null,
                );
              })()
            : null,
          detail || tab === "triage"
            ? h(
                "nav",
                { className: "t3x-ts-tabs", role: "tablist" },
                TABS.map(([id, zh, en]) =>
                  h(
                    "button",
                    {
                      key: id,
                      type: "button",
                      role: "tab",
                      "data-tab": id,
                      "aria-selected": String(tab === id),
                      className: `t3x-ts-tab${tab === id ? " on" : ""}`,
                      onClick: () => setTab(id),
                    },
                    tr(zh, en),
                  ),
                ),
              )
            : null,
          h("div", { className: "t3x-ts-body" }, detailContent),
          detail && tab !== "triage"
            ? h(
                "footer",
                { className: "t3x-ts-foot" },
                selected?.is_own || detail.is_own ? h("button", {
                  type: "button", className: "t3x-ts-btn-ghost", "data-action": "unshare", ...actions.props("unshare", unshare),
                }, tr("撤回此版本", "Withdraw revision")) : null,
                h(
                  "button",
                  { type: "button", className: "t3x-ts-btn-ghost", "data-action": "mark-read", ...actions.props("mark-read", markRead) },
                  tr("标为已读", "Mark read"),
                ),
                h(
                  "button",
                  { type: "button", className: "t3x-ts-btn-primary", "data-action": "relay-revision", ...actions.props("relay-revision", fork) },
                  h(CssIcon, { name: "fork" }),
                  tr(`接力此版本`, `Relay ${asText(detail.revision_id)}`),
                ),
              )
            : null,
        ),
      ),
    );
  };

  return h(
    "aside",
    {
      className: `t3x-ts-drawer${compact ? " compact" : ""}`,
      role: "complementary",
      "aria-label": tr("团队接力工作台", "Team Relay Workbench"),
    },
    h(
      "header",
      { className: "t3x-ts-dhead" },
      h(
        "div",
        { className: "t3x-ts-dhead-left" },
        h(CssIcon, { name: "team" }),
        h("span", { className: "t3x-ts-dhead-title" }, tr("团队接力", "Team Relay")),
        unread > 0
          ? h("span", { className: "t3x-ts-dhead-unread" }, tr(`${unread} 未读`, `${unread} unread`))
          : null,
      ),
      h(
        "div",
        { className: "t3x-ts-dhead-right" },
        h(
          "div",
          { className: "t3x-ts-ws-nav", role: "tablist", "aria-label": tr("工作区切换", "Workspace") },
          h(
            "button",
            {
              type: "button",
              role: "tab",
              "data-workspace": "team",
              "aria-selected": String(workspace === "team"),
              className: `t3x-ts-ws-btn${workspace === "team" ? " on" : ""}`,
              onClick: () => onWorkspace("team"),
            },
            tr("团队", "Team"),
          ),
          h(
            "button",
            {
              type: "button",
              role: "tab",
              "data-workspace": "projects",
              "aria-selected": String(workspace === "projects"),
              className: `t3x-ts-ws-btn${workspace === "projects" ? " on" : ""}`,
              onClick: () => onWorkspace("projects"),
            },
            tr("项目", "Projects"),
          ),
        ),
        h(
          "button",
          {
            type: "button",
            className: "t3x-ts-btn-icon",
            "data-action": "drawer-close",
            "aria-label": "close",
            title: tr("关闭 (Esc)", "Close (Esc)"),
            onClick: onClose,
          },
          h(CssIcon, { name: "close" }),
        ),
      ),
    ),
    workspace === "projects" ? h("label", { className: "t3x-ts-label-option" },
      h("input", { type: "checkbox", checked: showLabels, "data-setting": "showRailLabels",
        onChange: (e) => writePref("showRailLabels", e.target.checked) }),
      tr("显示菜单栏选项中的文字", "Show labels in the side rail")) : null,
    workspace === "team" ? h(RestoreBanner, { actions, onStatus, refreshKey: projectsRefreshKey }) : null,
    workspace === "projects"
      ? h(ProjectManager, {
          inSettings: false,
          onToast,
          onChanged: () => {
            loadProjectsSummary();
            if (typeof onProjectsChanged === "function") onProjectsChanged();
          },
          refreshKey: projectsRefreshKey,
        })
      : renderTeamBody(),
  );
}

// ---------------------------------------------------------------------------
// Right-Edge Vertical Rail Menu
// ---------------------------------------------------------------------------

function inheritedWarning() {
  return tr("该对话从其他会话分叉而来，解锁将包含带入的历史上下文。确认解锁？",
    "This thread is a fork. Unlocking includes the inherited history. Continue?");
}

function useRailPosition(compact, pending) {
  const ref = useRef(null);
  const [style, setStyle] = useState({ top: "64px" });
  useEffect(() => {
    const composer = host.dom?.composer?.();
    const measure = () => {
      const view = window.innerHeight || 760;
      const rect = composer?.getBoundingClientRect?.();
      const bottom = Math.min(view, rect?.height ? rect.top : view) - 16;
      const height = ref.current?.getBoundingClientRect().height || (pending ? 320 : 276);
      const top = Math.max(64, Math.floor(Math.min(view * 0.45 - height / 2, bottom - height)));
      setStyle({ top: top + "px", maxHeight: Math.max(0, bottom - top) + "px" });
    };
    const observer = typeof ResizeObserver === "function" ? new ResizeObserver(measure) : null;
    if (composer) observer?.observe(composer);
    if (ref.current) observer?.observe(ref.current);
    measure();
    window.addEventListener("resize", measure);
    return () => {
      observer?.disconnect();
      window.removeEventListener("resize", measure);
    };
  }, [compact, pending]);
  return { ref, style };
}

function EdgeRail({ compact, position, unread, pending, cooldown, buttons, onTip, interacting }) {
  const [open, setOpen] = useState(false);
  const [hovered, setHovered] = useState(false);
  const [focused, setFocused] = useState(false);
  const handle = useRef(null);
  const transferFocus = useRef(false);
  const [hideDelay, setHideDelay] = useState(650);
  const waitForExit = useRef(false);
  // Observe the edge without putting a transparent hit target over the scrollbar.
  useEffect(() => {
    if (open) return;
    let timer;
    const cancel = () => { clearTimeout(timer); timer = null; };
    const exit = () => { waitForExit.current = false; cancel(); };
    const leave = (event) => { if (!event.relatedTarget) exit(); };
    const move = (event) => {
      if (event.clientX < window.innerWidth - 12) return exit();
      if (event.pointerType === "touch" || event.buttons || waitForExit.current) return cancel();
      const rect = position.ref.current?.getBoundingClientRect();
      if (!rect || event.clientY < rect.top || event.clientY > rect.bottom) return cancel();
      timer ??= setTimeout(() => { setHideDelay(650); setOpen(true); }, 160);
    };
    window.addEventListener("pointermove", move);
    window.addEventListener("pointerdown", cancel, true);
    window.addEventListener("pointerout", leave);
    return () => {
      cancel();
      window.removeEventListener("pointermove", move);
      window.removeEventListener("pointerdown", cancel, true);
      window.removeEventListener("pointerout", leave);
    };
  }, [open, position.ref]);

  useEffect(() => {
    if (!transferFocus.current) return;
    transferFocus.current = false;
    const target = open ? position.ref.current?.querySelector("button") : handle.current;
    target?.focus({ preventScroll: true });
  }, [open, position.ref]);

  useEffect(() => {
    if (!open || hovered || focused || interacting) return;
    const timer = setTimeout(() => { setOpen(false); onTip(null); }, hideDelay);
    return () => clearTimeout(timer);
  }, [open, hovered, focused, interacting, onTip, hideDelay]);
  const seconds = cooldown?.pending ? fmtSeconds(cooldown.remainingMs) : null;
  const remaining = seconds == null ? null : seconds + "s";
  const dot = unread > 0 ? h("span", { className: "t3x-ts-rail-badge dot", "data-unread": String(unread) }) : null;
  const toggle = (event) => {
    onTip(null);
    transferFocus.current = event?.detail === 0;
    waitForExit.current = open && event?.clientX >= window.innerWidth - 12;
    setHideDelay(transferFocus.current ? 650 : 4000);
    setHovered(false);
    setFocused(false);
    setOpen(!open);
  };
  const edge = !open && h("button", { ref: handle, type: "button", className: "t3x-ts-handle", "data-action": "expand",
    "data-notice": unread > 0 || pending ? "true" : undefined,
    "aria-expanded": "false", "aria-label": tr("展开团队接力菜单栏", "Expand Team Share rail"), onClick: toggle },
    dot, pending ? h("span", { className: "t3x-ts-mini-progress" }, remaining || "…") : null);

  const button = ({ action, tip, label, props, active, disabled, icon = action, badge, state }) => {
    const show = (event) => onTip({ text: tip, anchor: event?.currentTarget?.getBoundingClientRect?.() });
    return h("button", {
      key: action, type: "button", className: `t3x-ts-rail-btn${active ? " active" : ""}${action === "undo" ? " t3x-ts-pending-btn" : ""}`,
      "data-action": action, "data-state": state, disabled,
      "aria-label": state ? tr("允许团队共享", "Allow team sharing") : tip,
      "aria-pressed": state ? String(state === "unlocked") : active == null ? undefined : String(active),
      onMouseEnter: show, onMouseLeave: () => onTip(null), onFocus: show, onBlur: () => onTip(null),
      ...props,
    }, h(CssIcon, { name: icon }), compact ? null : h("span", { className: "t3x-ts-rail-label" }, label), badge);
  };
  const undo = buttons.find((b) => b.action === "undo");
  const pct = Math.min(100, Math.max(0, (cooldown?.remainingMs || 0) * 100 / (cooldown?.totalMs || 60000)));
  return h("div", { className: "t3x-ts-rail-wrap", style: { top: position.style.top }, "data-open": String(open) }, edge,
    h("div", { className: `t3x-ts-rail${compact ? " compact" : ""}`, ref: position.ref, style: { maxHeight: position.style.maxHeight },
      onPointerEnter: (e) => { if (e.pointerType !== "touch") { setHideDelay(650); setHovered(true); } },
      onPointerDown: (e) => { if (e.pointerType === "touch") { setHideDelay(4000); setHovered(true); } },
      onPointerUp: (e) => { if (e.pointerType === "touch") setHovered(false); },
      onPointerCancel: () => setHovered(false),
      onPointerLeave: () => setHovered(false),
      onFocus: (e) => setFocused(e.target.matches(":focus-visible")),
      onBlur: () => setFocused(false),
      role: "toolbar", "aria-hidden": !open, "aria-orientation": "vertical", "aria-label": tr("团队接力菜单栏", "Team Share rail"), onScroll: () => onTip(null) },
      button({ action: "collapse", tip: tr("收起菜单栏", "Collapse rail"), label: tr("收起", "Hide"), props: { onClick: toggle, "aria-expanded": "true" } }),
      h("div", { className: "t3x-ts-rail-group" }, buttons.slice(0, 3).map(button)),
      h("div", { className: "t3x-ts-rail-group" }, buttons.slice(3, 6).map((b) => button(b.action === "team" && unread ? {
        ...b, badge: compact && unread === 1 ? dot : h("span", { className: "t3x-ts-rail-badge", "data-unread": String(unread) }, unread > 99 ? "99+" : String(unread)),
      } : b))),
      pending ? h("div", { className: "t3x-ts-rail-group" }, button({ ...undo,
        tip: remaining ? tr(`撤销本次待发 · 剩余 ${fmtCountdown(cooldown.remainingMs)}`, `Undo auto-publish · ${fmtCountdown(cooldown.remainingMs)}`) : undo.tip,
        badge: h(React.Fragment, null,
          h("span", { className: "t3x-ts-pending-sec" }, remaining || (compact ? tr("撤销", "Undo") : "")),
          remaining ? h("span", { className: "t3x-ts-pending-bar" }, h("span", { className: "t3x-ts-pending-fill", style: { width: pct + "%" } })) : null),
      })) : null));
}

// Sibling of the scrolling toolbar: no descendant of its overflow box can clip this layer.
function RailFeedback({ feedback, tip, topPx, onClose }) {
  const item = feedback || tip;
  if (!item) return null;
  const top = Math.max(64, Math.min(item.anchor?.top ?? topPx, window.innerHeight - (feedback ? 132 : 40)));
  const style = { top: top + "px", maxHeight: Math.max(40, window.innerHeight - top - 8) + "px" };
  if (!feedback) return h("span", { className: "t3x-ts-tip", role: "tooltip", style }, item.text);
  return h("div", { className: "t3x-ts-feedback", "data-tone": item.tone, style, role: item.action ? "dialog" : "status" },
    h("span", null, item.text),
    item.action ? h("div", { className: "t3x-ts-pop-foot" },
      h("button", { type: "button", className: "t3x-ts-btn-ghost sm", onClick: onClose }, tr("关闭", "Close")),
      h("button", { type: "button", className: "t3x-ts-btn-primary sm", "data-action": item.action, onClick: item.onClick }, item.label)) : null);
}

function TeamShareOverlay({ threadKey, environmentId, embedded }) {
  if (typeof host.useLang === "function") host.useLang();
  const threads = host.agent.useThreads();
  const resolved = useMemo(() => resolveThread(threadKey, environmentId, threads), [threadKey, environmentId, threads]);
  const seen = useRef(new Map());
  if (embedded || resolved.child || !resolved.ready) return null;
  const key = `${environmentId || ""}:${resolved.threadId}`;
  return h(ThreadOverlay, { key, scope: key, threadId: resolved.threadId, running: isRunning(resolved.item), seen });
}

function ThreadOverlay({ scope, threadId, running, seen }) {
  const compact = !useShowRailLabels();
  const [drawer, setDrawer] = useState("");
  const [unread, setUnread] = useState(0);
  const [refreshKey, setRefreshKey] = useState(0);
  const [projectKey, setProjectKey] = useState(0);
  const [status, setStatus] = useState(null);
  const ready = status !== null;
  const [cooldown, setCooldown] = useState(null);
  const [feedback, setFeedback] = useState(null);
  const [tip, setTip] = useState(null);
  const [registration, setRegistration] = useState(null);
  const noticeTimer = useRef(0);
  const current = useRef(null);
  const seq = useRef(0);
  const told = useRef(0);
  const alive = useRef(true);
  const previousRun = useRef(running);
  const notify = useCallback((item, anchor) => {
    if (!alive.current) return;
    clearTimeout(noticeTimer.current);
    setTip(null);
    setFeedback({ ...item, anchor: anchor || item.anchor });
    if (!item.action || item.action === "mark-private") {
      noticeTimer.current = setTimeout(() => setFeedback(null), item.action ? 9000 : 4800);
    }
  }, []);
  const showToast = useCallback((text) => notify({ text }), [notify]);
  const actions = useActions(notify);
  const pushing = actions.states.push === "pending";
  const busy = actions.states.private === "pending";
  const pending = !!(pushing || cooldown?.pending || cooldown?.publishing || status?.pending);
  const position = useRailPosition(compact, pending);
  const topPx = parseInt(position.style.top, 10);
  const close = () => { setRegistration(null); setFeedback(null); setTip(null); };
  const accept = useCallback((id, next) => {
    if (!alive.current || id !== threadId || !["locked", "unlocked", "private", "blocked"].includes(next?.share_state) || (next.thread_id && next.thread_id !== id)) return false;
    if (next.generation < current.current?.generation) return false;
    ++seq.current;
    current.current = next;
    setStatus(next);
    return true;
  }, [threadId]);

  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
      ++seq.current;
      clearTimeout(noticeTimer.current);
    };
  }, []);

  useEffect(() => {
    if (!threadId) return;
    const ticket = ++seq.current;
    if (!statusRequests.has(scope)) {
      const request = call("threadStatus", { threadId });
      statusRequests.set(scope, request);
      request.finally(() => { if (statusRequests.get(scope) === request) statusRequests.delete(scope); });
    }
    statusRequests.get(scope).then((res) => {
      if (!alive.current || ticket !== seq.current) return;
      if (res.status === "ok" && accept(threadId, res.data)) return;
      const reason = res.error_code || "cli_bad_output";
      accept(threadId, { share_state: "blocked", reason });
      notify(result({ error_code: reason }));
    });
  }, [scope, threadId, projectKey, accept, notify]);

  useEffect(() => {
    const escape = (event) => {
      if (event.key !== "Escape") return;
      if (registration || feedback?.action) close();
      else { close(); setDrawer(""); }
    };
    window.addEventListener("keydown", escape);
    return () => window.removeEventListener("keydown", escape);
  }, [registration, feedback]);

  useEffect(() => {
    const finished = previousRun.current === true && running === false;
    previousRun.current = running;
    if (threadId && finished) {
      const ticket = seq.current;
      call("cooldownSchedule", { threadId, reason: "turn" }).then((res) => {
        if (alive.current && ticket === seq.current) setCooldown(res.pending ? res : null);
      });
    }
  }, [running, threadId]);

  useEffect(() => {
    let active = true;
    const load = async () => {
      if (document.hidden) return;
      const res = await call("feed", { unread: true });
      if (active && res.status === "ok") setUnread(Number(res.data?.unread || 0));
    };
    load();
    const timer = setInterval(load, 60000);
    return () => { active = false; clearInterval(timer); };
  }, []);

  const state = status?.share_state || "locked";
  // The padlock controls this root's consent even when a merged sibling blocks sync.
  const unlocked = state === "unlocked" || status?.root_unlocked === true;
  const inherited = status?.has_inherited_history === true;
  const permission = async (method, extra = {}) => {
    if (method !== "registerAndUnlock") close();
    const res = await call(method, { threadId, ...extra });
    if (!alive.current) return;
    const next = res.data?.thread_status;
    const applied = accept(threadId, next);
    if (method === "lockThread" || method === "private") setCooldown(null);
    if (res.status !== "ok") {
      if (method === "registerAndUnlock" && res.data?.registered) close();
      if (res.error_code === "unregistered_t3_project" && method !== "registerAndUnlock" && openCandidate(next)) return;
      return result(res);
    }
    if (!applied) return result({ error_code: "cli_bad_output" });
    if (method === "registerAndUnlock") {
      close();
      setRefreshKey((n) => n + 1);
    }
    if (method === "private") return result(res, tr("已设为私密，已发布版本仍需单独撤回。", "Marked private. Withdraw published versions separately."));
    if (method === "unprivate") return result(res, tr("已解除私密，对话仍上锁。", "Privacy removed. The thread remains locked."));
    if (method === "lockThread") return {
      tone: "success", text: tr("已重新上锁，停止后续同步。已发布版本仍在团队记录中。", "Locked again. Sync stopped. Published versions remain in team history."),
      action: "mark-private", label: tr("设为私密", "Mark private"), onClick: () => actions.run("private", () => permission("private")),
    };
    if (next.share_state === "blocked" && next.reason === "merged_thread_locked") return {
      tone: "warn", text: tr("当前对话已解锁。需等其他合并对话都解锁后才能同步。",
        "This thread is unlocked. Sync will wait until the other merged threads are unlocked."),
    };
    return result(res, next.auto_publish === false
      ? tr("已解锁，项目未开启自动同步。请点「推送」发送。", "Unlocked. Automatic sync is off for this project. Click Push to send.")
      : tr("已解锁，尚未发送。点「推送」立即发送，或在下一轮结束后自动同步（含完整历史）。",
        "Unlocked. Nothing sent yet. Push now or sync after the next turn, including full history."));
  };

  const openCandidate = (next) => {
    const candidate = next?.project_candidate;
    if (!candidate?.t3_project_id || !candidate.workspace_root) return false;
    close();
    setRegistration({ candidate, inherited: next.has_inherited_history === true });
    return true;
  };

  const publish = async (hold) => {
    close();
    setCooldown(null);
    const slow = setTimeout(() => notify({ tone: "warn", text: tr("仍在处理中，可点击撤销...", "Still processing. You can click Undo...") }), 8000);
    try {
      // Anything short of full auto-sync asks to unlock: after a --turns publish the root keeps
      // its grant (open padlock) but sync is manual, and a full Push should resume it.
      let res = hold || await call("push", { threadId, unlock: state !== "unlocked" });
      if (!alive.current) return;
      if (!hold) accept(threadId, res.data?.thread_status);
      if (res.error_code === "unregistered_t3_project" && openCandidate(res.data?.thread_status || res.data)) return;
      const files = res.data?.pending_confirm_files;
      if (Array.isArray(files) && files.length && res.request_id) {
        const list = files.map(asText).join("\n");
        const ok = await host.confirm(tr(`以下二进制原件无法完整扫描，确认上传？
${list}`, `Authorize these unscannable originals?
${list}`));
        if (ok && alive.current) {
          res = await call("push", { threadId, confirmBinary: files, requestId: res.request_id });
          accept(threadId, res.data?.thread_status);
        }
      }
      if (res.status === "published") setRefreshKey((n) => n + 1);
      return result(res);
    } finally { clearTimeout(slow); }
  };

  // Poll only the in-memory Node controller. CLI status runs on thread/project changes.
  useEffect(() => {
    if (!threadId || !ready) return;
    let active = true, ticking = false;
    const tick = async () => {
      if (document.hidden || ticking) return;
      ticking = true;
      const ticket = seq.current;
      const res = await call("cooldownStatus", { threadId });
      ticking = false;
      if (!active || ticket !== seq.current) return;
      setCooldown(res.pending || res.publishing ? res : null);
      const out = res.lastOutcome;
      if (!out || seen.current.get(scope) >= out.at) return;
      seen.current.set(scope, out.at);
      if (out.thread_status && current.current && !accept(threadId, out.thread_status)) return;
      if (SILENT_AUTO_HOLDS.has(out.error_code)) return;
      // Automatic results come after every turn: the number of discarded threads is news only when it changes.
      const discarded = Number(out.offline_discarded) || 0;
      const response = { ...out, data: { ...out, offline_discarded: discarded === told.current ? 0 : discarded } };
      told.current = discarded;
      if (out.pending_confirm_files?.length && out.request_id) {
        actions.run("push", () => publish(response));
      } else notify(result(response));
    };
    tick();
    const timer = setInterval(tick, 1000);
    return () => { active = false; clearInterval(timer); };
  }, [scope, threadId, ready]);

  const share = (push) => {
    close();
    if (!status) return;
    if (unlocked && !push) return permission("lockThread");
    if (state === "private" || ["conversation_private", "private"].includes(status.reason)) {
      return {
        tone: "warn", text: tr(...reasons.conversation_private), action: "unprivate", label: tr("解除私密", "Remove privacy"),
        onClick: () => notify({ tone: "warn", text: tr("确认解除私密？对话将回到上锁状态。", "Remove privacy and return to locked?"),
          action: "confirm-unprivate", label: tr("确认解除私密", "Confirm removal"),
          onClick: () => actions.run("private", () => permission("unprivate", { confirm: true })) }),
      };
    }
    if (state === "blocked" || status.registered !== true) {
      if (status.reason === "unregistered_t3_project" && openCandidate(status)) return;
      return result({ status: "held", error_code: status.reason });
    }
    const proceed = () => push ? publish() : permission("unlockThread");
    if (!unlocked && inherited) return {
      tone: "warn", text: inheritedWarning(), action: "confirm-inherited",
      label: push ? tr("解锁并推送", "Unlock and push") : tr("确认解锁", "Unlock"),
      onClick: () => actions.run(push ? "push" : "private", proceed),
    };
    return proceed();
  };

  const undo = async () => {
    const res = await call("undoPublish", { threadId });
    if (res.status !== "ok") return result(res);
    setCooldown(null);
    const data = res.data || res;
    if (data.core_error) return result({ error_code: data.core_error });
    if (current.current) accept(threadId, { ...current.current, pending: null });
    if (data.already_sent) return { tone: "warn", text: tr("已发送，无法撤销。可从团队记录中撤回。", "Already sent. Withdraw it from team history.") };
    return res.cancelled ? result(res, tr(...reasons.cancelled)) : { tone: "warn", text: tr("没有可撤销的待发项。", "Nothing pending to undo.") };
  };
  const pull = async () => {
    const res = await call("pull");
    const failed = (v) => Array.isArray(v) ? v.length > 0 : v && typeof v === "object" ? Object.keys(v).length > 0 : Number(v) > 0;
    if (res.status === "ok") setRefreshKey((n) => n + 1);
    const data = res.data?.pull || res.data;
    if (failed(data?.branches_failed) || failed(data?.fetch_errors)) return {
      tone: "warn", text: tr("仅拉取了部分更新。请检查网络和分支校验结果。", "Only some updates were pulled. Check network and branch verification."),
    };
    return result(res, tr("已拉取并校验", "Pulled and verified"));
  };
  const toggle = (panel) => ({ onClick: () => {
    close();
    setDrawer((prev) => prev === panel ? "" : panel);
  } });
  const pushProps = actions.props("push", () => share(true));
  const pullProps = actions.props("pull", pull);
  const disabled = !threadId || !status || busy;
  const pushTip = unlocked ? tr("立即推送", "Push now") : inherited
    ? tr("解锁并推送（含分叉带入的历史）", "Unlock and push (including inherited history)") : tr("解锁并推送", "Unlock and push");
  const buttons = [
    { action: "push", label: "Push", tip: pushTip, disabled, props: pushProps },
    { action: "pull", label: "Pull", tip: tr("拉取并校验团队动态", "Pull and verify"), props: pullProps },
    { action: "fork", label: "Fork", tip: tr("选择一条共享接力", "Select a share to relay"), active: drawer === "fork", props: toggle("fork") },
    { action: "team", label: tr("团队", "Team"), tip: unread ? tr(`团队动态（${unread} 条未读）`, `Team feed (${unread} unread)`) : tr("团队动态", "Team feed"),
      active: drawer === "team", props: toggle("team") },
    { action: "private", state: unlocked ? "unlocked" : state, icon: unlocked ? "unlocked" : "private", label: unlocked ? tr("上锁", "Lock") : tr("解锁", "Unlock"),
      tip: unlocked ? tr("重新上锁，停止同步", "Lock and stop sync") : state === "private" ? tr("已设为私密", "Private") : tr("解锁当前对话", "Unlock this thread"),
      disabled: !threadId || !status, props: actions.props("private", () => share(false)),
      badge: !unlocked && status?.previously_shared ? h("span", { className: "t3x-ts-previous-dot" }) : null },
    { action: "projects", label: tr("项目", "Projects"), tip: tr("项目管理", "Manage projects"), active: drawer === "projects", props: toggle("projects") },
    { action: "undo", label: tr("撤销", "Undo"), tip: tr("撤销本次待发", "Undo pending publish"), props: actions.props("undo", undo) },
  ];
  return h("div", { className: "t3x-ts-root", style: { "--ts-rail-width": compact ? "40px" : "88px" } },
    h(EdgeRail, { compact, position, unread, pending, cooldown, buttons, onTip: setTip,
      interacting: !!(drawer || registration || feedback?.action || Object.values(actions.states).includes("pending")) }),
    drawer ? h(TeamDrawer, {
      workspace: drawer === "projects" ? "projects" : "team", onWorkspace: setDrawer, relayPick: drawer === "fork", compact,
      onClose: () => setDrawer(""), onToast: showToast, onUnread: setUnread, actions, onStatus: accept,
      pushProps, pullProps, canPush: !disabled, unread, refreshKey, projectsRefreshKey: projectKey,
      onProjectsChanged: () => { setProjectKey((n) => n + 1); setRefreshKey((n) => n + 1); },
    }) : null,
    registration ? h(RegisterProjectPopover, { ...registration, busy, onClose: close,
      top: Math.max(64, Math.min(topPx, window.innerHeight - 360)) + "px",
      submit: (args) => actions.run("private", () => permission("registerAndUnlock", args)),
    }) : null,
    h(RailFeedback, { feedback, tip: registration ? null : tip, topPx, onClose: close }));
}

// Plugin Settings View (registered via host.settings)
// ---------------------------------------------------------------------------

function SettingsView(props = {}) {
  if (typeof host.useLang === "function") host.useLang();
  const ui = props && props.ui ? props.ui : null;
  const showLabels = useShowRailLabels();
  const [notice, setNotice] = useState("");
  const noticeTimer = useRef(0);

  const showNotice = useCallback((text) => {
    setNotice(asText(text));
    clearTimeout(noticeTimer.current);
    noticeTimer.current = setTimeout(() => setNotice(""), 4000);
  }, []);

  const title = tr("显示菜单栏选项中的文字", "Show labels in the side rail");
  const desc = tr("在图标旁显示操作名称。", "Display action names next to icons.");

  const appearanceBlock =
    ui && ui.Section && ui.Row && ui.Switch
      ? h(
          ui.Section,
          { title: tr("外观", "Appearance") },
          h(ui.Row, {
            title,
            description: desc,
            control: h(ui.Switch, {
              checked: Boolean(showLabels),
              "aria-label": title,
              "data-setting": "showRailLabels",
              onCheckedChange: (val) => writePref("showRailLabels", Boolean(val)),
            }),
          }),
        )
      : h(
          "section",
          { className: "t3x-ts-set-card" },
          h("h3", { className: "t3x-ts-pm-title" }, tr("外观", "Appearance")),
          h(
            "div",
            { className: "t3x-ts-set-row" },
            h(
              "div",
              null,
              h("div", { className: "t3x-ts-set-label" }, title),
              h("div", { className: "t3x-ts-set-desc" }, desc),
            ),
            h(
              "button",
              {
                type: "button",
                role: "switch",
                "aria-checked": String(Boolean(showLabels)),
                "aria-label": title,
                "data-setting": "showRailLabels",
                className: `t3x-ts-switch${showLabels ? " on" : ""}`,
                onClick: () => writePref("showRailLabels", !showLabels),
              },
              h("span", { className: "t3x-ts-switch-thumb" }),
            ),
          ),
        );

  const projectsBlock =
    ui && ui.Section
      ? h(ui.Section, { title: tr("项目管理", "Projects") }, h(ProjectManager, { inSettings: true, onToast: showNotice }))
      : h("section", { className: "t3x-ts-set-card" }, h(ProjectManager, { inSettings: true, onToast: showNotice }));

  return h(
    "div",
    { className: "t3x-ts-root t3x-ts-settings" },
    appearanceBlock,
    projectsBlock,
    notice ? h("div", { className: "t3x-ts-meta", role: "status" }, notice) : null,
  );
}

const unregisterOverlay = host.register("chat.overlay", TeamShareOverlay);
const unregisterSettings = typeof host.settings === "function" ? host.settings(SettingsView) : null;

return () => {
  if (typeof unregisterOverlay === "function") unregisterOverlay();
  if (typeof unregisterSettings === "function") unregisterSettings();
};
