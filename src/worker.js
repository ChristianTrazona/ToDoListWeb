// To Do List — Cloudflare Workers port of the original XAMPP PHP/MySQL app.
// Pages, forms and behaviour mirror index.php and pages/*.php; MySQL is
// replaced by the Freebuff Sites built-in database (Cloudflare D1).

import loginTpl from "./templates/login.html";
import registerTpl from "./templates/register.html";
import forgotTpl from "./templates/forgot-password.html";
import resetTpl from "./templates/reset-password.html";
import dashboardTpl from "./templates/dashboard.html";
import profileTpl from "./templates/profile.html";
import adminTpl from "./templates/admin.html";
import schemaSql from "../migrations/0001_schema.sql";
import throttleSql from "../migrations/0002_reset_throttle.sql";

import {
  SESSION_COOKIE,
  createSession,
  destroySession,
  isSecure,
  loadSession,
  randomToken,
  serializeCookie,
} from "./lib/session.js";
import {
  completionRate,
  errorBanner,
  errorBox,
  esc,
  formatDeadline,
  initialsFrom,
  successBox,
} from "./lib/html.js";
import { hashPassword, isStrongPassword, isValidEmail, verifyPassword } from "./lib/passwords.js";
import { sendResetEmail } from "./lib/mailer.js";

const DAY_MS = 24 * 60 * 60 * 1000;

// /forgot-password throttle: one reset email per address every 5 minutes, and
// at most 5 reset requests per IP every 10 minutes. Without it, repeated
// requests spend the Resend quota and overwrite the token in the mail the user
// already has, which kills the link they were about to click.
const RESET_EMAIL_WINDOW_MS = 5 * 60 * 1000;
const RESET_IP_WINDOW_MS = 10 * 60 * 1000;
const RESET_IP_LIMIT = 5;

async function sha256Hex(input) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

// The caller's IP, hashed so the throttle table holds no raw addresses.
function clientIp(request) {
  const header = request.headers.get("CF-Connecting-IP") || request.headers.get("X-Forwarded-For") || "";
  return header.split(",")[0].trim() || "unknown";
}

// Fixed-window counter in D1. The bump and the window reset happen in one
// statement, so two requests arriving together cannot both count as the first.
// Returns the request count in the current window, including this one.
async function bumpThrottle(env, key, windowMs) {
  const now = Date.now();
  const row = await env.DB.prepare(
    `INSERT INTO reset_throttle (key, window_start, count) VALUES (?, ?, 1)
     ON CONFLICT(key) DO UPDATE SET
       window_start = CASE
         WHEN excluded.window_start - reset_throttle.window_start >= ? THEN excluded.window_start
         ELSE reset_throttle.window_start
       END,
       count = CASE
         WHEN excluded.window_start - reset_throttle.window_start >= ? THEN 1
         ELSE reset_throttle.count + 1
       END
     RETURNING count`,
  )
    .bind(key, now, windowMs, windowMs)
    .first();
  return Number(row?.count ?? 1);
}

// Behind a TLS-terminating proxy the Worker sees plain http, so the link we
// email must take the public scheme/host from the forwarding headers.
function requestOrigin(request) {
  const url = new URL(request.url);
  const host = request.headers.get("X-Forwarded-Host") || url.host;
  const hostname = host.split(":")[0];
  const isLocal = hostname === "localhost" || hostname === "127.0.0.1" || hostname === "::1" || hostname === "[::1]";
  const forwarded = request.headers.get("X-Forwarded-Proto");
  const proto = forwarded === "https" || forwarded === "http" ? forwarded : isLocal ? "http" : "https";
  return `${proto}://${host}`;
}

// ---------------------------------------------------------------- rendering

function render(template, slots = {}) {
  let out = template;
  for (const [key, value] of Object.entries(slots)) {
    out = out.split(`{{${key}}}`).join(value ?? "");
  }
  return out.replace(/\{\{[A-Z_]+\}\}/g, "");
}

function html(body, status = 200, headers = {}) {
  return new Response(body, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      ...headers,
    },
  });
}

function redirect(location, cookie) {
  const headers = { Location: location, "Cache-Control": "no-store" };
  if (cookie) headers["Set-Cookie"] = cookie;
  return new Response(null, { status: 303, headers });
}

async function formData(request) {
  const body = await request.text();
  return new URLSearchParams(body);
}

// ------------------------------------------------------------------ auth

async function currentUser(request, env) {
  const { user } = await loadSession(request, env);
  return user;
}

function sessionCookie(request, token) {
  return serializeCookie(SESSION_COOKIE, token, { secure: isSecure(request) });
}

function signIn(request, env, user) {
  return createSession(env, user.id).then((token) => {
    const target = user.role === "admin" ? "/admin" : "/dashboard";
    return redirect(target, sessionCookie(request, token));
  });
}

/** Returns { user } or { response } when the visitor must be sent elsewhere. */
async function requireUser(request, env, { adminOnly = false } = {}) {
  const user = await currentUser(request, env);
  if (!user) return { response: redirect("/login") };
  if ((user.account_status ?? "active") === "suspended") {
    const cookie = await destroySession(request, env);
    return { response: redirect("/login?error=suspended", cookie) };
  }
  if (adminOnly && user.role !== "admin") {
    return { response: redirect("/dashboard") };
  }
  return { user };
}

async function handleLogout(request, env) {
  const cookie = await destroySession(request, env);
  return redirect("/login", cookie);
}

// ------------------------------------------------------------------ login

async function loginPage(request, env, { error = "", email = "" } = {}) {
  const alerts = error ? errorBox(error) : "";
  return html(render(loginTpl, { ALERTS: alerts, EMAIL: esc(email) }));
}

// The shipped seed stores this exact bcrypt hash for the admin row. While it is
// still there the account counts as un-provisioned: the seeded password can
// never sign in, and the operator has to supply the bootstrap password from the
// ADMIN_PASSWORD secret. A successful bootstrap writes a fresh hash, after
// which the secret is no longer consulted and /profile governs the password.
const SEED_ADMIN_PASSWORD = "password";

async function isSeedAdminPassword(hash) {
  return verifyPassword(SEED_ADMIN_PASSWORD, hash);
}

// Length-independent enough for a single shared secret; compares every byte.
function equalSecret(a, b) {
  const left = new TextEncoder().encode(a);
  const right = new TextEncoder().encode(b);
  if (left.length !== right.length) return false;
  let diff = 0;
  for (let index = 0; index < left.length; index += 1) diff |= left[index] ^ right[index];
  return diff === 0;
}

async function bootstrapAdmin(request, env, user, submitted, emailInput) {
  if (!env.ADMIN_PASSWORD) {
    return loginPage(request, env, {
      error:
        "Administrator sign-in is disabled: the seeded password is no longer accepted and ADMIN_PASSWORD is not configured. Set it as a project secret, redeploy, then sign in.",
      email: emailInput,
    });
  }
  if (!equalSecret(submitted, env.ADMIN_PASSWORD)) {
    return loginPage(request, env, { error: "Incorrect password. Please try again.", email: emailInput });
  }
  await env.DB.prepare("UPDATE users SET password = ? WHERE id = ?")
    .bind(await hashPassword(submitted), user.id)
    .run();
  return signIn(request, env, user);
}

async function loginPost(request, env) {
  const form = await formData(request);
  const emailInput = (form.get("email") ?? "").trim().toLowerCase();
  const password = (form.get("password") ?? "").trim();
  const isAdminLogin = emailInput === "admin";

  if (!emailInput) {
    return loginPage(request, env, { error: "Please enter your email address or username." });
  }
  if (!isAdminLogin && !isValidEmail(emailInput)) {
    return loginPage(request, env, { error: "Please enter a valid email address.", email: emailInput });
  }
  if (!password) {
    return loginPage(request, env, { error: "Please enter your password.", email: emailInput });
  }

  const user = isAdminLogin
    ? await env.DB.prepare(
        "SELECT id, full_name, email, password, role, account_status FROM users WHERE role = 'admin' LIMIT 1",
      ).first()
    : await env.DB.prepare(
        "SELECT id, full_name, email, password, role, account_status FROM users WHERE email = ? LIMIT 1",
      )
        .bind(emailInput)
        .first();

  if (!user) {
    return loginPage(request, env, {
      error: "No account found for this email. Please create an account first.",
      email: emailInput,
    });
  }

  // Un-provisioned admins never authenticate against the seeded hash, even if
  // the submitted password happens to be the old default.
  if (user.role === "admin" && (await isSeedAdminPassword(user.password))) {
    return bootstrapAdmin(request, env, user, password, emailInput);
  }

  if (!(await verifyPassword(password, user.password))) {
    return loginPage(request, env, { error: "Incorrect password. Please try again.", email: emailInput });
  }

  if ((user.account_status ?? "active") === "suspended") {
    return loginPage(request, env, {
      error: "This account has been suspended. Please contact an administrator.",
      email: emailInput,
    });
  }

  return signIn(request, env, user);
}

// --------------------------------------------------------------- register

async function registerPage(request, env, { error = "", fullName = "", email = "" } = {}) {
  return html(
    render(registerTpl, {
      ALERTS: error ? errorBox(error) : "",
      FULL_NAME: esc(fullName),
      EMAIL: esc(email),
    }),
  );
}

async function registerPost(request, env) {
  const form = await formData(request);
  const fullName = (form.get("fullName") ?? "").trim();
  const email = (form.get("email") ?? "").trim().toLowerCase();
  const password = (form.get("password") ?? "").trim();
  const confirmPassword = (form.get("confirmPassword") ?? "").trim();
  const retry = { fullName, email };

  if (fullName.length < 2) {
    return registerPage(request, env, { error: "Name must be at least 2 characters long.", ...retry });
  }
  if (!isValidEmail(email)) {
    return registerPage(request, env, { error: "Please enter a valid email address.", ...retry });
  }
  if (!isStrongPassword(password)) {
    return registerPage(request, env, {
      error: "Use 8+ characters, 1 uppercase letter, and 1 number.",
      ...retry,
    });
  }
  if (password !== confirmPassword) {
    return registerPage(request, env, { error: "Passwords do not match.", ...retry });
  }

  const existing = await env.DB.prepare("SELECT id FROM users WHERE email = ? LIMIT 1").bind(email).first();
  if (existing) {
    return registerPage(request, env, {
      error: "An account with this email already exists. Please log in instead.",
      ...retry,
    });
  }

  const hashed = await hashPassword(password);
  const result = await env.DB.prepare(
    "INSERT INTO users (full_name, email, password, role, account_status) VALUES (?, ?, ?, 'user', 'active')",
  )
    .bind(fullName, email, hashed)
    .run();

  const userId = result.meta?.last_row_id;
  const user = await env.DB.prepare("SELECT id, full_name, email, role, account_status FROM users WHERE id = ?")
    .bind(userId)
    .first();

  if (!user) {
    return registerPage(request, env, { error: "Registration failed. Please try again.", ...retry });
  }
  return signIn(request, env, user);
}

// --------------------------------------------------------- forgot password

function forgotPage(request, env, { error = "", success = "", devLink = "", email = "" } = {}) {
  let messages = "";
  if (error) messages += `<div class="alert-box alert-error">${esc(error)}</div>`;
  if (success) messages += `<div class="alert-box alert-success">${esc(success)}</div>`;
  if (devLink) {
    messages += `<div class="alert-box alert-success">Email delivery is not configured, so use this reset link directly:<br><a href="${esc(devLink)}">${esc(devLink)}</a></div>`;
  }
  return html(render(forgotTpl, { MESSAGES: messages, EMAIL: esc(email) }));
}

async function forgotPost(request, env) {
  const form = await formData(request);
  const email = (form.get("email") ?? "").trim();
  const generic = "If that email is registered, a password reset link has been sent to your email inbox.";

  if (!isValidEmail(email)) {
    return forgotPage(request, env, { error: "Please enter a valid email address.", email });
  }

  // A throttled request answers exactly like a real send; a different reply
  // would tell an attacker which addresses exist and which are rate limited.
  const ipRequests = await bumpThrottle(env, `ip:${await sha256Hex(clientIp(request))}`, RESET_IP_WINDOW_MS);
  if (ipRequests > RESET_IP_LIMIT) {
    return forgotPage(request, env, { success: generic, email });
  }

  const user = await env.DB.prepare("SELECT id FROM users WHERE email = ? LIMIT 1").bind(email).first();

  if (!user) {
    return forgotPage(request, env, { success: generic, email });
  }

  // Only known addresses get a row, so probing random emails cannot grow the table.
  const emailKey = `email:${email.toLowerCase()}`;
  const emailRequests = await bumpThrottle(env, emailKey, RESET_EMAIL_WINDOW_MS);
  if (emailRequests > 1) {
    // Do not touch the pending token: the link already in the inbox must keep working.
    return forgotPage(request, env, { success: generic, email });
  }

  const token = randomToken(32);
  const expiresAt = new Date(Date.now() + 15 * 60 * 1000).toISOString();
  await env.DB.prepare("UPDATE users SET reset_token = ?, reset_expires = ? WHERE id = ?")
    .bind(token, expiresAt, user.id)
    .run();

  const origin = requestOrigin(request);
  const resetLink = `${origin}/reset-password?token=${encodeURIComponent(token)}`;
  const delivery = await sendResetEmail(env, { to: email, resetLink });

  if (delivery.sent) {
    return forgotPage(request, env, { success: generic, email });
  }

  // Nothing reached the inbox, so give the window back instead of locking the
  // address out for five minutes: the user has no link and must be able to
  // retry. The per-IP cap above still limits repeated attempts.
  await env.DB.prepare("DELETE FROM reset_throttle WHERE key = ?").bind(emailKey).run();

  // Never print a live reset link on a public origin: that would let anyone
  // take over an account by requesting a reset for someone else's address.
  const host = new URL(request.url).hostname;
  const localRequest = host === "localhost" || host === "127.0.0.1" || host === "[::1]";
  const mayShowLink = localRequest || env.RESET_LINK_DEBUG === "1";

  return forgotPage(request, env, {
    success: generic,
    devLink: mayShowLink ? resetLink : "",
    email,
  });
}

// ---------------------------------------------------------- reset password

function resetPage(request, env, { token = "", body }) {
  return html(render(resetTpl, { BODY: body }));
}

async function resetGet(request, env) {
  const url = new URL(request.url);
  const raw = url.searchParams.get("token") ?? "";
  return resetFlow(request, env, raw, "");
}

async function resetPost(request, env) {
  const form = await formData(request);
  const raw = form.get("token") ?? new URL(request.url).searchParams.get("token") ?? "";
  return resetFlow(request, env, raw, form.get("new_password") ?? "", form.get("confirm_password") ?? "");
}

async function resetFlow(request, env, rawToken, newPassword, confirmPassword = "") {
  const token = String(rawToken).replace(/\s+/g, "").trim();
  let invalidReason = "This password reset link is invalid, expired, or has already been used.";
  let user = null;

  if (token === "" || !/^[a-f0-9]{64}$/i.test(token)) {
    invalidReason = "The reset token in the URL is missing or incomplete.";
  } else {
    user = await env.DB.prepare("SELECT id, email, reset_expires FROM users WHERE reset_token = ? LIMIT 1")
      .bind(token)
      .first();
    if (!user) {
      invalidReason =
        "No matching reset request was found. You may have opened an older email link or already used it.";
    } else if (!user.reset_expires || new Date(user.reset_expires).getTime() < Date.now()) {
      invalidReason = "This reset link has expired. Please request a new one.";
      user = null;
    }
  }

  if (newPassword === "") {
    if (!user) {
      return resetPage(request, env, {
        body: `<h2>Invalid or expired link</h2>
            <div class="alert-error">${esc(invalidReason)}</div>
            <a href="/forgot-password" class="btn-primary" style="display: block; text-align: center; text-decoration: none; line-height: 44px;">
              Request a New Link
            </a>`,
      });
    }
    return resetPage(request, env, {
      body: `<h2>Set new password</h2>
            <p style="font-size: 13px; color: #64748b; margin-bottom: 16px;">
              Account: <strong>${esc(user.email)}</strong>
            </p>
            <form action="/reset-password?token=${encodeURIComponent(token)}" method="POST">
              <input type="hidden" name="token" value="${esc(token)}" />
              <div class="input-group">
                <label for="new_password">NEW PASSWORD</label>
                <input id="new_password" name="new_password" type="password" placeholder="At least 6 characters" required />
              </div>
              <div class="input-group">
                <label for="confirm_password">CONFIRM PASSWORD</label>
                <input id="confirm_password" name="confirm_password" type="password" placeholder="Repeat new password" required />
              </div>
              <button type="submit" class="btn-primary">Save New Password</button>
            </form>`,
    });
  }

  let error = "";
  if (!user) {
    error = invalidReason;
  } else if (newPassword.length < 6) {
    error = "Password must be at least 6 characters.";
  } else if (newPassword !== confirmPassword) {
    error = "Passwords do not match.";
  }

  if (error) {
    return resetPage(request, env, {
      body: `<h2>Set new password</h2>
            <div class="alert-error">${esc(error)}</div>
            <a href="/forgot-password" class="btn-primary" style="display: block; text-align: center; text-decoration: none; line-height: 44px;">
              Request a New Link
            </a>`,
    });
  }

  const hashed = await hashPassword(newPassword);
  await env.DB.prepare(
    "UPDATE users SET password = ?, reset_token = NULL, reset_expires = NULL WHERE id = ?",
  )
    .bind(hashed, user.id)
    .run();
  // Invalidate any sessions that were open with the old password.
  await env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(user.id).run();

  return redirect("/login?reset=success");
}

// ------------------------------------------------------ cloud database setup

// Freebuff Sites has no SQL console, so the deployed database is created by this
// endpoint once, right after the first deploy. Both migration files are
// idempotent (CREATE TABLE IF NOT EXISTS / INSERT OR IGNORE), so re-running it
// is harmless. It answers 404 until INIT_TOKEN is set as a site secret.
async function handleInit(request, env) {
  if (request.method !== "POST" || !env.INIT_TOKEN) {
    return new Response("Not found", { status: 404 });
  }
  if ((request.headers.get("x-init-token") ?? "") !== env.INIT_TOKEN) {
    return new Response("Forbidden", { status: 403 });
  }

  const statements = [schemaSql, throttleSql]
    .join("\n")
    .split(";")
    .map((statement) => statement.trim())
    .filter((statement) => statement.length > 0)
    .filter((statement) => statement.split("\n").some((line) => line.trim() && !line.trim().startsWith("--")));

  let applied = 0;
  for (const statement of statements) {
    await env.DB.prepare(statement).run();
    applied += 1;
  }

  return Response.json({ ok: true, applied });
}

// --------------------------------------------------------------- dashboard

function taskRow(task) {
  const isCompleted = task.status === "completed";
  const id = Number(task.id);
  return `              <div
                class="task-item ${isCompleted ? "completed" : ""}"
                data-status="${esc(task.status)}"
                data-task-id="${id}"
              >
                <!-- Toggle Checkbox Form -->
                <form action="/dashboard" method="POST" style="display: flex; align-items: center; margin: 0;">
                  <input type="hidden" name="action" value="toggle" />
                  <input type="hidden" name="task_id" value="${id}" />
                  <input type="hidden" name="status" value="${isCompleted ? "pending" : "completed"}" />
                  <input
                    type="checkbox"
                    class="task-checkbox"
                    ${isCompleted ? "checked" : ""}
                    onchange="this.form.submit()"
                  />
                </form>

                <!-- Normal View -->
                <div class="task-details view-mode">
                  <span class="task-title">${esc(task.title)}</span>
                  <span class="task-date">${esc(formatDeadline(task.deadline))}</span>
                </div>

                <div class="task-actions view-mode">
                  <button type="button" class="action-btn edit-btn" onclick="openEdit(${id})">EDIT</button>
                  <form action="/dashboard" method="POST" style="display: inline; margin: 0;" onsubmit="return confirm('Delete this task?');">
                    <input type="hidden" name="action" value="delete" />
                    <input type="hidden" name="task_id" value="${id}" />
                    <button type="submit" class="action-btn delete-btn">DELETE</button>
                  </form>
                </div>

                <!-- Inline Edit Form -->
                <form action="/dashboard" method="POST" class="edit-inline-form edit-mode">
                  <input type="hidden" name="action" value="edit" />
                  <input type="hidden" name="task_id" value="${id}" />
                  <input type="text" name="title" value="${esc(task.title)}" required />
                  <input type="date" name="deadline" value="${esc(task.deadline ?? "")}" />
                  <button type="submit" class="save-edit-btn">Save</button>
                  <button type="button" class="cancel-edit-btn" onclick="closeEdit(${id})">Cancel</button>
                </form>
              </div>`;
}

async function loadTasks(env, userId) {
  const { results } = await env.DB.prepare(
    "SELECT id, title, deadline, status FROM tasks WHERE user_id = ? ORDER BY id DESC",
  )
    .bind(userId)
    .all();
  return results ?? [];
}

async function dashboardPage(request, env, user) {
  const tasks = await loadTasks(env, user.id);
  const total = tasks.length;
  const completed = tasks.filter((t) => t.status === "completed").length;
  const pending = total - completed;

  return html(
    render(dashboardTpl, {
      TOTAL: String(total),
      PENDING: String(pending),
      COMPLETED: String(completed),
      INITIALS: esc(initialsFrom(user.full_name)),
      NAME: esc(user.full_name),
      EMAIL: esc(user.email),
      TASKS: tasks.length
        ? tasks.map(taskRow).join("\n")
        : '            <div class="empty-state">No tasks yet. Add your first task above!</div>',
    }),
  );
}

async function dashboardPost(request, env, user) {
  const form = await formData(request);
  const action = form.get("action") ?? "";
  const userId = user.id;

  if (action === "add") {
    const title = (form.get("title") ?? "").trim();
    const deadline = (form.get("deadline") ?? "").trim();
    if (title !== "") {
      await env.DB.prepare(
        "INSERT INTO tasks (user_id, title, deadline, status) VALUES (?, ?, ?, 'pending')",
      )
        .bind(userId, title, deadline)
        .run();
    }
  } else if (action === "toggle") {
    const taskId = Number(form.get("task_id") ?? 0);
    const newStatus = (form.get("status") ?? "pending") === "completed" ? "completed" : "pending";
    if (taskId > 0) {
      await env.DB.prepare("UPDATE tasks SET status = ? WHERE id = ? AND user_id = ?")
        .bind(newStatus, taskId, userId)
        .run();
    }
  } else if (action === "edit") {
    const taskId = Number(form.get("task_id") ?? 0);
    const title = (form.get("title") ?? "").trim();
    const deadline = (form.get("deadline") ?? "").trim();
    if (taskId > 0 && title !== "") {
      await env.DB.prepare("UPDATE tasks SET title = ?, deadline = ? WHERE id = ? AND user_id = ?")
        .bind(title, deadline, taskId, userId)
        .run();
    }
  } else if (action === "delete") {
    const taskId = Number(form.get("task_id") ?? 0);
    if (taskId > 0) {
      await env.DB.prepare("DELETE FROM tasks WHERE id = ? AND user_id = ?")
        .bind(taskId, userId)
        .run();
    }
  }

  return redirect("/dashboard");
}

// ----------------------------------------------------------------- profile

async function profilePage(request, env, user, { success = "", error = "" } = {}) {
  const fresh = await env.DB.prepare("SELECT id, full_name, email, role, account_status FROM users WHERE id = ?")
    .bind(user.id)
    .first();
  const account = fresh ?? user;
  const isAdmin = account.role === "admin";
  const name = account.full_name ?? "User";
  const email = account.email ?? "";

  let nav;
  let stats;
  if (isAdmin) {
    nav = `            <div class="nav-section-title">ADMIN</div>
            <a href="/admin" class="nav-item">Overview</a>`;
    const users = await env.DB.prepare("SELECT COUNT(*) AS total FROM users WHERE role != 'admin'").first();
    const tasks = await env.DB.prepare(
      "SELECT COUNT(*) AS total, SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) AS completed FROM tasks",
    ).first();
    const totalTasks = Number(tasks?.total ?? 0);
    const done = Number(tasks?.completed ?? 0);
    stats = `<h3>Platform overview</h3>
              <div class="stat-row"><span>total users</span><strong>${Number(users?.total ?? 0)}</strong></div>
              <div class="stat-row"><span>total tasks</span><strong>${totalTasks}</strong></div>
              <div class="stat-row"><span>completion rate</span><strong style="color: #22c55e">${completionRate(done, totalTasks)}%</strong></div>`;
  } else {
    const counts = await env.DB.prepare(
      `SELECT COUNT(*) AS total, SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) AS completed
         FROM tasks WHERE user_id = ?`,
    )
      .bind(account.id)
      .first();
    const total = Number(counts?.total ?? 0);
    const done = Number(counts?.completed ?? 0);
    nav = `            <div class="nav-section-title">TASKS</div>
            <a href="/dashboard" class="nav-item"><span>All Tasks</span><span class="badge" id="sidebarBadgeAll">${total}</span></a>
            <a href="/dashboard" class="nav-item"><span>Pending</span><span class="badge" id="sidebarBadgePending">${total - done}</span></a>
            <a href="/dashboard" class="nav-item"><span>Completed</span><span class="badge" id="sidebarBadgeCompleted">${done}</span></a>`;
    stats = `<h3>Your activity</h3>
              <div class="stat-row"><span>total tasks</span><strong id="profileTotal">${total}</strong></div>
              <div class="stat-row"><span>completed</span><strong id="profileCompleted" style="color: #22c55e">${done}</strong></div>
              <div class="stat-row"><span>completion rate</span><strong id="profileRate">${completionRate(done, total)}%</strong></div>`;
  }

  return html(
    render(profileTpl, {
      TITLE: isAdmin ? "Admin Profile" : "Profile",
      INITIALS: esc(initialsFrom(name)),
      NAME: esc(name),
      EMAIL: esc(email),
      ROLE_BADGE: isAdmin
        ? `<div style="margin-left: auto; background: #2563eb; color: white; padding: 2px 6px; font-size: 9px; border-radius: 4px;">ADMIN</div>`
        : "",
      NAV: nav,
      STATS: stats,
      SUBTITLE: isAdmin
        ? "Manage your administrator credentials and security settings."
        : "Manage your account details, security, and appearance.",
      ALERTS: (success ? successBox(success) : "") + (error ? errorBanner(error) : ""),
    }),
  );
}

async function profilePost(request, env, user) {
  const form = await formData(request);
  const action = form.get("action") ?? "";

  if (action === "update_profile") {
    const newName = (form.get("fullName") ?? "").trim();
    const newEmail = (form.get("email") ?? "").trim().toLowerCase();

    if (newName.length < 2) {
      return profilePage(request, env, user, { error: "Name must be at least 2 characters long." });
    }
    if (!isValidEmail(newEmail)) {
      return profilePage(request, env, user, { error: "Please enter a valid email address." });
    }

    const clash = await env.DB.prepare("SELECT id FROM users WHERE email = ? AND id != ? LIMIT 1")
      .bind(newEmail, user.id)
      .first();
    if (clash) {
      return profilePage(request, env, user, {
        error: "That email address is already in use by another account.",
      });
    }

    await env.DB.prepare("UPDATE users SET full_name = ?, email = ? WHERE id = ?")
      .bind(newName, newEmail, user.id)
      .run();
    return profilePage(request, env, user, { success: "Profile details updated successfully." });
  }

  if (action === "update_password") {
    const newPassword = (form.get("newPassword") ?? "").trim();
    const confirmPassword = (form.get("confirmPassword") ?? "").trim();

    if (!isStrongPassword(newPassword)) {
      return profilePage(request, env, user, {
        error: "Password must be 8+ characters with at least 1 uppercase letter and 1 number.",
      });
    }
    if (newPassword !== confirmPassword) {
      return profilePage(request, env, user, { error: "New passwords do not match." });
    }

    const hashed = await hashPassword(newPassword);
    await env.DB.prepare("UPDATE users SET password = ? WHERE id = ?").bind(hashed, user.id).run();
    return profilePage(request, env, user, { success: "Password updated successfully." });
  }

  return profilePage(request, env, user);
}

// ------------------------------------------------------------------- admin

function adminRow(u) {
  const isSuspended = (u.account_status ?? "active") === "suspended";
  const total = Number(u.total_tasks ?? 0);
  const done = Number(u.completed_tasks ?? 0);
  return `              <tr
                  class="user-row"
                  data-search="${esc(((u.full_name ?? "") + " " + (u.email ?? "")).toLowerCase())}"
                >
                  <td>
                    <div style="font-weight: 600; color: #0f172a;">${esc(u.full_name)}</div>
                    <div style="font-size: 12px; color: #64748b;">${esc(u.email)}</div>
                  </td>
                  <td>
                    <span style="font-weight: 600;">${done}</span> / ${total} done
                  </td>
                  <td>
                    <span class="status-pill ${isSuspended ? "status-suspended" : "status-active"}">
                      ${isSuspended ? "Suspended" : "Active"}
                    </span>
                  </td>
                  <td>
                    <div class="admin-actions-cell">
                      <form action="/admin" method="POST" style="margin: 0;">
                        <input type="hidden" name="action" value="toggle_status" />
                        <input type="hidden" name="user_id" value="${Number(u.id)}" />
                        <input type="hidden" name="new_status" value="${isSuspended ? "active" : "suspended"}" />
                        <button type="submit" class="tbl-btn ${isSuspended ? "tbl-btn-activate" : "tbl-btn-suspend"}">
                          ${isSuspended ? "Activate" : "Suspend"}
                        </button>
                      </form>
                      <form
                        action="/admin"
                        method="POST"
                        style="margin: 0;"
                        onsubmit="return confirm(${JSON.stringify(`Remove ${u.full_name} and all their tasks?`).replace(/"/g, "&quot;")});"
                      >
                        <input type="hidden" name="action" value="delete_user" />
                        <input type="hidden" name="user_id" value="${Number(u.id)}" />
                        <button type="submit" class="tbl-btn tbl-btn-delete">Remove</button>
                      </form>
                    </div>
                  </td>
                </tr>`;
}

async function adminPage(request, env, user) {
  const { results: users } = await env.DB.prepare(
    `SELECT u.id, u.full_name, u.email, u.account_status,
            COUNT(t.id) AS total_tasks,
            SUM(CASE WHEN t.status = 'completed' THEN 1 ELSE 0 END) AS completed_tasks
       FROM users u
       LEFT JOIN tasks t ON u.id = t.user_id
      WHERE u.role != 'admin'
      GROUP BY u.id, u.full_name, u.email, u.account_status
      ORDER BY u.id DESC`,
  ).all();
  const list = users ?? [];
  const activeUsers = list.filter((u) => (u.account_status ?? "active") === "active").length;

  const taskStats = await env.DB.prepare(
    "SELECT COUNT(*) AS total, SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) AS completed FROM tasks",
  ).first();
  const totalTasks = Number(taskStats?.total ?? 0);
  const completedTasks = Number(taskStats?.completed ?? 0);

  return html(
    render(adminTpl, {
      INITIALS: esc(initialsFrom(user.full_name)),
      NAME: esc(user.full_name ?? "System Admin"),
      EMAIL: esc(user.email ?? "admin@todo.local"),
      TOTAL_USERS: String(list.length),
      ACTIVE_USERS: String(activeUsers),
      TOTAL_TASKS: String(totalTasks),
      COMPLETED_TASKS: String(completedTasks),
      PENDING_TASKS: String(totalTasks - completedTasks),
      RATE: String(completionRate(completedTasks, totalTasks)),
      ROWS: list.length
        ? list.map(adminRow).join("\n")
        : `              <tr>
                <td colspan="4" style="text-align: center; padding: 24px; color: #94a3b8;">
                  No registered users found yet.
                </td>
              </tr>`,
    }),
  );
}

async function adminPost(request, env, user) {
  const form = await formData(request);
  const action = form.get("action") ?? "";
  const targetUserId = Number(form.get("user_id") ?? 0);

  if (targetUserId > 0) {
    if (action === "toggle_status") {
      const newStatus = (form.get("new_status") ?? "active") === "suspended" ? "suspended" : "active";
      await env.DB.prepare("UPDATE users SET account_status = ? WHERE id = ? AND role != 'admin'")
        .bind(newStatus, targetUserId)
        .run();
      if (newStatus === "suspended") {
        await env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(targetUserId).run();
      }
    } else if (action === "delete_user") {
      // Remove dependent rows first (MySQL relied on the FK, D1 also cascades).
      await env.DB.batch([
        env.DB.prepare("DELETE FROM tasks WHERE user_id = ?").bind(targetUserId),
        env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(targetUserId),
        env.DB.prepare("DELETE FROM users WHERE id = ? AND role != 'admin'").bind(targetUserId),
      ]);
    }
  }

  return redirect("/admin");
}

// ------------------------------------------------------------------ routes

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname.length > 1 ? url.pathname.replace(/\/+$/, "") : url.pathname;
    const method = request.method === "HEAD" ? "GET" : request.method;

    // Keep old XAMPP bookmarks (/pages/login.php, index.php) working.
    if (path.endsWith(".php")) {
      const legacy = path.endsWith("/index.php") || path === "/index.php" ? "/login" : path.replace(/\.php$/, "");
      return redirect(legacy + url.search);
    }

    const logout = url.searchParams.get("logout");
    if (logout !== null && method === "GET" && ["/dashboard", "/profile", "/admin"].includes(path)) {
      return handleLogout(request, env);
    }

    if (path === "/") return redirect("/login");

    if (path === "/login") {
      if (method === "POST") return loginPost(request, env);
      const user = await currentUser(request, env);
      if (user) return redirect(user.role === "admin" ? "/admin" : "/dashboard");
      if (url.searchParams.get("error") === "suspended") {
        return loginPage(request, env, {
          error: "This account has been suspended. Please contact an administrator.",
        });
      }
      return loginPage(request, env);
    }

    if (path === "/register") {
      if (method === "POST") return registerPost(request, env);
      const user = await currentUser(request, env);
      if (user) return redirect(user.role === "admin" ? "/admin" : "/dashboard");
      return registerPage(request, env);
    }

    if (path === "/forgot-password") {
      return method === "POST" ? forgotPost(request, env) : forgotPage(request, env);
    }

    if (path === "/reset-password") {
      return method === "POST" ? resetPost(request, env) : resetGet(request, env);
    }

    if (path === "/_init") return handleInit(request, env);

    if (path === "/dashboard") {
      const gate = await requireUser(request, env);
      if (gate.response) return gate.response;
      return method === "POST" ? dashboardPost(request, env, gate.user) : dashboardPage(request, env, gate.user);
    }

    if (path === "/profile") {
      const gate = await requireUser(request, env);
      if (gate.response) return gate.response;
      return method === "POST" ? profilePost(request, env, gate.user) : profilePage(request, env, gate.user);
    }

    if (path === "/admin") {
      const gate = await requireUser(request, env, { adminOnly: true });
      if (gate.response) return gate.response;
      return method === "POST" ? adminPost(request, env, gate.user) : adminPage(request, env, gate.user);
    }

    // Static assets (CSS, password-toggle.js) when deployed on Sites.
    if (env.ASSETS) {
      const asset = await env.ASSETS.fetch(request);
      if (asset.status !== 404) return asset;
    }

    return html(
      `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Not found - To Do List</title></head><body style="font-family: Inter, sans-serif; padding: 40px;"><h1>404 — Page not found</h1><p><a href="/dashboard">Go to your tasks</a></p></body></html>`,
      404,
    );
  },
};
