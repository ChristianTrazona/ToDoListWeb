// Password reset emails.
//
// The XAMPP version sent mail by opening a raw socket to smtp.gmail.com with a
// Gmail app password. Workers have no raw TCP, so the same Gmail mailbox is
// reached over its HTTPS API instead, authorised by an OAuth refresh token.
//
// Provider order:
//   1. Gmail API when GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET and
//      GOOGLE_REFRESH_TOKEN are set. Needs no domain: the mail is sent by the
//      Gmail account itself, so it is DMARC-aligned and reaches any recipient.
//   2. SMTP2GO when SMTP2GO_API_KEY is set (free plan, verified sender).
//   3. Resend when RESEND_API_KEY is set (legacy; only mails the account owner
//      until a paid-for domain is verified).
// With no provider configured the reset link is returned to the caller instead,
// so the flow stays testable.

const GOOGLE_TOKEN_ENDPOINT = "https://oauth2.googleapis.com/token";
const GMAIL_SEND_ENDPOINT = "https://gmail.googleapis.com/gmail/v1/users/me/messages/send";
const SMTP2GO_ENDPOINT = "https://api.smtp2go.com/v3/email/send";
const RESEND_ENDPOINT = "https://api.resend.com/emails";

function resetEmailHtml(resetLink) {
  return `
        <div style="font-family: Arial, sans-serif; max-width: 480px; margin: 0 auto; padding: 20px; border: 1px solid #e2e8f0; border-radius: 10px;">
          <h2 style="color: #0f172a; margin-top: 0;">Password Reset Request</h2>
          <p style="color: #475569; font-size: 14px; line-height: 1.6;">
            Click the button below to set a new password for your To-Do List account. This link expires in <strong>15 minutes</strong>.
          </p>
          <p style="margin: 24px 0;">
            <a href="${resetLink}" style="display: inline-block; background: #2563eb; color: #ffffff; text-decoration: none; padding: 12px 20px; border-radius: 8px; font-weight: 600; font-size: 14px;">
              Reset Password
            </a>
          </p>
          <p style="color: #64748b; font-size: 12px; word-break: break-all;">
            Or copy and paste this link into your browser:<br>${resetLink}
          </p>
        </div>
      `;
}

export async function sendResetEmail(env, { to, resetLink }) {
  const subject = `Reset Your To-Do List Password (${new Date().toUTCString()})`;
  const html = resetEmailHtml(resetLink);
  const text = `Reset your To-Do List password by opening this link (valid for 15 minutes):\n\n${resetLink}\n`;

  if (env.GOOGLE_REFRESH_TOKEN && env.GOOGLE_CLIENT_ID && env.GOOGLE_CLIENT_SECRET) {
    return sendViaGmail(env, { to, subject, html, text });
  }
  if (env.SMTP2GO_API_KEY) {
    return sendViaSmtp2go(env, { to, subject, html, text });
  }
  if (env.RESEND_API_KEY) {
    return sendViaResend(env, { to, subject, html });
  }

  console.error("reset email skipped: no mail provider credentials are set");
  return { sent: false, reason: "no-provider" };
}

// ---------------------------------------------------------------- Gmail API

async function sendViaGmail(env, { to, subject, html, text }) {
  // Gmail only accepts a From address the account owns or has verified as a
  // send-as alias, so the sender is configuration, not a default.
  if (!env.MAIL_FROM) {
    console.error("reset email skipped: MAIL_FROM must name the Gmail account sending the mail");
    return { sent: false, reason: "no-sender" };
  }

  let accessToken;
  try {
    accessToken = await gmailAccessToken(env);
  } catch (error) {
    console.error(`Gmail token exchange failed: ${error.message}`);
    return { sent: false, reason: "auth-error" };
  }

  const raw = base64Url(new TextEncoder().encode(mimeMessage({ from: env.MAIL_FROM, to, subject, html, text })));
  const response = await fetch(GMAIL_SEND_ENDPOINT, {
    method: "POST",
    headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" },
    body: JSON.stringify({ raw }),
  });

  const body = await response.text();
  if (!response.ok) {
    // Logged for the server operator only; never shown to the visitor.
    console.error(`Gmail rejected the reset email (${response.status}): ${body.slice(0, 500)}`);
    return { sent: false, reason: `provider-error-${response.status}` };
  }

  let id = null;
  try {
    id = JSON.parse(body).id ?? null;
  } catch {
    id = null;
  }
  console.log(`reset email accepted by Gmail for delivery${id ? ` (id ${id})` : ""}`);
  return { sent: true, id };
}

async function gmailAccessToken(env) {
  const response = await fetch(GOOGLE_TOKEN_ENDPOINT, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      client_id: env.GOOGLE_CLIENT_ID,
      client_secret: env.GOOGLE_CLIENT_SECRET,
      refresh_token: env.GOOGLE_REFRESH_TOKEN,
      grant_type: "refresh_token",
    }).toString(),
  });

  const body = await response.text();
  let payload = null;
  try {
    payload = JSON.parse(body);
  } catch {
    payload = null;
  }

  if (!response.ok || !payload?.access_token) {
    const reason = payload?.error_description || payload?.error || `status ${response.status}`;
    throw new Error(reason);
  }
  return payload.access_token;
}

function mimeMessage({ from, to, subject, html, text }) {
  const boundary = `todo-${crypto.randomUUID()}`;
  const encoder = new TextEncoder();
  const part = (type, value) =>
    [
      `--${boundary}`,
      `Content-Type: ${type}; charset="UTF-8"`,
      "Content-Transfer-Encoding: base64",
      "",
      base64(encoder.encode(value)),
    ].join("\r\n");

  return [
    `From: ${from}`,
    `To: ${to}`,
    `Subject: ${subject}`,
    "MIME-Version: 1.0",
    `Content-Type: multipart/alternative; boundary="${boundary}"`,
    "",
    part("text/plain", text),
    part("text/html", html),
    `--${boundary}--`,
    "",
  ].join("\r\n");
}

function base64(bytes) {
  let binary = "";
  const chunk = 0x8000;
  for (let index = 0; index < bytes.length; index += chunk) {
    binary += String.fromCharCode(...bytes.subarray(index, index + chunk));
  }
  return btoa(binary);
}

// Gmail wants base64url for the raw message (no padding, - and _ instead of + and /).
function base64Url(bytes) {
  return base64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// -------------------------------------------------------------- SMTP2GO API

async function sendViaSmtp2go(env, { to, subject, html, text }) {
  // SMTP2GO rejects any sender that is not on its Verified Senders list.
  if (!env.MAIL_FROM) {
    console.error("reset email skipped: MAIL_FROM must name the verified SMTP2GO sender");
    return { sent: false, reason: "no-sender" };
  }

  const response = await fetch(SMTP2GO_ENDPOINT, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      api_key: env.SMTP2GO_API_KEY,
      sender: env.MAIL_FROM,
      to: [to],
      subject,
      html_body: html,
      text_body: text,
    }),
  });

  const body = await response.text();
  let payload = null;
  try {
    payload = JSON.parse(body);
  } catch {
    payload = null;
  }
  const data = payload?.data ?? {};
  const accepted = response.ok && (data.succeeded ?? 0) >= 1;

  if (!accepted) {
    console.error(`SMTP2GO rejected the reset email (${response.status}): ${body.slice(0, 500)}`);
    return { sent: false, reason: `provider-error-${response.status}` };
  }

  console.log(
    `reset email accepted by SMTP2GO for delivery${data.email_id ? ` (id ${data.email_id})` : ""}`,
  );
  return { sent: true, id: data.email_id ?? null };
}

// --------------------------------------------------------------- Resend API

async function sendViaResend(env, { to, subject, html }) {
  const from = env.MAIL_FROM || "To Do List <onboarding@resend.dev>";
  const response = await fetch(RESEND_ENDPOINT, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${env.RESEND_API_KEY}`,
    },
    body: JSON.stringify({ from, to: [to], subject, html }),
  });

  const body = await response.text();
  if (!response.ok) {
    console.error(`Resend rejected the reset email (${response.status}): ${body.slice(0, 500)}`);
    return { sent: false, reason: `provider-error-${response.status}` };
  }
  let id = null;
  try {
    id = JSON.parse(body).id ?? null;
  } catch {
    id = null;
  }
  console.log(`reset email accepted by Resend for delivery${id ? ` (id ${id})` : ""}`);
  return { sent: true, id };
}
