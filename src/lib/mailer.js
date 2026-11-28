// Password reset emails.
//
// The XAMPP version sent mail by opening a raw socket to smtp.gmail.com with a
// hard-coded Gmail app password. Workers cannot open SMTP sockets, so email is
// sent over HTTPS instead. Set RESEND_API_KEY (https://resend.com) and,
// optionally, MAIL_FROM as project secrets. Without a key the reset link is
// returned to the caller instead, so the flow stays testable.

export async function sendResetEmail(env, { to, resetLink }) {
  if (!env.RESEND_API_KEY) {
    console.error("reset email skipped: RESEND_API_KEY is not set");
    return { sent: false, reason: "no-provider" };
  }

  const from = env.MAIL_FROM || "To Do List <onboarding@resend.dev>";
  const response = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${env.RESEND_API_KEY}`,
    },
    body: JSON.stringify({
      from,
      to: [to],
      subject: `Reset Your To-Do List Password (${new Date().toUTCString()})`,
      html: `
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
      `,
    }),
  });

  const body = await response.text();
  if (!response.ok) {
    // Logged for the server operator only; never shown to the visitor.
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
