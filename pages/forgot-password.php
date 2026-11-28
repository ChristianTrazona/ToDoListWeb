<?php
session_start();
include 'db.php';

/**
 * Sends an HTML email directly through Gmail SMTP (no external libraries required).
 */
function sendResetEmail($toEmail, $resetLink, $gmailUser, $gmailAppPass) {
    $pass = str_replace(' ', '', $gmailAppPass);
    $sock = @stream_socket_client("ssl://smtp.gmail.com:465", $errno, $errstr, 15);
    if (!$sock) {
        return "Could not connect to Gmail server: $errstr";
    }

    $read = function () use ($sock) {
        $res = '';
        while ($line = fgets($sock, 515)) {
            $res .= $line;
            if (isset($line[3]) && $line[3] === ' ') break;
        }
        return $res;
    };

    $send = function ($cmd) use ($sock, $read) {
        fwrite($sock, $cmd . "\r\n");
        return $read();
    };

    if (substr($read(), 0, 3) !== '220') { fclose($sock); return "SMTP handshake failed."; }
    if (substr($send("EHLO localhost"), 0, 3) !== '250') { fclose($sock); return "EHLO failed."; }
    if (substr($send("AUTH LOGIN"), 0, 3) !== '334') { fclose($sock); return "AUTH LOGIN failed."; }
    if (substr($send(base64_encode($gmailUser)), 0, 3) !== '334') { fclose($sock); return "Gmail username rejected."; }
    if (substr($send(base64_encode($pass)), 0, 3) !== '235') {
        fclose($sock);
        return "Gmail login failed. Check your Gmail address and 16-character App Password.";
    }

    if (substr($send("MAIL FROM:<{$gmailUser}>"), 0, 3) !== '250') { fclose($sock); return "Sender rejected."; }
    if (substr($send("RCPT TO:<{$toEmail}>"), 0, 3) !== '250') { fclose($sock); return "Recipient rejected."; }
    if (substr($send("DATA"), 0, 3) !== '354') { fclose($sock); return "DATA command failed."; }

    // Unique timestamp prevents Gmail from grouping old and new links into one thread
    $subject = "Reset Your To-Do List Password (" . date("g:i:s A") . ")";
    $body = "
        <div style='font-family: Arial, sans-serif; max-width: 480px; margin: 0 auto; padding: 20px; border: 1px solid #e2e8f0; border-radius: 10px;'>
            <h2 style='color: #0f172a; margin-top: 0;'>Password Reset Request</h2>
            <p style='color: #475569; font-size: 14px; line-height: 1.6;'>
                Click the button below to set a new password for your To-Do List account. This link expires in <strong>15 minutes</strong>.
            </p>
            <p style='margin: 24px 0;'>
                <a href='{$resetLink}' style='display: inline-block; background: #2563eb; color: #ffffff; text-decoration: none; padding: 12px 20px; border-radius: 8px; font-weight: 600; font-size: 14px;'>
                    Reset Password
                </a>
            </p>
            <p style='color: #64748b; font-size: 12px; word-break: break-all;'>
                Or copy and paste this link into your browser:<br>{$resetLink}
            </p>
        </div>
    ";

    $headers  = "Date: " . date("r") . "\r\n";
    $headers .= "From: To Do List App <{$gmailUser}>\r\n";
    $headers .= "To: <{$toEmail}>\r\n";
    $headers .= "Subject: {$subject}\r\n";
    $headers .= "MIME-Version: 1.0\r\n";
    $headers .= "Content-Type: text/html; charset=UTF-8\r\n";

    $result = $send($headers . "\r\n" . $body . "\r\n.");
    $send("QUIT");
    fclose($sock);

    return substr($result, 0, 3) === '250' ? true : "Failed to send email.";
}

// ============================================================
// PUT YOUR GMAIL & 16-CHARACTER APP PASSWORD HERE:
$GMAIL_USER = 'christianjaytrazona123@gmail.com';
$GMAIL_APP_PASSWORD = 'yuvy wnke wvfs nhsr';
// ============================================================

$error = "";
$success = "";

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $email = trim($_POST['email'] ?? '');

    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $error = "Please enter a valid email address.";
    } else {
        $stmt = $conn->prepare("SELECT id FROM users WHERE email = ?");
        $stmt->bind_param("s", $email);
        $stmt->execute();
        $user = $stmt->get_result()->fetch_assoc();
        $stmt->close();

        if ($user) {
            $token = bin2hex(random_bytes(32));
            $expiresAt = date('Y-m-d H:i:s', time() + (15 * 60));

            // Save directly into the users table so reset-password.php finds it
            $update = $conn->prepare("UPDATE users SET reset_token = ?, reset_expires = ? WHERE id = ?");
            $update->bind_param("ssi", $token, $expiresAt, $user['id']);
            $update->execute();
            $update->close();

            // Read ngrok's public domain even when HTTP_HOST is rewritten to localhost
            $forwardedHost = $_SERVER['HTTP_X_FORWARDED_HOST'] ?? $_SERVER['HTTP_X_ORIGINAL_HOST'] ?? '';
            if ($forwardedHost !== '') {
                $host = trim(explode(',', $forwardedHost)[0]);
            } else {
                $host = $_SERVER['HTTP_HOST'] ?? 'localhost';
            }

            $isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
                || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https')
                || (strpos($host, 'ngrok') !== false);
            $protocol = $isHttps ? 'https' : 'http';
            $basePath = rtrim(dirname($_SERVER['SCRIPT_NAME']), '/\\');
            $resetLink = "{$protocol}://{$host}{$basePath}/reset-password.php?token=" . urlencode($token);

            $emailResult = sendResetEmail($email, $resetLink, $GMAIL_USER, $GMAIL_APP_PASSWORD);
            if ($emailResult !== true) {
                $error = $emailResult;
            }
        }

        if ($error === "") {
            $success = "If that email is registered, a password reset link has been sent to your Gmail inbox.";
        }
    }
}
?>

<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>Forgot Password - To Do List</title>
    <link
      href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap"
      rel="stylesheet"
    />
    <link rel="stylesheet" href="forgot-password.css?v=4" />
    <style>
      .alert-box {
        padding: 10px 12px;
        border-radius: 8px;
        font-size: 13px;
        margin-bottom: 16px;
        line-height: 1.5;
      }
      .alert-error {
        background: #fef2f2;
        color: #b91c1c;
        border: 1px solid #fecaca;
      }
      .alert-success {
        background: #eff6ff;
        color: #1d4ed8;
        border: 1px solid #bfdbfe;
      }
    </style>
  </head>
  <body>
    <div class="split-screen">
      <div class="left-pane">
        <div class="logo">
          <div class="logo-icon">✔</div>
          <div class="logo-text">
            <strong>To Do List</strong><span>STAY ORGANIZED</span>
          </div>
        </div>
        <div class="welcome-text">
          <span class="subtitle">ACCOUNT RECOVERY</span>
          <h1>Reset your password via email link.</h1>
          <p class="description">
            Enter your registered email address and we will send a direct link
            to your inbox to create a new password.
          </p>
        </div>
        <div class="features">
          <div class="feature-box">CAPTURE</div>
          <div class="feature-box">ORGANIZE</div>
          <div class="feature-box">COMPLETE</div>
        </div>
      </div>

      <div class="right-pane">
        <div class="login-container">
          <span class="subtitle">PASSWORD RESET</span>
          <h2>Forgot your password?</h2>

          <?php if ($error !== ""): ?>
            <div class="alert-box alert-error"><?php echo htmlspecialchars($error); ?></div>
          <?php endif; ?>

          <?php if ($success !== ""): ?>
            <div class="alert-box alert-success"><?php echo htmlspecialchars($success); ?></div>
          <?php endif; ?>

          <form action="forgot-password.php" method="POST" id="forgotForm">
            <div class="input-group">
              <label for="email">REGISTERED EMAIL</label>
              <input
                type="email"
                id="email"
                name="email"
                placeholder="you@gmail.com"
                required
              />
            </div>

            <button type="submit" class="btn-primary" id="sendLinkBtn">
              Send Reset Link
            </button>
          </form>

          <p style="margin-top: 16px; font-size: 13px;">
            Remembered your password? <a href="login.php">Back to Log In</a>
          </p>
        </div>
      </div>
    </div>

    <script>
      const forgotForm = document.getElementById("forgotForm");
      const sendLinkBtn = document.getElementById("sendLinkBtn");
      if (forgotForm && sendLinkBtn) {
        forgotForm.addEventListener("submit", () => {
          sendLinkBtn.disabled = true;
          sendLinkBtn.textContent = "Sending link...";
          sendLinkBtn.style.opacity = "0.7";
        });
      }
    </script>
  </body>
</html>