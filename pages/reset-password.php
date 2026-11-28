<?php
session_start();
include 'db.php';

$rawToken = $_GET['token'] ?? $_POST['token'] ?? '';
$token = preg_replace('/\s+/', '', trim($rawToken));
$error = "";
$invalidReason = "This password reset link is invalid, expired, or has already been used.";
$validUser = null;

if ($token === '' || !preg_match('/^[a-f0-9]{64}$/i', $token)) {
    $invalidReason = "The reset token in the URL is missing or incomplete.";
} else {
    $stmt = $conn->prepare("SELECT id, email, reset_expires FROM users WHERE reset_token = ?");
    $stmt->bind_param("s", $token);
    $stmt->execute();
    $user = $stmt->get_result()->fetch_assoc();
    $stmt->close();

    if (!$user) {
        $invalidReason = "No matching reset request was found. You may have opened an older email link or already used it.";
    } elseif (empty($user['reset_expires']) || strtotime($user['reset_expires']) < time()) {
        $invalidReason = "This reset link has expired. Please request a new one.";
    } else {
        $validUser = $user;
    }
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && $validUser) {
    $newPassword = $_POST['new_password'] ?? '';
    $confirmPassword = $_POST['confirm_password'] ?? '';

    if (strlen($newPassword) < 6) {
        $error = "Password must be at least 6 characters.";
    } elseif ($newPassword !== $confirmPassword) {
        $error = "Passwords do not match.";
    } else {
        $hashedPassword = password_hash($newPassword, PASSWORD_DEFAULT);

        $update = $conn->prepare("UPDATE users SET password = ?, reset_token = NULL, reset_expires = NULL WHERE id = ?");
        $update->bind_param("si", $hashedPassword, $validUser['id']);
        $update->execute();
        $update->close();

        header("Location: login.php?reset=success");
        exit();
    }
}
?>

<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>New Password - To Do List</title>
    <link
      href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap"
      rel="stylesheet"
    />
    <link rel="stylesheet" href="forgot-password.css?v=4" />
    <style>
      .alert-error {
        padding: 10px 12px;
        border-radius: 8px;
        font-size: 13px;
        margin-bottom: 16px;
        background: #fef2f2;
        color: #b91c1c;
        border: 1px solid #fecaca;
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
          <span class="subtitle">NEW PASSWORD</span>
          <h1>Create a strong new password.</h1>
          <p class="description">
            Enter and confirm your new password below to regain access to your
            account.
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

          <?php if (!$validUser): ?>
            <h2>Invalid or expired link</h2>
            <div class="alert-error">
              <?php echo htmlspecialchars($invalidReason); ?>
            </div>
            <a href="forgot-password.php" class="btn-primary" style="display: block; text-align: center; text-decoration: none; line-height: 44px;">
              Request a New Link
            </a>
          <?php else: ?>
            <h2>Set new password</h2>
            <p style="font-size: 13px; color: #64748b; margin-bottom: 16px;">
              Account: <strong><?php echo htmlspecialchars($validUser['email']); ?></strong>
            </p>

            <?php if ($error !== ""): ?>
              <div class="alert-error"><?php echo htmlspecialchars($error); ?></div>
            <?php endif; ?>

            <form action="reset-password.php?token=<?php echo htmlspecialchars(urlencode($token)); ?>" method="POST">
              <input type="hidden" name="token" value="<?php echo htmlspecialchars($token); ?>" />

              <div class="input-group">
                <label for="new_password">NEW PASSWORD</label>
                <input
                  type="password"
                  id="new_password"
                  name="new_password"
                  placeholder="At least 6 characters"
                  required
                />
              </div>

              <div class="input-group">
                <label for="confirm_password">CONFIRM PASSWORD</label>
                <input
                  type="password"
                  id="confirm_password"
                  name="confirm_password"
                  placeholder="Repeat new password"
                  required
                />
              </div>

              <button type="submit" class="btn-primary">Save New Password</button>
            </form>
          <?php endif; ?>
        </div>
      </div>
    </div>

    <script src="password-toggle.js"></script>
  </body>
</html>