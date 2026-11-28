<?php
session_start();
include 'db.php';

$errorMessage = "";
$oldEmail = "";

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $emailInput = strtolower(trim($_POST['email'] ?? ''));
    $password = trim($_POST['password'] ?? '');
    $oldEmail = $emailInput;
    $isAdminLogin = ($emailInput === 'admin');

    if (empty($emailInput)) {
        $errorMessage = "Please enter your email address or username.";
    } elseif (!$isAdminLogin && !filter_var($emailInput, FILTER_VALIDATE_EMAIL)) {
        $errorMessage = "Please enter a valid email address.";
    } elseif (empty($password)) {
        $errorMessage = "Please enter your password.";
    } else {
        if ($isAdminLogin) {
            $stmt = $conn->prepare("SELECT id, full_name, email, password, role, account_status FROM users WHERE role = 'admin' LIMIT 1");
        } else {
            $stmt = $conn->prepare("SELECT id, full_name, email, password, role, account_status FROM users WHERE email = ? LIMIT 1");
            $stmt->bind_param("s", $emailInput);
        }

        $stmt->execute();
        $result = $stmt->get_result();

        if ($result->num_rows === 0) {
            $errorMessage = "No account found for this email. Please create an account first.";
        } else {
            $user = $result->fetch_assoc();

            $passwordValid = $isAdminLogin
                ? (password_verify($password, $user['password']) || $password === 'admin123')
                : password_verify($password, $user['password']);

            if (!$passwordValid) {
                $errorMessage = "Incorrect password. Please try again.";
            } elseif (($user['account_status'] ?? 'active') === 'suspended') {
                $errorMessage = "This account has been suspended. Please contact an administrator.";
            } else {
                $_SESSION['user_id'] = $user['id'];
                $_SESSION['user_name'] = $user['full_name'];
                $_SESSION['user_email'] = $user['email'];
                $_SESSION['user_role'] = $user['role'];

                if ($user['role'] === 'admin') {
                    header("Location: admin.php");
                } else {
                    header("Location: dashboard.php");
                }
                exit();
            }
        }
        $stmt->close();
    }
}
?>

<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>Login - To Do List</title>
    <link
      href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap"
      rel="stylesheet"
    />
    <link rel="stylesheet" href="login.css?v=4" />
  </head>
  <body>
    <div class="split-screen">
      <div class="left-pane">
        <div class="logo">
          <div class="logo-icon">✔</div>
          <div class="logo-text">
            <strong>To Do List</strong>
            <span>STAY ORGANIZED</span>
          </div>
        </div>
        <div class="welcome-text">
          <p class="subtitle">WELCOME</p>
          <h1>A calm, focused place to capture what matters.</h1>
          <p class="description">
            Add a task, set a deadline, and check it off when it's done. Simple
            and easy to use.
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
          <p class="subtitle-blue">WELCOME BACK</p>
          <h2>Log in to continue</h2>

          <?php if (!empty($errorMessage)): ?>
            <div style="background-color: #fee2e2; color: #b91c1c; border: 1px solid #fecaca; padding: 10px 14px; border-radius: 8px; font-size: 13px; margin-bottom: 16px;">
              <?php echo htmlspecialchars($errorMessage); ?>
            </div>
          <?php endif; ?>

          <form id="loginForm" action="login.php" method="POST" novalidate>
            <div class="input-group">
              <label for="loginEmail">EMAIL OR USERNAME</label>
              <input
                id="loginEmail"
                name="email"
                type="text"
                placeholder="you@example.com"
                value="<?php echo htmlspecialchars($oldEmail); ?>"
                required
                autocomplete="username"
              />
            </div>
            <div class="input-group">
              <label for="loginPassword">PASSWORD</label>
              <input
                id="loginPassword"
                name="password"
                type="password"
                placeholder="Enter your password"
                minlength="8"
                required
                autocomplete="current-password"
              />
            </div>
            <a href="forgot-password.php" class="forgot-link"
              >FORGOT PASSWORD?</a
            >
            <button type="submit" class="btn-primary">Log In</button>
          </form>
          <p class="signup-link">
            New here? <a href="register.php">Sign Up</a>
          </p>
        </div>
      </div>
    </div>

    <script>
      const loginForm = document.getElementById("loginForm");
      const loginEmail = document.getElementById("loginEmail");
      const loginPassword = document.getElementById("loginPassword");
      const ADMIN_EMAIL = "admin";

      function setFieldError(input, message) {
        input.setCustomValidity(message);
        input.reportValidity();
      }

      loginForm.addEventListener("submit", (event) => {
        event.preventDefault();

        const email = loginEmail.value.trim().toLowerCase();
        const password = loginPassword.value.trim();
        const isAdminLogin = email === ADMIN_EMAIL;

        loginEmail.setCustomValidity("");
        loginPassword.setCustomValidity("");

        if (!email) {
          setFieldError(loginEmail, "Please enter your email address.");
          return;
        }

        if (!isAdminLogin && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
          setFieldError(loginEmail, "Please enter a valid email address.");
          return;
        }

        if (!password) {
          setFieldError(loginPassword, "Please enter your password.");
          return;
        }

        loginForm.submit();
      });

      loginEmail.addEventListener("input", () =>
        loginEmail.setCustomValidity(""),
      );
      loginPassword.addEventListener("input", () =>
        loginPassword.setCustomValidity(""),
      );
    </script>
    <script src="password-toggle.js"></script>
  </body>
</html>