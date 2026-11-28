<?php
session_start();
include 'db.php';

$errorMessage = "";
$oldFullName = "";
$oldEmail = "";

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $fullName = trim($_POST['fullName'] ?? '');
    $email = strtolower(trim($_POST['email'] ?? ''));
    $password = trim($_POST['password'] ?? '');
    $confirmPassword = trim($_POST['confirmPassword'] ?? '');

    $oldFullName = $fullName;
    $oldEmail = $email;

    // Server-side validation
    if (strlen($fullName) < 2) {
        $errorMessage = "Name must be at least 2 characters long.";
    } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $errorMessage = "Please enter a valid email address.";
    } elseif (!preg_match('/^(?=.*[A-Z])(?=.*\d).{8,}$/', $password)) {
        $errorMessage = "Use 8+ characters, 1 uppercase letter, and 1 number.";
    } elseif ($password !== $confirmPassword) {
        $errorMessage = "Passwords do not match.";
    } else {
        // Check if email already exists in MySQL
        $checkStmt = $conn->prepare("SELECT id FROM users WHERE email = ? LIMIT 1");
        $checkStmt->bind_param("s", $email);
        $checkStmt->execute();
        $checkStmt->store_result();

        if ($checkStmt->num_rows > 0) {
            $errorMessage = "An account with this email already exists. Please log in instead.";
        } else {
            // Hash password and insert new user
            $hashedPassword = password_hash($password, PASSWORD_DEFAULT);
            $role = "user";
            $status = "active";

            $insertStmt = $conn->prepare("INSERT INTO users (full_name, email, password, role, account_status) VALUES (?, ?, ?, ?, ?)");
            $insertStmt->bind_param("sssss", $fullName, $email, $hashedPassword, $role, $status);

            if ($insertStmt->execute()) {
                // Save logged-in user in PHP Session and redirect to dashboard
                $_SESSION['user_id'] = $insertStmt->insert_id;
                $_SESSION['user_name'] = $fullName;
                $_SESSION['user_email'] = $email;
                $_SESSION['user_role'] = $role;

                header("Location: dashboard.php");
                exit();
            } else {
                $errorMessage = "Registration failed. Please try again.";
            }
            $insertStmt->close();
        }
        $checkStmt->close();
    }
}
?>

<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>Sign Up - To Do List</title>
    <!-- Google Fonts -->
    <link
      href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap"
      rel="stylesheet"
    />
    <!-- Link to the register CSS file -->
    <link rel="stylesheet" href="register.css?v=4" />
  </head>
  <body>
    <div class="split-screen">
      <!-- Left Dark Pane -->
      <div class="left-pane">
        <div class="logo">
          <div class="logo-icon">✔</div>
          <div class="logo-text">
            <strong>To Do List</strong>
            <span>STAY ORGANIZED</span>
          </div>
        </div>

        <div class="welcome-text">
          <p class="subtitle">JOIN US</p>
          <h1>Start organizing your life today.</h1>
          <p class="description">
            Create an account to capture tasks, set deadlines, and track your
            progress in one calm, focused place.
          </p>
        </div>

        <div class="features">
          <div class="feature-box">CAPTURE</div>
          <div class="feature-box">ORGANIZE</div>
          <div class="feature-box">COMPLETE</div>
        </div>
      </div>

      <!-- Right Light Pane (Registration Form) -->
      <div class="right-pane">
        <div class="login-container">
          <p class="subtitle-blue">NEW ACCOUNT</p>
          <h2>Create your account</h2>

          <?php if (!empty($errorMessage)): ?>
            <div style="background-color: #fee2e2; color: #b91c1c; border: 1px solid #fecaca; padding: 10px 14px; border-radius: 8px; font-size: 13px; margin-bottom: 16px;">
              <?php echo htmlspecialchars($errorMessage); ?>
            </div>
          <?php endif; ?>

          <!-- Submits via POST to register.php -->
          <form
            id="registerForm"
            action="register.php"
            method="POST"
            novalidate
          >
            <div class="input-group">
              <label for="fullName">FULL NAME</label>
              <input
                id="fullName"
                name="fullName"
                type="text"
                placeholder="e.g. Alex Morgan"
                value="<?php echo htmlspecialchars($oldFullName); ?>"
                minlength="2"
                required
                autocomplete="name"
              />
            </div>

            <div class="input-group">
              <label for="registerEmail">EMAIL</label>
              <input
                id="registerEmail"
                name="email"
                type="email"
                placeholder="name@example.com"
                value="<?php echo htmlspecialchars($oldEmail); ?>"
                required
                autocomplete="email"
              />
            </div>

            <div class="input-group">
              <label for="registerPassword">PASSWORD</label>
              <input
                id="registerPassword"
                name="password"
                type="password"
                placeholder="Create a strong password"
                minlength="8"
                pattern="^(?=.*[A-Z])(?=.*\d).{8,}$"
                required
                autocomplete="new-password"
              />
            </div>

            <div class="input-group">
              <label for="confirmPassword">CONFIRM PASSWORD</label>
              <input
                id="confirmPassword"
                name="confirmPassword"
                type="password"
                placeholder="Repeat your password"
                minlength="8"
                required
                autocomplete="new-password"
              />
            </div>

            <button type="submit" class="btn-primary">Sign Up</button>
          </form>

          <p class="signup-link">
            Already have an account? <a href="login.php">Log In</a>
          </p>
        </div>
      </div>
    </div>

    <script>
      const registerForm = document.getElementById("registerForm");
      const fullName = document.getElementById("fullName");
      const registerEmail = document.getElementById("registerEmail");
      const registerPassword = document.getElementById("registerPassword");
      const confirmPassword = document.getElementById("confirmPassword");

      function setFieldError(input, message) {
        input.setCustomValidity(message);
        input.reportValidity();
      }

      registerForm.addEventListener("submit", (event) => {
        event.preventDefault();

        const nameValue = fullName.value.trim();
        const emailValue = registerEmail.value.trim().toLowerCase();
        const passwordValue = registerPassword.value.trim();
        const confirmValue = confirmPassword.value.trim();
        let isValid = true;

        fullName.setCustomValidity("");
        registerEmail.setCustomValidity("");
        registerPassword.setCustomValidity("");
        confirmPassword.setCustomValidity("");

        if (!nameValue) {
          setFieldError(fullName, "Please enter your full name.");
          isValid = false;
        } else if (nameValue.length < 2) {
          setFieldError(fullName, "Name must be at least 2 characters long.");
          isValid = false;
        }

        if (!emailValue) {
          setFieldError(registerEmail, "Please enter your email address.");
          isValid = false;
        } else if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(emailValue)) {
          setFieldError(registerEmail, "Please enter a valid email address.");
          isValid = false;
        }

        if (!passwordValue) {
          setFieldError(registerPassword, "Please create a password.");
          isValid = false;
        } else if (passwordValue.length < 8) {
          setFieldError(
            registerPassword,
            "Password must be at least 8 characters long.",
          );
          isValid = false;
        } else if (!/^(?=.*[A-Z])(?=.*\d).{8,}$/.test(passwordValue)) {
          setFieldError(
            registerPassword,
            "Use 8+ characters, 1 uppercase letter, and 1 number.",
          );
          isValid = false;
        }

        if (!confirmValue) {
          setFieldError(confirmPassword, "Please confirm your password.");
          isValid = false;
        } else if (confirmValue !== passwordValue) {
          setFieldError(confirmPassword, "Passwords do not match.");
          isValid = false;
        }

        if (!isValid) {
          return;
        }

        // Validation passed: submit form to PHP backend
        registerForm.submit();
      });

      [fullName, registerEmail, registerPassword, confirmPassword].forEach(
        (input) => {
          input.addEventListener("input", () => input.setCustomValidity(""));
        },
      );
    </script>
    <script src="password-toggle.js"></script>
  </body>
</html>