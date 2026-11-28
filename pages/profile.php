<?php
session_start();
include 'db.php';

// Handle logout
if (isset($_GET['logout'])) {
    session_unset();
    session_destroy();
    header("Location: login.php");
    exit();
}

// Protect page: redirect to login if not logged in
if (!isset($_SESSION['user_id'])) {
    header("Location: login.php");
    exit();
}

$userId = (int) $_SESSION['user_id'];
$isAdmin = (($_SESSION['user_role'] ?? '') === 'admin');
$successMessage = "";
$errorMessage = "";

// Handle Profile & Password Form Submissions
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = $_POST['action'] ?? '';

    if ($action === 'update_profile') {
        $newName = trim($_POST['fullName'] ?? '');
        $newEmail = strtolower(trim($_POST['email'] ?? ''));

        if (strlen($newName) < 2) {
            $errorMessage = "Name must be at least 2 characters long.";
        } elseif (!filter_var($newEmail, FILTER_VALIDATE_EMAIL)) {
            $errorMessage = "Please enter a valid email address.";
        } else {
            // Check if email belongs to another account
            $checkStmt = $conn->prepare("SELECT id FROM users WHERE email = ? AND id != ? LIMIT 1");
            $checkStmt->bind_param("si", $newEmail, $userId);
            $checkStmt->execute();
            $checkStmt->store_result();

            if ($checkStmt->num_rows > 0) {
                $errorMessage = "That email address is already in use by another account.";
            } else {
                $updateStmt = $conn->prepare("UPDATE users SET full_name = ?, email = ? WHERE id = ?");
                $updateStmt->bind_param("ssi", $newName, $newEmail, $userId);

                if ($updateStmt->execute()) {
                    $_SESSION['user_name'] = $newName;
                    $_SESSION['user_email'] = $newEmail;
                    $successMessage = "Profile details updated successfully.";
                } else {
                    $errorMessage = "Failed to update profile. Please try again.";
                }
                $updateStmt->close();
            }
            $checkStmt->close();
        }
    } elseif ($action === 'update_password') {
        $newPassword = trim($_POST['newPassword'] ?? '');
        $confirmPassword = trim($_POST['confirmPassword'] ?? '');

        if (!preg_match('/^(?=.*[A-Z])(?=.*\d).{8,}$/', $newPassword)) {
            $errorMessage = "Password must be 8+ characters with at least 1 uppercase letter and 1 number.";
        } elseif ($newPassword !== $confirmPassword) {
            $errorMessage = "New passwords do not match.";
        } else {
            $hashedPassword = password_hash($newPassword, PASSWORD_DEFAULT);
            $pwdStmt = $conn->prepare("UPDATE users SET password = ? WHERE id = ?");
            $pwdStmt->bind_param("si", $hashedPassword, $userId);

            if ($pwdStmt->execute()) {
                $successMessage = "Password updated successfully.";
            } else {
                $errorMessage = "Failed to update password. Please try again.";
            }
            $pwdStmt->close();
        }
    }
}

// Fetch latest user details from database
$userStmt = $conn->prepare("SELECT full_name, email FROM users WHERE id = ? LIMIT 1");
$userStmt->bind_param("i", $userId);
$userStmt->execute();
$userResult = $userStmt->get_result();
$userData = $userResult->fetch_assoc();
$userStmt->close();

$userName = $userData['full_name'] ?? ($_SESSION['user_name'] ?? 'User');
$userEmail = $userData['email'] ?? ($_SESSION['user_email'] ?? '');

// Compute avatar initials
$nameParts = preg_split('/\s+/', trim($userName));
$initials = strtoupper(
    substr($nameParts[0], 0, 1) .
    (count($nameParts) > 1 ? substr(end($nameParts), 0, 1) : substr($nameParts[0], 1, 1))
);

// Fetch stats based on role
if ($isAdmin) {
    $uRes = $conn->query("SELECT COUNT(*) AS total_users FROM users WHERE role != 'admin'");
    $platformUsers = $uRes ? (int) ($uRes->fetch_assoc()['total_users'] ?? 0) : 0;

    $tRes = $conn->query("SELECT COUNT(*) AS total, SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) AS completed FROM tasks");
    $tStats = $tRes ? $tRes->fetch_assoc() : [];
    $platformTasks = (int) ($tStats['total'] ?? 0);
    $platformCompleted = (int) ($tStats['completed'] ?? 0);
    $platformRate = $platformTasks > 0 ? round(($platformCompleted / $platformTasks) * 100) : 0;
} else {
    $statsStmt = $conn->prepare("SELECT COUNT(*) AS total, SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) AS completed FROM tasks WHERE user_id = ?");
    $statsStmt->bind_param("i", $userId);
    $statsStmt->execute();
    $stats = $statsStmt->get_result()->fetch_assoc();
    $statsStmt->close();

    $totalCount = (int) ($stats['total'] ?? 0);
    $completedCount = (int) ($stats['completed'] ?? 0);
    $pendingCount = $totalCount - $completedCount;
    $completionRate = $totalCount > 0 ? round(($completedCount / $totalCount) * 100) : 0;
}
?>

<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title><?php echo $isAdmin ? 'Admin Profile' : 'Profile'; ?> - To Do List</title>
    <link
      href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap"
      rel="stylesheet"
    />
    <link rel="stylesheet" href="dashboard.css?v=4" />
    <link rel="stylesheet" href="profile.css?v=4" />
  </head>
  <body>
    <div class="app-container">
      <!-- Sidebar -->
      <aside class="sidebar">
        <div class="logo">
          <div class="logo-icon">✔</div>
          <div class="logo-text">
            <strong>To Do List</strong><span>STAY ORGANIZED</span>
          </div>
          <?php if ($isAdmin): ?>
            <div
              style="
                margin-left: auto;
                background: #2563eb;
                color: white;
                padding: 2px 6px;
                font-size: 9px;
                border-radius: 4px;
              "
            >
              ADMIN
            </div>
          <?php endif; ?>
        </div>

        <nav class="nav-menu" id="profileNav">
          <?php if ($isAdmin): ?>
            <div class="nav-section-title">ADMIN</div>
            <a href="admin.php" class="nav-item">Overview</a>
          <?php else: ?>
            <div class="nav-section-title">TASKS</div>
            <a href="dashboard.php" class="nav-item"
              ><span>All Tasks</span
              ><span class="badge" id="sidebarBadgeAll"><?php echo $totalCount; ?></span></a
            >
            <a href="dashboard.php" class="nav-item"
              ><span>Pending</span
              ><span class="badge" id="sidebarBadgePending"><?php echo $pendingCount; ?></span></a
            >
            <a href="dashboard.php" class="nav-item"
              ><span>Completed</span
              ><span class="badge" id="sidebarBadgeCompleted"><?php echo $completedCount; ?></span></a
            >
          <?php endif; ?>

          <div class="nav-section-title" style="margin-top: 30px">ACCOUNT</div>
          <a href="profile.php" class="nav-item active">Profile & Settings</a>
        </nav>

        <div class="user-profile">
          <div class="avatar"><?php echo htmlspecialchars($initials); ?></div>
          <div class="user-info">
            <strong><?php echo htmlspecialchars($userName); ?></strong>
            <span><?php echo htmlspecialchars($userEmail); ?></span>
          </div>
        </div>
        <a href="profile.php?logout=1" class="logout-btn">&larr; LOG OUT</a>
      </aside>

      <!-- Profile Content -->
      <main class="main-content">
        <header class="page-header">
          <h1>Profile & Settings</h1>
          <p>
            <?php echo $isAdmin
              ? 'Manage your administrator credentials and security settings.'
              : 'Manage your account details, security, and appearance.'; ?>
          </p>
        </header>

        <?php if (!empty($successMessage)): ?>
          <div style="background-color: #dcfce7; color: #166534; border: 1px solid #bbf7d0; padding: 12px 16px; border-radius: 8px; font-size: 13px; margin-bottom: 20px;">
            <?php echo htmlspecialchars($successMessage); ?>
          </div>
        <?php endif; ?>

        <?php if (!empty($errorMessage)): ?>
          <div style="background-color: #fee2e2; color: #b91c1c; border: 1px solid #fecaca; padding: 12px 16px; border-radius: 8px; font-size: 13px; margin-bottom: 20px;">
            <?php echo htmlspecialchars($errorMessage); ?>
          </div>
        <?php endif; ?>

        <div class="profile-grid">
          <!-- Left Column -->
          <div class="col">
            <form class="card" action="profile.php" method="POST">
              <input type="hidden" name="action" value="update_profile" />
              <div class="card-header-user">
                <div class="avatar-large"><?php echo htmlspecialchars($initials); ?></div>
                <div>
                  <strong><?php echo htmlspecialchars($userName); ?></strong>
                  <span><?php echo htmlspecialchars($userEmail); ?></span>
                </div>
              </div>
              <div class="form-group">
                <label for="profileFullName">FULL NAME</label>
                <input
                  id="profileFullName"
                  name="fullName"
                  type="text"
                  value="<?php echo htmlspecialchars($userName); ?>"
                  minlength="2"
                  required
                />
              </div>
              <div class="form-group">
                <label for="profileEmail">EMAIL</label>
                <input
                  id="profileEmail"
                  name="email"
                  type="email"
                  value="<?php echo htmlspecialchars($userEmail); ?>"
                  required
                />
              </div>
              <button type="submit" class="btn-blue">Save changes</button>
            </form>

            <form class="card" action="profile.php" method="POST">
              <input type="hidden" name="action" value="update_password" />
              <h3>Change password</h3>
              <div class="form-group">
                <label for="newPassword">NEW PASSWORD</label>
                <input
                  id="newPassword"
                  name="newPassword"
                  type="password"
                  placeholder="Enter a new password"
                  minlength="8"
                  required
                />
              </div>
              <div class="form-group">
                <label for="confirmPassword">CONFIRM PASSWORD</label>
                <input
                  id="confirmPassword"
                  name="confirmPassword"
                  type="password"
                  placeholder="Repeat new password"
                  minlength="8"
                  required
                />
              </div>
              <button type="submit" class="btn-outline">Update password</button>
            </form>
          </div>

          <!-- Right Column -->
          <div class="card">
            <?php if ($isAdmin): ?>
              <h3>Platform overview</h3>
              <div class="stat-row">
                <span>total users</span>
                <strong><?php echo $platformUsers; ?></strong>
              </div>
              <div class="stat-row">
                <span>total tasks</span>
                <strong><?php echo $platformTasks; ?></strong>
              </div>
              <div class="stat-row">
                <span>completion rate</span>
                <strong style="color: #22c55e"><?php echo $platformRate; ?>%</strong>
              </div>
            <?php else: ?>
              <h3>Your activity</h3>
              <div class="stat-row">
                <span>total tasks</span>
                <strong id="profileTotal"><?php echo $totalCount; ?></strong>
              </div>
              <div class="stat-row">
                <span>completed</span>
                <strong id="profileCompleted" style="color: #22c55e"><?php echo $completedCount; ?></strong>
              </div>
              <div class="stat-row">
                <span>completion rate</span>
                <strong id="profileRate"><?php echo $completionRate; ?>%</strong>
              </div>
            <?php endif; ?>
          </div>
        </div>
      </main>
    </div>
    <script src="password-toggle.js"></script>
  </body>
</html>