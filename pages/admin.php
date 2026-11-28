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

// Protect page: only logged-in admins can access
if (!isset($_SESSION['user_id'])) {
    header("Location: login.php");
    exit();
}

if (($_SESSION['user_role'] ?? '') !== 'admin') {
    header("Location: dashboard.php");
    exit();
}

$adminName = $_SESSION['user_name'] ?? 'System Admin';
$adminEmail = $_SESSION['user_email'] ?? 'admin@todo.local';

// Compute admin initials
$nameParts = preg_split('/\s+/', trim($adminName));
$adminInitials = strtoupper(
    substr($nameParts[0], 0, 1) .
    (count($nameParts) > 1 ? substr(end($nameParts), 0, 1) : substr($nameParts[0], 1, 1))
);

// Handle Suspend / Activate and Remove User actions
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = $_POST['action'] ?? '';
    $targetUserId = (int) ($_POST['user_id'] ?? 0);

    if ($targetUserId > 0) {
        if ($action === 'toggle_status') {
            $newStatus = ($_POST['new_status'] ?? 'active') === 'suspended' ? 'suspended' : 'active';
            $stmt = $conn->prepare("UPDATE users SET account_status = ? WHERE id = ? AND role != 'admin'");
            $stmt->bind_param("si", $newStatus, $targetUserId);
            $stmt->execute();
            $stmt->close();
        } elseif ($action === 'delete_user') {
            // Delete user's tasks first to satisfy the foreign key constraint on tasks(user_id)
            $delTasksStmt = $conn->prepare("DELETE FROM tasks WHERE user_id = ?");
            $delTasksStmt->bind_param("i", $targetUserId);
            $delTasksStmt->execute();
            $delTasksStmt->close();

            $delUserStmt = $conn->prepare("DELETE FROM users WHERE id = ? AND role != 'admin'");
            $delUserStmt->bind_param("i", $targetUserId);
            $delUserStmt->execute();
            $delUserStmt->close();
        }
    }

    header("Location: admin.php");
    exit();
}

// Fetch all non-admin users along with their task counts
$usersList = [];
$totalUsers = 0;
$activeUsers = 0;

$userQuery = "
    SELECT u.id, u.full_name, u.email, u.account_status,
           COUNT(t.id) AS total_tasks,
           SUM(CASE WHEN t.status = 'completed' THEN 1 ELSE 0 END) AS completed_tasks
    FROM users u
    LEFT JOIN tasks t ON u.id = t.user_id
    WHERE u.role != 'admin'
    GROUP BY u.id, u.full_name, u.email, u.account_status
    ORDER BY u.id DESC
";

$userResult = $conn->query($userQuery);
if ($userResult) {
    while ($row = $userResult->fetch_assoc()) {
        $usersList[] = $row;
        $totalUsers++;
        if (($row['account_status'] ?? 'active') === 'active') {
            $activeUsers++;
        }
    }
}

// Fetch platform-wide task totals
$taskStatsResult = $conn->query("
    SELECT COUNT(*) AS total,
           SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) AS completed
    FROM tasks
");
$taskStats = $taskStatsResult ? $taskStatsResult->fetch_assoc() : [];

$totalTasks = (int) ($taskStats['total'] ?? 0);
$completedTasks = (int) ($taskStats['completed'] ?? 0);
$pendingTasks = $totalTasks - $completedTasks;
$completionRate = $totalTasks > 0 ? round(($completedTasks / $totalTasks) * 100) : 0;
?>

<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>Admin - To Do List</title>
    <link
      href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap"
      rel="stylesheet"
    />
    <link rel="stylesheet" href="dashboard.css?v=4" />
    <link rel="stylesheet" href="admin.css?v=4" />
    <style>
      .status-pill {
        display: inline-block;
        padding: 4px 10px;
        border-radius: 999px;
        font-size: 11px;
        font-weight: 600;
        text-transform: uppercase;
        letter-spacing: 0.5px;
      }
      .status-active {
        background: #dcfce7;
        color: #166534;
      }
      .status-suspended {
        background: #fee2e2;
        color: #b91c1c;
      }
      .admin-actions-cell {
        display: flex;
        gap: 8px;
        align-items: center;
      }
      .tbl-btn {
        padding: 6px 12px;
        border-radius: 6px;
        font-size: 12px;
        font-weight: 600;
        cursor: pointer;
        border: 1px solid #e2e8f0;
        background: #fff;
        color: #334155;
        transition: all 0.15s ease;
      }
      .tbl-btn-suspend:hover {
        background: #fef3c7;
        border-color: #fde68a;
        color: #92400e;
      }
      .tbl-btn-activate:hover {
        background: #dcfce7;
        border-color: #bbf7d0;
        color: #166534;
      }
      .tbl-btn-delete {
        color: #dc2626;
        border-color: #fecaca;
      }
      .tbl-btn-delete:hover {
        background: #fee2e2;
      }
    </style>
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
        </div>
        <nav class="nav-menu">
          <div class="nav-section-title">ADMIN</div>
          <a href="admin.php" class="nav-item active">Overview</a>
          <div class="nav-section-title" style="margin-top: 30px">ACCOUNT</div>
          <a href="profile.php" class="nav-item">Profile & Settings</a>
        </nav>
        <div class="user-profile">
          <div class="avatar" id="adminAvatar"><?php echo htmlspecialchars($adminInitials); ?></div>
          <div class="user-info">
            <strong id="adminName"><?php echo htmlspecialchars($adminName); ?></strong
            ><span id="adminEmail"><?php echo htmlspecialchars($adminEmail); ?></span>
          </div>
        </div>
        <a href="admin.php?logout=1" class="logout-btn">&larr; LOG OUT</a>
      </aside>

      <main class="main-content">
        <header class="page-header">
          <div class="breadcrumbs">TO DO LIST &bull; ADMIN</div>
          <h1>Overview</h1>
          <p>
            Monitor activity across every account and manage users from one
            place.
          </p>
        </header>

        <div class="stats-grid">
          <div class="stat-card">
            <span class="stat-label">TOTAL USERS</span>
            <h2 id="adminTotalUsers"><?php echo $totalUsers; ?></h2>
            <span class="stat-sub" id="adminActiveUsers"><?php echo $activeUsers; ?> active</span>
          </div>
          <div class="stat-card">
            <span class="stat-label">TOTAL TASKS</span>
            <h2 id="adminTotalTasks"><?php echo $totalTasks; ?></h2>
            <span class="stat-sub">across all accounts</span>
          </div>
          <div class="stat-card">
            <span class="stat-label">COMPLETED</span>
            <h2 id="adminCompletedTasks"><?php echo $completedTasks; ?></h2>
            <span class="stat-sub" id="adminPendingTasks"><?php echo $pendingTasks; ?> pending</span>
          </div>
          <div class="stat-card">
            <span class="stat-label">COMPLETION</span>
            <h2 id="adminCompletionRate"><?php echo $completionRate; ?>%</h2>
            <span class="stat-sub">platform-wide</span>
          </div>
        </div>

        <div class="user-management-header">
          <div>
            <h3>User Management</h3>
            <p>Suspend or remove accounts as needed.</p>
          </div>
          <input
            type="text"
            id="userSearchInput"
            class="search-input"
            placeholder="Search name or email..."
          />
        </div>

        <table class="user-table">
          <thead>
            <tr>
              <th>USER</th>
              <th>TASKS</th>
              <th>STATUS</th>
              <th>ACTIONS</th>
            </tr>
          </thead>
          <tbody id="adminUserTableBody">
            <?php if (empty($usersList)): ?>
              <tr>
                <td colspan="4" style="text-align: center; padding: 24px; color: #94a3b8;">
                  No registered users found yet.
                </td>
              </tr>
            <?php else: ?>
              <?php foreach ($usersList as $u): ?>
                <?php
                  $isSuspended = (($u['account_status'] ?? 'active') === 'suspended');
                  $uTotal = (int) ($u['total_tasks'] ?? 0);
                  $uDone = (int) ($u['completed_tasks'] ?? 0);
                ?>
                <tr
                  class="user-row"
                  data-search="<?php echo htmlspecialchars(strtolower($u['full_name'] . ' ' . $u['email'])); ?>"
                >
                  <td>
                    <div style="font-weight: 600; color: #0f172a;">
                      <?php echo htmlspecialchars($u['full_name']); ?>
                    </div>
                    <div style="font-size: 12px; color: #64748b;">
                      <?php echo htmlspecialchars($u['email']); ?>
                    </div>
                  </td>
                  <td>
                    <span style="font-weight: 600;"><?php echo $uDone; ?></span> / <?php echo $uTotal; ?> done
                  </td>
                  <td>
                    <span class="status-pill <?php echo $isSuspended ? 'status-suspended' : 'status-active'; ?>">
                      <?php echo $isSuspended ? 'Suspended' : 'Active'; ?>
                    </span>
                  </td>
                  <td>
                    <div class="admin-actions-cell">
                      <!-- Suspend / Activate Form -->
                      <form action="admin.php" method="POST" style="margin: 0;">
                        <input type="hidden" name="action" value="toggle_status" />
                        <input type="hidden" name="user_id" value="<?php echo (int) $u['id']; ?>" />
                        <input type="hidden" name="new_status" value="<?php echo $isSuspended ? 'active' : 'suspended'; ?>" />
                        <button
                          type="submit"
                          class="tbl-btn <?php echo $isSuspended ? 'tbl-btn-activate' : 'tbl-btn-suspend'; ?>"
                        >
                          <?php echo $isSuspended ? 'Activate' : 'Suspend'; ?>
                        </button>
                      </form>

                      <!-- Delete User Form -->
                      <form
                        action="admin.php"
                        method="POST"
                        style="margin: 0;"
                        onsubmit="return confirm('Remove <?php echo htmlspecialchars(addslashes($u['full_name'])); ?> and all their tasks?');"
                      >
                        <input type="hidden" name="action" value="delete_user" />
                        <input type="hidden" name="user_id" value="<?php echo (int) $u['id']; ?>" />
                        <button type="submit" class="tbl-btn tbl-btn-delete">Remove</button>
                      </form>
                    </div>
                  </td>
                </tr>
              <?php endforeach; ?>
            <?php endif; ?>
          </tbody>
        </table>
      </main>
    </div>

    <script>
      const searchInput = document.getElementById("userSearchInput");
      const userRows = document.querySelectorAll(".user-row");

      if (searchInput) {
        searchInput.addEventListener("input", () => {
          const term = searchInput.value.trim().toLowerCase();
          userRows.forEach((row) => {
            const haystack = row.dataset.search || "";
            row.style.display = haystack.includes(term) ? "" : "none";
          });
        });
      }
    </script>
  </body>
</html>