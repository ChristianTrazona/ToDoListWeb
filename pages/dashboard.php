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
$userName = $_SESSION['user_name'] ?? 'User';
$userEmail = $_SESSION['user_email'] ?? '';

// Compute avatar initials from full name
$nameParts = preg_split('/\s+/', trim($userName));
$initials = strtoupper(
    substr($nameParts[0], 0, 1) .
    (count($nameParts) > 1 ? substr(end($nameParts), 0, 1) : substr($nameParts[0], 1, 1))
);

// Handle Add, Toggle, Edit, and Delete Task actions
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = $_POST['action'] ?? '';

    if ($action === 'add') {
        $title = trim($_POST['title'] ?? '');
        $deadline = trim($_POST['deadline'] ?? '');

        if ($title !== '') {
            $status = 'pending';
            $stmt = $conn->prepare("INSERT INTO tasks (user_id, title, deadline, status) VALUES (?, ?, ?, ?)");
            $stmt->bind_param("isss", $userId, $title, $deadline, $status);
            $stmt->execute();
            $stmt->close();
        }
    } elseif ($action === 'toggle') {
        $taskId = (int) ($_POST['task_id'] ?? 0);
        $newStatus = ($_POST['status'] ?? 'pending') === 'completed' ? 'completed' : 'pending';

        if ($taskId > 0) {
            $stmt = $conn->prepare("UPDATE tasks SET status = ? WHERE id = ? AND user_id = ?");
            $stmt->bind_param("sii", $newStatus, $taskId, $userId);
            $stmt->execute();
            $stmt->close();
        }
    } elseif ($action === 'edit') {
        $taskId = (int) ($_POST['task_id'] ?? 0);
        $title = trim($_POST['title'] ?? '');
        $deadline = trim($_POST['deadline'] ?? '');

        if ($taskId > 0 && $title !== '') {
            $stmt = $conn->prepare("UPDATE tasks SET title = ?, deadline = ? WHERE id = ? AND user_id = ?");
            $stmt->bind_param("ssii", $title, $deadline, $taskId, $userId);
            $stmt->execute();
            $stmt->close();
        }
    } elseif ($action === 'delete') {
        $taskId = (int) ($_POST['task_id'] ?? 0);

        if ($taskId > 0) {
            $stmt = $conn->prepare("DELETE FROM tasks WHERE id = ? AND user_id = ?");
            $stmt->bind_param("ii", $taskId, $userId);
            $stmt->execute();
            $stmt->close();
        }
    }

    // Redirect to prevent form resubmission on refresh
    header("Location: dashboard.php");
    exit();
}

// Fetch all tasks for the logged-in user
$tasks = [];
$totalCount = 0;
$pendingCount = 0;
$completedCount = 0;

$fetchStmt = $conn->prepare("SELECT id, title, deadline, status FROM tasks WHERE user_id = ? ORDER BY id DESC");
$fetchStmt->bind_param("i", $userId);
$fetchStmt->execute();
$result = $fetchStmt->get_result();

while ($row = $result->fetch_assoc()) {
    $tasks[] = $row;
    $totalCount++;
    if ($row['status'] === 'completed') {
        $completedCount++;
    } else {
        $pendingCount++;
    }
}
$fetchStmt->close();
?>

<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>All Tasks - To Do List</title>
    <link
      href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap"
      rel="stylesheet"
    />
    <link rel="stylesheet" href="dashboard.css?v=5" />
    <style>
      .task-actions {
        margin-left: auto;
        display: flex;
        gap: 15px;
      }
      .action-btn {
        background: none;
        border: none;
        cursor: pointer;
        font-size: 11px;
        font-weight: 600;
        letter-spacing: 1px;
        color: #94a3b8;
        transition: color 0.2s ease;
      }
      .edit-btn:hover {
        color: #2563eb;
      }
      .delete-btn:hover {
        color: #ef4444;
      }
      .task-item.completed .task-title {
        text-decoration: line-through;
        opacity: 0.6;
      }
      .edit-inline-form {
        display: none;
        width: 100%;
        gap: 10px;
        align-items: center;
      }
      .edit-inline-form.active {
        display: flex;
      }
      .edit-inline-form input[type="text"] {
        flex: 1;
        padding: 8px 12px;
        border: 1px solid #cbd5e1;
        border-radius: 6px;
        font-size: 14px;
      }
      .edit-inline-form input[type="date"] {
        padding: 8px 10px;
        border: 1px solid #cbd5e1;
        border-radius: 6px;
        font-size: 13px;
        background: #ffffff;
        color: #0f172a;
      }
      .save-edit-btn {
        background: #2563eb;
        color: #fff;
        border: none;
        padding: 8px 14px;
        border-radius: 6px;
        font-size: 12px;
        font-weight: 600;
        cursor: pointer;
      }
      .cancel-edit-btn {
        background: #e2e8f0;
        color: #334155;
        border: none;
        padding: 8px 12px;
        border-radius: 6px;
        font-size: 12px;
        font-weight: 600;
        cursor: pointer;
      }
      .empty-state {
        text-align: center;
        padding: 40px 20px;
        color: #94a3b8;
        font-size: 14px;
      }

      /* Visible Calendar Icon, Label & Compact Clear Pill */
      .date-input-wrapper {
        position: relative;
        display: flex;
        align-items: center;
        background: #ffffff;
        border: 1px solid #cbd5e1;
        border-radius: 8px;
        min-width: 215px;
        min-height: 44px;
        box-sizing: border-box;
      }
      .date-input-wrapper:focus-within {
        border-color: #2563eb;
        box-shadow: 0 0 0 3px rgba(37, 99, 235, 0.12);
      }
      .date-placeholder {
        position: absolute;
        left: 12px;
        display: inline-flex;
        align-items: center;
        gap: 8px;
        color: #64748b;
        font-size: 13px;
        pointer-events: none;
        white-space: nowrap;
      }
      .date-input-wrapper.has-value .date-placeholder {
        display: none;
      }
      .date-input-wrapper input[type="date"] {
        position: relative;
        z-index: 1;
        width: 100%;
        height: 100%;
        min-height: 42px;
        padding: 10px 12px;
        border: none !important;
        background: transparent !important;
        font-family: inherit;
        font-size: 13px;
        color: transparent;
        outline: none;
        box-sizing: border-box;
      }
      .date-input-wrapper.has-value input[type="date"] {
        color: #0f172a;
        padding-right: 90px;
      }
      .task-input-section .input-group .clear-date-btn {
        display: none;
        position: absolute;
        right: 34px;
        top: 50%;
        transform: translateY(-50%);
        z-index: 5;
        width: auto !important;
        min-width: auto !important;
        height: auto !important;
        min-height: 0 !important;
        padding: 4px 9px !important;
        margin: 0 !important;
        font-size: 11px !important;
        font-weight: 600 !important;
        line-height: 1.2 !important;
        color: #475569 !important;
        background: #f1f5f9 !important;
        border: 1px solid #cbd5e1 !important;
        border-radius: 6px !important;
        cursor: pointer;
      }
      .task-input-section .input-group .clear-date-btn:hover {
        background: #e2e8f0 !important;
        color: #0f172a !important;
      }
      .task-input-section .input-group .date-input-wrapper.has-value .clear-date-btn {
        display: inline-flex !important;
        align-items: center;
        justify-content: center;
      }
      @media (max-width: 768px) {
        .date-input-wrapper {
          width: 100%;
        }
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
        </div>
        <nav class="nav-menu">
          <div class="nav-section-title">TASKS</div>
          <a href="#" class="nav-item active" data-filter="all">
            <span>All Tasks</span><span class="badge"><?php echo $totalCount; ?></span>
          </a>
          <a href="#" class="nav-item" data-filter="pending">
            <span>Pending</span><span class="badge"><?php echo $pendingCount; ?></span>
          </a>
          <a href="#" class="nav-item" data-filter="completed">
            <span>Completed</span><span class="badge"><?php echo $completedCount; ?></span>
          </a>
          <div class="nav-section-title" style="margin-top: 30px">ACCOUNT</div>
          <a href="profile.php" class="nav-item">Profile & Settings</a>
        </nav>
        <div class="user-profile">
          <div class="avatar"><?php echo htmlspecialchars($initials); ?></div>
          <div class="user-info">
            <strong><?php echo htmlspecialchars($userName); ?></strong>
            <span><?php echo htmlspecialchars($userEmail); ?></span>
          </div>
        </div>
        <a href="dashboard.php?logout=1" class="logout-btn">&larr; LOG OUT</a>
      </aside>

      <!-- Main Content -->
      <main class="main-content">
        <header class="page-header">
          <div class="breadcrumbs">TO DO LIST &bull; MY TASKS</div>
          <h1 id="pageTitle">All Tasks</h1>
          <p>
            Capture a task and track it to done. Everything you need in one
            clear, focused list.
          </p>
        </header>

        <section class="task-input-section">
          <div class="input-header">NEW TASK</div>
          <form class="input-group" action="dashboard.php" method="POST">
            <input type="hidden" name="action" value="add" />
            <input
              type="text"
              id="taskInput"
              name="title"
              placeholder="What needs to get done?"
              required
            />
            <div class="date-input-wrapper" id="dateWrapper">
              <span class="date-placeholder">
                <svg
                  width="16"
                  height="16"
                  viewBox="0 0 24 24"
                  fill="none"
                  stroke="currentColor"
                  stroke-width="2"
                  stroke-linecap="round"
                  stroke-linejoin="round"
                  aria-hidden="true"
                >
                  <rect x="3" y="4" width="18" height="18" rx="2" ry="2"></rect>
                  <line x1="16" y1="2" x2="16" y2="6"></line>
                  <line x1="8" y1="2" x2="8" y2="6"></line>
                  <line x1="3" y1="10" x2="21" y2="10"></line>
                </svg>
                Due date (optional)
              </span>
              <input type="date" id="taskDate" name="deadline" />
              <button
                type="button"
                class="clear-date-btn"
                id="clearDateBtn"
                aria-label="Clear due date"
              >
                Clear
              </button>
            </div>
            <button type="submit" id="addTaskBtn">Add Task</button>
          </form>
        </section>

        <div class="task-filters">
          <span class="filter active" data-filter="all">ALL TASKS &bull; <?php echo $totalCount; ?></span>
          <span class="filter" data-filter="pending">PENDING &bull; <?php echo $pendingCount; ?></span>
          <span class="filter" data-filter="completed">COMPLETED &bull; <?php echo $completedCount; ?></span>
        </div>

        <div class="task-list" id="taskList">
          <?php if (empty($tasks)): ?>
            <div class="empty-state">No tasks yet. Add your first task above!</div>
          <?php else: ?>
            <?php foreach ($tasks as $task): ?>
              <?php
                $isCompleted = ($task['status'] === 'completed');
                $formattedDate = !empty($task['deadline'])
                    ? "⏰ " . date("M j", strtotime($task['deadline']))
                    : "no deadline";
              ?>
              <div
                class="task-item <?php echo $isCompleted ? 'completed' : ''; ?>"
                data-status="<?php echo htmlspecialchars($task['status']); ?>"
                data-task-id="<?php echo (int) $task['id']; ?>"
              >
                <!-- Toggle Checkbox Form -->
                <form action="dashboard.php" method="POST" style="display: flex; align-items: center; margin: 0;">
                  <input type="hidden" name="action" value="toggle" />
                  <input type="hidden" name="task_id" value="<?php echo (int) $task['id']; ?>" />
                  <input type="hidden" name="status" value="<?php echo $isCompleted ? 'pending' : 'completed'; ?>" />
                  <input
                    type="checkbox"
                    class="task-checkbox"
                    <?php echo $isCompleted ? 'checked' : ''; ?>
                    onchange="this.form.submit()"
                  />
                </form>

                <!-- Normal View -->
                <div class="task-details view-mode">
                  <span class="task-title"><?php echo htmlspecialchars($task['title']); ?></span>
                  <span class="task-date"><?php echo htmlspecialchars($formattedDate); ?></span>
                </div>

                <div class="task-actions view-mode">
                  <button type="button" class="action-btn edit-btn" onclick="openEdit(<?php echo (int) $task['id']; ?>)">EDIT</button>
                  <form action="dashboard.php" method="POST" style="display: inline; margin: 0;" onsubmit="return confirm('Delete this task?');">
                    <input type="hidden" name="action" value="delete" />
                    <input type="hidden" name="task_id" value="<?php echo (int) $task['id']; ?>" />
                    <button type="submit" class="action-btn delete-btn">DELETE</button>
                  </form>
                </div>

                <!-- Inline Edit Form -->
                <form action="dashboard.php" method="POST" class="edit-inline-form edit-mode">
                  <input type="hidden" name="action" value="edit" />
                  <input type="hidden" name="task_id" value="<?php echo (int) $task['id']; ?>" />
                  <input type="text" name="title" value="<?php echo htmlspecialchars($task['title']); ?>" required />
                  <input type="date" name="deadline" value="<?php echo htmlspecialchars($task['deadline']); ?>" />
                  <button type="submit" class="save-edit-btn">Save</button>
                  <button type="button" class="cancel-edit-btn" onclick="closeEdit(<?php echo (int) $task['id']; ?>)">Cancel</button>
                </form>
              </div>
            <?php endforeach; ?>
          <?php endif; ?>
        </div>
      </main>
    </div>

    <script>
      const navItems = document.querySelectorAll(".nav-item[data-filter]");
      const filterTabs = document.querySelectorAll(".task-filters .filter");
      const taskItems = document.querySelectorAll(".task-item");
      const pageTitle = document.getElementById("pageTitle");

      const filterTitles = {
        all: "All Tasks",
        pending: "Pending Tasks",
        completed: "Completed Tasks",
      };

      function applyFilter(filter) {
        navItems.forEach((item) => {
          item.classList.toggle("active", item.dataset.filter === filter);
        });

        filterTabs.forEach((tab) => {
          tab.classList.toggle("active", tab.dataset.filter === filter);
        });

        if (pageTitle && filterTitles[filter]) {
          pageTitle.textContent = filterTitles[filter];
        }

        taskItems.forEach((task) => {
          const status = task.dataset.status;
          const shouldShow = filter === "all" || status === filter;
          task.style.display = shouldShow ? "flex" : "none";
        });
      }

      navItems.forEach((item) => {
        item.addEventListener("click", (e) => {
          e.preventDefault();
          applyFilter(item.dataset.filter);
        });
      });

      filterTabs.forEach((tab) => {
        tab.addEventListener("click", () => {
          applyFilter(tab.dataset.filter);
        });
      });

      function openEdit(taskId) {
        const item = document.querySelector(`.task-item[data-task-id="${taskId}"]`);
        if (!item) return;
        item.querySelectorAll(".view-mode").forEach((el) => (el.style.display = "none"));
        item.querySelector(".edit-mode").classList.add("active");
      }

      function closeEdit(taskId) {
        const item = document.querySelector(`.task-item[data-task-id="${taskId}"]`);
        if (!item) return;
        item.querySelectorAll(".view-mode").forEach((el) => (el.style.display = ""));
        item.querySelector(".edit-mode").classList.remove("active");
      }

      // Sync visible calendar placeholder and Clear button with native date input
      const taskDateInput = document.getElementById("taskDate");
      const dateWrapper = document.getElementById("dateWrapper");
      const clearDateBtn = document.getElementById("clearDateBtn");

      if (taskDateInput && dateWrapper) {
        const syncDateState = () => {
          dateWrapper.classList.toggle("has-value", Boolean(taskDateInput.value));
        };
        taskDateInput.addEventListener("input", syncDateState);
        taskDateInput.addEventListener("change", syncDateState);

        if (clearDateBtn) {
          clearDateBtn.addEventListener("click", (e) => {
            e.preventDefault();
            e.stopPropagation();
            taskDateInput.value = "";
            syncDateState();
          });
        }
      }

      // Prevent duplicate submissions when tapping Add Task or Save multiple times
      const addTaskForm = document.querySelector(".task-input-section form");
      const addTaskBtn = document.getElementById("addTaskBtn");

      if (addTaskForm && addTaskBtn) {
        addTaskForm.addEventListener("submit", () => {
          addTaskBtn.disabled = true;
          addTaskBtn.textContent = "Adding...";
          addTaskBtn.style.opacity = "0.7";
          addTaskBtn.style.cursor = "not-allowed";
        });

        window.addEventListener("pageshow", () => {
          addTaskBtn.disabled = false;
          addTaskBtn.textContent = "Add Task";
          addTaskBtn.style.opacity = "1";
          addTaskBtn.style.cursor = "pointer";
        });
      }

      document.querySelectorAll(".edit-inline-form").forEach((form) => {
        form.addEventListener("submit", () => {
          const saveBtn = form.querySelector(".save-edit-btn");
          if (saveBtn) {
            saveBtn.disabled = true;
            saveBtn.textContent = "Saving...";
            saveBtn.style.opacity = "0.7";
          }
        });
      });
    </script>
  </body>
</html>