document.addEventListener("DOMContentLoaded", () => {
  const currentPath = window.location.pathname.toLowerCase();
  const protectedPages = ["dashboard.html", "profile.html", "admin.html"];

  if (protectedPages.some((page) => currentPath.endsWith(page))) {
    const currentUser = (() => {
      try {
        return JSON.parse(localStorage.getItem("todoAppCurrentUser"));
      } catch {
        return null;
      }
    })();

    if (!currentUser || !currentUser.email) {
      window.location.href = "login.html";
      return;
    }

    if (currentUser.role !== "admin") {
      let users = [];
      try {
        users = JSON.parse(localStorage.getItem("todoAppUsers")) || [];
      } catch {
        users = [];
      }
      const account = users.find(
        (user) => user.email?.toLowerCase() === currentUser.email.toLowerCase(),
      );
      if (!account || account.suspended) {
        localStorage.removeItem("todoAppCurrentUser");
        window.location.href = "login.html";
        return;
      }
    }

    if (currentPath.endsWith("admin.html") && currentUser.role !== "admin") {
      window.location.href = "login.html";
      return;
    }
  }

  function getStoredUsers() {
    try {
      const users = JSON.parse(localStorage.getItem("todoAppUsers")) || [];
      return Array.isArray(users) ? users : [];
    } catch {
      return [];
    }
  }

  function getLegacyTasks() {
    const savedTasks = localStorage.getItem("savedTasks");
    if (!savedTasks) return [];

    const container = document.createElement("div");
    container.innerHTML = savedTasks;
    return Array.from(container.querySelectorAll(".task-item")).map((item) => ({
      title: item.querySelector(".task-title")?.textContent?.trim() || "",
      completed: item.classList.contains("completed"),
      date: item.querySelector(".task-date")?.textContent?.trim() || "",
    }));
  }

  function migrateLegacyTasks(users) {
    const legacyTasks = getLegacyTasks();
    const regularUsers = users.filter((user) => user.role !== "admin");
    const hasSavedTasks = users.some(
      (user) => Array.isArray(user.tasks) && user.tasks.length > 0,
    );

    if (legacyTasks.length && regularUsers.length === 1 && !hasSavedTasks) {
      regularUsers[0].tasks = legacyTasks;
      localStorage.setItem("todoAppUsers", JSON.stringify(users));
      localStorage.removeItem("savedTasks");
    }

    return users;
  }

  const allStoredUsers = getStoredUsers();
  const storedUsers = allStoredUsers.filter((user) => user.role !== "admin");
  if (storedUsers.length !== allStoredUsers.length) {
    localStorage.setItem("todoAppUsers", JSON.stringify(storedUsers));
  }
  migrateLegacyTasks(storedUsers);

  // --- GLOBAL ELEMENTS ---
  const taskInput = document.getElementById("taskInput");
  const taskDate = document.getElementById("taskDate");
  const addTaskBtn = document.getElementById("addTaskBtn");
  const taskList = document.getElementById("taskList");
  const filters = document.querySelectorAll(".filter");
  const navItems = document.querySelectorAll(".sidebar .nav-item");

  let currentFilter = "all";

  // --- INITIALIZATION ---
  if (taskList) {
    const sessionUser = (() => {
      try {
        return JSON.parse(localStorage.getItem("todoAppCurrentUser"));
      } catch {
        return null;
      }
    })();
    const account = storedUsers.find(
      (user) => user.email?.toLowerCase() === sessionUser?.email?.toLowerCase(),
    );

    (account?.tasks || []).forEach((task) => {
      const taskItem = document.createElement("div");
      taskItem.className = task.completed ? "task-item completed" : "task-item";

      const checkbox = document.createElement("input");
      checkbox.type = "checkbox";
      checkbox.className = "task-checkbox";
      checkbox.checked = Boolean(task.completed);

      const details = document.createElement("div");
      details.className = "task-details";

      const title = document.createElement("span");
      title.className = "task-title";
      title.textContent = task.title || "";

      const date = document.createElement("span");
      date.className = "task-date";
      date.textContent = task.date || "no deadline";

      details.append(title, date);

      const actions = document.createElement("div");
      actions.className = "task-actions";
      actions.innerHTML =
        '<button class="action-btn edit-btn">EDIT</button><button class="action-btn delete-btn">DELETE</button>';

      taskItem.append(checkbox, details, actions);
      taskList.append(taskItem);
      bindTaskEvents(taskItem);
    });

    updateCounts();
  }

  // Bind events to all existing tasks on load
  // --- FOOLPROOF TASK ACTIONS (EDIT, DELETE, COMPLETE) ---
  if (taskList) {
    taskList.addEventListener("click", function (e) {
      const taskItem = e.target.closest(".task-item");
      if (!taskItem) return;

      const taskTitle = taskItem.querySelector(".task-title");

      // 1. If EDIT button is clicked
      if (e.target.classList.contains("edit-btn")) {
        const newText = prompt("Edit your task:", taskTitle.innerText);
        if (newText !== null && newText.trim() !== "") {
          taskTitle.innerText = newText.trim();
          updateCounts(); // This automatically saves the changes
        }
      }

      // 2. If DELETE button is clicked
      if (e.target.classList.contains("delete-btn")) {
        if (confirm("Are you sure you want to delete this task?")) {
          taskItem.remove();
          updateCounts();
          applyFilter(currentFilter);
        }
      }
    });

    // 3. If CHECKBOX is toggled (Using 'change' event instead of click)
    taskList.addEventListener("change", function (e) {
      if (e.target.classList.contains("task-checkbox")) {
        const taskItem = e.target.closest(".task-item");
        const taskTitle = taskItem.querySelector(".task-title");

        if (e.target.checked) {
          taskItem.classList.add("completed");
          e.target.setAttribute("checked", "true");
          if (taskTitle) {
            taskTitle.style.textDecoration = "line-through";
            taskTitle.style.color = "#94a3b8";
          }
        } else {
          taskItem.classList.remove("completed");
          e.target.removeAttribute("checked");
          if (taskTitle) {
            taskTitle.style.textDecoration = "none";
            taskTitle.style.color = "inherit";
          }
        }
        updateCounts();
        applyFilter(currentFilter);
      }
    });
  }

  // --- DATA PERSISTENCE ---
  function saveTasks() {
    const user = JSON.parse(
      localStorage.getItem("todoAppCurrentUser") || "null",
    );
    if (!user || !user.email) return;

    const users = getStoredUsers();
    const currentUserIndex = users.findIndex(
      (entry) =>
        entry.email && entry.email.toLowerCase() === user.email.toLowerCase(),
    );

    if (currentUserIndex === -1) return;

    const tasks = Array.from(document.querySelectorAll(".task-item")).map(
      (item) => ({
        title: item.querySelector(".task-title")?.innerText?.trim() || "",
        completed: item.classList.contains("completed"),
        date: item.querySelector(".task-date")?.innerText || "",
      }),
    );

    users[currentUserIndex].tasks = tasks;
    localStorage.setItem("todoAppUsers", JSON.stringify(users));
  }

  // --- CORE LOGIC ---
  function updateCounts() {
    if (!taskList) return;

    const allTasks = document.querySelectorAll(".task-item");
    const completedTasks = document.querySelectorAll(".task-item.completed");
    const pendingTasksCount = allTasks.length - completedTasks.length;

    // Update Top Filters
    if (filters.length >= 3) {
      filters[0].innerHTML = `ALL TASKS &bull; ${allTasks.length}`;
      filters[1].innerHTML = `PENDING &bull; ${pendingTasksCount}`;
      filters[2].innerHTML = `COMPLETED &bull; ${completedTasks.length}`;
    }

    // Update Dashboard Sidebar Badges
    const badges = document.querySelectorAll(".sidebar .badge");
    if (badges.length >= 3) {
      badges[0].innerText = allTasks.length;
      badges[1].innerText = pendingTasksCount;
      badges[2].innerText = completedTasks.length;
    }

    // Save metrics for Profile Page
    localStorage.setItem("totalTasksCount", allTasks.length);
    localStorage.setItem("completedTasksCount", completedTasks.length);

    saveTasks();
  }

  function applyFilter(filterType) {
    currentFilter = filterType;
    const tasks = document.querySelectorAll(".task-item");

    tasks.forEach((task) => {
      const isCompleted = task.classList.contains("completed");
      if (filterType === "all") task.style.display = "flex";
      else if (filterType === "pending")
        task.style.display = isCompleted ? "none" : "flex";
      else if (filterType === "completed")
        task.style.display = isCompleted ? "flex" : "none";
    });

    filters.forEach((f) => f.classList.remove("active"));
    navItems.forEach((nav) => {
      const text = nav.innerText.toLowerCase();
      if (
        text.includes("tasks") ||
        text.includes("pending") ||
        text.includes("completed")
      ) {
        nav.classList.remove("active");
      }
    });

    if (filterType === "all") {
      if (filters[0]) filters[0].classList.add("active");
      if (navItems[0]) navItems[0].classList.add("active");
    }
    if (filterType === "pending") {
      if (filters[1]) filters[1].classList.add("active");
      if (navItems[1]) navItems[1].classList.add("active");
    }
    if (filterType === "completed") {
      if (filters[2]) filters[2].classList.add("active");
      if (navItems[2]) navItems[2].classList.add("active");
    }
  }

  function bindTaskEvents(taskItem) {
    const checkbox = taskItem.querySelector(".task-checkbox");
    const taskTitle = taskItem.querySelector(".task-title");
    const editBtn = taskItem.querySelector(".edit-btn");
    const deleteBtn = taskItem.querySelector(".delete-btn");

    if (checkbox) {
      // Remove old listeners to prevent duplication
      const newCheckbox = checkbox.cloneNode(true);
      checkbox.parentNode.replaceChild(newCheckbox, checkbox);

      newCheckbox.addEventListener("change", function () {
        if (this.checked) {
          taskItem.classList.add("completed");
          this.setAttribute("checked", "true");
          if (taskTitle) {
            taskTitle.style.textDecoration = "line-through";
            taskTitle.style.color = "#94a3b8";
          }
        } else {
          taskItem.classList.remove("completed");
          this.removeAttribute("checked");
          if (taskTitle) {
            taskTitle.style.textDecoration = "none";
            taskTitle.style.color = "inherit";
          }
        }
        updateCounts();
        applyFilter(currentFilter);
      });
    }

    if (editBtn) {
      const newEditBtn = editBtn.cloneNode(true);
      editBtn.parentNode.replaceChild(newEditBtn, editBtn);

      newEditBtn.addEventListener("click", function () {
        const newText = prompt("Edit your task:", taskTitle.innerText);
        if (newText !== null && newText.trim() !== "") {
          taskTitle.innerText = newText.trim();
          updateCounts();
        }
      });
    }

    if (deleteBtn) {
      const newDeleteBtn = deleteBtn.cloneNode(true);
      deleteBtn.parentNode.replaceChild(newDeleteBtn, deleteBtn);

      newDeleteBtn.addEventListener("click", function () {
        if (confirm("Are you sure you want to delete this task?")) {
          taskItem.remove();
          updateCounts();
          applyFilter(currentFilter);
        }
      });
    }
  }

  // --- ADD TASK EVENT ---
  if (addTaskBtn) {
    addTaskBtn.addEventListener("click", function () {
      if (!taskInput || taskInput.value.trim() === "") return;

      let dateStr = "no deadline";
      if (taskDate && taskDate.value) {
        const dateObj = new Date(taskDate.value);
        dateStr =
          "⏰ " +
          dateObj.toLocaleDateString("en-US", {
            month: "short",
            day: "numeric",
          });
      }

      const newTask = document.createElement("div");
      newTask.className = "task-item";
      newTask.innerHTML = `
        <input type="checkbox" class="task-checkbox">
        <div class="task-details">
            <span class="task-title">${taskInput.value}</span>
            <span class="task-date">${dateStr}</span>
        </div>
        <div class="task-actions">
            <button class="action-btn edit-btn">EDIT</button>
            <button class="action-btn delete-btn">DELETE</button>
        </div>
      `;

      bindTaskEvents(newTask);
      taskList.prepend(newTask);

      taskInput.value = "";
      if (taskDate) taskDate.value = "";

      updateCounts();
      applyFilter(currentFilter);
    });
  }

  // --- FILTER & NAV CLICKS ---
  filters.forEach((filter, index) => {
    filter.addEventListener("click", () => {
      if (index === 0) applyFilter("all");
      if (index === 1) applyFilter("pending");
      if (index === 2) applyFilter("completed");
    });
  });

  navItems.forEach((nav, index) => {
    nav.addEventListener("click", (e) => {
      if (nav.getAttribute("href") === "#") e.preventDefault();
      if (index === 0) applyFilter("all");
      if (index === 1) applyFilter("pending");
      if (index === 2) applyFilter("completed");
    });
  });

  const currentUser = (() => {
    try {
      return JSON.parse(localStorage.getItem("todoAppCurrentUser"));
    } catch {
      return null;
    }
  })();

  function getInitials(name) {
    return (
      name
        .split(/\s+/)
        .filter(Boolean)
        .slice(0, 2)
        .map((part) => part[0].toUpperCase())
        .join("") || "U"
    );
  }

  if (currentUser && currentUser.name) {
    const initials = getInitials(currentUser.name);

    document.querySelectorAll(".avatar").forEach((avatarEl) => {
      avatarEl.textContent = initials;
    });

    document.querySelectorAll(".user-info strong").forEach((nameEl) => {
      nameEl.textContent = currentUser.name;
    });

    document.querySelectorAll(".user-info span").forEach((emailEl) => {
      emailEl.textContent = currentUser.email;
    });

    const profileHeaderName = document.querySelector(
      ".card-header-user strong",
    );
    const profileHeaderEmail = document.querySelector(".card-header-user span");
    const profileNameInput = document.getElementById("profileFullName");
    const profileEmailInput = document.getElementById("profileEmail");
    const profileAvatar = document.querySelector(".avatar-large");
    const profileNav = document.getElementById("profileNav");

    if (profileNav && currentUser.role === "admin") {
      profileNav.innerHTML = `
        <div class="nav-section-title">ADMIN</div>
        <a href="admin.html" class="nav-item">Overview</a>
        <div class="nav-section-title" style="margin-top: 30px">ACCOUNT</div>
        <a href="profile.html" class="nav-item active">Profile &amp; Settings</a>
      `;
    }

    if (profileHeaderName) profileHeaderName.textContent = currentUser.name;
    if (profileHeaderEmail) profileHeaderEmail.textContent = currentUser.email;
    if (profileNameInput) profileNameInput.value = currentUser.name;
    if (profileEmailInput) profileEmailInput.value = currentUser.email;
    if (profileAvatar) profileAvatar.textContent = initials;
  }

  const adminTableBody = document.getElementById("adminUserTableBody");
  const adminName = document.getElementById("adminName");
  const adminEmail = document.getElementById("adminEmail");
  const adminAvatar = document.getElementById("adminAvatar");

  if (adminTableBody) {
    const users = storedUsers;
    const searchInput = document.querySelector(".search-input");

    if (currentUser && adminName && adminEmail && adminAvatar) {
      adminName.textContent = currentUser.name;
      adminEmail.textContent = currentUser.email;
      adminAvatar.textContent = getInitials(currentUser.name);
    }

    const allTasks = users.flatMap((user) => user.tasks || []);
    const totalTasks = allTasks.length;
    const completedTasks = allTasks.filter((task) => task.completed).length;
    const pendingTasks = totalTasks - completedTasks;
    const rate =
      totalTasks === 0 ? 0 : Math.round((completedTasks / totalTasks) * 100);

    const totalUsersEl = document.getElementById("adminTotalUsers");
    const activeUsersEl = document.getElementById("adminActiveUsers");
    const totalTasksEl = document.getElementById("adminTotalTasks");
    const completedTasksEl = document.getElementById("adminCompletedTasks");
    const pendingTasksEl = document.getElementById("adminPendingTasks");
    const completionRateEl = document.getElementById("adminCompletionRate");

    if (totalTasksEl) totalTasksEl.textContent = totalTasks;
    if (completedTasksEl) completedTasksEl.textContent = completedTasks;
    if (pendingTasksEl) pendingTasksEl.textContent = `${pendingTasks} pending`;
    if (completionRateEl) completionRateEl.textContent = `${rate}%`;

    function renderAdminUsers() {
      const query = searchInput?.value.trim().toLowerCase() || "";
      const visibleUsers = users.filter(
        (user) =>
          user.name?.toLowerCase().includes(query) ||
          user.email?.toLowerCase().includes(query),
      );
      const activeUsers = users.filter((user) => !user.suspended).length;

      if (totalUsersEl) totalUsersEl.textContent = users.length;
      if (activeUsersEl) activeUsersEl.textContent = `${activeUsers} active`;

      adminTableBody.innerHTML = visibleUsers
        .map((user) => {
          const userTasks = user.tasks || [];
          const userCompleted = userTasks.filter(
            (task) => task.completed,
          ).length;
          const percent =
            userTasks.length === 0
              ? 0
              : Math.round((userCompleted / userTasks.length) * 100);
          const initials = getInitials(user.name || "User");

          return `
          <tr>
            <td>
              <div class="table-user">
                <div class="avatar-small">${initials}</div>
                <div>
                  <strong>${user.name}</strong><span>${user.email}</span>
                </div>
              </div>
            </td>
            <td>
              <div class="task-bar"><span style="width: ${percent}%"></span></div>
              <span class="task-count">${userCompleted} / ${userTasks.length} done</span>
            </td>
            <td><span class="status ${user.suspended ? "suspended-status" : "active-status"}">${user.suspended ? "● SUSPENDED" : "● ACTIVE"}</span></td>
            <td class="actions">
              <button type="button" data-action="suspend">${user.suspended ? "RESTORE" : "SUSPEND"}</button>
              <button type="button" data-action="remove">REMOVE</button>
            </td>
          </tr>
        `;
        })
        .join("");

      Array.from(adminTableBody.querySelectorAll("tr")).forEach(
        (row, index) => {
          row.querySelectorAll("button").forEach((button) => {
            button.dataset.email = visibleUsers[index].email;
          });
        },
      );
    }

    renderAdminUsers();
    searchInput?.addEventListener("input", renderAdminUsers);
    adminTableBody.addEventListener("click", (event) => {
      const button = event.target.closest("button[data-action]");
      if (!button) return;

      const email = button.dataset.email?.toLowerCase();
      const userIndex = users.findIndex(
        (user) => user.email?.toLowerCase() === email,
      );
      if (userIndex === -1) return;

      if (button.dataset.action === "remove") {
        if (
          !confirm(
            `Remove ${users[userIndex].name || email}? This cannot be undone.`,
          )
        ) {
          return;
        }
        users.splice(userIndex, 1);
      } else {
        users[userIndex].suspended = !users[userIndex].suspended;
      }

      localStorage.setItem("todoAppUsers", JSON.stringify(users));
      renderAdminUsers();
    });
  }

  // --- PROFILE PAGE DYNAMICS ---
  const profileTotal = document.getElementById("profileTotal");
  const profileCompleted = document.getElementById("profileCompleted");
  const profileRate = document.getElementById("profileRate");

  const sidebarBadgeAll = document.getElementById("sidebarBadgeAll");
  const sidebarBadgePending = document.getElementById("sidebarBadgePending");
  const sidebarBadgeCompleted = document.getElementById(
    "sidebarBadgeCompleted",
  );

  if (profileTotal && profileCompleted && profileRate) {
    const users = (() => {
      try {
        return JSON.parse(localStorage.getItem("todoAppUsers")) || [];
      } catch {
        return [];
      }
    })();
    const account = users.find(
      (user) => user.email?.toLowerCase() === currentUser?.email?.toLowerCase(),
    );
    const tasks = account?.tasks || [];
    const total = tasks.length;
    const completed = tasks.filter((task) => task.completed).length;
    const pending = total - completed;
    const rate = total === 0 ? 0 : Math.round((completed / total) * 100);

    profileTotal.innerText = total;
    profileCompleted.innerText = completed;
    profileRate.innerText = rate + "%";

    if (sidebarBadgeAll) sidebarBadgeAll.innerText = total;
    if (sidebarBadgePending) sidebarBadgePending.innerText = pending;
    if (sidebarBadgeCompleted) sidebarBadgeCompleted.innerText = completed;
  }
});
