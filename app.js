async function login() {
    const login = document.getElementById("login").value;
    const password = document.getElementById("password").value;
    
    const res = await fetch("", {
        method: "POST",
        headers: {
            'Content-Type': 'application/x-www-form-urlencoded',
        },
        body: `login=${encodeURIComponent(login)}&password=${encodeURIComponent(password)}`
    });

    const data = await res.json();
    if (data.token) {
        localStorage.setItem("jwt_token", data.token);
        localStorage.setItem("csrf_token", data.csrf_token);
        showProtected();
    }
}

async function saveChanges(event) {
    event.preventDefault();
    const token = localStorage.getItem("jwt_token");
    const csrf_token = localStorage.getItem("csrf_token");

    const res = await fetch("", {
        method: "POST",
        headers: {
            'Content-Type': 'application/x-www-form-urlencoded',
        },
        body: new URLSearchParams({
            updateApplication: token,
            csrf_token: csrf_token,
            full_name: document.getElementById("edit-fullname").value,
            email: document.getElementById("edit-email").value,
            phone: document.getElementById("edit-phone").value,
            gender: document.getElementById("edit-gender").value,
            biography: document.getElementById("edit-bio").value
        })
    });

    const data = await res.json();
    if (data.success) {
        document.getElementById("edit-form").classList.add("hidden");
        loadApplication();
    } else {
        alert("Ошибка сохранения: " + (data.error || ""));
    }
}
async function loadApplication() {
    const token = localStorage.getItem("jwt_token");
    const res = await fetch("?getApplication=" + token);
    const data = await res.json();

    if (data.success) {
        const app = data.application;
        document.getElementById("app-fullname").textContent = app.full_name || '-';
        document.getElementById("app-email").textContent = app.email || '-';
        document.getElementById("app-phone").textContent = app.phone || '-';
        document.getElementById("app-gender").textContent = app.gender || '-';
        document.getElementById("app-bio").textContent = app.biography || '-';
    } else {
        alert("Ошибка загрузки данных: " + (data.error || ""));
    }
}
function enableEdit() {
    document.getElementById("edit-form").classList.remove("hidden");

    document.getElementById("edit-fullname").value = document.getElementById("app-fullname").textContent;
    document.getElementById("edit-email").value = document.getElementById("app-email").textContent;
    document.getElementById("edit-phone").value = document.getElementById("app-phone").textContent;
    document.getElementById("edit-gender").value = document.getElementById("app-gender").textContent;
    document.getElementById("edit-bio").value = document.getElementById("app-bio").textContent;
}

async function showProtected() {
    const token = localStorage.getItem("jwt_token");
    if (!token) return;

    const res = await fetch("?checkToken=" + token);
    const data = await res.json();

    if (data.success) {
        document.getElementById("login-box").classList.add("hidden");
        document.getElementById("protected-box").classList.remove("hidden");
        document.getElementById("user-id").textContent = data.user_id;
        loadApplication();
    } else {
        logout();
    }
}

function logout() {
    localStorage.removeItem("jwt_token");
    location.reload();
}

window.onload = showProtected;

document.addEventListener("DOMContentLoaded", () => {
    const loginBtn = document.getElementById("loginButton");
    const editBtn = document.getElementById("editButton");
    const logoutBtn = document.querySelector(".logout");

    if (loginBtn) {
        loginBtn.addEventListener("click", login);
    }

    if (editBtn) {
        editBtn.addEventListener("click", enableEdit);
    }

    if (logoutBtn) {
        logoutBtn.addEventListener("click", logout);
    }

    showProtected();
});



