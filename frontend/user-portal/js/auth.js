// PhishGuard AI - Authentication (SRS 4.1)
// Login, register, logout, profile

// ---- Login ----
async function login(email, password) {
  const { data, error } = await supabase.auth.signInWithPassword({
    email: email,
    password: password,
  });
  if (error) throw new Error(error.message || "Login failed");
  return data.user;
}

// ---- Register (SRS 4.1: public registration never assigns ADMIN) ----
async function register(email, password, fullName) {
  const { data, error } = await supabase.auth.signUp({
    email: email,
    password: password,
    options: {
      data: {
        full_name: fullName,
        role: "USER", // Supabase auth trigger enforces USER role (SRS 4.1)
      },
    },
  });
  if (error) throw new Error(error.message || "Registration failed");
  return data.user;
}

// ---- Logout ----
async function logout() {
  await supabase.auth.signOut();
  window.location.href = "index.html";
}

// ---- Protected page guard ----
async function requireAuth() {
  const token = await getAuthToken();
  if (!token) {
    window.location.href = "index.html";
    return null;
  }
  const user = await getCurrentUser();
  if (!user) {
    window.location.href = "index.html";
    return null;
  }
  return user;
}

// ---- Public page redirect if already logged in ----
async function redirectIfAuthenticated() {
  const token = await getAuthToken();
  if (token) {
    window.location.href = "dashboard.html";
  }
}

// ---- Display user profile in UI ----
async function renderUserProfile(elementId) {
  const user = await getCurrentUser();
  const el = document.getElementById(elementId);
  if (!el || !user) return;
  el.textContent = user.email || "User";
  if (user.user_metadata && user.user_metadata.full_name) {
    el.title = user.user_metadata.full_name;
  }
}
