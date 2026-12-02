/* Admin Console Auth Bootstrap
 * Loads Supabase auth, verifies ADMIN role via backend, and patches
 * PGAdmin.api to send the JWT Bearer token and correct API base URL.
 */
(async () => {
  // Point PGAdmin at the FastAPI backend
  window.PHISHGUARD_API_BASE = (typeof CONFIG !== "undefined" && CONFIG.API_BASE_URL)
    ? CONFIG.API_BASE_URL
    : "http://localhost:8000";

  document.addEventListener("DOMContentLoaded", async () => {
    try {
      // Initialize Supabase client
      const supabaseClient = await getSupabaseClient();
      window.supabase = supabaseClient;

      // Require authentication
      const user = await requireAuth();
      if (!user) return;

      // Check ADMIN role via backend /api/v1/user/me
      let isAdminUser = false;
      try {
        const profile = await getMyProfile();
        isAdminUser = profile && profile.role === "ADMIN";
      } catch (e) {
        console.warn("Role check failed:", e);
      }

      if (!isAdminUser) {
        window.location.href = "../user-portal/dashboard.html";
        return;
      }

      // Patch PGAdmin.api to include the Bearer token
      if (window.PGAdmin && typeof window.PGAdmin.api === "function") {
        const originalApi = window.PGAdmin.api;
        window.PGAdmin.api = async (path, options = {}) => {
          const token = await getAuthToken();
          const headers = {
            "Content-Type": "application/json",
            ...(token ? { Authorization: "Bearer " + token } : {}),
            ...(options.headers || {}),
          };
          return originalApi(path, { ...options, headers });
        };
      }

      // Update admin chip with real user info
      const adminName = document.querySelector(".admin-chip strong");
      if (adminName && user.email) {
        adminName.textContent = user.email.split("@")[0];
      }
      const avatar = document.querySelector(".admin-chip .avatar");
      if (avatar && user.email) {
        avatar.textContent = user.email.charAt(0).toUpperCase();
      }

      // Wire up logout button
      const logoutBtn = document.getElementById("admin-logout-btn");
      if (logoutBtn) {
        logoutBtn.addEventListener("click", async () => {
          try {
            await supabase.auth.signOut();
          } catch (e) {
            console.warn("Sign out error:", e);
          }
          window.location.href = "../user-portal/index.html";
        });
      }

      // Dispatch a ready event so page scripts can load data
      document.dispatchEvent(new CustomEvent("pg-admin-ready", { detail: { user } }));

    } catch (err) {
      console.error("Admin auth failed:", err);
      window.location.href = "../user-portal/index.html";
    }
  });
})();