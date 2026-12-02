// PhishGuard AI - User Portal Configuration
// SRS v1.1 Section 4 - User Portal functional requirements
// Configure via environment variables (Vercel) or fallbacks for local development

const CONFIG = {
  // Supabase Auth (for login/register/token)
  // Set via Vercel environment variables: SUPABASE_URL, SUPABASE_ANON_KEY
  SUPABASE_URL:
    (typeof window !== "undefined" && window.ENV && window.ENV.SUPABASE_URL) ||
    process.env.SUPABASE_URL ||
    "https://kewlrcakutzbeojpjbms.supabase.co",
  SUPABASE_ANON_KEY:
    (typeof window !== "undefined" && window.ENV && window.ENV.SUPABASE_ANON_KEY) ||
    process.env.SUPABASE_ANON_KEY ||
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6Imtld2xyY2FrdXR6YmVvanBqYm1zIiwicm9sZSI6ImFub24iLCJpYXQiOjE3OTU5Mzc2OTYsImV4cCI6MjExMTUxMzY5Nn0.QZlD5rgHLI36PExQJ-vPCy0T9EFbB2xNrzXIFH7yLl0",

  // FastAPI Backend API (for scans, reports, preferences, policies)
  // Set via Vercel environment variable: API_BASE_URL
  API_BASE_URL:
    (typeof window !== "undefined" && window.ENV && window.ENV.API_BASE_URL) ||
    process.env.API_BASE_URL ||
    "http://localhost:8000",

  // Default date range: last 30 days (SRS 4.2)
  DEFAULT_DAYS: 30,
};

// Helper: get auth token from Supabase session
async function getAuthToken() {
  try {
    const { data: { session } } = await supabase.auth.getSession();
    return session ? session.access_token : null;
  } catch (e) {
    return null;
  }
}

// Helper: check if user is authenticated
async function isAuthenticated() {
  const token = await getAuthToken();
  return !!token;
}

// Helper: get user profile from Supabase
async function getCurrentUser() {
  try {
    const { data: { user } } = await supabase.auth.getUser();
    return user;
  } catch (e) {
    return null;
  }
}
