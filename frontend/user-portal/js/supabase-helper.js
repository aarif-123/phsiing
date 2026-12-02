// PhishGuard AI - Supabase Helper
// Ensures @supabase/supabase-js is loaded before use

let supabaseClient = null;
let supabaseLoadPromise = null;

function ensureSupabase() {
  if (supabaseClient) return Promise.resolve(supabaseClient);
  if (supabaseLoadPromise) return supabaseLoadPromise;

  supabaseLoadPromise = new Promise((resolve, reject) => {
    // Check if supabase global is already available (from CDN script)
    if (typeof window.supabase !== 'undefined' && window.supabase.createClient) {
      supabaseClient = window.supabase;
      resolve(supabaseClient);
      return;
    }

    // Wait for the CDN script to load
    let attempts = 0;
    const maxAttempts = 50; // 5 seconds max

    const checkSupabase = () => {
      attempts++;
      if (typeof window.supabase !== 'undefined' && window.supabase.createClient) {
        supabaseClient = window.supabase;
        resolve(supabaseClient);
        return;
      }
      if (attempts >= maxAttempts) {
        reject(new Error('Supabase client library failed to load. Please refresh the page.'));
        return;
      }
      setTimeout(checkSupabase, 100);
    };

    checkSupabase();
  });

  return supabaseLoadPromise;
}

async function getSupabaseClient() {
  const client = await ensureSupabase();
  return client.createClient(CONFIG.SUPABASE_URL, CONFIG.SUPABASE_ANON_KEY);
}

window.getSupabaseClient = getSupabaseClient;
window.ensureSupabase = ensureSupabase;
