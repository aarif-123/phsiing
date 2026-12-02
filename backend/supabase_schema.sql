-- ============================================================
-- PHISHGUARD AI - SUPABASE MASTER DATABASE SCHEMA
-- SRS v1.1 | College Project MVP
-- ============================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ============================================================
-- 1. PROFILES (Created before helper functions that query it)
-- ============================================================

CREATE TABLE IF NOT EXISTS public.profiles (
    id UUID PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
    email TEXT NOT NULL,
    full_name TEXT,
    role TEXT NOT NULL DEFAULT 'USER'
        CHECK (role IN ('USER', 'ADMIN')),
    status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'suspended', 'deleted')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ============================================================
-- 2. HELPER FUNCTIONS
-- ============================================================

-- SECURITY DEFINER avoids recursive RLS checks when checking
-- whether the current user is an admin.
CREATE OR REPLACE FUNCTION public.is_admin()
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
    SELECT EXISTS (
        SELECT 1
        FROM public.profiles
        WHERE id = (SELECT auth.uid())
          AND role = 'ADMIN'
          AND status = 'active'
    );
$$;

-- Prevent users from changing their own role, status, or email.
CREATE OR REPLACE FUNCTION public.protect_profile_fields()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
    IF auth.role() <> 'service_role'
       AND NOT public.is_admin() THEN
        NEW.role := OLD.role;
        NEW.status := OLD.status;
        NEW.email := OLD.email;
    END IF;

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS protect_profile_fields_trigger
ON public.profiles;

CREATE TRIGGER protect_profile_fields_trigger
BEFORE UPDATE ON public.profiles
FOR EACH ROW
EXECUTE FUNCTION public.protect_profile_fields();

-- ============================================================
-- 3. SCANS
-- ============================================================

CREATE TABLE IF NOT EXISTS public.scans (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id TEXT UNIQUE NOT NULL,

    user_id UUID REFERENCES public.profiles(id)
        ON DELETE SET NULL,

    redacted_url TEXT NOT NULL,
    original_domain TEXT NOT NULL,

    verdict TEXT NOT NULL
        CHECK (verdict IN (
            'SAFE',
            'SUSPICIOUS',
            'PHISHING',
            'UNKNOWN'
        )),

    risk_score REAL NOT NULL
        CHECK (risk_score BETWEEN 0 AND 1),

    confidence REAL
        CHECK (confidence BETWEEN 0 AND 1),

    evidence JSONB NOT NULL DEFAULT '{}'::jsonb,

    layer_reached TEXT,
    executed_layers JSONB NOT NULL DEFAULT '[]'::jsonb,

    policy_decision TEXT
        CHECK (
            policy_decision IS NULL OR
            policy_decision IN ('ALLOW', 'BLOCK', 'NONE')
        ),

    cache_status TEXT DEFAULT 'miss',

    source TEXT NOT NULL DEFAULT 'CHROME_EXTENSION',

    is_prefetch BOOLEAN NOT NULL DEFAULT FALSE,

    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ============================================================
-- 4. PREVENTION EVENTS
-- ============================================================

CREATE TABLE IF NOT EXISTS public.prevention_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    event_id TEXT UNIQUE NOT NULL,

    scan_id UUID REFERENCES public.scans(id)
        ON DELETE SET NULL,

    action TEXT NOT NULL
        CHECK (action IN (
            'BLOCKED',
            'WARNED',
            'BYPASSED_WARNING',
            'FAILED'
        )),

    status TEXT NOT NULL DEFAULT 'completed',

    details JSONB NOT NULL DEFAULT '{}'::jsonb,

    timestamp TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ============================================================
-- 5. REPORTS
-- ============================================================

CREATE TABLE IF NOT EXISTS public.reports (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    report_id TEXT UNIQUE NOT NULL,

    scan_id UUID NOT NULL REFERENCES public.scans(id)
        ON DELETE CASCADE,

    user_id UUID NOT NULL REFERENCES public.profiles(id)
        ON DELETE CASCADE,

    comment TEXT NOT NULL,

    status TEXT NOT NULL DEFAULT 'PENDING'
        CHECK (status IN (
            'PENDING',
            'INVESTIGATING',
            'OVERTURNED',
            'UPHELD'
        )),

    submitted_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT unique_user_scan_report UNIQUE (user_id, scan_id)
);

-- ============================================================
-- 6. REVIEW DECISIONS
-- ============================================================

CREATE TABLE IF NOT EXISTS public.review_decisions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    decision_id TEXT UNIQUE NOT NULL,

    report_id UUID NOT NULL REFERENCES public.reports(id)
        ON DELETE CASCADE,

    admin_id UUID NOT NULL REFERENCES public.profiles(id)
        ON DELETE RESTRICT,

    decision TEXT NOT NULL
        CHECK (decision IN (
            'OVERTURNED',
            'UPHELD',
            'INVESTIGATING'
        )),

    reason TEXT NOT NULL,

    reviewed_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Original scan verdict is not changed by review decisions.

-- ============================================================
-- 7. POLICY ENTRIES
-- ============================================================

CREATE TABLE IF NOT EXISTS public.policy_entries (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    entry_id TEXT UNIQUE NOT NULL,

    type TEXT NOT NULL
        CHECK (type IN ('ALLOW', 'BLOCK')),

    hostname TEXT NOT NULL,

    scope TEXT NOT NULL DEFAULT 'exact'
        CHECK (scope IN ('exact', 'domain')),

    reason TEXT NOT NULL,

    created_by UUID NOT NULL REFERENCES public.profiles(id)
        ON DELETE RESTRICT,

    expiry TIMESTAMPTZ,

    active BOOLEAN NOT NULL DEFAULT TRUE,

    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ============================================================
-- 8. AUDIT EVENTS
-- ============================================================

CREATE TABLE IF NOT EXISTS public.audit_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    event_id TEXT UNIQUE NOT NULL,

    admin_id UUID NOT NULL REFERENCES public.profiles(id)
        ON DELETE RESTRICT,

    action TEXT NOT NULL,
    target TEXT NOT NULL,
    reason TEXT,

    timestamp TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ============================================================
-- 9. USER PREFERENCES
-- ============================================================

CREATE TABLE IF NOT EXISTS public.user_preferences (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    user_id UUID UNIQUE NOT NULL REFERENCES public.profiles(id)
        ON DELETE CASCADE,

    password_field_lock BOOLEAN NOT NULL DEFAULT TRUE,
    hover_prefetch BOOLEAN NOT NULL DEFAULT TRUE,
    suspicious_page_warning BOOLEAN NOT NULL DEFAULT TRUE,

    unknown_page_behavior TEXT NOT NULL DEFAULT 'warn'
        CHECK (unknown_page_behavior IN (
            'warn',
            'block',
            'allow'
        )),

    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ============================================================
-- 10. HEALTH CHECKS
-- ============================================================

CREATE TABLE IF NOT EXISTS public.health_checks (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    component TEXT NOT NULL,

    status TEXT NOT NULL
        CHECK (status IN (
            'healthy',
            'unhealthy',
            'unknown'
        )),

    checked_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    metrics JSONB
);

-- ============================================================
-- 11. UPDATED_AT TRIGGER
-- ============================================================

CREATE OR REPLACE FUNCTION public.update_updated_at_column()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = ''
AS $$
BEGIN
    NEW.updated_at = pg_catalog.now();
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS profiles_updated_at ON public.profiles;
CREATE TRIGGER profiles_updated_at
BEFORE UPDATE ON public.profiles
FOR EACH ROW EXECUTE FUNCTION public.update_updated_at_column();

DROP TRIGGER IF EXISTS reports_updated_at ON public.reports;
CREATE TRIGGER reports_updated_at
BEFORE UPDATE ON public.reports
FOR EACH ROW EXECUTE FUNCTION public.update_updated_at_column();

DROP TRIGGER IF EXISTS policies_updated_at ON public.policy_entries;
CREATE TRIGGER policies_updated_at
BEFORE UPDATE ON public.policy_entries
FOR EACH ROW EXECUTE FUNCTION public.update_updated_at_column();

DROP TRIGGER IF EXISTS preferences_updated_at ON public.user_preferences;
CREATE TRIGGER preferences_updated_at
BEFORE UPDATE ON public.user_preferences
FOR EACH ROW EXECUTE FUNCTION public.update_updated_at_column();

-- ============================================================
-- 12. AUTO-CREATE PROFILE ON SIGNUP
-- ============================================================

CREATE OR REPLACE FUNCTION public.handle_new_user()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
    INSERT INTO public.profiles (
        id,
        email,
        full_name,
        role,
        status
    )
    VALUES (
        NEW.id,
        NEW.email,
        NEW.raw_user_meta_data ->> 'full_name',
        'USER',
        'active'
    );

    INSERT INTO public.user_preferences (user_id)
    VALUES (NEW.id);

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS on_auth_user_created ON auth.users;

CREATE TRIGGER on_auth_user_created
AFTER INSERT ON auth.users
FOR EACH ROW
EXECUTE FUNCTION public.handle_new_user();

-- ============================================================
-- 13. INDEXES
-- ============================================================

CREATE INDEX IF NOT EXISTS idx_scans_user_id
ON public.scans(user_id);

CREATE INDEX IF NOT EXISTS idx_scans_created_at
ON public.scans(created_at DESC);

CREATE INDEX IF NOT EXISTS idx_scans_verdict
ON public.scans(verdict);

CREATE INDEX IF NOT EXISTS idx_scans_domain
ON public.scans(original_domain);

CREATE INDEX IF NOT EXISTS idx_prevention_scan_id
ON public.prevention_events(scan_id);

CREATE INDEX IF NOT EXISTS idx_prevention_action
ON public.prevention_events(action);

CREATE INDEX IF NOT EXISTS idx_reports_user_id
ON public.reports(user_id);

CREATE INDEX IF NOT EXISTS idx_reports_scan_id
ON public.reports(scan_id);

CREATE INDEX IF NOT EXISTS idx_reports_status
ON public.reports(status);

CREATE INDEX IF NOT EXISTS idx_review_report_id
ON public.review_decisions(report_id);

CREATE INDEX IF NOT EXISTS idx_policy_hostname
ON public.policy_entries(hostname);

CREATE INDEX IF NOT EXISTS idx_policy_type_active
ON public.policy_entries(type, active);

CREATE INDEX IF NOT EXISTS idx_audit_admin_id
ON public.audit_events(admin_id);

CREATE INDEX IF NOT EXISTS idx_health_component
ON public.health_checks(component);

CREATE INDEX IF NOT EXISTS idx_health_checked_at
ON public.health_checks(checked_at DESC);

-- ============================================================
-- 14. ENABLE ROW LEVEL SECURITY
-- ============================================================

ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.scans ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.prevention_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.review_decisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.policy_entries ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.user_preferences ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.health_checks ENABLE ROW LEVEL SECURITY;

-- ============================================================
-- 15. RLS POLICIES
-- ============================================================

-- PROFILES
DROP POLICY IF EXISTS "profile_select" ON public.profiles;
CREATE POLICY "profile_select"
ON public.profiles FOR SELECT TO authenticated
USING (id = (SELECT auth.uid()) OR public.is_admin());

DROP POLICY IF EXISTS "profile_update" ON public.profiles;
CREATE POLICY "profile_update"
ON public.profiles FOR UPDATE TO authenticated
USING (id = (SELECT auth.uid()) OR public.is_admin())
WITH CHECK (id = (SELECT auth.uid()) OR public.is_admin());

-- SCANS
DROP POLICY IF EXISTS "scan_select" ON public.scans;
CREATE POLICY "scan_select"
ON public.scans FOR SELECT TO authenticated
USING (user_id = (SELECT auth.uid()) OR public.is_admin());

-- PREVENTION EVENTS
DROP POLICY IF EXISTS "prevention_select" ON public.prevention_events;
CREATE POLICY "prevention_select"
ON public.prevention_events FOR SELECT TO authenticated
USING (
    public.is_admin()
    OR EXISTS (
        SELECT 1 FROM public.scans s
        WHERE s.id = prevention_events.scan_id
          AND s.user_id = (SELECT auth.uid())
    )
);

-- REPORTS
DROP POLICY IF EXISTS "report_select" ON public.reports;
CREATE POLICY "report_select"
ON public.reports FOR SELECT TO authenticated
USING (user_id = (SELECT auth.uid()) OR public.is_admin());

DROP POLICY IF EXISTS "report_insert" ON public.reports;
CREATE POLICY "report_insert"
ON public.reports FOR INSERT TO authenticated
WITH CHECK (
    user_id = (SELECT auth.uid())
    AND EXISTS (
        SELECT 1 FROM public.scans s
        WHERE s.id = reports.scan_id
          AND s.user_id = (SELECT auth.uid())
    )
);

-- REVIEW DECISIONS
DROP POLICY IF EXISTS "review_select" ON public.review_decisions;
CREATE POLICY "review_select"
ON public.review_decisions FOR SELECT TO authenticated
USING (
    public.is_admin()
    OR EXISTS (
        SELECT 1 FROM public.reports r
        WHERE r.id = review_decisions.report_id
          AND r.user_id = (SELECT auth.uid())
    )
);

DROP POLICY IF EXISTS "review_insert" ON public.review_decisions;
CREATE POLICY "review_insert"
ON public.review_decisions FOR INSERT TO authenticated
WITH CHECK (
    public.is_admin()
    AND admin_id = (SELECT auth.uid())
);

-- POLICY ENTRIES
DROP POLICY IF EXISTS "policy_select" ON public.policy_entries;
CREATE POLICY "policy_select"
ON public.policy_entries FOR SELECT TO authenticated
USING (active = TRUE OR public.is_admin());

DROP POLICY IF EXISTS "policy_admin_manage" ON public.policy_entries;
CREATE POLICY "policy_admin_manage"
ON public.policy_entries FOR ALL TO authenticated
USING (public.is_admin())
WITH CHECK (public.is_admin());

-- AUDIT EVENTS
DROP POLICY IF EXISTS "audit_select" ON public.audit_events;
CREATE POLICY "audit_select"
ON public.audit_events FOR SELECT TO authenticated
USING (public.is_admin());

-- USER PREFERENCES
DROP POLICY IF EXISTS "preferences_select" ON public.user_preferences;
CREATE POLICY "preferences_select"
ON public.user_preferences FOR SELECT TO authenticated
USING (user_id = (SELECT auth.uid()) OR public.is_admin());

DROP POLICY IF EXISTS "preferences_update" ON public.user_preferences;
CREATE POLICY "preferences_update"
ON public.user_preferences FOR UPDATE TO authenticated
USING (user_id = (SELECT auth.uid()) OR public.is_admin())
WITH CHECK (user_id = (SELECT auth.uid()) OR public.is_admin());

-- HEALTH CHECKS
DROP POLICY IF EXISTS "health_select" ON public.health_checks;
CREATE POLICY "health_select"
ON public.health_checks FOR SELECT TO authenticated
USING (public.is_admin());

-- ============================================================
-- END OF PHISHGUARD AI SCHEMA
-- ============================================================