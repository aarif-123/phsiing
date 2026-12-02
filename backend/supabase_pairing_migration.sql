-- ============================================================================
-- Extension Pairing Codes — links Chrome extension to portal user account
-- Run in Supabase SQL Editor
-- ============================================================================
CREATE TABLE IF NOT EXISTS public.extension_pairing_codes (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  code text NOT NULL UNIQUE,
  user_id uuid NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
  access_token text NOT NULL,
  expires_at timestamp with time zone NOT NULL,
  used boolean NOT NULL DEFAULT false,
  created_at timestamp with time zone NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_pairing_code ON public.extension_pairing_codes(code);
CREATE INDEX IF NOT EXISTS idx_pairing_user ON public.extension_pairing_codes(user_id);
CREATE INDEX IF NOT EXISTS idx_pairing_expires ON public.extension_pairing_codes(expires_at);

-- Cleanup expired/used codes older than 1 hour (optional maintenance)
-- DELETE FROM public.extension_pairing_codes WHERE expires_at < now() - interval '1 hour';
