# PhishGuard AI Admin Console Redesign

## Pages
- `admin-overview.html` — overview and real backend metrics
- `report-review.html` — report queue (the previous file was a detail view)
- `report-detail.html` — individual report evidence and decision workflow
- `threat-feed.html` — PhishGuard detection feed
- `policies.html` — exact-hostname allow/block rules
- `users.html` — user lookup and activity entry point
- `user-detail.html` — user profile, scan activity and submitted reports (requires `/api/v1/admin/users/{id}`)
- `system-health.html` — actual health checks, refreshes every 30 seconds
- `audit-logs.html` — read-only admin action history

## Integration notes
This is a frontend redesign scaffold, not a claim that backend integration is complete.
The pages call the SRS example endpoints under `/api/v1`. Adapt endpoint paths and response field mappings to the existing backend. Set `window.PHISHGUARD_API_BASE` before `js/admin.js` if the API is hosted elsewhere.
The current SRS does not define a user-detail endpoint/page contract; the Users page links to `user-detail.html` as a future route and that page is intentionally not fabricated here.
Authentication and ADMIN authorization must be enforced by the backend. Add the project's existing auth bootstrap/role guard before deployment. This package does not replace the existing Supabase helper/auth integration.
No demo rows or made-up metric values are included. Empty, loading and error states are explicit.
