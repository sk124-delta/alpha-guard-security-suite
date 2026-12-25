ALTER TABLE public.notice_reviews
    ADD COLUMN IF NOT EXISTS body_text text,
    ADD COLUMN IF NOT EXISTS body_hash text,
    ADD COLUMN IF NOT EXISTS body_edited_at timestamptz,
    ADD COLUMN IF NOT EXISTS client_authorized_at timestamptz,
    ADD COLUMN IF NOT EXISTS client_authorized_by uuid,
    ADD COLUMN IF NOT EXISTS admin_approved_at timestamptz,
    ADD COLUMN IF NOT EXISTS admin_approved_by text,
    ADD COLUMN IF NOT EXISTS authorized_body_hash text,
    ADD COLUMN IF NOT EXISTS sent_at timestamptz,
    ADD COLUMN IF NOT EXISTS sent_to_domain text,
    ADD COLUMN IF NOT EXISTS recheck_status text,
    ADD COLUMN IF NOT EXISTS recheck_at timestamptz,
    ADD COLUMN IF NOT EXISTS followup_of uuid,
    ADD COLUMN IF NOT EXISTS followup_due_at timestamptz;

CREATE OR REPLACE VIEW public.notice_reviews_with_history
WITH (security_invoker = true)
AS
SELECT
    notice.*,
    COALESCE(history.entries, '[]'::jsonb) AS history
FROM public.notice_reviews AS notice
LEFT JOIN LATERAL (
    SELECT jsonb_agg(
        jsonb_build_object(
            'actor', audit.actor,
            'action', audit.action,
            'created_at', audit.created_at
        )
        ORDER BY audit.created_at
    ) AS entries
    FROM public.admin_audit_log AS audit
    WHERE audit.target_id = notice.id::text
) AS history ON true;
