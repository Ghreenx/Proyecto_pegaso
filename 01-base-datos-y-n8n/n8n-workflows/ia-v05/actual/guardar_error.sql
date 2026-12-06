WITH saved AS (
 UPDATE public.pegaso_ai_jobs SET status='failed',last_error=left($3::text,4000),
 review_status='needs_correction',finished_at=now(),updated_at=now(),lease_until=NULL,lease_token=NULL
 WHERE id=$1::bigint AND lease_token=$2::text AND status='running'
 RETURNING id,incident_id,status
)
SELECT count(*) AS saved,COALESCE(jsonb_agg(to_jsonb(saved)),'[]'::jsonb) AS jobs FROM saved;
