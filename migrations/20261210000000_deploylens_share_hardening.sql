-- deploylens share hardening, on top of 20261209190000_deploylens_share.sql (which stays as it was
-- applied):
--   * share_create is replaced (new signature): the cached report must be the very report the
--     caller's token was minted for (meta.scanId), rows older than a maximum age are refused, an
--     unexpired share of the same (host, scan) is returned instead of making another, and the
--     caps are per client, per network and global per UTC day
--   * secret findings are masked and query strings are stripped from the stored report
--   * share_delete(id): an operator takedown, service_role only

alter table scan.shared_report add column scan_id text;
create index shared_report_scan_idx on scan.shared_report (host, scan_id) where scan_id is not null;

alter table scan.global_day add column shares int not null default 0 check (shares >= 0);

drop function public.share_create(text, text, text, text, int, int);

-- ---------------------------------------------------------------------------------------------
-- share_create(): copy the newest cached report of (host, mode) into a shared report.
--   not_found   no cached report for that host, or it is older than p_max_age_sec (nothing counted)
--   replaced    the cached report is not the one the token was made for (a newer scan replaced it)
--   daily_limit the client, its network or the whole service reached today's cap (counted)
--   created     + id and expires_at (an existing unexpired share of the same scan is returned as is)
-- The stored report has the internal scan id removed, every secret finding masked (no location,
-- no preview), and no query string or fragment on the scanned URL or on a finding's location.
-- ---------------------------------------------------------------------------------------------
create function public.share_create(
  p_id          text,
  p_ip_key      text,
  p_wide_key    text,
  p_host        text,
  p_mode        text,
  p_scan_id     text,
  p_client_cap  int,
  p_wide_cap    int,
  p_global_cap  int,
  p_ttl_days    int,
  p_max_age_sec int
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_now      timestamptz := now();
  v_day      date := (v_now at time zone 'utc')::date;
  v_retry    int := greatest(1, ceil(extract(epoch from
               (((v_now at time zone 'utc')::date + 1)::timestamp - (v_now at time zone 'utc'))))::int);
  v_report   jsonb;
  v_cached   timestamptz;
  v_shares   int;
  v_wide     int;
  v_global   int;
  v_expires  timestamptz := v_now + make_interval(days => p_ttl_days);
  v_existing record;
  v_findings jsonb;
begin
  if p_ip_key is null or length(p_ip_key) < 16 or p_wide_key is null or length(p_wide_key) < 16
     or p_wide_key = p_ip_key then
    raise exception 'ip_key and wide_key required' using errcode = '22023';
  end if;
  if p_id is null or p_id !~ '^[A-Za-z0-9_-]{22}$' then
    raise exception 'bad id' using errcode = '22023';
  end if;
  if p_ttl_days is null or p_ttl_days < 1 or p_ttl_days > 30 then
    raise exception 'bad ttl' using errcode = '22023';
  end if;
  if p_scan_id is null or length(p_scan_id) < 1 or length(p_scan_id) > 64 then
    raise exception 'bad scan id' using errcode = '22023';
  end if;

  select c.report, c.created_at into v_report, v_cached
    from scan.scan_cache c where c.host = p_host and c.mode = p_mode;
  if not found or jsonb_typeof(v_report) <> 'object'
     or v_cached < v_now - make_interval(secs => p_max_age_sec) then
    return jsonb_build_object('decision', 'not_found', 'retry_after', 0);
  end if;
  if (v_report #>> '{meta,scanId}') is distinct from p_scan_id then
    return jsonb_build_object('decision', 'replaced', 'retry_after', 0);
  end if;

  -- The same scan shared again: hand back the link that exists (no new row, nothing counted).
  select s.id, s.expires_at into v_existing
    from scan.shared_report s
   where s.host = p_host and s.scan_id = p_scan_id and s.expires_at > v_now
   order by s.created_at limit 1;
  if found then
    return jsonb_build_object('decision', 'created', 'id', v_existing.id,
                              'expires_at', v_existing.expires_at, 'existing', true, 'retry_after', 0);
  end if;

  -- caps: client, network, whole service (each attempt past a cap stays counted)
  insert into scan.quota_day as q (ip_key, day, scans, requests, shares)
  values (p_ip_key, v_day, 0, 0, 1)
  on conflict (ip_key, day) do update set shares = q.shares + 1
  returning q.shares into v_shares;
  insert into scan.quota_day as q (ip_key, day, scans, requests, shares)
  values (p_wide_key, v_day, 0, 0, 1)
  on conflict (ip_key, day) do update set shares = q.shares + 1
  returning q.shares into v_wide;
  insert into scan.global_day as g (day, scans, shares) values (v_day, 0, 1)
  on conflict (day) do update set shares = g.shares + 1
  returning g.shares into v_global;
  if v_shares > p_client_cap or v_wide > p_wide_cap or v_global > p_global_cap then
    return jsonb_build_object('decision', 'daily_limit', 'retry_after', v_retry);
  end if;

  -- what a public page may show about someone else's site
  if jsonb_typeof(v_report -> 'meta') = 'object' then
    v_report := jsonb_set(v_report, '{meta}', (v_report -> 'meta') - 'scanId');
    if jsonb_typeof(v_report #> '{meta,scannedUrl}') = 'string' then
      v_report := jsonb_set(v_report, '{meta,scannedUrl}',
        to_jsonb(regexp_replace(v_report #>> '{meta,scannedUrl}', '[?#].*$', '')));
    end if;
  end if;
  if jsonb_typeof(v_report -> 'findings') = 'array' then
    select coalesce(jsonb_agg(
      case
        when f ->> 'category' = 'secret' then
          (f - 'location') || jsonb_build_object('evidence',
            'Secret detected in a client-side bundle. Location hidden in shared reports.')
        when jsonb_typeof(f -> 'location') = 'string' then
          jsonb_set(f, '{location}', to_jsonb(regexp_replace(f ->> 'location', '[?#].*$', '')))
        else f
      end order by ord), '[]'::jsonb)
      into v_findings
      from jsonb_array_elements(v_report -> 'findings') with ordinality as t(f, ord);
    v_report := jsonb_set(v_report, '{findings}', v_findings);
  end if;

  insert into scan.shared_report (id, host, scan_id, created_at, expires_at, report)
  values (p_id, p_host, p_scan_id, v_now, v_expires, v_report);

  return jsonb_build_object('decision', 'created', 'id', p_id, 'expires_at', v_expires, 'retry_after', 0);
end;
$$;

-- ---------------------------------------------------------------------------------------------
-- share_delete(): take a shared report down (operator action). Returns whether a row was removed.
-- ---------------------------------------------------------------------------------------------
create function public.share_delete(p_id text)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_count int;
begin
  if p_id is null or p_id !~ '^[A-Za-z0-9_-]{22}$' then
    return jsonb_build_object('deleted', false);
  end if;
  delete from scan.shared_report where id = p_id;
  get diagnostics v_count = row_count;
  return jsonb_build_object('deleted', v_count > 0);
end;
$$;

revoke all on function public.share_create(text, text, text, text, text, text, int, int, int, int, int)
  from public, anon, authenticated;
revoke all on function public.share_delete(text) from public, anon, authenticated;
grant execute on function public.share_create(text, text, text, text, text, text, int, int, int, int, int)
  to service_role;
grant execute on function public.share_delete(text) to service_role;
