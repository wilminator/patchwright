-- Demo inventory for the documentation screenshots.
--
-- seed.mjs creates servers, groups, credentials and so on through the REST
-- API, because that is the supported way in. A scan result cannot be made
-- up through the API, so this file fills in what a real scan would have
-- found: OS details, packages, pending updates, job history and agents.
-- It only touches servers named below. Run it after seed.mjs.

-- Dates are relative to now, so the screenshots always read "recent".
UPDATE servers s SET
  os_family = v.fam, os_id = v.osid, os_version = v.ver, os_name = v.osname, driver = v.drv,
  last_scan_at = now() - v.ago * interval '1 minute',
  last_scan_status = v.st, last_scan_error = v.err,
  reboot_required = v.rb, reboot_reasons = v.rbr,
  pending_updates = v.pend, security_updates = v.sec
FROM (VALUES
 ('web-01',  'linux',  'ubuntu', '24.04', 'Ubuntu 24.04.1 LTS',                 'apt',     12, 'ok', '', false, '{}'::text[], 4, 2),
 ('web-02',  'linux',  'ubuntu', '24.04', 'Ubuntu 24.04.1 LTS',                 'apt',     14, 'ok', '', true,  '{/var/run/reboot-required}'::text[], 7, 3),
 ('app-01',  'linux',  'rhel',   '9.4',   'Red Hat Enterprise Linux 9.4',       'dnf',     35, 'ok', '', false, '{}'::text[], 9, 4),
 ('db-01',   'linux',  'rhel',   '9.4',   'Red Hat Enterprise Linux 9.4',       'dnf',     35, 'ok', '', true,  '{kernel (needs-restarting -r)}'::text[], 5, 2),
 ('db-02',   'linux',  'debian', '12',    'Debian GNU/Linux 12 (bookworm)',     'apt',     50, 'ok', '', false, '{}'::text[], 0, 0),
 ('amzn-01', 'linux',  'amzn',   '2023',  'Amazon Linux 2023',                  'dnf',     61, 'ok', '', false, '{}'::text[], 3, 1),
 ('dc-01',   'windows','windows','10.0.20348','Windows Server 2022 Datacenter', 'windows', 20, 'ok', '', true,  '{Component-Based Servicing}'::text[], 3, 2),
 ('dc-02',   'windows','windows','10.0.17763','Windows Server 2019 Standard',   'windows', 20, 'ok', '', false, '{}'::text[], 2, 1),
 ('file-01', 'windows','windows','10.0.20348','Windows Server 2022 Standard',   'windows', 8,  'ok', '', false, '{}'::text[], 1, 0),
 ('build-01','linux',  'ubuntu', '22.04', 'Ubuntu 22.04.5 LTS',                 'apt',     720,'failed','ssh: connect to host build-01.lab.example port 22: connection timed out', false, '{}'::text[], 0, 0)
) AS v(name, fam, osid, ver, osname, drv, ago, st, err, rb, rbr, pend, sec)
WHERE s.name = v.name;

-- A Windows Server 2012 R2 server: past its vendor's support, managed with a
-- warning.
UPDATE servers SET os_family = 'windows', os_id = 'windows', os_version = '6.3.9600',
  os_name = 'Windows Server 2012 R2 Standard', driver = 'windows',
  last_scan_at = now() - interval '30 minutes', last_scan_status = 'ok', last_scan_error = '',
  pending_updates = 0, security_updates = 0,
  support_notice = 'Windows Server 2012 R2 Standard is no longer supported by its vendor (support ended 2026-10-13). Patchwright is developed and tested against supported versions; on this one it might work, with no guarantee.'
WHERE name = 'legacy-01';

-- An Amazon Linux server that is current within its release, with a newer one
-- available.
UPDATE servers SET release_notice = 'Amazon Linux 2023.12.20261211 is available; updates in newer releases are not listed until the server moves to it',
  release_target = '2023.12.20261211',
  pending_updates = 0, security_updates = 0 WHERE name = 'amzn-01';

-- Installed packages (a short, plausible list per family).
INSERT INTO server_packages (server_id, name, version, arch, source)
SELECT s.id, p.name, p.version, 'amd64', 'apt'
FROM servers s, (VALUES ('openssl','3.0.13-0ubuntu3.4'),('nginx','1.24.0-2ubuntu7'),('openssh-server','1:9.6p1-3ubuntu13.5'),
  ('linux-image-generic','6.8.0.48.50'),('curl','8.5.0-2ubuntu10.4'),('bash','5.2.21-2ubuntu4')) AS p(name, version)
WHERE s.name IN ('web-01','web-02');
INSERT INTO server_packages (server_id, name, version, arch, source)
SELECT s.id, p.name, p.version, 'x86_64', 'dnf'
FROM servers s, (VALUES ('openssl','3.0.7-27.el9'),('postgresql-server','16.4-1.el9'),('openssh-server','8.7p1-38.el9'),
  ('kernel','5.14.0-427.el9'),('curl','7.76.1-29.el9_4'),('bash','5.1.8-9.el9')) AS p(name, version)
WHERE s.name IN ('app-01','db-01');
INSERT INTO server_packages (server_id, name, version, arch, source)
SELECT s.id, p.name, p.version, 'x64', 'wua'
FROM servers s, (VALUES ('Microsoft .NET Runtime 8.0','8.0.10'),('Windows Defender','4.18.24090.11'),('Microsoft Edge','130.0.2849.56')) AS p(name, version)
WHERE s.name IN ('dc-01','dc-02','file-01');

-- Pending updates.
INSERT INTO server_updates (server_id, name, current_version, new_version, arch, security, severity, advisory, kb, title, reboot_likely)
SELECT s.id, u.name, u.cur, u.new, 'amd64', u.sec, u.sev, u.adv, '', '', u.rb
FROM servers s, (VALUES
 ('openssl','3.0.13-0ubuntu3.4','3.0.13-0ubuntu3.5', true,'important','USN-7018-1', false),
 ('linux-image-generic','6.8.0.48.50','6.8.0.49.51', true,'important','USN-7022-1', true),
 ('curl','8.5.0-2ubuntu10.4','8.5.0-2ubuntu10.5', false,'','', false),
 ('nginx','1.24.0-2ubuntu7','1.24.0-2ubuntu7.1', false,'','', false)) AS u(name, cur, new, sec, sev, adv, rb)
WHERE s.name IN ('web-01','web-02');
INSERT INTO server_updates (server_id, name, current_version, new_version, arch, security, severity, advisory, kb, title, reboot_likely)
SELECT s.id, u.name, u.cur, u.new, 'x86_64', u.sec, u.sev, u.adv, '', '', u.rb
FROM servers s, (VALUES
 ('openssl','3.0.7-27.el9','3.0.7-28.el9_4', true,'critical','RHSA-2024:7848', false),
 ('kernel','5.14.0-427.el9','5.14.0-427.42.1.el9_4', true,'important','RHSA-2024:8617', true),
 ('curl','7.76.1-29.el9_4','7.76.1-29.el9_4.1', false,'','', false)) AS u(name, cur, new, sec, sev, adv, rb)
WHERE s.name IN ('app-01','db-01');
INSERT INTO server_updates (server_id, name, current_version, new_version, arch, security, severity, advisory, kb, title, reboot_likely)
SELECT s.id, u.name, '', '', 'x64', u.sec, u.sev, '', u.kb, u.title, u.rb
FROM servers s, (VALUES
 ('2024-11 Cumulative Update for Microsoft server operating system',true,'critical','KB5048654','2024-11 Cumulative Update for Microsoft server operating system version 21H2 for x64-based Systems (KB5048654)', true),
 ('Windows Malicious Software Removal Tool',false,'','KB890830','Windows Malicious Software Removal Tool x64 - v5.130 (KB890830)', false)) AS u(name, sec, sev, kb, title, rb)
WHERE s.name IN ('dc-01');

-- Job history: one finished scan per scanned server, plus a few installs.
INSERT INTO jobs (kind, server_id, status, params, result, error, output, requested_by, created_at, started_at, finished_at)
SELECT 'scan', s.id, CASE WHEN s.last_scan_status = 'ok' THEN 'succeeded' ELSE 'failed' END, '{}'::jsonb,
  CASE WHEN s.last_scan_status = 'ok' THEN jsonb_build_object('os', s.os_name, 'driver', s.driver, 'updates', s.pending_updates, 'security_updates', s.security_updates, 'reboot_required', s.reboot_required) END,
  s.last_scan_error, 'scan finished', 'admin',
  s.last_scan_at - interval '40 seconds', s.last_scan_at - interval '38 seconds', s.last_scan_at
FROM servers s WHERE s.last_scan_at IS NOT NULL;
INSERT INTO jobs (kind, server_id, status, params, result, output, requested_by, created_at, started_at, finished_at)
SELECT 'install', s.id, 'succeeded', '{"security_only": true}'::jsonb, '{"install": {"installed": 3}}'::jsonb,
  E'Reading package lists...\nThe following packages will be upgraded:\n  libssl3t64 openssl\n2 upgraded, 0 newly installed.\nDone.', 'pat.operator',
  now() - interval '2 days', now() - interval '2 days', now() - interval '2 days' + interval '95 seconds'
FROM servers s WHERE s.name IN ('web-01','db-02');
INSERT INTO jobs (kind, server_id, status, params, result, output, requested_by, created_at, started_at, finished_at)
SELECT 'reboot', s.id, 'succeeded', '{}'::jsonb, '{"downtime": "48s"}'::jsonb, 'server answered after 48s', 'pat.operator',
  now() - interval '2 days' + interval '2 minutes', now() - interval '2 days' + interval '2 minutes', now() - interval '2 days' + interval '3 minutes'
FROM servers s WHERE s.name = 'web-01';

-- An install on a Windows server in which one of three updates failed.
INSERT INTO jobs (kind, server_id, status, params, result, error, output, requested_by, created_at, started_at, finished_at)
SELECT 'install', s.id, 'incomplete', '{"security_only": true}'::jsonb,
  '{"install": {"installed": [{"name": "Security Intelligence Update for Microsoft Defender Antivirus", "kb": "KB2267602"}, {"name": "2024-11 Cumulative Update for .NET Framework 4.8", "kb": "KB5045993"}], "failed": [{"name": "2024-11 Cumulative Update for Microsoft server operating system", "kb": "KB5048654"}]}}'::jsonb,
  '2 updates installed, 1 did not install: 2024-11 Cumulative Update for Microsoft server operating system (KB5048654)',
  E'Selected 3 update(s)\n[1/3] Security Intelligence Update for Microsoft Defender Antivirus (KB2267602): installed\n[2/3] 2024-11 Cumulative Update for .NET Framework 4.8 (KB5045993): installed\n[3/3] 2024-11 Cumulative Update for Microsoft server operating system (KB5048654): failed (0x800f0922)\nre-scanning', 'pat.operator',
  now() - interval '1 day', now() - interval '1 day', now() - interval '1 day' + interval '14 minutes'
FROM servers s WHERE s.name = 'file-01';

-- Installs in progress, with the structured progress the job page, the
-- server page and the deployment rows show: three servers: a RHEL-family one installing
-- update 7 of 12, an Ubuntu one downloading 3 of 6 (50%) and a Windows
-- server downloading update 2 of 5 (40%).
INSERT INTO jobs (kind, server_id, status, params, output, requested_by, created_at, started_at, progress)
SELECT 'install', s.id, 'running', '{"security_only": true}'::jsonb, p.output, 'pat.operator',
  now() - p.age - interval '5 seconds', now() - p.age,
  jsonb_strip_nulls(jsonb_build_object('phase', p.phase, 'current', p.cur, 'total', p.total, 'item', p.item, 'percent', p.pct,
    'phase_since', now() - p.since, 'updated_at', now()))
FROM servers s JOIN (VALUES
 ('app-01', interval '4 minutes 12 seconds', 'installing', 7, 12, 'openssl-3.0.7-28.el9_4.x86_64', NULL, interval '1 minute 40 seconds',
  E'Downloading Packages:\n(12/12): kernel-5.14.0-427.42.1.el9_4.x86_64.rpm  6.1 MB/s | 14 MB  00:02\n  Upgrading        : openssl-libs-3.0.7-28.el9_4.x86_64   6/12\n  Upgrading        : openssl-3.0.7-28.el9_4.x86_64        7/12'),
 ('web-02', interval '4 minutes 12 seconds', 'downloading', 3, 6, '', 50, interval '35 seconds',
  E'Reading package lists...\n6 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\ndlstatus:3:50.5:Retrieving file 3 of 6'),
 ('dc-02', interval '9 minutes 3 seconds', 'downloading', 2, 5, '2024-11 Cumulative Update for Microsoft server operating system (KB5048654)', 40, interval '35 seconds',
  E'Started scheduled task Patchwright-Install-4c1f\n2026-12-11 09:01:12 Patchwright install worker started\n2026-12-11 09:01:15 Selected 5 update(s)\n2026-12-11 09:02:40 [1/5] KB890830: installed')
) AS p(name, age, phase, cur, total, item, pct, since, output) ON s.name = p.name;

-- A deployment mid-run: two servers installing, one finished, one failed,
-- one skipped. It only waits on the running jobs above and starts nothing.
WITH ids AS (SELECT name, id FROM servers WHERE name IN ('web-01','web-02','app-01','db-01','db-02')),
d AS (
  INSERT INTO deployments (plan_id, plan, status, started_by, waves, prereqs, error, created_at, started_at)
  SELECT (SELECT id FROM deployment_plans ORDER BY id LIMIT 1),
    jsonb_build_object('name', 'Weekend security updates', 'target_group_ids', '[]'::jsonb,
      'target_server_ids', (SELECT jsonb_agg(id ORDER BY id) FROM ids), 'snapshot', false, 'snapshot_required', false,
      'install', '{"security_only": true}'::jsonb, 'reboot', 'never', 'validations', '[]'::jsonb, 'checks', '[]'::jsonb,
      'revert_on_failure', false, 'max_parallel', 2, 'max_failures', 1, 'health_check_timeout_sec', 600),
    'running', 'pat.operator', (SELECT jsonb_build_array(jsonb_agg(id ORDER BY id)) FROM ids), '{}'::jsonb, '',
    now() - interval '12 minutes', now() - interval '12 minutes'
  RETURNING id)
INSERT INTO deployment_servers (deployment_id, server_id, position, wave, stage, install_job_id, error, updated_at)
SELECT d.id, i.id, row_number() OVER (ORDER BY i.id), 0, r.stage,
  CASE WHEN r.stage = 'install' THEN (SELECT j.id FROM jobs j WHERE j.server_id = i.id AND j.status = 'running') END,
  r.error, now() - r.since
FROM d, ids i JOIN (VALUES
 ('web-01', 'done', '', interval '6 minutes'),
 ('web-02', 'install', '', interval '4 minutes 12 seconds'),
 ('app-01', 'install', '', interval '4 minutes 12 seconds'),
 ('db-01', 'skipped', 'not started: the plan stops after 1 failed server', interval '3 minutes'),
 ('db-02', 'failed', 'install: dpkg lock held by another process', interval '3 minutes')) AS r(name, stage, error, since) ON r.name = i.name;

-- A finished deployment that applied the web-prod baseline (revision 2).
WITH w AS (SELECT id FROM servers WHERE name = 'web-02'),
d AS (
  INSERT INTO deployments (plan_id, plan, status, started_by, waves, prereqs, error, created_at, started_at, finished_at)
  SELECT NULL, jsonb_build_object('name', 'Web tier baseline', 'target_group_ids', '[]'::jsonb,
      'target_server_ids', jsonb_build_array(w.id), 'snapshot', false, 'snapshot_required', false, 'apply_baselines', true,
      'install', '{}'::jsonb, 'reboot', 'never', 'validations', '[]'::jsonb, 'checks', '[]'::jsonb,
      'revert_on_failure', false, 'max_parallel', 2, 'max_failures', 0, 'health_check_timeout_sec', 600),
    'succeeded', 'pat.admin', jsonb_build_array(jsonb_build_array(w.id)), '{}'::jsonb, '',
    now() - interval '2 days', now() - interval '2 days', now() - interval '2 days' + interval '9 minutes'
  FROM w RETURNING id),
r AS (
  INSERT INTO deployment_servers (deployment_id, server_id, position, wave, stage, error, updated_at)
  SELECT d.id, w.id, 1, 0, 'done', '', now() - interval '2 days' FROM d, w RETURNING deployment_id, server_id)
INSERT INTO baseline_runs (deployment_id, server_id, revisions, decisions)
SELECT deployment_id, server_id, '{"web-prod": 2}'::jsonb, $j$[
 {"name":"bash","want":"5.2.21-2ubuntu4","installed":"5.2.21-2ubuntu4","baseline":"web-prod rev 2","action":"ok"},
 {"name":"curl","want":"8.5.0-2ubuntu10.5","installed":"8.5.0-2ubuntu10.4","offered":"8.5.0-2ubuntu10.5","baseline":"web-prod rev 2","action":"install"},
 {"name":"nginx","want":"1.24.0-2ubuntu7.1","installed":"1.24.0-2ubuntu7","offered":"1.24.0-2ubuntu7.1","baseline":"web-prod rev 2","action":"install"},
 {"name":"openssl","want":"3.0.13-0ubuntu3.5","installed":"3.0.13-0ubuntu3.4","offered":"3.0.13-0ubuntu3.5","baseline":"web-prod rev 2","action":"install"}
]$j$::jsonb FROM r;

-- Staging and the patch cache for web-prod revision 2.
INSERT INTO baseline_cache_files (sha256, name, package, version, arch, size_bytes) VALUES
 (repeat('a', 64), 'openssl_3.0.13-0ubuntu3.5_amd64.deb', 'openssl', '3.0.13-0ubuntu3.5', 'amd64', 1181696),
 (repeat('b', 64), 'curl_8.5.0-2ubuntu10.5_amd64.deb', 'curl', '8.5.0-2ubuntu10.5', 'amd64', 226304),
 (repeat('c', 64), 'nginx_1.24.0-2ubuntu7.1_amd64.deb', 'nginx', '1.24.0-2ubuntu7.1', 'amd64', 564224);
INSERT INTO baseline_cache_refs (baseline_id, rev, sha256)
SELECT b.id, 2, f.sha256 FROM baselines b, baseline_cache_files f WHERE b.name = 'web-prod';
INSERT INTO baseline_staging (server_id, baseline_id, rev, total, done, failures)
SELECT s.id, b.id, 2, 3, v.done, v.failures::jsonb
FROM baselines b, servers s JOIN (VALUES ('web-01', 3, '[]'), ('web-02', 2, '["nginx 1.24.0-2ubuntu7.1: E: Version not found"]')) AS v(name, done, failures) ON s.name = v.name
WHERE b.name = 'web-prod';

-- Update history for the reports.
INSERT INTO package_history (server_id, name, arch, old_version, new_version, change, detected_at)
SELECT s.id, h.name, 'amd64', h.old, h.new, h.change, now() - h.ago * interval '1 hour'
FROM servers s, (VALUES
 ('openssl','3.0.13-0ubuntu3.3','3.0.13-0ubuntu3.4','upgraded', 47),
 ('libssl3t64','3.0.13-0ubuntu3.3','3.0.13-0ubuntu3.4','upgraded', 47),
 ('nginx','','1.24.0-2ubuntu7','installed', 300)) AS h(name, old, new, change, ago)
WHERE s.name = 'web-01';

-- Agents: web-01, db-01 and file-01 run the agent. The server's own agent
-- binaries are version "dev" (the image's VERSION), so web-01 (1.0.0) and
-- db-01 (0.9.0) are outdated and file-01 is current. db-01's agent
-- predates self-update: it reports no features.
INSERT INTO agents (id, server_id, hostname, os, arch, version, cert_serial, cert_not_after, enrolled_at, last_seen_at, status, features)
SELECT 'agt_' || s.name, s.id, s.name, CASE WHEN s.os_family = 'windows' THEN 'windows' ELSE 'linux' END, 'amd64',
  CASE s.name WHEN 'web-01' THEN '1.0.0' WHEN 'db-01' THEN '0.9.0' ELSE 'dev' END,
  '0a1b2c' || s.id, now() + interval '61 days', now() - interval '12 days', now() - interval '20 seconds', 'active',
  CASE WHEN s.name = 'db-01' THEN NULL ELSE '{update}'::text[] END
FROM servers s WHERE s.name IN ('file-01','web-01','db-01')
ON CONFLICT (id) DO NOTHING;

-- SSH host keys: web-01 is pinned; db-02 presents a different key (the
-- "SSH host key changed" banner described in maintenance/ssh-host-keys.md).
UPDATE servers SET host_key_fingerprint = 'SHA256:q3Zk0bYkq0wq0Rk0cJx2sZb0dGm4yY0e2L7tZp1uNfA', host_key_ip = '10.20.1.11'
 WHERE name = 'web-01';
UPDATE servers SET host_key_fingerprint = 'SHA256:Vb1xH6nT0b3mQy7rEw2tLk9cZu4pOa8sDg5hJf1iMnE', host_key_ip = '10.20.3.32',
  host_key_presented = 'SHA256:Hk8wP2dQe5nXc0vRt7yLb3mZa6uJf9sGi4oTq1pWnCs', host_key_presented_ip = '10.20.3.32',
  host_key_mismatch_at = now() - interval '25 minutes'
 WHERE name = 'db-02';

-- What the last scan of dc-01 found about its update source (a WSUS policy).
INSERT INTO windows_update_server_settings (server_id, source, detected, detected_at)
SELECT id, 'inherit',
  '{"wsus_server":"http://wsus01.lab.example:8530","wsus_status_server":"http://wsus01.lab.example:8530","use_wsus":true,"no_internet":false,"default_service":"Windows Server Update Service","microsoft_update_registered":true}'::jsonb,
  now() - interval '20 minutes'
FROM servers WHERE name = 'dc-01'
ON CONFLICT (server_id) DO UPDATE SET detected = EXCLUDED.detected, detected_at = EXCLUDED.detected_at;

-- Programs a discovery scan found (internal/discovery). Built-in
-- definitions are seeded at server start, so they are looked up by key.
INSERT INTO discovery_findings (server_id, definition_id, path, real_path, version, version_from, sha256, size_bytes,
                                modified_at, managed_by, managed_name, first_seen, last_seen)
SELECT s.name_id, d.id, f.path, f.path, f.version, f.vfrom, f.sha, f.size,
       now() - f.age * interval '1 day', f.mby, f.mname, now() - interval '9 day', now() - interval '3 hour'
FROM (SELECT id AS name_id, name FROM servers) s
JOIN (VALUES
 ('web-01',   'java',        '/opt/jdk-17.0.9+9/bin/java',                      '17.0.9',   'release_file', '5a1f0c9d7e3b4a62b8c1d0e9f7a6b5c4d3e2f1a09b8c7d6e5f4a3b2c1d0e9f8a', 12648,  410, 'none',      ''),
 ('web-01',   'java',        '/usr/lib/jvm/java-17-openjdk-amd64/bin/java',     '17.0.12',  'release_file', '9b8c7d6e5f4a3b2c1d0e9f8a5a1f0c9d7e3b4a62b8c1d0e9f7a6b5c4d3e2f1a0', 12648,  60,  'dpkg',      'openjdk-17-jre-headless'),
 ('web-01',   'log4j-core',  '/srv/shop/lib/log4j-core-2.14.1.jar',             '2.14.1',   'filename',     'c4d3e2f1a09b8c7d6e5f4a3b2c1d0e9f8a5a1f0c9d7e3b4a62b8c1d0e9f7a6b5', 1724000, 1240, 'none',      ''),
 ('web-02',   'java',        '/opt/jdk-17.0.9+9/bin/java',                      '17.0.9',   'release_file', '5a1f0c9d7e3b4a62b8c1d0e9f7a6b5c4d3e2f1a09b8c7d6e5f4a3b2c1d0e9f8a', 12648,  410, 'none',      ''),
 ('web-02',   'openssl-libs','/usr/lib/x86_64-linux-gnu/libssl.so.3',           '3.0.13',   'binary_strings','e2f1a09b8c7d6e5f4a3b2c1d0e9f8a5a1f0c9d7e3b4a62b8c1d0e9f7a6b5c4d3', 698000, 45,  'dpkg',      'libssl3t64'),
 ('app-01',   'java',        '/opt/tomcat/jre/bin/java',                        '1.8.0_292','release_file', '7e3b4a62b8c1d0e9f7a6b5c4d3e2f1a09b8c7d6e5f4a3b2c1d0e9f8a5a1f0c9d', 8920,   1900, 'none',      ''),
 ('app-01',   'tomcat',      '/opt/tomcat/lib/catalina.jar',                    '9.0.65',   'jar_manifest', 'a62b8c1d0e9f7a6b5c4d3e2f1a09b8c7d6e5f4a3b2c1d0e9f8a5a1f0c9d7e3b4', 1830000, 1480, 'none',      ''),
 ('db-01',    'python',      '/opt/tools/python3.9/bin/python3.9',              '3.9.18',   'command',      'f1a09b8c7d6e5f4a3b2c1d0e9f8a5a1f0c9d7e3b4a62b8c1d0e9f7a6b5c4d3e2', 6013000, 210, 'none',      ''),
 ('db-01',    'curl',        '/usr/bin/curl',                                   '7.76.1',   'command',      '0e9f8a5a1f0c9d7e3b4a62b8c1d0e9f7a6b5c4d3e2f1a09b8c7d6e5f4a3b2c1d', 233000, 120,  'rpm',       'curl'),
 ('dc-01',    'putty',       'C:\Users\Public\Tools\putty.exe',                 '0.78',     'file_version', '3b4a62b8c1d0e9f7a6b5c4d3e2f1a09b8c7d6e5f4a3b2c1d0e9f8a5a1f0c9d7e', 1432000, 520, 'none',      ''),
 ('dc-01',    '7zip',        'C:\Program Files\7-Zip\7z.exe',                   '23.01',    'file_version', 'd0e9f8a5a1f0c9d7e3b4a62b8c1d0e9f7a6b5c4d3e2f1a09b8c7d6e5f4a3b2c1', 580000, 300,  'installer', '7-Zip 23.01 (x64)'),
 ('file-01',  'java',        'C:\Apps\Legacy\jre1.8.0_202\bin\java.exe',        '8.0.2020.8','file_version','8c7d6e5f4a3b2c1d0e9f8a5a1f0c9d7e3b4a62b8c1d0e9f7a6b5c4d3e2f1a09b', 206000, 2050, 'none',      ''),
 ('file-01',  'winscp',      'D:\Portable\WinSCP\WinSCP.exe',                   '6.1.2',    'file_version', 'b8c1d0e9f7a6b5c4d3e2f1a09b8c7d6e5f4a3b2c1d0e9f8a5a1f0c9d7e3b4a62', 20300000, 700, 'none',      '')
) AS f(srv, key, path, version, vfrom, sha, size, age, mby, mname) ON f.srv = s.name
JOIN discovery_definitions d ON d.key = f.key;

INSERT INTO discovery_scans (server_id, finished_at, complete, definition_ids, files_matched, elapsed_ms)
SELECT s.id, now() - interval '3 hour', true,
       (SELECT array_agg(id) FROM discovery_definitions WHERE built_in), 14, 41200
FROM servers s WHERE s.name IN ('web-01','web-02','app-01','db-01','dc-01','file-01');

-- Vulnerability data (CVE feed). Stand-ins for what a download would store.
INSERT INTO cve_entries (id, published, cvss, severity, description, kev, kev_added, products, matches, updated_at) VALUES
 ('CVE-2021-44228', '2021-12-10', 10.0, 'CRITICAL', 'Apache Log4j2 JNDI features do not protect against attacker-controlled LDAP and other endpoints.', true, '2021-12-10', '{apache:log4j}',
   '[{"vendor":"apache","product":"log4j","start_incl":"2.0","end_excl":"2.15.0"}]', now()),
 ('CVE-2025-49844', now()::date - 90, 10.0, 'CRITICAL', 'Redis Lua script use-after-free can lead to remote code execution.', false, NULL, '{redis:redis}', '[]', now()),
 ('CVE-2025-48988', now()::date - 200, 7.5, 'HIGH', 'Apache Tomcat allocation of resources without limits in multipart handling.', false, NULL, '{apache:tomcat}',
   '[{"vendor":"apache","product":"tomcat","start_incl":"9.0.0","end_excl":"9.0.106"}]', now()),
 ('CVE-2025-31324', now()::date - 120, 9.8, 'CRITICAL', 'SAP NetWeaver Visual Composer unauthenticated file upload.', true, now()::date - 100, '{sap:netweaver}', '[]', now()),
 ('CVE-2025-27830', now()::date - 300, 8.8, 'HIGH', 'Ghostscript buffer overflow in text handling.', false, NULL, '{artifex:ghostscript}', '[]', now())
ON CONFLICT (id) DO NOTHING;

INSERT INTO discovery_version_risk (definition_id, version, cve_count, max_cvss, kev_count, cve_ids)
SELECT d.id, v.version, v.n, v.score, v.kev, v.ids
FROM (VALUES
 ('log4j-core', '2.14.1', 1, 10.0, 1, ARRAY['CVE-2021-44228']),
 ('tomcat', '9.0.65', 1, 7.5, 0, ARRAY['CVE-2025-48988'])
) AS v(key, version, n, score, kev, ids)
JOIN discovery_definitions d ON d.key = v.key
ON CONFLICT DO NOTHING;

INSERT INTO cve_sync (id, nvd_at, kev_at, nvd_count, kev_count)
VALUES (1, now() - interval '2 hour', now() - interval '2 hour', 4, 2)
ON CONFLICT (id) DO UPDATE SET nvd_at = EXCLUDED.nvd_at, kev_at = EXCLUDED.kev_at, nvd_count = EXCLUDED.nvd_count, kev_count = EXCLUDED.kev_count;

-- A revision that a successful deployment on the Web tier published and that waits for approval.
INSERT INTO baseline_revisions (baseline_id, rev, entries, note, created_by, approved, approved_by)
SELECT b.id, 2, '[{"name":"curl","version":"8.5.0-2ubuntu10.5"},{"name":"nginx","version":"1.24.0-2ubuntu7.1"},{"name":"openssl","version":"3.0.13-0ubuntu3.5"}]'::jsonb,
       'published by deployment 1', 'deployment', false, ''
FROM baselines b WHERE b.name = 'web-canary';

-- web-02 was patched by hand, so the hosts of the Web tier differ for the screening.
UPDATE server_packages SET version = '3.0.13-0ubuntu3.5'
WHERE name = 'openssl' AND server_id = (SELECT id FROM servers WHERE name = 'web-02');

-- no-old-curl is limited to Ubuntu 24.04 and also blocks its versions in apt; web-01's nginx hold is locked in apt too.
UPDATE baselines SET os_release = 'ubuntu 24.04', native_enforce = true WHERE name = 'no-old-curl';
UPDATE baseline_holds SET native = true WHERE name = 'nginx';
INSERT INTO baseline_native_locks (server_id, kind, name, arch, version)
SELECT s.id, v.kind, v.name, '', v.version FROM servers s,
  (VALUES ('hold', 'nginx', ''), ('deny', 'curl', '8.5.0-2ubuntu10.4')) AS v(kind, name, version)
WHERE s.name = 'web-01';

-- Command-line sessions of the admin, for the My sessions page.
INSERT INTO cli_sessions (user_id, client_name, access_hash, access_expires_at, refresh_hash, created_at, last_used_at, refresh_expires_at, absolute_expires_at)
SELECT u.id, v.client, 'seed-access-' || v.client, now() + interval '10 minutes', 'seed-refresh-' || v.client,
       now() - v.age, now() - interval '5 minutes', now() + interval '28 days', now() + interval '80 days'
FROM users u, (VALUES ('pwctl on build-laptop', interval '10 days'), ('pwctl on ops-jump-host', interval '2 days')) AS v(client, age)
WHERE u.username = 'admin';

-- Password rotation results (a real rotation needs a domain controller).
UPDATE credential_rotation SET last_status = 'ok', last_message = 'Password rotated.',
  last_rotated_at = now() - interval '12 days', last_attempt_at = now() - interval '12 days',
  next_attempt_at = now() + interval '18 days'
WHERE credential_id = (SELECT id FROM credentials WHERE name = 'windows-admin');
UPDATE credential_rotation SET last_status = 'waiting', last_attempt_at = now() - interval '2 hours',
  next_attempt_at = now() + interval '22 hours',
  last_message = 'The minimum password age (1 days) has not passed since the password was last set. Patchwright will try again later.'
WHERE credential_id = (SELECT id FROM credentials WHERE name = 'domain-patch-account');

-- Patch downloader (internal/repoindex, internal/cveindex): one Ubuntu
-- repository source with a few synced packages, advisory fixes and CVE
-- details, and dpkg-sourced inventory on web-01 so its tab has results.
INSERT INTO repo_sources (name, kind, base_url, suite, components, arch, os_id, os_version, keyring, enabled, last_sync, last_error)
VALUES ('Ubuntu 24.04 security', 'deb', 'https://archive.ubuntu.com/ubuntu', 'noble-security', '{main,universe}', 'amd64',
        'ubuntu', '24.04', 'ubuntu', true, now() - interval '3 hours', '');
INSERT INTO repo_packages (source_id, component, name, version, arch, filename, size_bytes, sha256)
SELECT r.id, 'main', p.name, p.version, 'amd64', 'pool/main/' || p.name || '.deb', p.size, repeat('a', 64)
FROM repo_sources r, (VALUES ('openssl','3.0.13-0ubuntu3.5',1180000),('curl','8.5.0-2ubuntu10.6',231000),
  ('libssl3t64','3.0.13-0ubuntu3.5',1900000),('bash','5.2.21-2ubuntu4',770000),('nginx','1.24.0-2ubuntu7.1',620000)) AS p(name, version, size)
WHERE r.name = 'Ubuntu 24.04 security';
INSERT INTO repo_packages (source_id, component, name, version, arch, filename, size_bytes, sha256)
SELECT r.id, 'main', 'filler-' || g, '1.0', 'amd64', 'pool/main/filler.deb', 1000, repeat('b', 64)
FROM repo_sources r, generate_series(1, 4210) g WHERE r.name = 'Ubuntu 24.04 security';
INSERT INTO server_packages (server_id, name, version, arch, source)
SELECT s.id, p.name, p.version, 'amd64', 'dpkg'
FROM servers s, (VALUES ('libssl3t64','3.0.13-0ubuntu3.4')) AS p(name, version)
WHERE s.name = 'web-01';
UPDATE server_packages SET source = 'dpkg' WHERE server_id = (SELECT id FROM servers WHERE name = 'web-01') AND source = 'apt';
INSERT INTO cve_fixes (ecosystem, cve, advisory, package, fixed) VALUES
 ('Ubuntu:24.04:LTS', 'CVE-2024-12797', 'USN-7264-1', 'openssl', '3.0.13-0ubuntu3.5'),
 ('Ubuntu:24.04:LTS', 'CVE-2024-12797', 'USN-7264-1', 'libssl3t64', '3.0.13-0ubuntu3.5'),
 ('Ubuntu:24.04:LTS', 'CVE-2025-0665', 'USN-7276-1', 'curl', '8.5.0-2ubuntu10.6');
INSERT INTO cve_records (id, description, cvss, published) VALUES
 ('CVE-2024-12797', 'OpenSSL clients using raw public keys or RFC7250 can fail to detect a server authentication failure.', 8.6, '2025-02-11'),
 ('CVE-2025-0665', 'libcurl closes the same eventfd twice when a connection is torn down.', 7.5, '2025-02-05');
INSERT INTO cve_advisory_sync (ecosystem, synced_at, fix_count, last_error) VALUES ('Ubuntu:24.04:LTS', now() - interval '3 hours', 3, '');

-- Direct scan result of a Windows server (internal/directscan).
INSERT INTO direct_scans (server_id, scanned_at, source, updates)
SELECT id, now() - interval '2 hours', 'windows_offline',
  '[{"name":"2024-11 Cumulative Update for Windows Server 2022 for x64-based Systems (KB5048654)","kb":"KB5048654","severity":"Critical","security":true,"cves":[{"kb":"KB5048654","cve":"CVE-2024-43451","title":"NTLM Hash Disclosure Spoofing Vulnerability","cvss":6.5,"exploited":true},{"kb":"KB5048654","cve":"CVE-2024-49039","title":"Windows Task Scheduler Elevation of Privilege Vulnerability","cvss":8.8,"exploited":true}]},
    {"name":"Windows Malicious Software Removal Tool x64 - v5.129 (KB890830)","kb":"KB890830","severity":"","security":false},
    {"name":"2024-11 Cumulative Update for .NET Framework 4.8 for Windows Server 2022 (KB5049613)","kb":"KB5049613","severity":"Important","security":true}]'::jsonb
FROM servers WHERE name = 'dc-01';
INSERT INTO cve_exploits (cve, edb_id, description, platform, kind, verified) VALUES
 ('CVE-2025-0665', '52123', 'libcurl - eventfd double close (PoC)', 'linux', 'dos', true);
