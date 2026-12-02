-- Copyright Boundary Unlimited contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  select plan(9);

  select wtt_load('widgets', 'iam', 'kms', 'auth', 'hosts', 'targets');

  -- both trust columns default to null for existing and new rows
  insert into target_kubernetes (project_id, public_id, name)
  values ('p____bwidget', 'tkube_____t1', 'tls trust default');
  select ok(ca_certificate is null, 'ca_certificate default is not null') from target_kubernetes where public_id = 'tkube_____t1';
  select ok(tls_server_name is null, 'tls_server_name default is not null') from target_kubernetes where public_id = 'tkube_____t1';

  -- the CA bundle is bounded at 64 KiB
  select lives_ok($$update target_kubernetes set ca_certificate = repeat('a', 65536)
     where public_id = 'tkube_____t1'$$, 'ca_certificate at the 64 KiB limit is accepted');
  select throws_ok($$update target_kubernetes set ca_certificate = repeat('a', 65537)
     where public_id = 'tkube_____t1'$$, '23514', null, 'ca_certificate over 64 KiB is refused');

  -- the server name is bounded at 253 characters
  select lives_ok($$update target_kubernetes set tls_server_name = repeat('a', 253)
     where public_id = 'tkube_____t1'$$, 'tls_server_name at 253 characters is accepted');
  select throws_ok($$update target_kubernetes set tls_server_name = repeat('a', 254)
     where public_id = 'tkube_____t1'$$, '23514', null, 'tls_server_name over 253 characters is refused');

  -- the server name carries no whitespace
  select throws_ok($$update target_kubernetes set tls_server_name = 'kube example.test'
     where public_id = 'tkube_____t1'$$, '23514', null, 'tls_server_name with whitespace is refused');

  -- the history table mirrors both columns
  select col_type_is('target_kubernetes_hst', 'ca_certificate', 'text', 'history ca_certificate column is not text');
  select col_type_is('target_kubernetes_hst', 'tls_server_name', 'text', 'history tls_server_name column is not text');

  select * from finish();
rollback;
