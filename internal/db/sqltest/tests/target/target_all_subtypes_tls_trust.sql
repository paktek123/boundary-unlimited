-- Copyright Boundary Unlimited contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  select plan(4);

  select wtt_load('widgets', 'iam', 'kms', 'auth', 'hosts', 'targets');

  insert into target_kubernetes (project_id, public_id, name, ca_certificate, tls_server_name)
  values ('p____bwidget', 'tkube_____v1', 'tls trust view', 'PEM-PLACEHOLDER', 'kube.example.test'),
         ('p____bwidget', 'tkube_____v2', 'tls trust view unset', null, null);

  -- the view exposes the stored trust material of a kubernetes target
  select is(ca_certificate, 'PEM-PLACEHOLDER', 'view ca_certificate')
    from target_all_subtypes where public_id = 'tkube_____v1';
  select is(tls_server_name, 'kube.example.test', 'view tls_server_name')
    from target_all_subtypes where public_id = 'tkube_____v1';

  -- unset trust material reads as empty, never null
  select is(ca_certificate || tls_server_name, '', 'unset trust reads empty')
    from target_all_subtypes where public_id = 'tkube_____v2';

  -- other target types carry no trust material
  select is(count(*), 0::bigint, 'non-kubernetes targets have empty trust')
    from target_all_subtypes where type <> 'kubernetes' and (ca_certificate <> '' or tls_server_name <> '');

  select * from finish();
rollback;
