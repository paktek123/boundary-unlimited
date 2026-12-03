-- Copyright Boundary Unlimited contributors 2026
-- SPDX-License-Identifier: MIT

begin;
  -- The Kubernetes API server trust material is stored on the kubernetes
  -- target: the public CA bundle that verifies the API server, and the DNS name
  -- the server certificate must be valid for. Both are nullable so existing
  -- rows are unchanged. The domain validation (PEM certificates only, a plain
  -- DNS name) runs before any write; these checks bound the stored values.
  alter table target_kubernetes
    add column ca_certificate text null
      constraint ca_certificate_size_limit
      check(octet_length(ca_certificate) <= 65536),
    add column tls_server_name text null
      constraint tls_server_name_length_limit
      check(char_length(tls_server_name) <= 253),
    add constraint tls_server_name_no_whitespace
      check(tls_server_name !~ '\s');

  comment on column target_kubernetes.ca_certificate is
    'ca_certificate is the PEM bundle of public CA certificates that verifies the Kubernetes API server. It never holds a private key.';
  comment on column target_kubernetes.tls_server_name is
    'tls_server_name is the DNS name the Kubernetes API server certificate must be valid for.';

  -- The history table mirrors the columns so that changes are recorded.
  alter table target_kubernetes_hst
    add column ca_certificate text null,
    add column tls_server_name text null;
commit;
