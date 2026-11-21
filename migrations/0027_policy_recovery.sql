REVOKE EXECUTE ON FUNCTION v2.delegate_grant(jsonb,bigint,text,jsonb), v2.issue_root_grant(jsonb,bigint,text,jsonb),
  v2.bind_identity(jsonb,text,bigint,text,jsonb) FROM PUBLIC, v2_policy, v2_app, v2_runtime_admin, v2_provision, v2_recovery;
