use fluxgate::config::{
    load_config, load_config_with_options, CompressionEncoding, IpCidr, SecretRef, ValidateOptions,
};
use fluxgate::proxy::route::RouteResolution;
use fluxgate::proxy::service::{negotiate_encoding, resolve_header_up_value};
use fluxgate::proxy::CompiledRouter;
use fluxgate::vault::SecretStore;
use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use tempfile::tempdir;

#[test]
fn test_remote_ip_block_and_inline_matching() {
    let dir = tempdir().unwrap();
    let cfg_path = dir.path().join("Fluxgatefile");
    fs::write(
        &cfg_path,
        r#"
iam.svc.plus {
    @admin_allowed {
        path /ui/console* /admin/v1*
        remote_ip 127.0.0.1/8 10.0.0.0/8 100.64.0.0/10 ::1
    }
    handle @admin_allowed {
        reverse_proxy 127.0.0.1:19080
    }

    @vpn_only remote_ip 100.64.0.0/10
    handle @vpn_only {
        respond "vpn-ok" 200
    }

    respond 403
}
"#,
    )
    .unwrap();

    let cfg = load_config(&cfg_path).unwrap();
    let router = CompiledRouter::compile(&cfg);

    // Matching path + loopback IPv4
    match router.resolve_with_context(
        "iam.svc.plus",
        &"/admin/v1/users".parse().unwrap(),
        None,
        Some("127.0.0.42".parse::<IpAddr>().unwrap()),
    ) {
        RouteResolution::Proxy { .. } => {}
        other => panic!("Expected Proxy for loopback admin, got {:?}", other),
    }

    // Matching path + Tailscale CGNAT CIDR
    match router.resolve_with_context(
        "iam.svc.plus",
        &"/ui/console/app".parse().unwrap(),
        None,
        Some("100.100.100.2".parse::<IpAddr>().unwrap()),
    ) {
        RouteResolution::Proxy { .. } => {}
        other => panic!("Expected Proxy for 100.64.0.0/10 admin, got {:?}", other),
    }

    // Matching path + IPv6 loopback
    match router.resolve_with_context(
        "iam.svc.plus",
        &"/admin/v1/health".parse().unwrap(),
        None,
        Some("::1".parse::<IpAddr>().unwrap()),
    ) {
        RouteResolution::Proxy { .. } => {}
        other => panic!("Expected Proxy for ::1 admin, got {:?}", other),
    }

    // IPv4-mapped IPv6 matches IPv4 CIDR
    assert!(IpCidr::parse("127.0.0.1/8")
        .unwrap()
        .contains("::ffff:127.0.0.9".parse().unwrap()));

    // Non-matching public IP falls through to bare `respond 403`
    match router.resolve_with_context(
        "iam.svc.plus",
        &"/admin/v1/users".parse().unwrap(),
        None,
        Some("203.0.113.10".parse::<IpAddr>().unwrap()),
    ) {
        RouteResolution::Respond { status, body } => {
            assert_eq!(status, 403);
            assert!(body.is_empty());
        }
        other => panic!("Expected bare Respond 403, got {:?}", other),
    }

    // Missing client_ip fails closed for remote_ip matcher
    match router.resolve_with_headers("iam.svc.plus", &"/admin/v1/users".parse().unwrap(), None) {
        RouteResolution::Respond { status, body } => {
            assert_eq!(status, 403);
            assert!(body.is_empty());
        }
        other => panic!("Expected fail-closed Respond 403, got {:?}", other),
    }

    // Inline @vpn_only matcher matches non-admin path from 100.64.0.0/10
    match router.resolve_with_context(
        "iam.svc.plus",
        &"/other".parse().unwrap(),
        None,
        Some("100.64.1.5".parse::<IpAddr>().unwrap()),
    ) {
        RouteResolution::Respond { status, body } => {
            assert_eq!(status, 200);
            assert_eq!(body, "vpn-ok");
        }
        other => panic!("Expected vpn-ok Respond 200, got {:?}", other),
    }
}

#[test]
fn test_remote_ip_invalid_cidr_fails_with_file_and_line() {
    let dir = tempdir().unwrap();
    let cfg_path = dir.path().join("bad-ip.conf");
    fs::write(
        &cfg_path,
        "iam.svc.plus {\n    @bad {\n        remote_ip 10.0.0.1/33\n    }\n    respond 403\n}\n",
    )
    .unwrap();

    let err = load_config(&cfg_path).unwrap_err().to_string();
    assert!(
        err.contains("bad-ip.conf") && err.contains(":3") || err.contains("line 3"),
        "Expected file+line in error, got: {}",
        err
    );
    assert!(err.contains("0..=32"), "Expected range message: {}", err);

    let cfg_path_v6 = dir.path().join("bad-v6.conf");
    fs::write(
        &cfg_path_v6,
        "iam.svc.plus {\n    @bad remote_ip 2001:db8::/129\n    respond 403\n}\n",
    )
    .unwrap();
    let err = load_config(&cfg_path_v6).unwrap_err().to_string();
    assert!(
        err.contains("0..=128"),
        "Expected IPv6 range message: {}",
        err
    );

    let cfg_path_empty = dir.path().join("empty-ip.conf");
    fs::write(
        &cfg_path_empty,
        "iam.svc.plus {\n    @bad {\n        remote_ip\n    }\n    respond 403\n}\n",
    )
    .unwrap();
    let err = load_config(&cfg_path_empty).unwrap_err().to_string();
    assert!(err.contains("at least one IP or CIDR"), "Got: {}", err);
}

#[test]
fn test_reverse_proxy_header_up_and_strict_gitops() {
    let dir = tempdir().unwrap();
    let cfg_path = dir.path().join("Fluxgatefile");
    fs::write(
        &cfg_path,
        r#"
{
    vault {
        addr env(VAULT_ADDR)
        auth token
        sync iam kv/data/prod/iam 5m
    }
}

iam.svc.plus {
    reverse_proxy 127.0.0.1:19080 {
        header_up Host {host}
        header_up X-Forwarded-Host {host}
        header_up X-Forwarded-Proto https
        header_up Authorization {vault.iam.upstream_token}
        transport http {
            versions h2c 2
        }
    }
}
"#,
    )
    .unwrap();

    let cfg = load_config_with_options(
        &cfg_path,
        ValidateOptions {
            offline: true,
            strict_gitops: true,
        },
    )
    .unwrap();
    let router = CompiledRouter::compile(&cfg);

    match router.resolve("iam.svc.plus", &"/oauth/v2/token".parse().unwrap()) {
        RouteResolution::Proxy {
            headers_up,
            transport,
            explicit_flush_immediately,
            ..
        } => {
            assert!(transport.h2c);
            assert!(!explicit_flush_immediately);
            assert_eq!(headers_up.len(), 4);
            assert_eq!(headers_up[0].0, "Host");
            assert_eq!(headers_up[0].1, SecretRef::Literal("{host}".to_string()));
            assert_eq!(headers_up[1].0, "X-Forwarded-Host");
            assert_eq!(
                headers_up[3],
                (
                    "Authorization".to_string(),
                    SecretRef::Vault {
                        alias: "iam".to_string(),
                        key: "upstream_token".to_string(),
                    }
                )
            );
        }
        other => panic!("Expected Proxy with headers_up, got {:?}", other),
    }

    // Verify runtime header_up expansion for {host} and {vault.alias.key}
    let store = SecretStore::new();
    let mut map = HashMap::new();
    map.insert(
        "upstream_token".to_string(),
        "Bearer vault-secret".to_string().into(),
    );
    store.update_alias("iam", map, 1, 1_700_000_000);

    assert_eq!(
        resolve_header_up_value(
            &SecretRef::Literal("{host}".to_string()),
            "iam.svc.plus",
            Some(&store)
        ),
        Some("iam.svc.plus".to_string())
    );
    assert_eq!(
        resolve_header_up_value(
            &SecretRef::Vault {
                alias: "iam".to_string(),
                key: "upstream_token".to_string(),
            },
            "iam.svc.plus",
            Some(&store)
        ),
        Some("Bearer vault-secret".to_string())
    );

    // Strict GitOps must reject plaintext Authorization header_up
    let bad_path = dir.path().join("bad-secret.conf");
    fs::write(
        &bad_path,
        r#"
iam.svc.plus {
    reverse_proxy 127.0.0.1:19080 {
        header_up Authorization Bearer-plaintext-secret
    }
}
"#,
    )
    .unwrap();
    assert!(load_config_with_options(
        &bad_path,
        ValidateOptions {
            offline: true,
            strict_gitops: true,
        },
    )
    .is_err());

    // Unknown Vault alias must fail validation
    let bad_vault = dir.path().join("bad-vault.conf");
    fs::write(
        &bad_vault,
        r#"
iam.svc.plus {
    reverse_proxy 127.0.0.1:19080 {
        header_up X-Secret {vault.missing.key}
    }
}
"#,
    )
    .unwrap();
    assert!(load_config(&bad_vault).is_err());
}

#[test]
fn test_encode_directive_and_negotiation() {
    let dir = tempdir().unwrap();
    let cfg_path = dir.path().join("encode.conf");
    fs::write(
        &cfg_path,
        r#"
iam.svc.plus {
    encode zstd gzip

    @gzip_only path /legacy/*
    handle @gzip_only {
        encode gzip
        reverse_proxy 127.0.0.1:19081
    }

    @zstd_only path /modern/*
    handle @zstd_only {
        encode zstd
        reverse_proxy 127.0.0.1:19081
    }

    @explicit_stream path /events/*
    handle @explicit_stream {
        reverse_proxy 127.0.0.1:19081 {
            flush_interval -1
        }
    }

    reverse_proxy 127.0.0.1:19081
}
"#,
    )
    .unwrap();

    let cfg = load_config(&cfg_path).unwrap();
    let router = CompiledRouter::compile(&cfg);
    let site = router.find_site("iam.svc.plus").unwrap();

    assert_eq!(
        site.encode.as_ref().unwrap().encodings,
        vec![CompressionEncoding::Zstd, CompressionEncoding::Gzip]
    );
    assert_eq!(
        site.matched_route_policy(&"/legacy/a".parse().unwrap(), None)
            .unwrap()
            .encode
            .unwrap()
            .encodings,
        vec![CompressionEncoding::Gzip]
    );
    assert_eq!(
        site.matched_route_policy(&"/modern/a".parse().unwrap(), None)
            .unwrap()
            .encode
            .unwrap()
            .encodings,
        vec![CompressionEncoding::Zstd]
    );
    match site.resolve(&"/events/stream".parse().unwrap()) {
        RouteResolution::Proxy {
            flush_immediately,
            explicit_flush_immediately,
            ..
        } => {
            assert!(flush_immediately);
            assert!(explicit_flush_immediately);
        }
        other => panic!("Expected Proxy for /events/stream, got {:?}", other),
    }

    // Negotiation checks
    let both = [CompressionEncoding::Zstd, CompressionEncoding::Gzip];
    assert_eq!(negotiate_encoding(None, &both), None);
    assert_eq!(negotiate_encoding(Some(""), &both), None);
    assert_eq!(
        negotiate_encoding(Some("gzip, zstd"), &both),
        Some(CompressionEncoding::Zstd)
    );
    assert_eq!(
        negotiate_encoding(Some("br, gzip"), &both),
        Some(CompressionEncoding::Gzip)
    );
    assert_eq!(
        negotiate_encoding(Some("zstd;q=0.4, gzip;q=0.9"), &both),
        Some(CompressionEncoding::Gzip)
    );
    assert_eq!(
        negotiate_encoding(Some("zstd;q=0, gzip"), &both),
        Some(CompressionEncoding::Gzip)
    );
    assert_eq!(
        negotiate_encoding(Some("zstd;q=0, *;q=0.5"), &both),
        Some(CompressionEncoding::Gzip)
    );
    assert_eq!(negotiate_encoding(Some("br, deflate"), &both), None);

    // Reject unknown encoding
    let bad_enc = dir.path().join("bad-encode.conf");
    fs::write(
        &bad_enc,
        "iam.svc.plus {\n    encode zstd brotli_nope\n    respond 200\n}\n",
    )
    .unwrap();
    let err = load_config(&bad_enc).unwrap_err().to_string();
    assert!(err.contains("brotli_nope"), "Got: {}", err);

    // Reject empty encode directive
    let empty_enc = dir.path().join("empty-encode.conf");
    fs::write(
        &empty_enc,
        "iam.svc.plus {\n    encode\n    respond 200\n}\n",
    )
    .unwrap();
    assert!(load_config(&empty_enc).is_err());
}

#[test]
fn test_respond_bare_status_and_body_shorthand() {
    let dir = tempdir().unwrap();
    let cfg_path = dir.path().join("respond.conf");
    fs::write(
        &cfg_path,
        r#"
example.com {
    @deny path /deny
    handle @deny {
        respond 403
    }

    @empty path /empty
    handle @empty {
        respond 204
    }

    @quoted_num path /num
    handle @quoted_num {
        respond "200"
    }

    @with_body path /msg
    handle @with_body {
        respond "Forbidden" 403
    }

    respond "Ready"
}
"#,
    )
    .unwrap();

    let cfg = load_config(&cfg_path).unwrap();
    let router = CompiledRouter::compile(&cfg);

    match router.resolve("example.com", &"/deny".parse().unwrap()) {
        RouteResolution::Respond { status, body } => {
            assert_eq!(status, 403);
            assert!(body.is_empty());
        }
        other => panic!("Expected Respond 403 empty, got {:?}", other),
    }

    match router.resolve("example.com", &"/empty".parse().unwrap()) {
        RouteResolution::Respond { status, body } => {
            assert_eq!(status, 204);
            assert!(body.is_empty());
        }
        other => panic!("Expected Respond 204 empty, got {:?}", other),
    }

    match router.resolve("example.com", &"/num".parse().unwrap()) {
        RouteResolution::Respond { status, body } => {
            assert_eq!(status, 200);
            assert_eq!(body, "200");
        }
        other => panic!("Expected Respond 200 body='200', got {:?}", other),
    }

    match router.resolve("example.com", &"/msg".parse().unwrap()) {
        RouteResolution::Respond { status, body } => {
            assert_eq!(status, 403);
            assert_eq!(body, "Forbidden");
        }
        other => panic!("Expected Respond 403 body='Forbidden', got {:?}", other),
    }

    match router.resolve("example.com", &"/".parse().unwrap()) {
        RouteResolution::Respond { status, body } => {
            assert_eq!(status, 200);
            assert_eq!(body, "Ready");
        }
        other => panic!("Expected Respond 200 body='Ready', got {:?}", other),
    }

    // Invalid bare status code fails fast
    let bad = dir.path().join("bad-respond.conf");
    fs::write(&bad, "example.com {\n    respond 999\n}\n").unwrap();
    assert!(load_config(&bad).is_err());
}

#[test]
fn test_zitadel_iam_example_validates_strict_gitops() {
    let path = Path::new("examples/conf.d/zitadel-iam.conf");
    let cfg = load_config_with_options(
        path,
        ValidateOptions {
            offline: true,
            strict_gitops: true,
        },
    )
    .unwrap();
    let router = CompiledRouter::compile(&cfg);

    // Public OIDC routes proxy over h2c
    match router.resolve(
        "iam.svc.plus",
        &"/.well-known/openid-configuration".parse().unwrap(),
    ) {
        RouteResolution::Proxy {
            transport,
            headers_up,
            ..
        } => {
            assert!(transport.h2c);
            assert!(headers_up.iter().any(|(k, _)| k == "Host"));
        }
        other => panic!("Expected h2c Proxy for OIDC discovery, got {:?}", other),
    }

    // Blocked SAML surface returns 404
    match router.resolve("iam.svc.plus", &"/saml/v2/metadata".parse().unwrap()) {
        RouteResolution::Respond { status, body } => {
            assert_eq!(status, 404);
            assert_eq!(body, "Not Found");
        }
        other => panic!("Expected 404 for /saml/v2*, got {:?}", other),
    }

    // Admin allowed only from internal/Tailscale CIDR
    match router.resolve_with_context(
        "iam.svc.plus",
        &"/ui/console".parse().unwrap(),
        None,
        Some("100.64.10.20".parse::<IpAddr>().unwrap()),
    ) {
        RouteResolution::Proxy { transport, .. } => assert!(transport.h2c),
        other => panic!("Expected h2c Proxy for Tailscale admin, got {:?}", other),
    }
    match router.resolve_with_context(
        "iam.svc.plus",
        &"/ui/console".parse().unwrap(),
        None,
        Some("198.51.100.5".parse::<IpAddr>().unwrap()),
    ) {
        RouteResolution::Respond { status, .. } => assert_eq!(status, 403),
        other => panic!("Expected 403 for public admin, got {:?}", other),
    }

    // Login app uses hybrid_proxy
    match router.resolve("iam.svc.plus", &"/ui/v2/login".parse().unwrap()) {
        RouteResolution::HybridProxy { .. } => {}
        other => panic!("Expected HybridProxy for login app, got {:?}", other),
    }
}
