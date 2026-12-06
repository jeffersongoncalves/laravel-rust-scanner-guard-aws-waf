use aws_sdk_wafv2::types::Scope;
use laravel::config::Env;
use laravel::testing::prelude::*;
use laravel_rust_scanner_guard::{DenylistEntry, ScannerGuard, ScannerGuardServiceProvider};
use laravel_rust_scanner_guard_aws_waf::{
    MAX_ADDRESSES, ScannerGuardAwsWafServiceProvider, addresses, parse_arn,
};
use laravel_rust_visitor_fingerprint::VisitorFingerprintServiceProvider;

fn entry(ip: &str) -> DenylistEntry {
    DenylistEntry {
        ip: ip.into(),
        reason: "static".into(),
        expires_at: None,
    }
}

#[test]
fn arns() {
    let arn =
        parse_arn("arn:aws:wafv2:sa-east-1:123456789012:regional/ipset/scanner-guard-v4/a1b2-c3")
            .unwrap();
    assert_eq!(arn.region, "sa-east-1");
    assert_eq!(arn.scope, Scope::Regional);
    assert_eq!(
        (arn.name.as_str(), arn.id.as_str()),
        ("scanner-guard-v4", "a1b2-c3")
    );
    assert_eq!(
        parse_arn("arn:aws:wafv2:us-east-1:123456789012:global/ipset/x/y")
            .unwrap()
            .scope,
        Scope::Cloudfront
    );
    assert!(parse_arn("arn:aws:s3:::bucket").is_none());
    assert!(parse_arn("arn:aws:wafv2:us-east-1:123:regional/webacl/x/y").is_none());
}

#[test]
fn addresses_by_family_with_prefixes_and_cleared_host_bits() {
    let entries = [
        entry("10.1.2.3/8"),
        entry("203.0.113.7"),
        entry("0.0.0.0/0"),
        entry("2001:db8::1"),
        entry("2001:db8:abcd::5/32"),
        entry("10.9.9.9/8"),
    ];
    assert_eq!(addresses(&entries, 4), ["10.0.0.0/8", "203.0.113.7/32"]);
    assert_eq!(addresses(&entries, 6), ["2001:db8::1/128", "2001:db8::/32"]);

    let many: Vec<DenylistEntry> = (0..MAX_ADDRESSES + 5)
        .map(|n| {
            entry(&format!(
                "10.{}.{}.{}",
                n >> 16 & 255,
                n >> 8 & 255,
                n & 255
            ))
        })
        .collect();
    let kept = addresses(&many, 4);
    assert_eq!(kept.len(), MAX_ADDRESSES);
    assert_eq!(kept[0], "10.0.0.0/32");
}

#[tokio::test]
async fn without_an_arn_the_sync_fails() {
    let app = Application::configure()
        .replace_env(Env::from_iter([
            ("APP_ENV", "testing"),
            (
                "APP_KEY",
                "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            ),
        ]))
        .with_providers(|providers| {
            providers.add(VisitorFingerprintServiceProvider);
            providers.add(ScannerGuardServiceProvider);
            providers.add(ScannerGuardAwsWafServiceProvider);
        })
        .create();
    app.scope(async || {
        let guard = app.resolve::<ScannerGuard>().await;
        let sink = &guard.sinks()[0];
        assert_eq!(sink.name(), "aws-waf");
        let error = sink.sync(&[]).await.unwrap_err();
        assert!(error.to_string().contains("ARN"), "{error}");
    })
    .await;
}

/// Against Moto, a mock of AWS: run it with
/// docker run --rm -p 5555:5000 motoserver/moto
/// then cargo test -- --ignored
#[tokio::test]
#[ignore = "needs Moto on localhost:5555"]
async fn replaces_an_ip_set_on_moto() {
    use laravel_rust_scanner_guard_aws_waf::{AwsWafConfig, AwsWafSink};
    unsafe {
        std::env::set_var("AWS_ENDPOINT_URL", "http://localhost:5555");
        std::env::set_var("AWS_ACCESS_KEY_ID", "test");
        std::env::set_var("AWS_SECRET_ACCESS_KEY", "test");
    }
    let aws = aws_config::defaults(aws_config::BehaviorVersion::latest())
        .region(aws_config::Region::new("us-east-1"))
        .load()
        .await;
    let client = aws_sdk_wafv2::Client::new(&aws);
    let created = client
        .create_ip_set()
        .name("scanner-guard-v4")
        .scope(Scope::Regional)
        .ip_address_version(aws_sdk_wafv2::types::IpAddressVersion::Ipv4)
        .set_addresses(Some(Vec::new()))
        .description("keep me")
        .send()
        .await
        .unwrap();
    let summary = created.summary().unwrap();
    let arn = summary.arn().unwrap().to_owned();

    let app = Application::configure()
        .replace_env(Env::from_iter([
            ("APP_ENV", "testing"),
            (
                "APP_KEY",
                "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            ),
        ]))
        .with_providers(|providers| {
            providers.add(VisitorFingerprintServiceProvider);
            providers.add(ScannerGuardServiceProvider);
        })
        .create();
    app.scope(async || {
        let guard = app.resolve::<ScannerGuard>().await;
        let sink = AwsWafSink::new(
            AwsWafConfig {
                ipv4_arn: Some(arn.clone()),
                ipv6_arn: None,
            },
            (*guard).clone(),
        );
        sink.replace(&[
            entry("10.1.2.3/8"),
            entry("203.0.113.7"),
            entry("2001:db8::1"),
        ])
        .await
        .unwrap();
    })
    .await;

    let set = client
        .get_ip_set()
        .name("scanner-guard-v4")
        .id(summary.id().unwrap())
        .scope(Scope::Regional)
        .send()
        .await
        .unwrap();
    let ip_set = set.ip_set().unwrap();
    let mut got = ip_set.addresses().to_vec();
    got.sort();
    assert_eq!(got, ["10.0.0.0/8", "203.0.113.7/32"]);
    assert_eq!(ip_set.description(), Some("keep me"));
}
