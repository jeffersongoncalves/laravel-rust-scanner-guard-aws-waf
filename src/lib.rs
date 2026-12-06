//! AWS WAF denylist sink for `laravel-rust-scanner-guard`: replaces WAF IP sets (one IPv4, one
//! IPv6) with the bans and `ip_blocklist`; a web ACL rule referencing them blocks those IPs at
//! CloudFront, an Application Load Balancer or API Gateway.

use std::collections::HashSet;
use std::net::IpAddr;
use std::time::Duration;

use aws_config::{BehaviorVersion, Region};
use aws_sdk_wafv2::error::DisplayErrorContext;
use aws_sdk_wafv2::types::Scope;
use laravel::config::{Config, Env};
use laravel::container::Container;
use laravel::foundation::ServiceProvider;
use laravel_rust_scanner_guard::{DenylistEntry, DenylistSink, ScannerGuard, SinkFuture};
use sha2::{Digest, Sha256};

/// Cache key prefix of the SHA-256 of the last list written to each set (the ARN follows).
pub const HASH_KEY: &str = "scanner-guard-aws-waf:synced-hash:";

/// AWS quota, not adjustable.
pub const MAX_ADDRESSES: usize = 10_000;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AwsWafConfig {
    /// `SCANNER_GUARD_AWS_WAF_IPV4_ARN`. Empty = IPv4 stays out of AWS.
    pub ipv4_arn: Option<String>,
    /// `SCANNER_GUARD_AWS_WAF_IPV6_ARN`. Empty = IPv6 stays out of AWS.
    pub ipv6_arn: Option<String>,
}

/// An IP set ARN's parts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpSetArn {
    pub region: String,
    /// `CLOUDFRONT` for `global`, `REGIONAL` otherwise.
    pub scope: Scope,
    pub name: String,
    pub id: String,
}

/// `arn:aws:wafv2:<region>:<account>:<regional|global>/ipset/<name>/<id>`.
#[must_use]
pub fn parse_arn(arn: &str) -> Option<IpSetArn> {
    let parts: Vec<&str> = arn.splitn(6, ':').collect();
    let [_, _, "wafv2", region, account, resource] = parts.as_slice() else {
        return None;
    };
    let word = |s: &str| {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    };
    let [scope, "ipset", name, id] = resource.split('/').collect::<Vec<_>>()[..] else {
        return None;
    };
    let scope = match scope {
        "regional" => Scope::Regional,
        "global" => Scope::Cloudfront,
        _ => return None,
    };
    (word(region) && account.chars().all(|c| c.is_ascii_digit()) && word(name) && word(id)).then(
        || IpSetArn {
            region: (*region).to_owned(),
            scope,
            name: name.to_owned(),
            id: id.to_owned(),
        },
    )
}

/// `family`'s (4 or 6) entries as the CIDRs AWS takes: always with a prefix, host bits cleared,
/// no `/0`, deduplicated, at most [`MAX_ADDRESSES`] (static entries and the first bans kept).
#[must_use]
pub fn addresses(entries: &[DenylistEntry], family: u8) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for entry in entries {
        let (address, prefix) = match entry.ip.split_once('/') {
            Some((a, p)) => (a, p.parse::<u8>().ok()),
            None => (entry.ip.as_str(), None),
        };
        let Ok(ip) = address.parse::<IpAddr>() else {
            continue;
        };
        if (if ip.is_ipv4() { 4 } else { 6 }) != family {
            continue;
        }
        let max = if ip.is_ipv4() { 32 } else { 128 };
        let prefix = prefix.unwrap_or(max).min(max);
        if prefix == 0 {
            tracing::warn!(ip = %entry.ip, "scanner-guard-aws-waf: skipped an entry AWS WAF rejects");
            continue;
        }
        let network = match ip {
            IpAddr::V4(v4) => {
                IpAddr::from((u32::from(v4) & (u32::MAX << (32 - u32::from(prefix)))).to_be_bytes())
            }
            IpAddr::V6(v6) => IpAddr::from(
                (u128::from(v6) & (u128::MAX << (128 - u32::from(prefix)))).to_be_bytes(),
            ),
        };
        let cidr = format!("{network}/{prefix}");
        if seen.insert(cidr.clone()) {
            out.push(cidr);
        }
    }
    if out.len() > MAX_ADDRESSES {
        tracing::warn!(
            entries = out.len(),
            "scanner-guard-aws-waf: more entries than an IP set holds, the last ones were left out"
        );
        out.truncate(MAX_ADDRESSES);
    }
    out
}

fn aws_error(error: impl std::error::Error) -> laravel::Error {
    laravel::Error::msg(format!("AWS WAF: {}", DisplayErrorContext(error)))
}

pub struct AwsWafSink {
    config: AwsWafConfig,
    guard: ScannerGuard,
}

impl AwsWafSink {
    #[must_use]
    pub fn new(config: AwsWafConfig, guard: ScannerGuard) -> Self {
        Self { config, guard }
    }

    /// Replace each configured set with its family's entries, unless it already holds them.
    ///
    /// # Errors
    ///
    /// No ARN set, an invalid ARN, or an AWS error (e.g. a stale lock token). Nothing is cached
    /// then, so the next sync retries.
    pub async fn replace(&self, entries: &[DenylistEntry]) -> laravel::Result<()> {
        let arns: Vec<(u8, &str)> = [(4, &self.config.ipv4_arn), (6, &self.config.ipv6_arn)]
            .into_iter()
            .filter_map(|(family, arn)| arn.as_deref().map(|arn| (family, arn)))
            .collect();
        if arns.is_empty() {
            return Err(laravel::Error::msg(
                "Set SCANNER_GUARD_AWS_WAF_IPV4_ARN and/or SCANNER_GUARD_AWS_WAF_IPV6_ARN.",
            ));
        }
        for (family, arn) in arns {
            self.replace_set(arn, addresses(entries, family)).await?;
        }
        Ok(())
    }

    async fn replace_set(&self, arn: &str, addresses: Vec<String>) -> laravel::Result<()> {
        let hash = hex::encode(Sha256::digest(serde_json::to_vec(&addresses)?));
        let key = format!("{HASH_KEY}{arn}");
        let cache = self.guard.cache()?;
        if cache.get::<String>(&key).await?.as_deref() == Some(hash.as_str()) {
            return Ok(());
        }
        let Some(target) = parse_arn(arn) else {
            return Err(laravel::Error::msg(format!(
                "Not an AWS WAF IP set ARN: {arn}"
            )));
        };

        // The SDK's default chain: AWS_* env vars, profile, EC2/ECS/EKS role.
        let aws = aws_config::defaults(BehaviorVersion::latest())
            .region(Region::new(target.region.clone()))
            .load()
            .await;
        let client = aws_sdk_wafv2::Client::new(&aws);
        let set = client
            .get_ip_set()
            .name(&target.name)
            .id(&target.id)
            .scope(target.scope.clone())
            .send()
            .await
            .map_err(aws_error)?;
        // Left out, AWS would clear the description.
        let description = set
            .ip_set()
            .and_then(|s| s.description())
            .filter(|d| !d.is_empty())
            .map(str::to_owned);
        client
            .update_ip_set()
            .name(&target.name)
            .id(&target.id)
            .scope(target.scope)
            .set_addresses(Some(addresses))
            .set_description(description)
            .lock_token(set.lock_token().unwrap_or_default())
            .send()
            .await
            .map_err(aws_error)?;

        // ponytail: a year stands in for forever (no forever() on Repository).
        cache
            .put(&key, &hash, Duration::from_secs(365 * 86_400))
            .await
    }
}

impl DenylistSink for AwsWafSink {
    fn name(&self) -> &str {
        "aws-waf"
    }

    fn sync<'a>(&'a self, entries: &'a [DenylistEntry]) -> SinkFuture<'a> {
        Box::pin(self.replace(entries))
    }
}

/// Reads `SCANNER_GUARD_AWS_WAF_*` and adds [`AwsWafSink`] to the registered `ScannerGuard`.
pub struct ScannerGuardAwsWafServiceProvider;

impl ServiceProvider for ScannerGuardAwsWafServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        let filled = |name: &str| {
            env.get::<String>(name)
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };
        config.set(AwsWafConfig {
            ipv4_arn: filled("SCANNER_GUARD_AWS_WAF_IPV4_ARN"),
            ipv6_arn: filled("SCANNER_GUARD_AWS_WAF_IPV6_ARN"),
        });
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let config = app.config().section::<AwsWafConfig>().clone();
        let guard = app.resolve::<ScannerGuard>().await?;
        guard.add_sink(AwsWafSink::new(config, (*guard).clone()));
        Ok(())
    }
}
