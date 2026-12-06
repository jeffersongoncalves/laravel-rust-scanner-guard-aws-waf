![Laravel Rust Scanner Guard AWS WAF](banners/laravel-rust-scanner-guard-aws-waf.png)

# Laravel Rust Scanner Guard AWS WAF

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-rust-scanner-guard-aws-waf?style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-scanner-guard-aws-waf/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-rust-scanner-guard-aws-waf/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-scanner-guard-aws-waf/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-rust-scanner-guard-aws-waf?style=flat-square)](LICENSE.md)

AWS WAF denylist sink for [laravel-rust-scanner-guard](https://github.com/jeffersongoncalves/laravel-rust-scanner-guard). Keeps two AWS WAF **IP sets** (IPv4 and IPv6) in sync with your bans and `ip_blocklist`, so a web ACL rule blocks them at CloudFront, an Application Load Balancer or API Gateway: banned scanners never reach your servers.

Built on the official [aws-sdk-wafv2](https://crates.io/crates/aws-sdk-wafv2) crate.

Rust port of [jeffersongoncalves/laravel-scanner-guard-aws-waf](https://github.com/jeffersongoncalves/laravel-scanner-guard-aws-waf). Same env vars; credentials come from the SDK's default chain.

> Laravel for Rust is in beta (0.x). This crate follows it and may break with it until 1.0.

## Installation

```toml
[dependencies]
laravel-rust-scanner-guard = { git = "https://github.com/jeffersongoncalves/laravel-rust-scanner-guard" }
laravel-rust-scanner-guard-aws-waf = { git = "https://github.com/jeffersongoncalves/laravel-rust-scanner-guard-aws-waf" }
```

```rust
Application::configure()
    .with_providers(|providers| {
        providers.add(laravel_rust_visitor_fingerprint::VisitorFingerprintServiceProvider);
        providers.add(laravel_rust_scanner_guard::ScannerGuardServiceProvider);
        providers.add(laravel_rust_scanner_guard_aws_waf::ScannerGuardAwsWafServiceProvider);
    })
```

## AWS setup

1. **Create the IP sets.** AWS has no mixed set, so one for IPv4 and one for IPv6. The sink **replaces the whole set** on every change, so give it sets of its own:

   ```bash
   aws wafv2 create-ip-set --name scanner-guard-v4 --scope REGIONAL --region sa-east-1 \
     --ip-address-version IPV4 --addresses
   aws wafv2 create-ip-set --name scanner-guard-v6 --scope REGIONAL --region sa-east-1 \
     --ip-address-version IPV6 --addresses
   ```

   For CloudFront use `--scope CLOUDFRONT --region us-east-1`.

2. **Block them.** In the web ACL of your load balancer, API or distribution, add one rule per set: *Originates from an IP address in* → the set → action **Block**. Put them first.

3. **Allow the app to write them:**

   ```json
   {
     "Version": "2012-10-17",
     "Statement": [
       {
         "Effect": "Allow",
         "Action": ["wafv2:GetIPSet", "wafv2:UpdateIPSet"],
         "Resource": [
           "arn:aws:wafv2:sa-east-1:123456789012:regional/ipset/scanner-guard-v4/*",
           "arn:aws:wafv2:sa-east-1:123456789012:regional/ipset/scanner-guard-v6/*"
         ]
       }
     ]
   }
   ```

4. **Configure the app** with the ARNs. Region and scope come from them:

   ```dotenv
   SCANNER_GUARD_AWS_WAF_IPV4_ARN=arn:aws:wafv2:sa-east-1:123456789012:regional/ipset/scanner-guard-v4/...
   SCANNER_GUARD_AWS_WAF_IPV6_ARN=arn:aws:wafv2:sa-east-1:123456789012:regional/ipset/scanner-guard-v6/...
   ```

Run `cargo run -- scanner-guard:sync-denylist` once to check: it exits with an error and logs the AWS message if something is wrong.

## How it syncs

`scanner-guard:sync-denylist` runs every minute and right after every ban, unban and blocklist change. The sink reads the set's lock token (`GetIPSet`) and replaces its addresses (`UpdateIPSet`), keeping its description. A SHA-256 of the last list written to each set is kept in the scanner-guard cache store, so an unchanged list costs no API call: in practice AWS is only called when a ban starts or ends.

- An API error (including a lock token that went stale because something else changed the set) is returned: `sync-denylist` logs it, exits with an error and keeps running your other sinks. Nothing is cached, so the next sync retries.
- A set holds 10,000 addresses. Beyond that the first 10,000 are kept (`ip_blocklist` entries first, then the bans) and a warning is logged. The app still blocks the rest.
- AWS rejects `/0`: such an entry is skipped here (logged as a warning) but still blocked by the app. Host bits are cleared (`10.1.2.3/8` becomes `10.0.0.0/8`).
- Leave an ARN empty to keep that IP version out of AWS. At least one is required.
- IP sets have no comments, so reasons and expiries stay in the app.

## Configuration

| Env | Default |
|---|---|
| `SCANNER_GUARD_AWS_WAF_IPV4_ARN` | — |
| `SCANNER_GUARD_AWS_WAF_IPV6_ARN` | — |
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, `AWS_PROFILE`, ... | the SDK's default chain (env, profile, EC2/ECS/EKS role) |

## Behind CloudFront or a load balancer: the app needs the visitor's IP

scanner-guard bans whatever `request.ip()` returns. Behind a load balancer or CloudFront that is their IP unless the app trusts them (`trust_proxies`). Otherwise the app bans its own proxy, rejecting real visitors itself.

The web ACL matches the address that connects to the resource it protects. On a load balancer behind CloudFront or another CDN, attach the ACL to the distribution instead, or set the rule to read the IP from a header, and only if nothing can reach the load balancer directly (the header can be forged).

## Testing

```bash
cargo test
```

Against [Moto](https://github.com/getmoto/moto), a mock of AWS:

```bash
docker run --rm -p 5555:5000 motoserver/moto
cargo test -- --ignored
```

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).
