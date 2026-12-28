//! Opt-in, pool-scoped OFREP routing. Provider credentials stay at the gateway.
use crate::hybrid::{current_utc_day, CompiledHybridPool, HybridSelection};
use http::HeaderMap;
use serde::Deserialize;
use std::{collections::HashMap, sync::OnceLock, time::Duration};

static PLUGIN: OnceLock<Plugin> = OnceLock::new();

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    #[serde(default)]
    enabled: bool,
    endpoint: String,
    flag: String,
    cookie: String,
    timeout_ms: u64,
    default_upstream: String,
    variants: HashMap<String, String>,
}

struct Plugin {
    client: reqwest::Client,
    pools: HashMap<String, Rule>,
}

pub fn init() -> Result<(), String> {
    let Some(path) = std::env::var_os("FLUXGATE_GFEATURE_CONFIG") else {
        return Ok(());
    };
    let config = std::fs::read(path).map_err(|e| e.to_string())?;
    let plugin = Plugin::parse(&config)?;
    PLUGIN
        .set(plugin)
        .map_err(|_| "duplicate GFeature configuration".to_owned())
}

fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
}

impl Plugin {
    fn parse(bytes: &[u8]) -> Result<Self, String> {
        let pools: HashMap<String, Rule> =
            serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        for (pool, r) in &pools {
            let url = reqwest::Url::parse(&r.endpoint).map_err(|e| e.to_string())?;
            if url.scheme() != "https"
                || url.host_str().is_none()
                || !url.username().is_empty()
                || url.password().is_some()
                || url.query().is_some()
                || url.fragment().is_some()
                || url.path() != "/"
                || !identifier(&r.flag)
                || !identifier(&r.cookie)
                || !(1..=5000).contains(&r.timeout_ms)
                || pool.trim().is_empty()
                || r.default_upstream.is_empty()
                || r.variants.is_empty()
                || r.variants.values().any(String::is_empty)
            {
                return Err(format!("invalid GFeature policy for pool {pool}"));
            }
        }
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self { client, pools })
    }
}

impl Rule {
    fn credential(&self, headers: &HeaderMap) -> Option<http::HeaderValue> {
        let mut found = None;
        for h in headers.get_all(http::header::COOKIE) {
            for pair in h.to_str().ok()?.split(';') {
                let Some((name, value)) = pair.trim().split_once('=') else {
                    continue;
                };
                if name != self.cookie {
                    continue;
                }
                if found.is_some()
                    || value.is_empty()
                    || value.len() > 4096
                    || value
                        .bytes()
                        .any(|b| !b.is_ascii_graphic() || b",\"\\".contains(&b))
                {
                    return None;
                }
                let mut header = http::HeaderValue::from_str(pair.trim()).ok()?;
                header.set_sensitive(true);
                found = Some(header);
            }
        }
        found
    }

    async fn evaluate(&self, client: &reqwest::Client, headers: &HeaderMap) -> Option<String> {
        if !self.enabled {
            return None;
        }
        let credential = self.credential(headers)?;
        let url = format!(
            "{}/ofrep/v1/evaluate/flags/{}",
            self.endpoint.trim_end_matches('/'),
            self.flag
        );
        let mut response = client
            .post(url)
            .header(http::header::COOKIE, credential)
            .json(&serde_json::json!({"context":{}}))
            .timeout(Duration::from_millis(self.timeout_ms))
            .send()
            .await
            .ok()?;
        if response.status() != 200 {
            return None;
        }
        let mut data = Vec::new();
        while let Some(chunk) = response.chunk().await.ok()? {
            if data.len() + chunk.len() > 16384 {
                return None;
            }
            data.extend_from_slice(&chunk);
        }
        let result: serde_json::Value = serde_json::from_slice(&data).ok()?;
        if result["key"] != self.flag
            || !result["reason"].is_string()
            || result["reason"] == "ERROR"
            || result.get("errorCode").is_some()
        {
            return None;
        }
        match &result["value"] {
            serde_json::Value::String(s) => Some(s.clone()),
            serde_json::Value::Bool(b) => Some(b.to_string()),
            _ => None,
        }
    }

    fn choose(&self, pool: &CompiledHybridPool, value: Option<&str>) -> Option<HybridSelection> {
        let desired = value
            .and_then(|v| self.variants.get(v))
            .unwrap_or(&self.default_upstream);
        let day = current_utc_day();
        let pick = |name: &str| {
            pool.upstreams.iter().enumerate().find(|(_, u)| {
                u.name == name && u.weight > 0 && u.is_healthy() && u.try_consume_budget(day)
            })
        };
        let (primary_index, primary) = if desired == &self.default_upstream {
            pick(desired)
        } else {
            pick(desired).or_else(|| pick(&self.default_upstream))
        }?;
        Some(HybridSelection {
            primary_index,
            primary: primary.clone(),
            // Never retry a request on a different cohort after dispatch.
            fallbacks: vec![],
            skipped_budget_upstream: None,
            budget_fallback_reason: None,
            skipped_unhealthy_upstream: None,
            health_fallback_reason: None,
        })
    }
}

pub async fn select(
    pool: &CompiledHybridPool,
    headers: &HeaderMap,
    sticky: Option<&str>,
) -> Option<HybridSelection> {
    let Some((plugin, rule)) = PLUGIN
        .get()
        .and_then(|p| p.pools.get(&pool.pool_id).map(|r| (p, r)))
    else {
        return pool.select(sticky);
    };
    let value = rule.evaluate(&plugin.client, headers).await;
    rule.choose(pool, value.as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::{load_config_with_options, ValidateOptions},
        proxy::CompiledRouter,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    const EXAMPLE: &[u8] = include_bytes!("../../examples/gfeature-pools.json");

    fn pool() -> std::sync::Arc<CompiledHybridPool> {
        let cfg = load_config_with_options(
            std::path::Path::new("examples/Fluxgatefile.gfeature"),
            ValidateOptions {
                offline: true,
                strict_gitops: false,
            },
        )
        .unwrap();
        CompiledRouter::compile(&cfg).hybrid_pools().pop().unwrap()
    }

    #[test]
    fn rejects_untrusted_config() {
        let s = std::str::from_utf8(EXAMPLE).unwrap();
        for (from, to) in [
            ("https:", "http:"),
            ("accounts.svc.plus", "name:pass@gateway.invalid"),
            ("800", "0"),
            ("xworkmate-web-canary-cohort", "../flags"),
        ] {
            assert!(Plugin::parse(s.replace(from, to).as_bytes()).is_err());
        }
    }

    #[tokio::test]
    async fn only_one_configured_cookie_is_forwarded() {
        let plugin = Plugin::parse(EXAMPLE).unwrap();
        let rule = &plugin.pools["workspace-web"];
        let mut h = HeaderMap::new();
        assert!(rule.credential(&h).is_none());
        h.insert(
            "cookie",
            "tracking=abc; xc_session=test-only".parse().unwrap(),
        );
        let c = rule.credential(&h).unwrap();
        assert!(c.is_sensitive());
        assert_eq!(c, "xc_session=test-only");
        h.append("cookie", "xc_session=ambiguous".parse().unwrap());
        assert!(rule.credential(&h).is_none());
        assert!(select(&pool(), &h, None).await.is_some());
    }

    #[tokio::test]
    async fn disabled_rule_forces_default_without_contacting_provider() {
        let plugin = Plugin::parse(EXAMPLE).unwrap();
        let rule = &plugin.pools["workspace-web"];
        let mut h = HeaderMap::new();
        h.insert("cookie", "xc_session=test-only".parse().unwrap());
        assert!(!rule.enabled);
        assert!(rule.evaluate(&plugin.client, &h).await.is_none());
        assert_eq!(rule.choose(&pool(), None).unwrap().primary.name, "stable");
        assert_eq!(
            rule.choose(&pool(), Some("unexpected"))
                .unwrap()
                .primary
                .name,
            "stable"
        );
    }

    async fn run(body: &'static str, delay: u64) -> String {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut plugin = Plugin::parse(EXAMPLE).unwrap();
        let rule = plugin.pools.get_mut("workspace-web").unwrap();
        rule.enabled = true;
        rule.endpoint = format!("http://{}", server.local_addr().unwrap());
        rule.timeout_ms = if delay == 0 { 1000 } else { 40 };
        let task = tokio::spawn(async move {
            let (mut stream, _) = server.accept().await.unwrap();
            let mut buf = vec![0; 8192];
            let mut n = 0;
            while !buf[..n].ends_with(b"{\"context\":{}}") {
                let len = stream.read(&mut buf[n..]).await.unwrap();
                assert!(len > 0);
                n += len;
            }
            let request = std::str::from_utf8(&buf[..n]).unwrap().to_lowercase();
            assert!(
                request.starts_with("post /ofrep/v1/evaluate/flags/xworkmate-web-canary-cohort ")
            );
            assert!(request.contains("cookie: xc_session=test-only\r\n"));
            assert!(!request.contains("tracking") && !request.contains("authorization:"));
            tokio::time::sleep(Duration::from_millis(delay)).await;
            let _ = stream
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    )
                    .as_bytes(),
                )
                .await;
        });
        let mut h = HeaderMap::new();
        h.insert(
            "cookie",
            "xc_session=test-only; tracking=private".parse().unwrap(),
        );
        h.insert("authorization", "Bearer test-only".parse().unwrap());
        let value = rule.evaluate(&plugin.client, &h).await;
        task.await.unwrap();
        let selection = rule.choose(&pool(), value.as_deref()).unwrap();
        assert!(selection.fallbacks.is_empty());
        selection.primary.name.clone()
    }
    #[tokio::test]
    async fn canary_only_on_valid_result() {
        let positive = r#"{"key":"xworkmate-web-canary-cohort","value":"canary","reason":"SPLIT"}"#;
        assert_eq!(run(positive, 0).await, "canary");
        assert_eq!(run(positive, 150).await, "stable");
        for body in [
            r#"{"key":"xworkmate-web-canary-cohort","value":"canary","reason":"ERROR"}"#,
            r#"{"key":"other","value":"canary","reason":"SPLIT"}"#,
            r#"{"key":"xworkmate-web-canary-cohort","value":"unknown","reason":"SPLIT"}"#,
            "invalid",
        ] {
            assert_eq!(run(body, 0).await, "stable");
        }
    }
}
