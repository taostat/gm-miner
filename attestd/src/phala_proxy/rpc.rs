//! The production [`ComposeAllowList`]: one `eth_call` of
//! `allowedComposeHashes(bytes32)` on the app contract, through a JSON-RPC
//! endpoint for the contract's chain.

use std::time::Duration;

use anyhow::{anyhow, bail, ensure, Context as _, Result};
use async_trait::async_trait;
use serde_json::{json, Value};

use crate::phala_verify::{Chain, ComposeAllowList, ComposeQuery};
use crate::strict_json::parse_unique_json;

/// Base mainnet JSON-RPC, fixed in the image.
pub const BASE_RPC_URL: &str = "https://mainnet.base.org";
/// Ethereum mainnet JSON-RPC, fixed in the image.
pub const ETHEREUM_RPC_URL: &str = "https://ethereum-rpc.publicnode.com";
/// The selector of `allowedComposeHashes(bytes32)`.
const ALLOWED_COMPOSE_HASHES: &str = "2f6622e5";
const RPC_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_RPC_BYTES: usize = 64 * 1024;

/// Asks each chain's JSON-RPC endpoint.
#[derive(Clone, Debug)]
pub struct RpcAllowList {
    http: reqwest::Client,
    base: String,
    ethereum: String,
}

impl RpcAllowList {
    /// The public endpoints, [`BASE_RPC_URL`] and [`ETHEREUM_RPC_URL`].
    ///
    /// # Errors
    ///
    /// Returns an error when the HTTP client cannot be built.
    pub fn public() -> Result<Self> {
        Self::new(BASE_RPC_URL.to_owned(), ETHEREUM_RPC_URL.to_owned())
    }

    /// Ask `base` for Base contracts and `ethereum` for Ethereum ones.
    ///
    /// # Errors
    ///
    /// Returns an error when the HTTP client cannot be built.
    pub(crate) fn new(base: String, ethereum: String) -> Result<Self> {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(RPC_TIMEOUT)
            .build()
            .context("build JSON-RPC client")?;
        Ok(Self {
            http,
            base,
            ethereum,
        })
    }

    fn endpoint(&self, chain: Chain) -> &str {
        match chain {
            Chain::Base => &self.base,
            Chain::Ethereum => &self.ethereum,
        }
    }

    /// The JSON answer of the `chain` endpoint. Errors name the chain, never
    /// the endpoint, which may embed a credential.
    async fn call(&self, chain: Chain, request: &Value) -> Result<Value> {
        let mut response = self
            .http
            .post(self.endpoint(chain))
            .json(request)
            .send()
            .await
            .map_err(|error| anyhow!("reach the {chain:?} RPC: {}", error.without_url()))?;
        let status = response.status();
        ensure!(status.is_success(), "the {chain:?} RPC answered {status}");
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|error| anyhow!("read the {chain:?} RPC: {}", error.without_url()))?
        {
            ensure!(
                body.len() + chunk.len() <= MAX_RPC_BYTES,
                "the {chain:?} RPC answer exceeds {MAX_RPC_BYTES} bytes"
            );
            body.extend_from_slice(&chunk);
        }
        parse_unique_json(&body)
            .with_context(|| format!("the {chain:?} RPC answer is not unique-key JSON"))
    }
}

#[async_trait]
impl ComposeAllowList for RpcAllowList {
    async fn is_allowed(&self, query: &ComposeQuery) -> Result<bool> {
        let request = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "eth_call",
            "params": [{
                "to": format!("0x{}", hex::encode(query.app_id)),
                "data": format!("0x{ALLOWED_COMPOSE_HASHES}{}", hex::encode(query.compose_hash)),
            }, "latest"],
        });
        let answer = self.call(query.chain, &request).await?;
        decode_bool(&answer).with_context(|| format!("eth_call on the {:?} RPC", query.chain))
    }
}

/// The `bool` an `eth_call` answer returns, ABI-encoded as one word.
fn decode_bool(answer: &Value) -> Result<bool> {
    if let Some(error) = answer.get("error") {
        bail!("JSON-RPC error {error}");
    }
    ensure!(
        answer.get("jsonrpc") == Some(&json!("2.0")),
        "answer is not JSON-RPC 2.0"
    );
    ensure!(answer.get("id") == Some(&json!(1)), "answer has another id");
    let result = answer
        .get("result")
        .and_then(Value::as_str)
        .context("answer has no result")?;
    let word = result
        .strip_prefix("0x")
        .and_then(|digits| hex::decode(digits).ok())
        .context("result is not 0x-prefixed hex")?;
    let Ok::<[u8; 32], _>(word) = word.try_into() else {
        bail!("result {result} is not one ABI word");
    };
    match (word[..31].iter().all(|byte| *byte == 0), word[31]) {
        (true, 0) => Ok(false),
        (true, 1) => Ok(true),
        _ => bail!("result {result} is not an ABI bool"),
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "test servers are local")]
mod tests {
    use super::*;
    use wiremock::matchers::{body_json, method};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const APP: [u8; 20] = [0x76; 20];
    const COMPOSE: [u8; 32] = [0xab; 32];

    fn word(last: u8) -> String {
        format!("0x{}{last:02x}", "00".repeat(31))
    }

    fn query(chain: Chain) -> ComposeQuery {
        ComposeQuery {
            chain,
            app_id: APP,
            compose_hash: COMPOSE,
        }
    }

    async fn answering(answer: Value) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(answer))
            .mount(&server)
            .await;
        server
    }

    #[tokio::test]
    async fn the_call_asks_the_chains_endpoint_about_the_app_and_hash() {
        let base = MockServer::start().await;
        let ethereum = MockServer::start().await;
        let expected = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "eth_call",
            "params": [{
                "to": format!("0x{}", "76".repeat(20)),
                "data": format!("0x2f6622e5{}", "ab".repeat(32)),
            }, "latest"],
        });
        Mock::given(body_json(&expected))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"jsonrpc": "2.0", "id": 1, "result": word(1)})),
            )
            .expect(1)
            .mount(&ethereum)
            .await;
        Mock::given(body_json(&expected))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"jsonrpc": "2.0", "id": 1, "result": word(0)})),
            )
            .expect(1)
            .mount(&base)
            .await;
        let rpc = RpcAllowList::new(base.uri(), ethereum.uri()).unwrap();
        assert!(rpc.is_allowed(&query(Chain::Ethereum)).await.unwrap());
        assert!(!rpc.is_allowed(&query(Chain::Base)).await.unwrap());
    }

    #[tokio::test]
    async fn anything_but_a_canonical_bool_word_is_an_error() {
        for answer in [
            json!({"jsonrpc": "2.0", "id": 1, "result": word(2)}),
            json!({"jsonrpc": "2.0", "id": 1, "result": format!("0x01{}", "00".repeat(31))}),
            json!({"jsonrpc": "2.0", "id": 1, "result": format!("0x01{}01", "00".repeat(30))}),
            json!({"jsonrpc": "2.0", "id": 1, "result": "0x"}),
            json!({"jsonrpc": "2.0", "id": 1, "result": "01"}),
            json!({"jsonrpc": "2.0", "id": 1, "result": format!("0x{}", "00".repeat(33))}),
            json!({"jsonrpc": "2.0", "id": 2, "result": word(1)}),
            json!({"jsonrpc": "2.0", "id": 1}),
            json!({"jsonrpc": "2.0", "id": 1, "result": word(1), "error": {"code": -32000}}),
            json!({"id": 1, "result": word(1)}),
            json!({"jsonrpc": "1.0", "id": 1, "result": word(1)}),
        ] {
            let server = answering(answer.clone()).await;
            let rpc = RpcAllowList::new(server.uri(), server.uri()).unwrap();
            assert!(
                rpc.is_allowed(&query(Chain::Base)).await.is_err(),
                "{answer}"
            );
        }
    }

    #[tokio::test]
    async fn an_answer_with_a_repeated_field_is_an_error() {
        let ambiguous = format!(
            r#"{{"jsonrpc":"2.0","id":1,"result":"{}","result":"{}"}}"#,
            word(0),
            word(1)
        );
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(ambiguous, "application/json"))
            .mount(&server)
            .await;
        let rpc = RpcAllowList::new(server.uri(), server.uri()).unwrap();
        assert!(rpc.is_allowed(&query(Chain::Base)).await.is_err());
    }

    #[tokio::test]
    async fn an_unreachable_or_failing_endpoint_is_an_error() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;
        let failing = RpcAllowList::new(server.uri(), server.uri()).unwrap();
        let error = failing.is_allowed(&query(Chain::Base)).await.unwrap_err();
        assert!(!format!("{error:#}").contains(&server.uri()), "{error:#}");
        let oversized = answering(json!({"padding": "0".repeat(MAX_RPC_BYTES)})).await;
        let oversized = RpcAllowList::new(oversized.uri(), oversized.uri()).unwrap();
        assert!(oversized.is_allowed(&query(Chain::Base)).await.is_err());
        let secret = "http://user:secret-token@127.0.0.1:9/key/secret-token";
        let closed = RpcAllowList::new(secret.to_owned(), secret.to_owned()).unwrap();
        let error = closed
            .is_allowed(&query(Chain::Ethereum))
            .await
            .unwrap_err();
        assert!(!format!("{error:#}").contains("secret-token"), "{error:#}");
    }
}
