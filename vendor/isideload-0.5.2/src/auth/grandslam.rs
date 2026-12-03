#[cfg(not(feature = "wasm"))]
use super::diagnostics::AppleTransport;
#[cfg(feature = "wasm")]
use super::middleware::WasmProxyMiddleware;
use plist::Dictionary;
use plist_macro::plist_to_xml_string;
#[cfg(not(feature = "wasm"))]
use reqwest::Certificate;
use reqwest::{
    ClientBuilder,
    header::{HeaderMap, HeaderValue},
};
use reqwest_middleware::ClientBuilder as MwClientBuilder;
use rootcause::prelude::*;
use tracing::debug;
use tracing::warn;

#[cfg(not(feature = "wasm"))]
use crate::sideload::cert_identity::APPLE_ROOT;
use crate::{SideloadError, anisette::AnisetteClientInfo, util::plist::PlistDataExtract};

const URL_BAG: &str = "https://gsa.apple.com/grandslam/GsService2/lookup";

#[cfg(not(feature = "wasm"))]
const FINISH_PROVISIONING_URL: &str =
    "https://gsa.apple.com/grandslam/MidService/finishMachineProvisioning";

#[cfg(not(feature = "wasm"))]
async fn finish_provisioning_rejection(mut response: reqwest::Response) -> String {
    use std::time::Duration;

    const MAX_BYTES: usize = 16 * 1024;
    let status = response.status().as_u16();
    let body = tokio::time::timeout(Duration::from_secs(4), async {
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            if chunk.len() > MAX_BYTES - body.len() {
                return Ok(None);
            }
            body.extend_from_slice(&chunk);
        }
        Ok::<_, reqwest::Error>(Some(body))
    })
    .await;

    let (format, code) = match body {
        Err(_) => ("read_timeout", None),
        Ok(Err(_)) => ("read_failed", None),
        Ok(Ok(None)) => ("over_limit", None),
        Ok(Ok(Some(body))) => provisioning_error_code(&body),
    };

    let code = code.map_or_else(|| "unavailable".to_owned(), |code| code.to_string());
    format!("GrandSlam finishMachineProvisioning: HTTP {status}; body={format}; apple_code={code}")
}

#[cfg(not(feature = "wasm"))]
fn provisioning_error_code(body: &[u8]) -> (&'static str, Option<i32>) {
    if body.iter().all(|byte| byte.is_ascii_whitespace()) {
        return ("empty", None);
    }

    const CODE_KEYS: [&str; 4] = ["ec", "errorCode", "ErrorCode", "code"];
    if let Ok(dict) = plist::from_bytes::<Dictionary>(body) {
        return ("plist", apple_error_code(&dict));
    }

    if let Ok(json) = serde_json::from_slice::<serde_json::Value>(body) {
        let code = ["/Response/Status", "/Status", "/Response", "/error", ""]
            .into_iter()
            .filter_map(|path| json.pointer(path))
            .find_map(|value| {
                CODE_KEYS.iter().find_map(|&key| {
                    let value = value.get(key)?;
                    value
                        .as_i64()
                        .and_then(|value| i32::try_from(value).ok())
                        .or_else(|| value.as_str()?.parse().ok())
                })
            });
        return ("json", code);
    }

    let prefix = String::from_utf8_lossy(&body[..body.len().min(256)])
        .trim_start()
        .to_ascii_lowercase();
    if prefix.starts_with("<!doctype html") || prefix.starts_with("<html") {
        return ("html", None);
    }

    ("other", None)
}

#[cfg(not(feature = "wasm"))]
fn apple_error_code(dict: &Dictionary) -> Option<i32> {
    const CODE_KEYS: [&str; 4] = ["ec", "errorCode", "ErrorCode", "code"];
    let response = dict.get("Response").and_then(plist::Value::as_dictionary);
    let response_status = response
        .and_then(|dict| dict.get("Status"))
        .and_then(plist::Value::as_dictionary);
    let status = dict.get("Status").and_then(plist::Value::as_dictionary);
    [response_status, status, response, Some(dict)]
        .into_iter()
        .flatten()
        .find_map(|dict| {
            CODE_KEYS.iter().find_map(|&key| {
                let value = dict.get(key)?;
                value
                    .as_signed_integer()
                    .and_then(|value| i32::try_from(value).ok())
                    .or_else(|| value.as_string()?.parse().ok())
            })
        })
}

pub struct GrandSlam {
    pub client: reqwest_middleware::ClientWithMiddleware,
    pub client_info: AnisetteClientInfo,
    url_bag: Dictionary,
    pub(crate) diagnostic_id: uuid::Uuid,
}

impl GrandSlam {
    /// Create a new GrandSlam instance
    ///
    /// # Arguments
    /// - `client`: The reqwest client to use for requests
    pub async fn new(
        client_info: AnisetteClientInfo,
        debug: bool,
        proxy_url: Option<String>,
    ) -> Result<Self, Report> {
        let diagnostic_id = uuid::Uuid::new_v4();
        let client = Self::build_client(debug, proxy_url, diagnostic_id)
            .context("Failed to build HTTP client")?;
        let base_headers = Self::base_headers(&client_info, false)?;
        let url_bag = Self::fetch_url_bag(&client, base_headers).await?;
        Ok(Self {
            client,
            client_info,
            url_bag,
            diagnostic_id,
        })
    }

    /// Fetch the URL bag from GrandSlam and cache it
    pub async fn fetch_url_bag(
        client: &reqwest_middleware::ClientWithMiddleware,
        base_headers: HeaderMap,
    ) -> Result<Dictionary, Report> {
        debug!("Fetching URL bag from GrandSlam");
        let resp = client
            .get(URL_BAG)
            .headers(base_headers)
            .send()
            .await
            .context("Failed to fetch URL Bag")?
            .error_for_status()
            .context("Apple URL Bag request was rejected")?
            .text()
            .await
            .context("Failed to read URL Bag response text")?;

        let dict: Dictionary =
            plist::from_bytes(resp.as_bytes()).context("Failed to parse URL Bag plist")?;
        let urls = dict
            .get("urls")
            .and_then(|v| v.as_dictionary())
            .cloned()
            .ok_or_else(|| report!("URL Bag plist missing 'urls' dictionary"))?;

        Ok(urls)
    }

    pub fn get_url(&self, key: &str) -> Result<String, Report> {
        let url = self
            .url_bag
            .get_string(key)
            .context("Unable to find key in URL bag")?;
        Ok(url)
    }

    pub fn get(&self, url: &str) -> Result<reqwest_middleware::RequestBuilder, Report> {
        let builder = self
            .client
            .get(url)
            .headers(Self::base_headers(&self.client_info, false)?);

        Ok(builder)
    }

    pub fn get_sms(&self, url: &str) -> Result<reqwest_middleware::RequestBuilder, Report> {
        let builder = self
            .client
            .get(url)
            .headers(Self::base_headers(&self.client_info, true)?);

        Ok(builder)
    }

    pub fn put_sms(&self, url: &str) -> Result<reqwest_middleware::RequestBuilder, Report> {
        let builder = self
            .client
            .put(url)
            .headers(Self::base_headers(&self.client_info, true)?);

        Ok(builder)
    }

    pub fn post(&self, url: &str) -> Result<reqwest_middleware::RequestBuilder, Report> {
        let builder = self
            .client
            .post(url)
            .headers(Self::base_headers(&self.client_info, false)?);

        Ok(builder)
    }

    pub fn post_sms(&self, url: &str) -> Result<reqwest_middleware::RequestBuilder, Report> {
        let builder = self
            .client
            .post(url)
            .headers(Self::base_headers(&self.client_info, true)?);

        Ok(builder)
    }

    pub fn patch(&self, url: &str) -> Result<reqwest_middleware::RequestBuilder, Report> {
        let builder = self
            .client
            .patch(url)
            .headers(Self::base_headers(&self.client_info, false)?);

        Ok(builder)
    }

    pub async fn plist_request(
        &self,
        url: &str,
        body: &Dictionary,
        additional_headers: Option<HeaderMap>,
        retry_limit: Option<u32>,
    ) -> Result<Dictionary, Report> {
        let (response, _) = self
            .plist_request_with_headers(url, body, additional_headers, retry_limit)
            .await?;
        Ok(response)
    }

    pub(crate) async fn plist_request_with_headers(
        &self,
        url: &str,
        body: &Dictionary,
        additional_headers: Option<HeaderMap>,
        retry_limit: Option<u32>,
    ) -> Result<(Dictionary, HeaderMap), Report> {
        let result = self
            .post(url)?
            .headers(
                additional_headers
                    .clone()
                    .unwrap_or_else(reqwest::header::HeaderMap::new),
            )
            .body(plist_to_xml_string(body))
            .send()
            .await
            .context("Failed to send grandslam request")?;

        if let Some(retries) = retry_limit
            && result.status() == reqwest::StatusCode::TOO_MANY_REQUESTS
        {
            if retries > 0 {
                warn!(
                    "Received 429 Too Many Requests, retrying request ({} retries left)",
                    retries
                );
                return Box::pin(self.plist_request_with_headers(
                    url,
                    body,
                    additional_headers,
                    Some(retries - 1),
                ))
                .await;
            } else {
                bail!("Received 429 Too Many Requests, no retries left");
            }
        }

        #[cfg(not(feature = "wasm"))]
        if url == FINISH_PROVISIONING_URL
            && result.url().as_str() == FINISH_PROVISIONING_URL
            && (result.status().is_client_error() || result.status().is_server_error())
        {
            let diagnostic = finish_provisioning_rejection(result).await;
            warn!(target: "private_diagnostics", id = %self.diagnostic_id, stage = "device_provisioning_rejected", "{diagnostic}");
            bail!("{diagnostic}");
        }

        let headers = result.headers().clone();
        let resp = result
            .error_for_status()
            .context("Received error response from grandslam")?
            .text()
            .await
            .context("Failed to read grandslam response as text")?;

        let dict: Dictionary = plist::from_bytes(resp.as_bytes())
            .context("Failed to parse grandslam response plist")?;

        let response_plist = dict
            .get("Response")
            .and_then(|v| v.as_dictionary())
            .cloned()
            .ok_or_else(|| report!("grandslam response missing 'Response'"))?;

        #[cfg(not(feature = "wasm"))]
        if let Some(code) = apple_error_code(&dict) {
            tracing::info!(target: "private_diagnostics", id = %self.diagnostic_id,
                stage = "apple_response_code", apple_code = code);
        }
        Ok((response_plist, headers))
    }

    fn base_headers(
        client_info: &AnisetteClientInfo,
        sms: bool,
    ) -> Result<reqwest::header::HeaderMap, Report> {
        let mut headers = reqwest::header::HeaderMap::new();
        if !sms {
            headers.insert("Content-Type", HeaderValue::from_static("text/x-xml-plist"));
            headers.insert("Accept", HeaderValue::from_static("text/x-xml-plist"));
        } else {
            headers.insert("Content-Type", HeaderValue::from_static("application/json"));
            headers.insert("Accept", HeaderValue::from_static("application/json"));
        }
        headers.insert(
            "X-Mme-Client-Info",
            HeaderValue::from_str(&client_info.client_info)?,
        );
        headers.insert(
            "User-Agent",
            HeaderValue::from_str(&client_info.user_agent)?,
        );
        headers.insert(
            "X-Xcode-Version",
            HeaderValue::from_static("27.0 (27A5218g)"),
        );
        headers.insert(
            "X-Apple-App-Info",
            HeaderValue::from_static("com.apple.gs.xcode.auth"),
        );
        headers.insert(
            reqwest::header::CONNECTION,
            HeaderValue::from_static("close"),
        );

        Ok(headers)
    }

    pub fn build_reqwest_client(
        debug: bool,
        proxy_url: Option<String>,
    ) -> Result<reqwest_middleware::ClientWithMiddleware, Report> {
        Self::build_client(debug, proxy_url, uuid::Uuid::new_v4())
    }

    fn build_client(
        debug: bool,
        proxy_url: Option<String>,
        id: uuid::Uuid,
    ) -> Result<reqwest_middleware::ClientWithMiddleware, Report> {
        #[cfg(not(feature = "wasm"))]
        {
            if debug || proxy_url.is_some() {
                bail!("Apple authentication requires verified TLS and direct connections");
            }
            let cert = Certificate::from_der(APPLE_ROOT)?;
            let client = ClientBuilder::new()
                .add_root_certificate(cert)
                .http1_title_case_headers()
                .https_only(true)
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(std::time::Duration::from_secs(40))
                .build()?;
            Ok(MwClientBuilder::new(client)
                .with(AppleTransport { id })
                .build())
        }
        #[cfg(feature = "wasm")]
        {
            let _ = (debug, id);
            let client = ClientBuilder::new().build()?;
            let builder = MwClientBuilder::new(client);
            let builder = if let Some(proxy_url) = proxy_url {
                builder.with(WasmProxyMiddleware::new(proxy_url))
            } else {
                builder
            };
            Ok(builder.build())
        }
    }
}

pub trait GrandSlamErrorChecker {
    fn check_grandslam_error(self) -> Result<Dictionary, Report<SideloadError>>;
}

impl GrandSlamErrorChecker for Dictionary {
    fn check_grandslam_error(self) -> Result<Self, Report<SideloadError>> {
        let result = match self.get("Status") {
            Some(plist::Value::Dictionary(d)) => d,
            _ => &self,
        };

        if result.get_signed_integer("ec").unwrap_or(0) != 0 {
            bail!(SideloadError::AuthWithMessage(
                result.get_signed_integer("ec").unwrap_or(-1),
                "Apple rejected the request".to_owned(),
            ))
        }

        Ok(self)
    }
}

#[cfg(all(test, not(feature = "wasm")))]
mod provisioning_diagnostics_tests {
    use super::provisioning_error_code;

    #[test]
    fn extracts_the_numeric_code_from_a_nested_plist() {
        let body = br#"<plist version="1.0"><dict>
            <key>Response</key><dict><key>Status</key><dict>
            <key>ec</key><integer>-29003</integer>
            <key>em</key><string>do not echo this</string>
            </dict></dict>
            </dict></plist>"#;
        assert_eq!(provisioning_error_code(body), ("plist", Some(-29003)));
    }

    #[test]
    fn rejects_arbitrary_text_in_a_json_error_code() {
        let body = br#"{"error":{"code":"do not echo this"}}"#;
        assert_eq!(provisioning_error_code(body), ("json", None));
    }

    #[test]
    fn categorizes_an_html_response_without_returning_its_contents() {
        let body = b"<!DOCTYPE html><html>401 Unauthorized</html>";
        assert_eq!(provisioning_error_code(body), ("html", None));
    }
}
