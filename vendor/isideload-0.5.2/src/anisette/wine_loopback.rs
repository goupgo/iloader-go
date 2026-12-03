use std::{sync::Arc, time::Duration};

use rootcause::prelude::*;
use serde::Deserialize;
use web_time::SystemTime;

use super::{AnisetteClientInfo, AnisetteData, AnisetteDataResponse, AnisetteProvider};
use crate::auth::grandslam::GrandSlam;

pub const WINE_ANISETTE_URL: &str = "http://127.0.0.1:6974";

pub struct WineLoopbackProvider {
    client: reqwest::Client,
}

#[derive(Deserialize)]
struct WineHeaders {
    #[serde(rename = "X-Apple-I-MD")]
    otp: String,
    #[serde(rename = "X-Apple-I-MD-M")]
    machine_id: String,
    #[serde(rename = "X-Mme-Device-Id")]
    device_id: String,
    #[serde(rename = "X-Apple-I-MD-LU")]
    local_user: String,
    #[serde(rename = "X-Apple-I-MD-RINFO")]
    routing_info: String,
}

impl WineLoopbackProvider {
    pub fn new() -> Result<Self, Report> {
        Ok(Self {
            client: reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(60))
                .build()?,
        })
    }

    async fn fetch<T: serde::de::DeserializeOwned>(&self, path: &str) -> Result<T, Report> {
        let response = self
            .client
            .get(format!("{WINE_ANISETTE_URL}{path}"))
            .send()
            .await?;
        tracing::info!(target: "private_diagnostics", stage = "wine_anisette_response",
            peer = "local_anisette", path, http_status = response.status().as_u16());
        if response.status() != reqwest::StatusCode::OK {
            bail!("Local Wine Anisette did not return HTTP 200");
        }
        Ok(response.json().await?)
    }
}

#[async_trait::async_trait]
impl AnisetteProvider for WineLoopbackProvider {
    fn refresh_before_app_token(&self) -> bool {
        true
    }

    async fn get_anisette_data(&self) -> Result<AnisetteDataResponse, Report> {
        let fields = self.fetch::<WineHeaders>("/").await?;
        let required = [
            &fields.otp,
            &fields.machine_id,
            &fields.device_id,
            &fields.local_user,
        ];
        if required.iter().any(|value| {
            value.is_empty()
                || value.len() > 1024
                || !value.bytes().all(|byte| byte.is_ascii_graphic())
        }) || fields.routing_info.parse::<u64>().is_err()
        {
            bail!("Local Wine Anisette returned invalid device data");
        }
        Ok(AnisetteDataResponse::Data(AnisetteData {
            machine_id: fields.machine_id,
            one_time_password: fields.otp,
            routing_info: fields.routing_info,
            _device_description: String::new(),
            device_unique_identifier: fields.device_id,
            _local_user_id: String::new(),
            windows_local_user_id: Some(fields.local_user),
            generated_at: SystemTime::now(),
        }))
    }

    async fn get_client_info(&self) -> Result<AnisetteClientInfo, Report> {
        let info: AnisetteClientInfo = self.fetch("/v3/client_info").await?;
        if !info.client_info.contains("com.apple.AuthKitWin/")
            || !info.user_agent.starts_with("com.apple.AuthKitWin/")
        {
            bail!("Local service did not advertise a Windows AuthKit identity");
        }
        Ok(info)
    }

    async fn provision(&mut self, _: &Arc<GrandSlam>, _: bool) -> Result<(), Report> {
        bail!("The Wine service must initialize its device identity locally before sign-in")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{BufRead, BufReader, Write},
        net::TcpListener,
        thread,
    };

    #[test]
    fn wine_loopback_uses_its_profile_and_preserves_device_identity() {
        let listener = TcpListener::bind("127.0.0.1:6974").unwrap();
        let fixture = thread::spawn(move || {
            for (path, body) in [
                (
                    "/v3/client_info",
                    r#"{"client_info":"Fixture com.apple.AuthKitWin/7.3","user_agent":"com.apple.AuthKitWin/7.3"}"#,
                ),
                (
                    "/",
                    r#"{"X-Apple-I-MD":"mock-otp","X-Apple-I-MD-M":"mock-machine","X-Mme-Device-Id":"mock-wine-device","X-Apple-I-MD-LU":"mock-local-user","X-Apple-I-MD-RINFO":"123"}"#,
                ),
            ] {
                let (mut client, _) = listener.accept().unwrap();
                client
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut reader = BufReader::new(&mut client);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                assert_eq!(line.trim(), format!("GET {path} HTTP/1.1"));
                loop {
                    line.clear();
                    assert!(reader.read_line(&mut line).unwrap() > 0);
                    if line == "\r\n" {
                        break;
                    }
                }
                write!(client, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
            }
        });
        let _ = rustls::crypto::ring::default_provider().install_default();
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let provider = WineLoopbackProvider::new().unwrap();
                assert_eq!(
                    provider.get_client_info().await.unwrap().user_agent,
                    "com.apple.AuthKitWin/7.3"
                );
                let AnisetteDataResponse::Data(data) = provider.get_anisette_data().await.unwrap()
                else {
                    panic!("missing Wine data");
                };
                let cpd = data.get_client_provided_data();
                assert_eq!(cpd.len(), 11);
                assert_eq!(cpd["X-Mme-Device-Id"].as_string(), Some("mock-wine-device"));
                assert_eq!(cpd["X-Apple-I-MD-LU"].as_string(), Some("mock-local-user"));
                assert_eq!(cpd["X-Apple-I-MD-RINFO"].as_string(), Some("123"));
                assert_eq!(cpd["X-Apple-I-MD"].as_string(), Some("mock-otp"));
            });
        fixture.join().unwrap();
    }
}
