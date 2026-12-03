mod state;
mod websocket;

use std::sync::Arc;
use web_time::SystemTime;

use base64::prelude::*;
use plist_macro::plist;
use reqwest::{
    ClientBuilder,
    header::{CONTENT_TYPE, HeaderMap, HeaderValue},
};
use reqwest_middleware::ClientBuilder as MwClientBuilder;
use rootcause::option_ext::OptionExt;
use rootcause::prelude::*;
use serde::Deserialize;
use tracing::{info, warn};
use uuid::Uuid;

use crate::anisette::remote_v3::websocket::AppWebSocket;
use crate::anisette::{AnisetteClientInfo, AnisetteData, AnisetteProvider};
use crate::anisette::{
    AnisetteDataResponse,
    remote_v3::{state::AnisetteState, websocket::WsMessage},
};
use crate::auth::grandslam::GrandSlam;
use crate::util::plist::PlistDataExtract;
use crate::util::storage::{SideloadingStorage, new_storage};

pub const DEFAULT_ANISETTE_V3_URL: &str = "https://ani.iloader.app";
pub const ANISETTE_STATE_KEY: &str = "anisette_state";
pub const WINDOWS_ADI_STATE_KEY: &str = "anisette_state_windows_loopback";
const WINDOWS_ADI_URL: &str = "http://127.0.0.1:6971";
const ROUTING_HEADER: &str = "X-Apple-I-MD-RINFO";

pub struct RemoteV3AnisetteProvider {
    pub state: Option<AnisetteState>,
    url: String,
    storage: Box<dyn SideloadingStorage>,
    serial_number: String,
    client: reqwest_middleware::ClientWithMiddleware,
    websocket_proxy: Option<String>,
    client_info_override: Option<AnisetteClientInfo>,
    windows_adi: bool,
}

impl RemoteV3AnisetteProvider {
    /// Create a new RemoteV3AnisetteProvider with the given URL and config path
    ///
    /// # Arguments
    /// - `url`: The URL of the remote anisette service
    /// - `storage`: The storage backend for anisette data
    /// - `serial_number`: The serial number of the device
    pub fn new(
        url: &str,
        storage: Box<dyn SideloadingStorage>,
        serial_number: String,
    ) -> Result<Self, Report> {
        Ok(Self {
            state: None,
            url: url.to_string(),
            storage,
            serial_number,
            client: Self::build_reqwest_client(None)?,
            websocket_proxy: None,
            client_info_override: None,
            windows_adi: false,
        })
    }

    pub fn set_websocket_proxy(mut self, websocket_proxy: Option<String>) -> Result<Self, Report> {
        self.websocket_proxy = websocket_proxy;
        self.client = Self::build_reqwest_client(self.websocket_proxy.clone())?;
        Ok(self)
    }

    fn build_reqwest_client(
        websocket_proxy: Option<String>,
    ) -> Result<reqwest_middleware::ClientWithMiddleware, Report> {
        if let Some(websocket_proxy) = websocket_proxy {
            use crate::auth::middleware::WasmProxyMiddleware;

            let client = ClientBuilder::new().build()?;

            Ok(MwClientBuilder::new(client)
                .with(WasmProxyMiddleware::new(websocket_proxy))
                .build())
        } else {
            let builder = ClientBuilder::new();
            #[cfg(not(feature = "wasm"))]
            let builder = builder
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(std::time::Duration::from_secs(40));
            Ok(MwClientBuilder::new(builder.build()?).build())
        }
    }

    pub fn default() -> Result<Self, Report> {
        Self::new(
            DEFAULT_ANISETTE_V3_URL,
            Box::new(new_storage()),
            "0".to_string(),
        )
    }

    pub fn set_url(mut self, url: &str) -> RemoteV3AnisetteProvider {
        self.url = url.to_string();
        self
    }

    pub fn set_storage(mut self, storage: Box<dyn SideloadingStorage>) -> RemoteV3AnisetteProvider {
        self.storage = storage;
        self
    }

    pub fn set_serial_number(mut self, serial_number: String) -> RemoteV3AnisetteProvider {
        self.serial_number = serial_number;
        self
    }

    #[cfg(not(feature = "wasm"))]
    pub fn use_loopback_windows_adi(mut self) -> Result<Self, Report> {
        if self.url.trim_end_matches('/') != WINDOWS_ADI_URL {
            bail!("Windows ADI mode requires its loopback URL");
        }
        self.url = WINDOWS_ADI_URL.to_owned();
        self.client_info_override = None;
        self.websocket_proxy = None;
        self.client = MwClientBuilder::new(
            ClientBuilder::new()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(std::time::Duration::from_secs(55))
                .build()?,
        )
        .build();
        self.windows_adi = true;
        Ok(self)
    }

    pub fn set_client_info_override(
        mut self,
        client_info_override: Option<AnisetteClientInfo>,
    ) -> RemoteV3AnisetteProvider {
        self.client_info_override = client_info_override;
        self
    }
}

#[cfg_attr(feature = "wasm", async_trait::async_trait(?Send))]
#[cfg_attr(not(feature = "wasm"), async_trait::async_trait)]
impl AnisetteProvider for RemoteV3AnisetteProvider {
    async fn get_anisette_data(&self) -> Result<AnisetteDataResponse, Report> {
        self.fetch_headers(None).await
    }

    async fn resync(&self, sim: &str) -> Result<AnisetteDataResponse, Report> {
        self.fetch_headers(Some(sim)).await
    }

    async fn get_client_info(&self) -> Result<AnisetteClientInfo, Report> {
        if let Some(client_info_override) = self.client_info_override.as_ref() {
            return Ok(client_info_override.clone());
        }
        let id = Uuid::new_v4();
        let response = self
            .client
            .get(format!("{}/v3/client_info", self.url))
            .header("X-iLoader-Diagnostic", id.to_string())
            .send()
            .await
            .context("Failed to request /v3/client_info from anisette server")?;
        tracing::info!(target: "private_diagnostics", %id, stage = "anisette_client_info",
            peer = "local_anisette", path = "/v3/client_info", http_status = response.status().as_u16());
        let info = response
            .error_for_status()
            .context("anisette server returned an error for /v3/client_info")?
            .json::<AnisetteClientInfo>()
            .await
            .context("Failed to parse /v3/client_info response")?;
        Ok(info)
    }

    async fn provision(&mut self, gs: &Arc<GrandSlam>, force_reset: bool) -> Result<(), Report> {
        self.get_client_info().await?;
        self.get_state(gs, force_reset).await?;
        Ok(())
    }
}

impl RemoteV3AnisetteProvider {
    async fn fetch_headers(&self, sim: Option<&str>) -> Result<AnisetteDataResponse, Report> {
        let Some(state) = self.state.as_ref() else {
            return Ok(AnisetteDataResponse::NeedsProvisioning);
        };

        let Some(adi_pb) = state.adi_pb.as_ref() else {
            return Ok(AnisetteDataResponse::NeedsProvisioning);
        };

        let client_info = self.get_client_info().await?;

        let body = serde_json::json!({
            "identifier": BASE64_STANDARD.encode(state.keychain_identifier),
            "adi_pb": BASE64_STANDARD.encode(adi_pb),
        });
        if sim.is_some() {
            bail!(
                "Apple requested account-session resynchronization. The private Anisette provider does not relay this data."
            );
        }
        let id = Uuid::new_v4();

        let response = self
            .client
            .post(format!("{}/v3/get_headers", self.url))
            .header("X-iLoader-Diagnostic", id.to_string())
            .header(CONTENT_TYPE, "application/json")
            .body(body.to_string())
            .send()
            .await?;
        tracing::info!(target: "private_diagnostics", %id, stage = "anisette_get_headers",
            peer = "local_anisette", path = "/v3/get_headers", http_status = response.status().as_u16(),
            fields = %json_shape(&body, &["identifier", "adi_pb"]));
        let response = response.error_for_status()?;

        let headers = if self.windows_adi {
            let mut data = response.json::<serde_json::Value>().await?;
            if let Some(fields) = data.as_object_mut()
                && !fields.contains_key("result")
            {
                fields.insert("result".into(), "Headers".into());
            }
            serde_json::from_value(data)?
        } else {
            response.json::<AnisetteHeaders>().await?
        };

        match headers {
            AnisetteHeaders::Headers {
                machine_id,
                one_time_password,
                routing_info,
            } => Ok(AnisetteDataResponse::Data(AnisetteData {
                machine_id,
                one_time_password,
                routing_info,
                _device_description: client_info.client_info.clone(),
                device_unique_identifier: state.get_device_id(),
                _local_user_id: hex::encode(state.get_md_lu()),
                windows_local_user_id: None,
                generated_at: SystemTime::now(),
            })),
            AnisetteHeaders::GetHeadersError { message } => {
                if message.contains("-45061") {
                    warn!("Server says anisette not provisioned");
                    return Ok(AnisetteDataResponse::IncorrectlyProvisioned);
                }
                Err(report!("Failed to get anisette headers"))
            }
        }
    }

    async fn get_state(
        &mut self,
        gs: &Arc<GrandSlam>,
        force_reset: bool,
    ) -> Result<&mut AnisetteState, Report> {
        let storage_key = if self.windows_adi {
            WINDOWS_ADI_STATE_KEY
        } else {
            ANISETTE_STATE_KEY
        };
        if force_reset {
            warn!("Resetting anisette state");
            self.state = Some(AnisetteState::new());
        } else if self.state.is_none() {
            match self.storage.retrieve_data(storage_key) {
                Ok(Some(data)) => match plist::from_bytes(&data) {
                    Ok(state) => {
                        info!(target: "private_diagnostics", id = %gs.diagnostic_id, stage = "anisette_existing_state");
                        self.state = Some(state);
                    }
                    Err(_) if self.windows_adi => {
                        bail!("Saved Windows ADI state could not be decoded");
                    }
                    Err(_) => {
                        warn!("Failed to parse existing anisette state, starting fresh");
                        self.state = Some(AnisetteState::new());
                    }
                },
                Err(_) if self.windows_adi => {
                    bail!("Failed to read saved Windows ADI state from local storage");
                }
                Err(_) | Ok(None) => {
                    info!(target: "private_diagnostics", id = %gs.diagnostic_id, stage = "anisette_no_saved_state");
                    self.state = Some(AnisetteState::new());
                }
            }
        }

        let state = self.state.as_mut().ok_or_report()?;
        let needs_provisioning = !state.is_provisioned();
        if needs_provisioning {
            info!(target: "private_diagnostics", id = %gs.diagnostic_id, stage = "anisette_provisioning_required");
            Self::provision(
                state,
                gs,
                &self.url,
                self.websocket_proxy.as_deref(),
                self.windows_adi,
            )
            .await
            .context("Failed to provision")?;
        }
        let buf = Vec::new();
        let mut writer = std::io::BufWriter::new(buf);
        plist::to_writer_xml(&mut writer, &state)?;
        self.storage
            .store_data(storage_key, &writer.into_inner()?)
            .context("Failed to save Anisette state to local storage")?;
        if needs_provisioning && self.windows_adi {
            info!("Saved new Windows ADI state");
        }

        Ok(state)
    }

    async fn provisioning_headers(state: &AnisetteState) -> Result<HeaderMap, Report> {
        let mut headers = HeaderMap::new();
        headers.insert(
            "X-Apple-I-MD-LU",
            HeaderValue::from_str(&hex::encode(state.get_md_lu()))?,
        );
        // headers.insert(
        //     "X-Apple-I-Client-Time",
        //     HeaderValue::from_str(
        //         &Utc::now()
        //             .round_subsecs(0)
        //             .format("%+")
        //             .to_string()
        //             .replace("+00:00", "Z"),
        //     )?,
        // );
        // headers.insert("X-Apple-I-TimeZone", HeaderValue::from_static("UTC"));
        // headers.insert("X-Apple-Locale", HeaderValue::from_static("en_US"));
        headers.insert(
            "X-Mme-Device-Id",
            HeaderValue::from_str(&state.get_device_id())?,
        );

        Ok(headers)
    }
    async fn provision(
        state: &mut AnisetteState,
        gs: &Arc<GrandSlam>,
        url: &str,
        proxy_url: Option<&str>,
        windows_adi: bool,
    ) -> Result<(), Report> {
        let start_provisioning = gs.get_url("midStartProvisioning")?;
        let end_provisioning = gs.get_url("midFinishProvisioning")?;

        let websocket_url = format!("{}/v3/provisioning_session", url)
            .replace("https://", "wss://")
            .replace("http://", "ws://");

        let id = gs.diagnostic_id;
        tracing::info!(target: "private_diagnostics", %id, stage = "anisette_socket_connect",
            peer = "local_anisette", path = "/v3/provisioning_session", windows_adi);
        let mut ws = AppWebSocket::connect(&websocket_url, proxy_url)
            .await
            .map_err(|_| {
                warn!(target: "private_diagnostics", %id, stage = "anisette_socket_connect_failed",
                    peer = "local_anisette", path = "/v3/provisioning_session");
                report!("Failed to connect to provisioning socket")
            })?;
        tracing::info!(target: "private_diagnostics", %id, stage = "anisette_socket_connected",
            peer = "local_anisette", http_status = 101);

        loop {
            #[cfg(not(feature = "wasm"))]
            let incoming = tokio::time::timeout(std::time::Duration::from_secs(60), ws.next())
                .await
                .context("Timed out waiting for local Anisette")?;
            #[cfg(feature = "wasm")]
            let incoming = ws.next().await;
            let msg = incoming.ok_or_else(|| report!("Provisioning socket ended"))??;
            let text = match msg {
                WsMessage::Close => bail!("Provisioning socket closed unexpectedly"),
                WsMessage::Text(t) => t,
            };
            let json: serde_json::Value = serde_json::from_str(&text)
                .map_err(|_| report!("Invalid Anisette provisioning response"))?;
            let kind = json
                .get("result")
                .and_then(|value| value.as_str())
                .unwrap_or_default();
            let stage = match kind {
                "GiveIdentifier" => "anisette_requested_identifier",
                "GiveStartProvisioningData" => "anisette_requested_spim",
                "GiveEndProvisioningData" => "anisette_returned_cpim",
                "ProvisioningSuccess" => "anisette_returned_adi",
                "Timeout" => "anisette_timeout",
                _ => "anisette_error",
            };
            let server_id = json
                .get("diagnostic_id")
                .and_then(|value| value.as_str())
                .and_then(|value| Uuid::parse_str(value).ok())
                .filter(|value| value.get_version() == Some(uuid::Version::Random));
            tracing::info!(target: "private_diagnostics", %id, stage, ?server_id,
                fields = %json_shape(&json, &["cpim", "adi_pb"]));
            let provision_msg: ProvisioningMessage = serde_json::from_value(json)
                .map_err(|_| report!("Unexpected Anisette provisioning fields"))?;

            match provision_msg {
                ProvisioningMessage::GiveIdentifier => {
                    let body = serde_json::json!({
                        "identifier": BASE64_STANDARD.encode(state.keychain_identifier),
                    });
                    send_provisioning(
                        &mut ws,
                        id,
                        "anisette_send_identifier",
                        body,
                        &["identifier"],
                    )
                    .await
                    .context("Failed to send identifier")?;
                }
                ProvisioningMessage::GiveStartProvisioningData => {
                    let body = plist!(dict {
                        "Header": {},
                        "Request": {}
                    });

                    let response = gs
                        .plist_request(
                            &start_provisioning,
                            &body,
                            Some(Self::provisioning_headers(state).await?),
                            None,
                        )
                        .await
                        .context("Failed to send start provisioning request")?;

                    let spim = response
                        .get_str("spim")
                        .context("Start provisioning response missing spim")?;

                    let body = serde_json::json!({"spim": spim});
                    send_provisioning(&mut ws, id, "anisette_send_spim", body, &["spim"])
                        .await
                        .context("Failed to send start provisioning data")?;
                }
                ProvisioningMessage::GiveEndProvisioningData { cpim } => {
                    let body = plist!(dict {
                        "Header": {},
                        "Request": {
                            "cpim": cpim,
                        }
                    });

                    let (response, response_headers) = gs
                        .plist_request_with_headers(
                            &end_provisioning,
                            &body,
                            Some(Self::provisioning_headers(state).await?),
                            None,
                        )
                        .await
                        .context("Failed to send end provisioning request")?;

                    let mut finish_data = serde_json::json!({
                        "ptm": response
                            .get_str("ptm")
                            .context("End provisioning response missing ptm")?,
                        "tk": response
                            .get_str("tk")
                            .context("End provisioning response missing tk")?,
                    });
                    if windows_adi {
                        let routing = [ROUTING_HEADER, "routing-info"]
                            .iter()
                            .find_map(|key| {
                                let value = response.get(*key)?;
                                value
                                    .as_unsigned_integer()
                                    .or_else(|| value.as_string()?.parse::<u64>().ok())
                            })
                            .or_else(|| {
                                response_headers
                                    .get(ROUTING_HEADER)?
                                    .to_str()
                                    .ok()?
                                    .parse()
                                    .ok()
                            })
                            .filter(|routing| *routing != 0)
                            .context("Apple response omitted valid Windows ADI routing info")?;
                        finish_data[ROUTING_HEADER] = routing.to_string().into();
                    }
                    send_provisioning(
                        &mut ws,
                        id,
                        "anisette_send_finish",
                        finish_data,
                        &["ptm", "tk", ROUTING_HEADER],
                    )
                    .await
                    .context("Failed to send start provisioning data")?;
                }
                ProvisioningMessage::ProvisioningSuccess { adi_pb } => {
                    state.adi_pb = Some(BASE64_STANDARD.decode(adi_pb)?);
                    ws.close().await?;
                    info!("Provisioning successful");
                    break;
                }
                ProvisioningMessage::ProvisioningError => {
                    bail!("Anisette server reported a provisioning error");
                }
                ProvisioningMessage::Timeout => bail!("Anisette provisioning timed out"),
                ProvisioningMessage::InvalidIdentifier => {
                    bail!("Anisette provisioning failed: invalid identifier")
                }
                ProvisioningMessage::StartProvisioningError => {
                    bail!("Anisette provisioning failed: start provisioning error");
                }
                ProvisioningMessage::EndProvisioningError => {
                    bail!("Anisette provisioning failed: end provisioning error");
                }
            }
        }

        Ok(())
    }
}

fn json_shape(value: &serde_json::Value, fields: &[&str]) -> String {
    fields
        .iter()
        .map(|&key| match value.get(key) {
            Some(serde_json::Value::String(text)) => format!("{key}=string:{}", text.len()),
            Some(_) => format!("{key}=other"),
            None => format!("{key}=absent"),
        })
        .collect::<Vec<_>>()
        .join(" ")
}

async fn send_provisioning(
    socket: &mut AppWebSocket,
    id: Uuid,
    stage: &'static str,
    body: serde_json::Value,
    fields: &[&str],
) -> Result<(), Report> {
    tracing::info!(target: "private_diagnostics", %id, stage, fields = %json_shape(&body, fields));
    socket.send_text(body.to_string()).await
}

#[derive(Deserialize)]
#[serde(tag = "result")]
enum ProvisioningMessage {
    GiveIdentifier,
    GiveStartProvisioningData,
    GiveEndProvisioningData { cpim: String },
    ProvisioningSuccess { adi_pb: String },
    ProvisioningError,
    Timeout,
    InvalidIdentifier,
    StartProvisioningError,
    EndProvisioningError,
}

#[derive(Deserialize)]
#[serde(tag = "result")]
enum AnisetteHeaders {
    GetHeadersError {
        message: String,
    },
    Headers {
        #[serde(rename = "X-Apple-I-MD-M")]
        machine_id: String,
        #[serde(rename = "X-Apple-I-MD")]
        one_time_password: String,
        #[serde(rename = "X-Apple-I-MD-RINFO")]
        routing_info: String,
    },
}
