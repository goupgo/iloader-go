use futures::FutureExt;
use isideload::{
    SideloadError,
    anisette::{
        AnisetteClientInfo,
        remote_v3::{ANISETTE_STATE_KEY, RemoteV3AnisetteProvider, WINDOWS_ADI_STATE_KEY},
        wine_loopback::{WINE_ANISETTE_URL, WineLoopbackProvider},
    },
    auth::apple_account::{AppleAccount, TwoFactorCallbackParams, TwoFactorCallbackResponse},
    dev::{
        app_ids::{AppIdsApi, ListAppIdsResponse},
        certificates::{CertificatesApi, DevelopmentCertificate},
        developer_session::DeveloperSession,
    },
    sideload::{
        SideloaderBuilder,
        builder::{ExtensionsBehavior, ExtensionsBehaviorSelection, MaxCertsBehavior},
        sideloader::Sideloader,
    },
    util::callbacks::{ExtensionsBehaviorCallbackBox, MaxCertsCallbackBox},
};
use keyring::Entry;
use rootcause::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::Duration;
use tauri::{AppHandle, Emitter, Listener, State, Window};
use tauri_plugin_store::StoreExt;
use tracing::info;

use crate::{
    error::AppError,
    secure_storage::create_sideloading_storage,
    sideload::{SideloaderGuard, SideloaderMutex},
};

#[tauri::command]
pub async fn login_new(
    handle: AppHandle,
    window: Window,
    sideloader_state: State<'_, SideloaderMutex>,
    email: String,
    password: String,
    anisette_server: String,
) -> Result<(), AppError> {
    let account = login(&handle, window, &email, &password, anisette_server).await?;
    let mut sideloader_guard = sideloader_state.lock().unwrap();
    *sideloader_guard = Some(account);
    Ok(())
}

#[tauri::command]
pub fn delete_account(handle: AppHandle, email: String) -> Result<(), AppError> {
    let store = handle
        .store("data.json")
        .map_err(|e| AppError::Misc(format!("Failed to get store: {:?}", e)))?;
    let mut existing_ids = store
        .get("ids")
        .unwrap_or_else(|| Value::Array(vec![]))
        .as_array()
        .cloned()
        .unwrap_or_else(std::vec::Vec::new);
    existing_ids.retain(|v| v.as_str().is_none_or(|s| s != email));
    store.set("ids", Value::Array(existing_ids));
    let pass_entry = Entry::new("iloader", &email).map_err(|e| {
        AppError::KeyringWithMessage(
            "Failed to create keyring entry for credentials".into(),
            e.to_string(),
        )
    })?;
    pass_entry.delete_credential().map_err(|e| {
        AppError::KeyringWithMessage("Failed to delete credentials".into(), e.to_string())
    })?;
    Ok(())
}

#[tauri::command]
pub fn logged_in_as(sideloader_state: State<'_, SideloaderMutex>) -> Option<String> {
    let sideloader_guard = sideloader_state.lock().unwrap();
    sideloader_guard
        .as_ref()
        .map(|account| account.get_email().to_string())
}

#[tauri::command]
pub fn invalidate_account(sideloader_state: State<'_, SideloaderMutex>) {
    let mut sideloader_guard = sideloader_state.lock().unwrap();
    *sideloader_guard = None;
}

#[tauri::command]
pub fn reset_anisette_state() -> Result<bool, AppError> {
    let mut deleted = false;
    for key in [ANISETTE_STATE_KEY, WINDOWS_ADI_STATE_KEY] {
        let entry = Entry::new("iloader", key).map_err(|e| {
            AppError::KeyringWithMessage(
                "Failed to create keyring entry for anisette".into(),
                e.to_string(),
            )
        })?;
        match entry.delete_credential() {
            Ok(_) => deleted = true,
            Err(keyring::Error::NoEntry) => {}
            Err(e) => {
                return Err(AppError::KeyringWithMessage(
                    "Failed to delete anisette state".into(),
                    e.to_string(),
                ));
            }
        }
    }
    Ok(deleted)
}

fn local_anisette_url(input: &str) -> Result<String, AppError> {
    let rejected =
        || AppError::Anisette("Enter a local Anisette URL such as http://127.0.0.1:6972".into());
    let input = input.trim().trim_end_matches('/');
    let port = input
        .strip_prefix("http://127.0.0.1:")
        .and_then(|port| port.parse::<u16>().ok())
        .filter(|port| *port != 0)
        .ok_or_else(rejected)?;
    Ok(format!("http://127.0.0.1:{port}"))
}

fn apple_auth_error_code(report: &Report) -> Option<i64> {
    report.iter_reports().find_map(|cause| {
        match cause.downcast_current_context::<SideloadError>() {
            Some(SideloadError::AuthWithMessage(code, _)) => Some(*code),
            _ => None,
        }
    })
}

fn private_sign_in_error(report: Report) -> AppError {
    match apple_auth_error_code(&report) {
        Some(-20209) => AppError::AccountLocked(
            "Apple locked this account for security reasons (-20209). Request account access at iforgot.apple.com."
                .into(),
        ),
        _ => AppError::Auth(
            "Apple sign-in failed. Open the diagnostic log for the stage and response code."
                .into(),
        ),
    }
}

fn private_developer_session_error(report: Report) -> AppError {
    let message = match apple_auth_error_code(&report) {
        Some(-80046) => {
            "Apple accepted account sign-in but refused to issue the Xcode session token (-80046). App signing has not started."
        }
        _ => {
            "Apple account sign-in completed, but iLoader could not open the developer session. Open the diagnostic log."
        }
    };
    AppError::Developer(message.into())
}

#[cfg(test)]
mod tests {
    use super::local_anisette_url;

    #[test]
    fn private_anisette_accepts_only_ipv4_loopback_and_a_port() {
        assert_eq!(
            local_anisette_url("http://127.0.0.1:6971/").unwrap(),
            "http://127.0.0.1:6971"
        );
        for url in [
            "https://ani.iloader.app",
            "http://127.0.0.1:6972/path",
            "http://127.0.0.1:6972?token=x",
            "http://127.0.0.1:6972@other.test",
            "http://127.0.0.1:0",
            "http://192.168.1.2:6972",
        ] {
            assert!(local_anisette_url(url).is_err());
        }
    }
}

async fn login(
    app: &AppHandle,
    window: Window,
    email: &str,
    password: &str,
    anisette_server: String,
) -> Result<Sideloader<MaxCertsCallbackBox, ExtensionsBehaviorCallbackBox>, AppError> {
    let tfa_closure = {
        let window_clone = window.clone();
        move |_params: TwoFactorCallbackParams| {
            let window_clone = window_clone.clone();

            async move {
                info!(target: "private_diagnostics", stage = "two_factor_prompt");
                let (tx, rx) = std::sync::mpsc::channel::<String>();
                let handler_id = window_clone.listen("2fa-recieved", move |event| {
                    let code = event.payload();
                    let _ = tx.send(code.to_string());
                });

                let result = async {
                    window_clone
                        .emit("2fa-required", ())
                        .context("Failed to emit 2fa-required event")?;
                    Ok::<_, Report>(
                        tauri::async_runtime::spawn_blocking(move || {
                            rx.recv_timeout(Duration::from_secs(120))
                        })
                        .await??,
                    )
                }
                .await;
                window_clone.unlisten(handler_id);

                let code = result?.trim_matches('"').to_string();
                Ok(TwoFactorCallbackResponse::SubmitCode(code))
            }
            .boxed()
        }
    };

    let anisette_url = local_anisette_url(&anisette_server)?;

    info!(target: "private_diagnostics", stage = "local_anisette_selected",
        peer = "local_anisette", url = %anisette_url);
    let email = email.to_lowercase();
    let builder = AppleAccount::builder(&email);
    let builder = if anisette_url == WINE_ANISETTE_URL {
        builder.anisette_provider(WineLoopbackProvider::new()?)
    } else {
        let provider = RemoteV3AnisetteProvider::default()?
            .set_storage(create_sideloading_storage(app)?)
            .set_url(&anisette_url);
        let provider = if anisette_url == "http://127.0.0.1:6971" {
            provider.use_loopback_windows_adi()?
        } else {
            provider.set_client_info_override(Some(AnisetteClientInfo {
                client_info:
                    "<MacBookPro17,1> <Mac OS X;27.2.1;26B131> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
                        .to_string(),
                user_agent: "akd/1.0 CFNetwork/3896.200.61 Darwin/27.2.0".to_string(),
            }))
        };
        builder.anisette_provider(provider)
    };

    let mut account = builder
        .err_429_retries(None)
        .login(password, Box::new(tfa_closure))
        .await
        .map_err(private_sign_in_error)?;

    info!(target: "private_diagnostics", stage = "apple_account_signed_in");

    let dev_session = DeveloperSession::from_account(&mut account)
        .await
        .map_err(private_developer_session_error)?;

    info!(target: "private_diagnostics", stage = "apple_developer_session_created");

    let max_certs_callback: MaxCertsCallbackBox =
        Box::new(move |certs: Vec<DevelopmentCertificate>| {
            let window_clone = window.clone();
            Box::pin(async move {
                let cert_infos: Vec<CertificateInfo> = certs
                    .iter()
                    .map(|cert| CertificateInfo {
                        name: cert.name.clone(),
                        certificate_id: cert.certificate_id.clone(),
                        serial_number: cert.serial_number.clone(),
                        machine_name: cert.machine_name.clone(),
                        machine_id: cert.machine_id.clone(),
                    })
                    .collect();
                window_clone.emit("max-certs-reached", cert_infos)?;

                let (tx, rx) = std::sync::mpsc::channel::<Option<Vec<String>>>();
                let handler_id = window_clone.listen("max-certs-response", move |event| {
                    let certs = event.payload();
                    let certs = serde_json::from_str::<Option<Vec<String>>>(certs).unwrap_or(None);
                    let _ = tx.send(certs);
                });

                let result = rx.recv_timeout(Duration::from_secs(300));
                window_clone.unlisten(handler_id);
                Ok(result?)
            })
        });

    // TODO: Team Selection

    let sideloader = SideloaderBuilder::new(dev_session, email.to_lowercase())
        .machine_name("iloader".into())
        .storage(create_sideloading_storage(app)?)
        .extensions_behavior(ExtensionsBehaviorSelection::Fixed(
            ExtensionsBehavior::ReuseMain,
        ))
        .max_certs_behavior(MaxCertsBehavior::Prompt(max_certs_callback))
        .build();

    Ok(sideloader)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificateInfo {
    pub name: Option<String>,
    pub certificate_id: Option<String>,
    pub serial_number: Option<String>,
    pub machine_name: Option<String>,
    pub machine_id: Option<String>,
}

#[tauri::command]
pub async fn get_certificates(
    sideloader_state: State<'_, SideloaderMutex>,
) -> Result<Vec<CertificateInfo>, AppError> {
    let mut sideloader = SideloaderGuard::take(&sideloader_state)?;

    let team = sideloader.get_mut().get_team().await?;
    let dev_session = sideloader.get_mut().get_dev_session();

    let certificates = dev_session.list_all_development_certs(&team, None).await?;

    Ok(certificates
        .into_iter()
        .map(|cert| CertificateInfo {
            name: cert.name,
            certificate_id: cert.certificate_id,
            serial_number: cert.serial_number,
            machine_name: cert.machine_name,
            machine_id: cert.machine_id,
        })
        .collect())
}

#[tauri::command]
pub async fn revoke_certificate(
    serial_number: String,
    sideloader_state: State<'_, SideloaderMutex>,
) -> Result<(), AppError> {
    let mut sideloader = SideloaderGuard::take(&sideloader_state)?;

    let team = sideloader.get_mut().get_team().await?;
    let dev_session = sideloader.get_mut().get_dev_session();

    dev_session
        .revoke_development_cert(&team, &serial_number, None)
        .await?;

    Ok(())
}

#[tauri::command]
pub async fn list_app_ids(
    sideloader_state: State<'_, SideloaderMutex>,
) -> Result<ListAppIdsResponse, AppError> {
    let mut sideloader = SideloaderGuard::take(&sideloader_state)?;

    let team = sideloader.get_mut().get_team().await?;
    let dev_session = sideloader.get_mut().get_dev_session();

    let response = dev_session.list_app_ids(&team, None).await?;

    Ok(response.clone())
}

#[tauri::command]
pub async fn delete_app_id(
    app_id_id: String,
    sideloader_state: State<'_, SideloaderMutex>,
) -> Result<(), AppError> {
    let mut sideloader = SideloaderGuard::take(&sideloader_state)?;

    let team = sideloader.get_mut().get_team().await?;
    let dev_session = sideloader.get_mut().get_dev_session();

    dev_session.delete_app_id(&team, &app_id_id, None).await?;

    Ok(())
}
