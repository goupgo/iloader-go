use plist::{Dictionary, Value};
use reqwest::{Request, Response, Url, header::HeaderMap};
use reqwest_middleware::{Middleware, Next};
use tracing::{info, warn};
use uuid::Uuid;

pub(super) struct AppleTransport {
    pub(super) id: Uuid,
}

fn allowed_apple_url(url: &Url) -> bool {
    url.scheme() == "https"
        && matches!(
            url.host_str(),
            Some("gsa.apple.com" | "developerservices2.apple.com")
        )
        && url.port_or_known_default() == Some(443)
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
}

fn path_label(url: &Url) -> &str {
    const PATHS: &[&str] = &[
        "/grandslam/GsService2/lookup",
        "/grandslam/GsService2",
        "/grandslam/MidService/startMachineProvisioning",
        "/grandslam/MidService/finishMachineProvisioning",
        "/auth",
        "/auth/verify/trusteddevice",
        "/auth/verify/trusteddevice/securitycode",
        "/auth/verify/phone",
        "/auth/verify/phone/securitycode",
    ];
    if PATHS.contains(&url.path()) {
        return url.path();
    }
    if url.host_str() == Some("developerservices2.apple.com") {
        let mut segments = url.path().split('/');
        if matches!(
            segments.next_back(),
            Some(
                "listTeams.action"
                    | "listAllDevelopmentCerts.action"
                    | "submitDevelopmentCSR.action"
                    | "revokeDevelopmentCert.action"
                    | "listDevices.action"
                    | "addDevice.action"
                    | "listAppIds.action"
                    | "addAppId.action"
                    | "updateAppId.action"
                    | "deleteAppId.action"
                    | "downloadTeamProvisioningProfile.action"
                    | "listApplicationGroups.action"
                    | "addApplicationGroup.action"
                    | "assignApplicationGroupToAppId.action"
            )
        ) {
            return url.path().rsplit('/').next().unwrap_or("<filtered>");
        }
    }
    "<filtered>"
}

fn header_shape(headers: &HeaderMap) -> String {
    [
        "x-mme-client-info",
        "user-agent",
        "x-xcode-version",
        "x-apple-app-info",
        "x-apple-i-md-lu",
        "x-mme-device-id",
        "x-apple-i-client-time",
        "x-apple-i-timezone",
        "x-apple-locale",
        "x-apple-i-md",
        "x-apple-i-md-m",
        "x-apple-i-md-rinfo",
        "x-apple-identity-token",
        "security-code",
        "x-apple-gs-token",
        "x-apple-i-identity-id",
    ]
    .iter()
    .map(|&key| match headers.get(key) {
        Some(value) => format!("{key}=bytes:{}", value.as_bytes().len()),
        None => format!("{key}=absent"),
    })
    .collect::<Vec<_>>()
    .join(" ")
}

fn plist_fields(dict: Option<&Dictionary>, names: &[&str]) -> String {
    names
        .iter()
        .map(|&name| {
            let kind = match dict.and_then(|dict| dict.get(name)) {
                Some(Value::String(value)) => format!("string:{}", value.len()),
                Some(Value::Data(value)) => format!("data:{}", value.len()),
                Some(Value::Dictionary(value)) => format!("dictionary:{}", value.len()),
                Some(Value::Array(value)) => format!("array:{}", value.len()),
                Some(Value::Boolean(_)) => "boolean".to_owned(),
                Some(Value::Integer(_)) => "integer".to_owned(),
                Some(_) => "other".to_owned(),
                None => "absent".to_owned(),
            };
            format!("{name}={kind}")
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn request_shape(request: &Request) -> String {
    let Some(bytes) = request.body().and_then(|body| body.as_bytes()) else {
        return "body=absent_or_stream".to_owned();
    };
    if bytes.len() > 64 * 1024 {
        return format!("body_bytes={}", bytes.len());
    }
    if let Ok(dict) = plist::from_bytes::<Dictionary>(bytes) {
        let payload = dict.get("Request").and_then(Value::as_dictionary);
        // Field names are fixed here. Even dictionary keys supplied by the peer are untrusted.
        return format!(
            "plist {} Request.{}",
            plist_fields(
                Some(&dict),
                &["Header", "Request", "csr", "appIdId", "deviceNumber"]
            ),
            plist_fields(
                payload,
                &[
                    "cpim", "o", "u", "A2k", "M1", "c", "cpd", "t", "checksum", "app"
                ]
            ),
        );
    }
    if let Ok(json) = serde_json::from_slice::<serde_json::Value>(bytes) {
        return format!(
            "json phoneNumber_object={} securityCode_object={} mode_string={}",
            json.get("phoneNumber").is_some_and(|v| v.is_object()),
            json.get("securityCode").is_some_and(|v| v.is_object()),
            json.get("mode").is_some_and(|v| v.is_string()),
        );
    }
    format!("body_bytes={}", bytes.len())
}

#[async_trait::async_trait]
impl Middleware for AppleTransport {
    async fn handle(
        &self,
        request: Request,
        extensions: &mut http::Extensions,
        next: Next<'_>,
    ) -> reqwest_middleware::Result<Response> {
        if !allowed_apple_url(request.url()) {
            warn!(target: "private_diagnostics", id = %self.id, stage = "apple_destination_rejected");
            return Err(reqwest_middleware::Error::middleware(
                std::io::Error::other(
                    "Apple authentication requires a direct HTTPS connection to an approved Apple host",
                ),
            ));
        }
        let host = request.url().host_str().unwrap_or_default().to_owned();
        let path = path_label(request.url()).to_owned();
        info!(target: "private_diagnostics", id = %self.id, stage = "apple_request",
            %host, %path, method = %request.method(), headers = %header_shape(request.headers()),
            fields = %request_shape(&request));
        match next.run(request, extensions).await {
            Ok(response) => {
                info!(target: "private_diagnostics", id = %self.id, stage = "apple_response",
                    %host, %path, tls = "verified", http_status = response.status().as_u16());
                if response.status().is_redirection() {
                    return Err(reqwest_middleware::Error::middleware(
                        std::io::Error::other("Apple redirect blocked"),
                    ));
                }
                Ok(response)
            }
            Err(error) => {
                let tls = match &error {
                    reqwest_middleware::Error::Reqwest(err) if err.is_connect() => {
                        "connection_not_verified"
                    }
                    _ => "no_http_response",
                };
                warn!(target: "private_diagnostics", id = %self.id, stage = "apple_transport_error",
                    %host, %path, tls);
                Err(reqwest_middleware::Error::middleware(
                    std::io::Error::other(
                        "Apple HTTPS request failed before a response was received",
                    ),
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_direct_apple_https_is_allowed() {
        for (url, allowed) in [
            ("https://gsa.apple.com/auth", true),
            ("https://developerservices2.apple.com/", true),
            ("http://gsa.apple.com/", false),
            ("https://gsa.apple.com.example.test/", false),
            ("https://name:secret@gsa.apple.com/", false),
            ("https://gsa.apple.com:8080/", false),
            ("https://127.0.0.1/", false),
        ] {
            assert_eq!(allowed_apple_url(&Url::parse(url).unwrap()), allowed);
        }
    }

    #[test]
    fn metadata_excludes_fake_secrets_and_unknown_paths() {
        let url = Url::parse("https://gsa.apple.com/fake-token?q=fake-session").unwrap();
        let mut request = Request::new(reqwest::Method::POST, url);
        request
            .headers_mut()
            .insert("security-code", "123456".parse().unwrap());
        request
            .headers_mut()
            .insert("cookie", "fake-session".parse().unwrap());
        *request.body_mut() = Some(
            br#"<plist version="1.0"><dict><key>Request</key><dict>
          <key>u</key><string>fake-id@example.test</string>
          <key>cpim</key><string>fake-blob</string>
          <key>fake-key</key><string>fake-password</string>
        </dict></dict></plist>"#
                .to_vec()
                .into(),
        );
        assert_eq!(path_label(request.url()), "<filtered>");
        let shape = request_shape(&request);
        assert!(shape.contains("cpim=string:9"));
        assert!(!shape.contains("fake"));
        let headers = header_shape(request.headers());
        assert!(headers.contains("security-code=bytes:6"));
        assert!(!headers.contains("123456"));
        assert!(!headers.contains("cookie"));
        assert!(!headers.contains("fake"));
    }
}
