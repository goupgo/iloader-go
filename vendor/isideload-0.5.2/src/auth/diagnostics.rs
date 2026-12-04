use plist::{Dictionary, Value};
use reqwest::{Request, Response, Url, header::HeaderMap};
use tracing::info;

const TARGET: &str = "go_diagnostics";

fn request_fields(body: &Dictionary) -> Option<&Dictionary> {
    body.get("Request")?.as_dictionary()
}

pub(super) fn stage(body: &Dictionary) -> Option<&'static str> {
    match request_fields(body)?.get("o")?.as_string()? {
        "init" => Some("init"),
        "complete" => Some("complete"),
        "apptokens" => Some("apptokens"),
        _ => None,
    }
}

pub(super) fn service(value: &str) -> &'static str {
    match value {
        "com.apple.gs.xcode.auth" => "com.apple.gs.xcode.auth",
        _ => "other",
    }
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
}

fn client_platform(client: &str) -> &'static str {
    match client
        .split('<')
        .nth(2)
        .and_then(|part| part.split(';').next())
        .unwrap_or("")
    {
        "Mac OS X" => "Mac OS X",
        "macOS" => "macOS",
        "iOS" => "iOS",
        "iPadOS" => "iPadOS",
        "Windows" => "Windows",
        "Android" => "Android",
        _ => "other",
    }
}

fn client_application(client: &str) -> &'static str {
    if client.contains("(com.apple.akd/") {
        "akd"
    } else if client.contains("(com.apple.dt.Xcode/") {
        "Xcode"
    } else {
        "other"
    }
}

fn user_agent_family(agent: &str) -> &'static str {
    match agent.split('/').next() {
        Some("akd") => "akd",
        Some("AuthKit") => "AuthKit",
        Some("AOSKit") => "AOSKit",
        Some("Xcode") => "Xcode",
        Some("iTunes") => "iTunes",
        _ => "other",
    }
}

fn content_type(value: &str) -> &'static str {
    match value {
        "text/x-xml-plist" => "text/x-xml-plist",
        "application/x-apple-plist" => "application/x-apple-plist",
        "application/xml" => "application/xml",
        "text/xml" => "text/xml",
        "application/x-xml-plist" => "application/x-xml-plist",
        "application/json" => "application/json",
        "" => "missing",
        _ => "other",
    }
}

fn endpoint(url: &Url) -> (&str, &'static str) {
    let path = match url.path() {
        "/grandslam/GsService2" => "/grandslam/GsService2",
        "/grandslam/GsService2/" => "/grandslam/GsService2/",
        _ => "other",
    };
    (url.host_str().unwrap_or("unavailable"), path)
}

fn field_type(field: Option<&Value>) -> &'static str {
    match field {
        Some(Value::Array(_)) => "array",
        Some(Value::Data(_)) => "data",
        Some(Value::Dictionary(_)) => "dictionary",
        Some(Value::String(_)) => "string",
        Some(_) => "other",
        None => "missing",
    }
}

pub(super) fn request(stage: &str, request: &Request, body: &Dictionary) {
    let headers = request.headers();
    let (host, path) = endpoint(request.url());
    let client = header(headers, "x-mme-client-info");
    let agent = header(headers, "user-agent");
    let service = request_fields(body)
        .and_then(|fields| fields.get("app"))
        .and_then(Value::as_array)
        .and_then(|apps| apps.first())
        .and_then(Value::as_string)
        .map(service)
        .unwrap_or("none");
    info!(
        target: TARGET,
        stage,
        host,
        path,
        scheme = request.url().scheme(),
        content_type = content_type(header(headers, "content-type")),
        client_platform = client_platform(client),
        client_application = client_application(client),
        client_info_bytes = client.len(),
        user_agent_family = user_agent_family(agent),
        user_agent_bytes = agent.len(),
        cfnetwork = agent.contains("CFNetwork/"),
        darwin = agent.contains("Darwin/"),
        xcode_version_header = headers.contains_key("x-xcode-version"),
        apple_app_info_header = headers.contains_key("x-apple-app-info"),
        service,
        "Apple request"
    );
    if stage == "apptokens"
        && let Some(fields) = request_fields(body)
    {
        info!(
            target: TARGET,
            stage,
            operation = "string",
            apps = field_type(fields.get("app")),
            challenge = field_type(fields.get("c")),
            checksum = field_type(fields.get("checksum")),
            client_data = field_type(fields.get("cpd")),
            user = field_type(fields.get("u")),
            session = field_type(fields.get("t")),
            "Apple request field types"
        );
    }
}

pub(super) fn transport(stage: &str, result: &Result<Response, reqwest_middleware::Error>) {
    match result {
        Ok(response) => {
            let (host, path) = endpoint(response.url());
            info!(target: TARGET, stage, host, path, http_status = response.status().as_u16(), "Apple HTTP response");
        }
        Err(_) => {
            info!(target: TARGET, stage, "Apple request failed before receiving an HTTP response")
        }
    }
}

pub(super) fn response(stage: &str, response: &Dictionary) {
    let status = response
        .get("Status")
        .and_then(Value::as_dictionary)
        .unwrap_or(response);
    let apple_code = status.get("ec").and_then(Value::as_signed_integer);
    info!(
        target: TARGET,
        stage,
        apple_code = ?apple_code,
        encrypted_token_present = response.get("et").is_some_and(|value| value.as_data().is_some()),
        "Apple plist response"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnostic_values_are_allowlisted() {
        assert_eq!(
            client_platform(
                "<MacBookPro17,1> <Mac OS X;27.2.1;26B131> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
            ),
            "Mac OS X"
        );
        assert_eq!(client_platform("<model> <SESSION_SECRET;27.2.1>"), "other");
        assert_eq!(client_application("<SESSION_SECRET>"), "other");
        assert_eq!(user_agent_family("SESSION_SECRET/1"), "other");
        assert_eq!(content_type("SESSION_SECRET"), "other");
        assert_eq!(service("SESSION_SECRET"), "other");
        assert_eq!(
            field_type(Some(&Value::String("SESSION_SECRET".into()))),
            "string"
        );
        let url = Url::parse("https://user:secret@gsa.apple.com/grandslam/GsService2?token=secret")
            .unwrap();
        assert_eq!(endpoint(&url), ("gsa.apple.com", "/grandslam/GsService2"));
    }
}
