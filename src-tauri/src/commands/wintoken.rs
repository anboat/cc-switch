use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WinTokenRequest {
    pub url: String,
    pub method: String,
    pub headers: Option<HashMap<String, String>>,
    pub body: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WinTokenResponse {
    pub status: u16,
    pub status_text: String,
    pub body: String,
}

#[tauri::command(rename_all = "camelCase")]
pub async fn wintoken_request(request: WinTokenRequest) -> Result<WinTokenResponse, String> {
    let url = url::Url::parse(&request.url).map_err(|err| format!("WinToken URL 无效: {err}"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("WinToken 请求只支持 http/https 地址".to_string());
    }
    let safe_url = redact_wintoken_url(&url);

    let method = request
        .method
        .parse::<reqwest::Method>()
        .map_err(|err| format!("WinToken 请求方法无效: {err}"))?;

    let client = crate::proxy::http_client::get();
    let mut has_user_agent = false;
    let mut has_accept = false;
    let mut builder = client.request(method.clone(), url);

    if let Some(headers) = request.headers {
        for (name, value) in headers {
            if name.eq_ignore_ascii_case("host") || name.eq_ignore_ascii_case("content-length") {
                continue;
            }
            if name.eq_ignore_ascii_case("user-agent") {
                has_user_agent = true;
            }
            if name.eq_ignore_ascii_case("accept") {
                has_accept = true;
            }
            builder = builder.header(name, value);
        }
    }

    if !has_user_agent {
        builder = builder.header(
            reqwest::header::USER_AGENT,
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) CC-Switch-Dev",
        );
    }
    if !has_accept {
        builder = builder.header(reqwest::header::ACCEPT, "application/json, text/plain, */*");
    }

    if let Some(body) = request.body {
        builder = builder.body(body);
    }

    log::info!("[WinToken] {} {}", method, safe_url);
    let response = builder
        .send()
        .await
        .map_err(|err| format!("WinToken 请求失败: {err}"))?;
    let status = response.status();
    let status_text = status.canonical_reason().unwrap_or("").to_string();
    let body = response
        .text()
        .await
        .map_err(|err| format!("读取 WinToken 响应失败: {err}"))?;
    if !status.is_success() {
        log::warn!(
            "[WinToken] {} {} -> {} {} body={}",
            method,
            safe_url,
            status.as_u16(),
            status.canonical_reason().unwrap_or(""),
            redact_body_preview(&body)
        );
    }

    Ok(WinTokenResponse {
        status: status.as_u16(),
        status_text,
        body,
    })
}

fn redact_wintoken_url(url: &url::Url) -> String {
    let mut safe = url.clone();
    safe.set_query(None);
    safe.set_fragment(None);
    safe.to_string()
}

fn redact_body_preview(body: &str) -> String {
    let compact = body.split_whitespace().collect::<Vec<_>>().join(" ");
    let preview: String = compact.chars().take(160).collect();
    preview
        .replace("access_token", "access_[redacted]")
        .replace("refresh_token", "refresh_[redacted]")
        .replace("api_key", "api_[redacted]")
}
