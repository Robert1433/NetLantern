//! Asks TVs and streaming boxes for their public "about" information.

use super::http;
use crate::model::{Evidence, TvInfo, TvPlatform};
use serde_json::Value;
use std::net::Ipv4Addr;

pub fn query(ip: Ipv4Addr, e: &Evidence) -> Option<TvInfo> {
    if (e.has_port(8001) || e.has_port(8002))
        && let Some(info) = http::get(ip, 8001, "/api/v2/").and_then(|t| samsung(&t))
    {
        return Some(info);
    }
    if e.has_port(8060)
        && let Some(info) = http::get(ip, 8060, "/query/device-info").and_then(|t| roku(&t))
    {
        return Some(info);
    }
    if let Some(port) = [1925, 1926].into_iter().find(|p| e.has_port(*p))
        && let Some(info) = http::get(ip, port, "/6/system").and_then(|t| philips(&t))
    {
        return Some(info);
    }
    if e.has_port(8008) {
        return http::get(ip, 8008, "/setup/eureka_info?params=name,device_info,build_info")
            .and_then(|t| cast(&t));
    }
    None
}

fn text(value: &Value, path: &str) -> String {
    value.pointer(path).and_then(Value::as_str).unwrap_or_default().to_owned()
}

fn samsung(body: &str) -> Option<TvInfo> {
    let json: Value = serde_json::from_str(body).ok()?;
    let device = json.get("device")?;
    Some(TvInfo {
        platform: Some(TvPlatform::Samsung),
        name: text(device, "/name"),
        model: text(device, "/modelName"),
        os: text(device, "/OS"),
    })
}

fn roku(body: &str) -> Option<TvInfo> {
    let doc = roxmltree::Document::parse(body).ok()?;
    let get = |name: &str| {
        doc.descendants().find(|n| n.has_tag_name(name)).and_then(|n| n.text()).unwrap_or_default().to_owned()
    };
    Some(TvInfo {
        platform: Some(TvPlatform::Roku),
        name: get("user-device-name"),
        model: get("model-name"),
        os: format!("Roku OS {}", get("software-version")).trim().to_owned(),
    })
}

fn philips(body: &str) -> Option<TvInfo> {
    let json: Value = serde_json::from_str(body).ok()?;
    Some(TvInfo {
        platform: Some(TvPlatform::Philips),
        name: text(&json, "/name"),
        model: text(&json, "/model"),
        os: text(&json, "/os_type"),
    })
}

fn cast(body: &str) -> Option<TvInfo> {
    let json: Value = serde_json::from_str(body).ok()?;
    Some(TvInfo {
        platform: Some(TvPlatform::Chromecast),
        name: text(&json, "/name"),
        model: text(&json, "/device_info/model_name"),
        os: text(&json, "/build_info/cast_build_revision"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_samsung_and_roku() {
        let tv = samsung(r#"{"device":{"name":"Living room","modelName":"QE55","OS":"Tizen"}}"#).unwrap();
        assert_eq!((tv.name.as_str(), tv.model.as_str()), ("Living room", "QE55"));
        assert!(samsung("{}").is_none());
        let tv = roku("<device-info><model-name>Stick</model-name></device-info>").unwrap();
        assert_eq!(tv.model, "Stick");
    }
}
