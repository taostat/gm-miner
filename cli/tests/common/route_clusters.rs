#[path = "ingress.rs"]
mod ingress;

use serde_json::Value;

/// Return the clusters selected by routes on the ingress listener.
pub fn route_clusters(config: &Value) -> Vec<String> {
    ingress::ingress(config)["route_config"]["virtual_hosts"][0]["routes"]
        .as_array()
        .expect("routes")
        .iter()
        .filter_map(|route| route["route"]["cluster"].as_str().map(str::to_owned))
        .collect()
}
