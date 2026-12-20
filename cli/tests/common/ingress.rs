use serde_json::Value;

/// Return the typed configuration for the ingress listener.
pub fn ingress(config: &Value) -> &Value {
    &config["static_resources"]["listeners"]
        .as_array()
        .expect("listeners")
        .iter()
        .find(|listener| listener["name"] == "ingress")
        .expect("ingress listener")["filter_chains"][0]["filters"][0]["typed_config"]
}
