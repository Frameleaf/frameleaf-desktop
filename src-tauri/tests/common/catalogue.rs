//! The server's catalogue, as the desktop receives it from the server, for tests that need a real profile.
use frameleaf_desktop::model_catalogue::ApprovedProfile;
use serde_json::Value;

/// The profile a server would serve for this model, configuration and runtime, if it has one.
pub fn approved_profile(
    model_name: &str,
    entries: &Value,
    runtime_source_revision: &str,
    provider: &str,
) -> Result<Option<ApprovedProfile>, String> {
    let catalogue: Value =
        serde_json::from_str(include_str!("../../../runtime/model-catalogue.json")).unwrap();
    let fixtures = catalogue.get("fixtures").and_then(Value::as_object);
    catalogue["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| {
            p["modelName"] == model_name
                && p["spec"]["entries"] == *entries
                && p["runtimeSourceRevision"] == runtime_source_revision
                && p["spec"]["provider"] == provider
        })
        .map(|p| {
            let mut hydrated = p.clone();
            if let Some(obj) = hydrated.as_object_mut() {
                if !obj.contains_key("fixtureBase64") {
                    if let Some(hash) = obj
                        .get("spec")
                        .and_then(|s| s.get("fixtureSha256"))
                        .and_then(Value::as_str)
                    {
                        if let Some(encoded) = fixtures.and_then(|map| map.get(hash)) {
                            obj.insert("fixtureBase64".into(), encoded.clone());
                        }
                    }
                }
            }
            ApprovedProfile::from_served(&hydrated)
        })
        .transpose()
}
