// SPDX-License-Identifier: MPL-2.0
use super::*;

/// A definition file in the temporary directory, removed on drop.
struct DefinitionFile(PathBuf);

impl DefinitionFile {
    fn new(name: &str, bytes: &[u8]) -> Self {
        let path = std::env::temp_dir().join(format!("iv-provider-{}-{name}.toml", std::process::id()));
        std::fs::write(&path, bytes).unwrap();
        Self(path)
    }

    fn arg(&self) -> ProviderArg {
        ProviderArg::File(self.0.clone())
    }
}

impl Drop for DefinitionFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[test]
fn a_shipped_name_gives_the_shipped_text() {
    assert_eq!(
        ProviderArg::Shipped("google").definition().unwrap(),
        ProviderDefinition::shipped("google").unwrap()
    );
}

#[test]
fn a_file_of_up_to_16_kib_is_read_whole() {
    let text = "d".repeat(MAX_PROVIDER_DEFINITION_LEN);
    assert_eq!(DefinitionFile::new("longest", text.as_bytes()).arg().definition().unwrap(), text);
}

#[test]
fn an_oversized_empty_unreadable_or_non_utf8_file_is_refused_without_its_contents() {
    let over = "secretish".repeat(MAX_PROVIDER_DEFINITION_LEN / 9 + 1);
    [
        ("over", over.as_bytes(), "longer than 16384 bytes"),
        ("empty", b"", "is empty"),
        ("binary", &[0xff, b'x'], "not UTF-8"),
    ]
    .into_iter()
    .for_each(|(name, bytes, expected)| {
        let message = DefinitionFile::new(name, bytes).arg().definition().unwrap_err();
        assert!(message.contains(expected) && !message.contains("secretish"), "{message}");
    });
    let missing = ProviderArg::File("/nonexistent/acme.toml".into()).definition().unwrap_err();
    assert!(
        missing.starts_with("cannot read the provider definition /nonexistent/acme.toml"),
        "{missing}"
    );
}
