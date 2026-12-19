use huginn_proxy_lib::config::{TlsConfig, TlsOptions, TlsVersion};
use huginn_proxy_lib::tls::{
    CipherSuiteName, KxGroupName, supported_cipher_suites, supported_curves, tls_build_options,
};
use tokio_rustls::rustls::SupportedProtocolVersion;
use tokio_rustls::rustls::version::{TLS12, TLS13};

/// Resolve `TlsOptions` into the effective protocol-version list the cert builder
/// receives (via the public `tls_build_options` projection).
fn resolved_versions(options: TlsOptions) -> Vec<&'static SupportedProtocolVersion> {
    let cfg = TlsConfig { options, ..Default::default() };
    tls_build_options(&cfg).protocol_versions
}

fn contains_version(
    versions: &[&'static SupportedProtocolVersion],
    want: &'static SupportedProtocolVersion,
) -> bool {
    versions.iter().any(|got| std::ptr::eq(*got, want))
}

#[test]
fn cipher_suites_reject_unknown_name_at_parse() {
    let result = toml::from_str::<TlsOptions>(
        r#"
        cipher_suites = ["INVALID_CIPHER_SUITE"]
        "#,
    );
    match result {
        Ok(_) => panic!("unknown cipher suite must fail at parse"),
        Err(err) => {
            let msg = err.to_string();
            assert!(
                msg.contains("INVALID_CIPHER_SUITE") || msg.contains("did not match"),
                "error should mention the bad value: {msg}"
            );
        }
    }
}

#[test]
fn cipher_suites_reject_empty_string_at_parse() {
    let result = toml::from_str::<TlsOptions>(
        r#"
        cipher_suites = [""]
        "#,
    );
    assert!(result.is_err(), "empty cipher suite name must fail at parse");
}

#[test]
fn curve_preferences_reject_unknown_name_at_parse() {
    let result = toml::from_str::<TlsOptions>(
        r#"
        curve_preferences = ["INVALID_CURVE"]
        "#,
    );
    match result {
        Ok(_) => panic!("unknown curve name must fail at parse"),
        Err(err) => {
            let msg = err.to_string();
            assert!(
                msg.contains("INVALID_CURVE") || msg.contains("did not match"),
                "error should mention the bad value: {msg}"
            );
        }
    }
}

#[test]
fn curve_preferences_parse_new_pq_groups_in_the_given_order() -> Result<(), toml::de::Error> {
    let options = toml::from_str::<TlsOptions>(
        r#"
        curve_preferences = ["MLKEM1024", "SECP384R1MLKEM1024", "X25519", "MLKEM768"]
        "#,
    )?;
    assert_eq!(
        options.curve_preferences,
        vec![
            KxGroupName::MlKem1024,
            KxGroupName::Secp384r1MlKem1024,
            KxGroupName::X25519,
            KxGroupName::MlKem768,
        ],
        "every listed group is kept, exactly as written: nothing added, dropped or reordered"
    );
    let cfg = TlsConfig { options, ..Default::default() };
    assert_eq!(
        tls_build_options(&cfg).curve_preferences,
        cfg.options.curve_preferences,
        "the list reaches the cert builder unchanged"
    );
    Ok(())
}

#[test]
fn curve_preferences_reject_empty_string_at_parse() {
    let result = toml::from_str::<TlsOptions>(
        r#"
        curve_preferences = [""]
        "#,
    );
    assert!(result.is_err(), "empty curve name must fail at parse");
}

#[test]
fn resolve_versions_default_is_safe_defaults() {
    // Unset means "no restriction" → empty list → provider safe defaults.
    assert!(resolved_versions(TlsOptions::default()).is_empty());
}

#[test]
fn resolve_versions_single_version_restricts() {
    let only_13 =
        resolved_versions(TlsOptions { versions: vec![TlsVersion::V1_3], ..Default::default() });
    assert_eq!(only_13.len(), 1);
    assert!(contains_version(&only_13, &TLS13));
    assert!(!contains_version(&only_13, &TLS12));

    let only_12 =
        resolved_versions(TlsOptions { versions: vec![TlsVersion::V1_2], ..Default::default() });
    assert_eq!(only_12.len(), 1);
    assert!(contains_version(&only_12, &TLS12));
}

#[test]
fn resolve_versions_both_versions_is_safe_defaults() {
    let both = resolved_versions(TlsOptions {
        versions: vec![TlsVersion::V1_2, TlsVersion::V1_3],
        ..Default::default()
    });
    assert!(both.is_empty(), "both versions == no restriction == safe defaults");
}

#[test]
fn resolve_versions_min_max_bounds() {
    // min == max == 1.3 → only 1.3.
    let pinned_13 = resolved_versions(TlsOptions {
        min_version: Some(TlsVersion::V1_3),
        max_version: Some(TlsVersion::V1_3),
        ..Default::default()
    });
    assert_eq!(pinned_13.len(), 1);
    assert!(contains_version(&pinned_13, &TLS13));

    // max = 1.2 → only 1.2.
    let capped_12 =
        resolved_versions(TlsOptions { max_version: Some(TlsVersion::V1_2), ..Default::default() });
    assert_eq!(capped_12.len(), 1);
    assert!(contains_version(&capped_12, &TLS12));

    // min = 1.3 (max defaults to 1.3) → only 1.3.
    let min_only =
        resolved_versions(TlsOptions { min_version: Some(TlsVersion::V1_3), ..Default::default() });
    assert_eq!(min_only.len(), 1);
    assert!(contains_version(&min_only, &TLS13));

    // min = 1.2 (max defaults to 1.3) → both → no restriction.
    let unbounded =
        resolved_versions(TlsOptions { min_version: Some(TlsVersion::V1_2), ..Default::default() });
    assert!(unbounded.is_empty());
}

#[test]
fn test_tls_options_default_values() {
    let options = TlsOptions::default();

    assert!(options.versions.is_empty(), "Default versions is unset (no restriction)");
    assert_eq!(
        options.resolved_versions(),
        vec![TlsVersion::V1_2, TlsVersion::V1_3],
        "Unset resolves to both supported versions"
    );
    assert!(options.min_version.is_none());
    assert!(options.max_version.is_none());
    assert_eq!(
        options.cipher_suites,
        CipherSuiteName::ALL,
        "Default cipher_suites should contain all supported suites"
    );
    assert!(
        options.curve_preferences.is_empty(),
        "Default curve_preferences should be empty so the provider defaults (incl. the \
         post-quantum hybrid) apply"
    );
}

#[test]
fn supported_curves_include_pq_hybrid_and_exclude_secp521() {
    assert!(supported_curves().contains(&"X25519MLKEM768"), "PQ hybrid must be selectable");
    assert!(
        !supported_curves().contains(&"secp521r1"),
        "secp521r1 is not an aws-lc-rs key-exchange group and must not validate"
    );
    for pq in ["SECP256R1MLKEM768", "SECP384R1MLKEM1024", "MLKEM768", "MLKEM1024"] {
        assert!(supported_curves().contains(&pq), "{pq} must be selectable");
    }
    // Consistency: the PQ hybrid validates, the dropped curve does not.
    assert!(huginn_proxy_lib::tls::is_curve_supported("X25519MLKEM768"));
    assert!(!huginn_proxy_lib::tls::is_curve_supported("secp521r1"));
    assert_eq!(KxGroupName::ALL.len(), supported_curves().len());
}

#[test]
fn supported_cipher_suites_match_the_typed_set() {
    assert_eq!(CipherSuiteName::ALL.len(), supported_cipher_suites().len());
    for (suite, name) in CipherSuiteName::ALL.iter().zip(supported_cipher_suites()) {
        assert_eq!(suite.to_string(), name);
        assert!(huginn_proxy_lib::tls::is_cipher_suite_supported(name));
    }
}
