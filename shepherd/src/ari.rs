//! ACME Renewal Information (RFC 9773) support: computing a certificate's
//! `certID`, fetching its suggested renewal window, and deciding when a
//! managed cert should actually be renewed.
//!
//! <https://datatracker.ietf.org/doc/html/rfc9773>

use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use x509_parser::extensions::ParsedExtension;
use x509_parser::prelude::{FromDer, X509Certificate};

/// Computes the ACME Renewal Information (RFC 9773) `certID` for a leaf certificate:
/// `base64url(AKI keyIdentifier) + "." + base64url(serial number)`.
///
/// <https://datatracker.ietf.org/doc/html/rfc9773#section-4.1>
pub fn compute_cert_id(leaf_der: &[u8]) -> Result<String> {
    let (_, cert) = X509Certificate::from_der(leaf_der)
        .map_err(|e| anyhow!("failed to parse leaf certificate: {e}"))?;

    let aki = cert
        .extensions()
        .iter()
        .find_map(|ext| match ext.parsed_extension() {
            ParsedExtension::AuthorityKeyIdentifier(aki) => Some(aki),
            _ => None,
        })
        .context("leaf certificate has no Authority Key Identifier extension")?;

    let key_id = aki
        .key_identifier
        .as_ref()
        .context("Authority Key Identifier extension has no keyIdentifier field")?;

    Ok(format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(key_id.0),
        URL_SAFE_NO_PAD.encode(cert.raw_serial()),
    ))
}

#[cfg(test)]
mod tests {
    use rcgen::{
        BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType, IsCa,
        KeyIdMethod, SerialNumber,
    };

    fn make_dn(cn: &str) -> DistinguishedName {
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, cn);
        dn
    }

    fn issue_leaf(aki_bytes: Vec<u8>, serial_bytes: &[u8]) -> Vec<u8> {
        let mut ca_params = CertificateParams::default();
        ca_params.distinguished_name = make_dn("Test CA");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_identifier_method = KeyIdMethod::PreSpecified(aki_bytes);
        let ca = Certificate::from_params(ca_params).expect("generating CA");

        let mut leaf_params = CertificateParams::default();
        leaf_params.distinguished_name = make_dn("leaf.example.com");
        leaf_params.serial_number = Some(SerialNumber::from_slice(serial_bytes));
        leaf_params.use_authority_key_identifier_extension = true;
        let leaf = Certificate::from_params(leaf_params).expect("generating leaf");

        leaf.serialize_der_with_signer(&ca).expect("signing leaf")
    }

    #[test]
    fn compute_cert_id_encodes_aki_and_serial_as_base64url() {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};

        let aki_bytes = vec![0xAAu8; 20];
        let serial_bytes = [0x01u8, 0x02, 0x03, 0x04, 0x05];
        let leaf_der = issue_leaf(aki_bytes.clone(), &serial_bytes);

        let cert_id = super::compute_cert_id(&leaf_der).expect("compute_cert_id should succeed");

        let expected = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(&aki_bytes),
            URL_SAFE_NO_PAD.encode(serial_bytes),
        );
        assert_eq!(cert_id, expected);
    }

    #[test]
    fn compute_cert_id_fails_without_authority_key_identifier() {
        let mut leaf_params = CertificateParams::default();
        leaf_params.distinguished_name = make_dn("no-aki.example.com");
        let leaf = Certificate::from_params(leaf_params).expect("generating leaf");
        let leaf_der = leaf.serialize_der().expect("self-signing leaf");

        assert!(super::compute_cert_id(&leaf_der).is_err());
    }
}
