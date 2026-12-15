//! The Enterprise Edition's license: a small JSON document signed with SLH-DSA-SHA2-256s and verified offline,
//! with no call home. This is the license key functionality that the Elastic License 2.0 protects (ee/LICENSE,
//! "Limitations").

use gate0_core::slhdsa::{
    KEY_TYPE_SLH_DSA_256S, sign_slh_dsa_with_context, verify_slh_dsa_with_context,
};
use gate0_core::util::{compute_sha256_hex, decode_base64url};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const LICENSE_FILE_ENV: &str = "GATE0_LICENSE_FILE";
pub const EVERY_FEATURE: &str = "*";
const LICENSE_MESSAGE_DOMAIN: &str = "gate0-license-v1";
const LICENSE_SIGNATURE_CONTEXT: &[u8] = b"gate0-license-v1";
const MAXIMUM_LICENSE_FILE_BYTES: u64 = 64 * 1024;
const LICENSE_PUBLIC_KEY_BYTES: usize = 64;
const LICENSE_SIGNATURE_BYTES: usize = 29_792;

// *SECURITY*  -  A license counts only when a key in this list signed it, by the kid the license names. The vendor
// generated this SLH-DSA-SHA2-256s key with `gate0-license keygen` and keeps its secret offline; a new key is added here as
// another pair in a release, so licenses already issued keep the kid they name.
pub const TRUSTED_LICENSE_PUBLIC_KEYS: &[(&str, &str)] = &[(
    "license-647c26bed640258f",
    "Mht-ccQqjGowO2AMDXXRoDUSUDxWAO_X-6OfgQ1sTpci-sCzamU5X9ycDAl2jWydU6_MlUc1cRmmo9zj_jTmwg",
)];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LicenseTerms {
    pub license_id: String,
    // Names the signing key, so the key can rotate and the verifier picks the right one.
    pub kid: String,
    pub customer: String,
    pub features: Vec<String>,
    pub issued_at: i64,
    pub expires_at: i64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedLicense {
    license: String,
    signature: String,
}

pub enum License {
    Missing,
    Unusable { reason: String },
    Signed(LicenseTerms),
}

// The signature covers these exact bytes, so the license text is kept as the string that was signed.
pub fn compose_license_message(license_text: &str) -> String {
    format!(
        "{LICENSE_MESSAGE_DOMAIN}|{}",
        compute_sha256_hex(license_text.as_bytes())
    )
}

// The kid names one signing key: the same string the vendor pastes next to its public key.
pub fn license_kid(public_key_base64url: &str) -> String {
    let digest =
        compute_sha256_hex(format!("{LICENSE_MESSAGE_DOMAIN}|{public_key_base64url}").as_bytes());
    format!("license-{}", &digest[..16])
}

// The secret is the vendor key file's stored SLH-DSA-SHA2-256s secret; another type is refused.
pub fn sign_license(stored_secret: &str, terms: &LicenseTerms) -> Result<String, String> {
    if !stored_secret.starts_with(&format!("{KEY_TYPE_SLH_DSA_256S}:")) {
        return Err(format!(
            "a license is signed with an {KEY_TYPE_SLH_DSA_256S} key"
        ));
    }
    let license_text = serde_json::to_string(terms).expect("license terms always serialize");
    let message = compose_license_message(&license_text);
    let signature =
        sign_slh_dsa_with_context(stored_secret, message.as_bytes(), LICENSE_SIGNATURE_CONTEXT)?;
    Ok(serde_json::to_string_pretty(&SignedLicense {
        license: license_text,
        signature,
    })
    .expect("a signed license always serializes"))
}

pub fn verify_license_file(
    file_text: &str,
    trusted_public_keys: &[(&str, &str)],
) -> Result<LicenseTerms, String> {
    let signed: SignedLicense = serde_json::from_str(file_text)
        .map_err(|error| format!("the license file is not a gate0 license ({error})"))?;
    let terms: LicenseTerms = serde_json::from_str(&signed.license).map_err(|error| format!("the signed license has unknown terms ({error}); this build may be older than the license"))?;
    let Some((_, public_key)) = trusted_public_keys
        .iter()
        .find(|(kid, _)| kid == &terms.kid)
    else {
        return Err(format!(
            "the license names signing key {:?}, which this build does not trust",
            terms.kid
        ));
    };
    let is_public_key_shaped =
        decode_base64url(public_key).is_some_and(|bytes| bytes.len() == LICENSE_PUBLIC_KEY_BYTES);
    if !is_public_key_shaped {
        return Err(format!(
            "the trusted license public key is not a {LICENSE_PUBLIC_KEY_BYTES}-byte base64url value"
        ));
    }
    let is_signature_shaped = decode_base64url(&signed.signature)
        .is_some_and(|bytes| bytes.len() == LICENSE_SIGNATURE_BYTES);
    if !is_signature_shaped {
        return Err(format!(
            "the license signature is not a {LICENSE_SIGNATURE_BYTES}-byte base64url value"
        ));
    }
    let message = compose_license_message(&signed.license);
    if !verify_slh_dsa_with_context(
        KEY_TYPE_SLH_DSA_256S,
        public_key,
        message.as_bytes(),
        &signed.signature,
        LICENSE_SIGNATURE_CONTEXT,
    ) {
        return Err("the license file's signature does not match gate0's license key".to_string());
    }
    Ok(terms)
}

pub fn load_license_from_environment() -> License {
    let Ok(path) = std::env::var(LICENSE_FILE_ENV) else {
        return License::Missing;
    };
    if path.is_empty() {
        return License::Missing;
    }

    let file_size = match std::fs::metadata(&path) {
        Ok(metadata) => metadata.len(),
        Err(error) => {
            return License::Unusable {
                reason: format!("cannot read the license file {path}: {error}"),
            };
        }
    };
    if file_size > MAXIMUM_LICENSE_FILE_BYTES {
        return License::Unusable {
            reason: format!(
                "the license file {path} has {file_size} bytes; a gate0 license has at most {MAXIMUM_LICENSE_FILE_BYTES}"
            ),
        };
    }

    let verified = std::fs::read_to_string(&path)
        .map_err(|error| format!("cannot read the license file {path}: {error}"))
        .and_then(|file_text| verify_license_file(&file_text, TRUSTED_LICENSE_PUBLIC_KEYS));
    match verified {
        Ok(terms) => License::Signed(terms),
        Err(reason) => License::Unusable { reason },
    }
}

impl License {
    // *SECURITY*  -  Only enterprise features ask this. The core's allow and deny path never does, so no license can close it.
    pub fn is_feature_licensed(&self, feature_name: &str, now_seconds: i64) -> bool {
        let License::Signed(terms) = self else {
            return false;
        };
        let is_expired = now_seconds >= terms.expires_at;
        if is_expired {
            return false;
        }

        terms.features.iter().any(|licensed_feature| {
            licensed_feature == EVERY_FEATURE || licensed_feature == feature_name
        })
    }

    pub fn describe(&self, now_seconds: i64) -> Value {
        match self {
            License::Missing => {
                json!({ "state": "missing", "explanation": format!("No license file. Set {LICENSE_FILE_ENV} to the file you received to turn the Enterprise features on. The core works without one.") })
            }
            License::Unusable { reason } => {
                json!({ "state": "invalid", "explanation": format!("The license cannot be used: {reason}. The Enterprise features are off, and the core keeps working.") })
            }
            License::Signed(terms) => {
                let is_expired = now_seconds >= terms.expires_at;
                let explanation = if is_expired {
                    "The license has expired. The Enterprise features are off, and the core keeps working."
                } else {
                    "The license is valid."
                };
                json!({ "state": if is_expired { "expired" } else { "valid" }, "explanation": explanation, "license_id": terms.license_id, "kid": terms.kid, "customer": terms.customer, "features": terms.features, "issued_at": terms.issued_at, "expires_at": terms.expires_at })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gate0_core::slhdsa::generate_slh_dsa_key;

    const NOW: i64 = 1_764_160_000;

    fn vendor_key() -> (String, String) {
        let generated =
            generate_slh_dsa_key(KEY_TYPE_SLH_DSA_256S).expect("the license type generates");
        (generated.public_key, generated.stored_secret)
    }

    fn compose_terms(kid: &str, features: &[&str], expires_at: i64) -> LicenseTerms {
        LicenseTerms {
            license_id: "lic-test".to_string(),
            kid: kid.to_string(),
            customer: "Example GmbH".to_string(),
            features: features.iter().map(|feature| feature.to_string()).collect(),
            issued_at: NOW - 60,
            expires_at,
        }
    }

    #[test]
    fn a_license_is_accepted_only_with_a_trusted_signature_over_its_exact_text() {
        let (vendor_public_key, vendor_secret_key) = vendor_key();
        let kid = license_kid(&vendor_public_key);
        let (other_public_key, _) = vendor_key();
        let terms = compose_terms(&kid, &["decoys"], NOW + 3600);
        let file_text = sign_license(&vendor_secret_key, &terms).expect("the vendor key signs");
        let trusted = [(kid.as_str(), vendor_public_key.as_str())];

        assert_eq!(
            verify_license_file(&file_text, &trusted),
            Ok(terms),
            "a license signed by the trusted key must verify to its terms"
        );
        assert!(
            verify_license_file(
                &file_text,
                &[(
                    license_kid(&other_public_key).as_str(),
                    other_public_key.as_str()
                )]
            )
            .is_err(),
            "a license signed by another key must be refused"
        );
        assert!(
            verify_license_file(&file_text.replace("Example GmbH", "Another GmbH"), &trusted)
                .is_err(),
            "a license whose text changed after signing must be refused"
        );
        assert!(
            verify_license_file("{\"license\":\"{}\"}", &trusted).is_err(),
            "a file without a signature must be refused"
        );
        assert!(
            verify_license_file(&file_text, &[]).is_err(),
            "an empty trusted list must refuse every license"
        );
    }

    // *SECURITY*  -  A pasted pair must hold together: a kid that is not its key's would make a license name one key and
    // be checked against another.
    #[test]
    fn every_trusted_license_key_is_a_256s_public_key_under_its_own_kid() {
        assert!(
            !TRUSTED_LICENSE_PUBLIC_KEYS.is_empty(),
            "a release build must trust the vendor's license key"
        );
        for (kid, public_key) in TRUSTED_LICENSE_PUBLIC_KEYS {
            assert_eq!(
                *kid,
                license_kid(public_key),
                "the kid of {public_key} must be derived from it"
            );
            assert_eq!(
                decode_base64url(public_key).map(|bytes| bytes.len()),
                Some(LICENSE_PUBLIC_KEY_BYTES),
                "{kid} must be a {LICENSE_PUBLIC_KEY_BYTES}-byte base64url public key"
            );
        }
    }

    #[test]
    fn a_license_names_the_key_that_signed_it() {
        let (vendor_public_key, vendor_secret_key) = vendor_key();
        let kid = license_kid(&vendor_public_key);
        let terms = compose_terms(&kid, &["*"], NOW + 3600);
        let file_text = sign_license(&vendor_secret_key, &terms).expect("the vendor key signs");
        let other_type =
            gate0_core::slhdsa::generate_slh_dsa_key(gate0_core::slhdsa::KEY_TYPE_SLH_DSA_128S)
                .expect("a 128s key generates");
        assert!(
            sign_license(&other_type.stored_secret, &terms).is_err(),
            "a license is signed only with an SLH-DSA-SHA2-256s key"
        );
        let error = verify_license_file(
            &file_text,
            &[("license-someoneelse", vendor_public_key.as_str())],
        )
        .expect_err("a license must be matched by the kid it names, not by whichever key is tried");
        assert!(error.contains("does not trust"), "{error}");
    }

    #[test]
    fn features_are_on_only_while_a_signed_license_names_them_and_has_not_expired() {
        let named = License::Signed(compose_terms(
            "license-test",
            &["decoys", "team_routing"],
            NOW + 3600,
        ));
        assert!(
            named.is_feature_licensed("decoys", NOW),
            "a named feature must be on before the expiry"
        );
        assert!(
            !named.is_feature_licensed("company_login", NOW),
            "a feature the license does not name must stay off"
        );
        assert!(
            !named.is_feature_licensed("decoys", NOW + 3600),
            "every feature must turn off at the expiry"
        );
        assert_eq!(
            named.describe(NOW + 3600)["state"],
            "expired",
            "an expired license must say so"
        );

        let every = License::Signed(compose_terms("license-test", &[EVERY_FEATURE], NOW + 3600));
        assert!(
            every.is_feature_licensed("company_login", NOW),
            "the wildcard must license every feature"
        );

        assert!(
            !License::Missing.is_feature_licensed("decoys", NOW),
            "without a license every feature must be off"
        );
        assert!(
            !License::Unusable {
                reason: "bad signature".to_string()
            }
            .is_feature_licensed("decoys", NOW),
            "an unusable license must turn nothing on"
        );
        assert_eq!(
            License::Missing.describe(NOW)["state"],
            "missing",
            "a missing license must be described as missing, not as an error"
        );
    }
}
