//! X.509 certificates issued at test time.

use std::time::Duration;

use rsa::{
    PrivateKey, PublicKey,
    pkcs1v15::{Signature, SigningKey},
    sha2::Sha256,
};
use x509_cert::{
    TbsCertificate,
    builder::{Builder, CertificateBuilder, Result, profile::BuilderProfile},
    der::{Encode, flagset::FlagSet},
    ext::{
        Extension, ToExtension,
        pkix::{BasicConstraints, KeyUsage, KeyUsages, SubjectKeyIdentifier},
    },
    name::Name,
    serial_number::SerialNumber,
    spki::{SubjectPublicKeyInfo, SubjectPublicKeyInfoRef},
    time::Validity,
};

/// Names and role of a certificate to issue; the profiles of `x509-cert` refuse the DNIe's names.
pub struct Issue {
    pub issuer: Name,
    pub subject: Name,
    pub ca: bool,
}

impl BuilderProfile for Issue {
    fn get_issuer(&self, _: &Name) -> Name {
        self.issuer.clone()
    }

    fn get_subject(&self) -> Name {
        self.subject.clone()
    }

    fn build_extensions(
        &self,
        spk: SubjectPublicKeyInfoRef<'_>,
        _: SubjectPublicKeyInfoRef<'_>,
        tbs: &TbsCertificate,
    ) -> Result<Vec<Extension>> {
        let subject = tbs.subject();
        let mut extensions = Vec::new();
        extensions.push(SubjectKeyIdentifier::try_from(spk)?.to_extension(subject, &extensions)?);
        if self.ca {
            let constraints = BasicConstraints {
                ca: true,
                path_len_constraint: None,
            };
            extensions.push(constraints.to_extension(subject, &extensions)?);
            let usage = KeyUsage(FlagSet::from(KeyUsages::KeyCertSign) | KeyUsages::CRLSign);
            extensions.push(usage.to_extension(subject, &extensions)?);
        }
        Ok(extensions)
    }
}

impl Issue {
    /// The certificate of `key` in DER, signed by `issuer_key` and valid for an hour.
    pub fn sign(self, serial: u8, key: &PublicKey, issuer_key: &PrivateKey) -> Vec<u8> {
        CertificateBuilder::new(
            self,
            SerialNumber::from(u32::from(serial)),
            Validity::from_now(Duration::from_secs(3600)).unwrap(),
            SubjectPublicKeyInfo::from_key(key).unwrap(),
        )
        .unwrap()
        .build::<_, Signature>(&SigningKey::<Sha256>::new(issuer_key.clone()))
        .unwrap()
        .to_der()
        .unwrap()
    }
}
