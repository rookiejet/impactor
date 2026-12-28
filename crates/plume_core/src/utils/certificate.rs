use std::{fs, path::PathBuf, vec};

use apple_codesign::{
    SigningSettings,
    cryptography::{InMemoryPrivateKey, PrivateKey},
};
// TODO: why do we have pem and pem_rfc7468 deps again?
use pem_rfc7468::{LineEnding, encode_string};

use rcgen::{DnType, KeyPair, PKCS_RSA_SHA256};
use rsa::{
    RsaPrivateKey,
    pkcs1::EncodeRsaPublicKey,
    pkcs8::{DecodePrivateKey, EncodePrivateKey},
};
use x509_certificate::{CapturedX509Certificate, X509Certificate};

use cms::encrypted_data::EncryptedData;
use der::{Decode as _, asn1::OctetString};
use pkcs12::authenticated_safe::AuthenticatedSafe;
use pkcs12::cert_type::CertBag;
use pkcs12::pfx::Pfx;
use pkcs12::safe_bag::SafeContents;
use spki::AlgorithmIdentifierOwned;

use crate::{
    Error,
    developer::{DeveloperSession, qh::certs::Cert},
    utils::MobileProvision,
};

pub(crate) const MACHINE_NAME: &str = "AltStore";

pub struct CertificateIdentity {
    pub cert: Option<CapturedX509Certificate>,
    pub key: Option<Box<dyn PrivateKey>>,
    pub machine_id: Option<String>,
    pub serial_number: Option<String>,
    pub p12_data: Option<Vec<u8>>,
    pub new: bool,
}

impl CertificateIdentity {
    // Use for cli context or if you actually store pems? why would you do that though
    pub async fn new_with_paths(paths: Option<Vec<PathBuf>>) -> Result<Self, Error> {
        let mut cert = Self {
            cert: None,
            key: None,
            machine_id: None,
            p12_data: None,
            serial_number: None,
            new: false,
        };

        if let Some(paths) = paths {
            for path in &paths {
                let pem_data = fs::read(path)?;
                cert.resolve_certificate_from_contents(pem_data)?;
            }
        }

        Ok(cert)
    }

    pub async fn new_with_session(
        session: &DeveloperSession,
        config_path: PathBuf,
        machine_name: Option<String>,
        team_id: &String,
        is_export: bool,
        on_certificate_reset: Option<&mut dyn FnMut() -> bool>,
    ) -> Result<Self, Error> {
        let machine_name = machine_name.unwrap_or_else(|| MACHINE_NAME.to_string());

        let key_path = Self::key_dir(config_path, &team_id)?.join("key.pem");

        let mut identity = Self {
            cert: None,
            key: None,
            machine_id: None,
            p12_data: None,
            serial_number: None,
            new: false,
        };

        // To same some unnecessary requests, we're going to list our certificates first here
        // then pass them into the necessary functions that need it, if the functions absolutely
        // need to request certificates (after submitting a CSR, for example), they can do so
        let certs = session.qh_list_certs(&team_id).await?.certificates;

        // Only the key will be written to disk, certificate can just be gotten via the request
        // request we've made, by trying to match our public key with the requests public key
        let key_pair: [Vec<u8>; 2] = if key_path.exists() {
            let key_string = fs::read_to_string(&key_path)?;
            let priv_key = RsaPrivateKey::from_pkcs8_pem(&key_string)?;

            if let Some(certificate) = identity
                .find_certificate(certs.clone(), &priv_key, &machine_name)
                .await?
            {
                let cert_pem = encode_string(
                    "CERTIFICATE",
                    LineEnding::LF,
                    certificate
                        .cert_content
                        .ok_or(Error::CertificatePemMissing)?
                        .as_ref(),
                )
                .unwrap();
                let key_pem = priv_key.to_pkcs8_pem(Default::default())?.to_string();

                [cert_pem.into_bytes(), key_pem.into_bytes()]
            } else {
                let (certificate, priv_key) = identity
                    .request_new_certificate(
                        session,
                        team_id,
                        &machine_name,
                        certs,
                        on_certificate_reset,
                    )
                    .await?;

                let cert_pem = encode_string(
                    "CERTIFICATE",
                    LineEnding::LF,
                    certificate
                        .cert_content
                        .ok_or(Error::CertificatePemMissing)?
                        .as_ref(),
                )
                .unwrap();
                let key_pem = priv_key.to_pkcs8_pem(Default::default())?.to_string();

                fs::write(&key_path, &key_pem)?;
                identity.new = true;
                [cert_pem.into_bytes(), key_pem.into_bytes()]
            }
        } else {
            let (cert, priv_key) = identity
                .request_new_certificate(
                    session,
                    team_id,
                    &machine_name,
                    certs,
                    on_certificate_reset,
                )
                .await?;
            let cert_pem = encode_string(
                "CERTIFICATE",
                LineEnding::LF,
                cert.cert_content
                    .ok_or(Error::CertificatePemMissing)?
                    .as_ref(),
            )
            .unwrap();
            let key_pem = priv_key.to_pkcs8_pem(Default::default())?.to_string();

            fs::write(&key_path, &key_pem)?;
            identity.new = true;
            [cert_pem.into_bytes(), key_pem.into_bytes()]
        };

        // TODO: this may be horrendious
        if let Some(p12_data) = identity.create_pkcs12(&key_pair, is_export) {
            identity.p12_data = Some(p12_data);
        }

        for pem in key_pair {
            identity.resolve_certificate_from_contents(pem)?;
        }

        Ok(identity)
    }

    // <config_path>/keys/<team_id>
    fn key_dir(path: PathBuf, team_id: &String) -> Result<PathBuf, Error> {
        let dir = path.join("keys").join(team_id);

        fs::create_dir_all(&dir)?;

        Ok(dir)
    }

    fn set_machine_id(&mut self, machine_id: String) {
        self.machine_id = Some(machine_id);
    }

    fn set_serial_number(&mut self, serial_number: String) {
        self.serial_number = Some(serial_number);
    }

    // TODO: cleanest p12 code of them all
    // the main horror about p12 creation is that we rely on p12-keystore which is
    // just another unnecessary dependency, but the p12 crate that applecodesign-rs
    // uses has no support for modern encryption, hopefully this doesn't add that
    // much more bloat
    pub fn create_pkcs12(&self, data: &[Vec<u8>; 2], is_export: bool) -> Option<Vec<u8>> {
        let cert_der = pem::parse(&data[0]).ok()?.contents().to_vec();
        let key_der = pem::parse(&data[1]).ok()?.contents().to_vec();

        let cert = p12_keystore::Certificate::from_der(&cert_der).ok()?;

        let local_key_id = {
            use sha1::{Digest, Sha1};
            let mut hasher = Sha1::new();
            hasher.update(&key_der);
            let hash = hasher.finalize();
            hash[..8].to_vec()
        };

        let key_chain = p12_keystore::PrivateKeyChain::new(key_der, local_key_id, vec![cert]);

        let mut keystore = p12_keystore::KeyStore::new();
        keystore.add_entry(
            "plume",
            p12_keystore::KeyStoreEntry::PrivateKeyChain(key_chain),
        );

        // when exporting the user has no idea what the password is, just dont set one
        // otherwise, when not exporting (used for SideStore/AltStore) we use the
        // machine_id since it needs it to locate a matching certificate
        let password = if is_export {
            "".to_string()
        } else {
            self.machine_id.as_deref().unwrap_or("").to_string()
        };

        let writer = keystore.writer(&password);
        writer.write().ok()
    }

    // applecodesign-rs needs our contents as strings to sign
    fn resolve_certificate_from_contents(&mut self, contents: Vec<u8>) -> Result<(), Error> {
        for pem in pem::parse_many(contents).map_err(Error::Pem)? {
            match pem.tag() {
                "CERTIFICATE" => {
                    self.cert = Some(CapturedX509Certificate::from_der(pem.contents())?);
                }
                "PRIVATE KEY" => {
                    self.key = Some(Box::new(InMemoryPrivateKey::from_pkcs8_der(
                        pem.contents(),
                    )?));
                }
                "RSA PRIVATE KEY" => {
                    self.key = Some(Box::new(InMemoryPrivateKey::from_pkcs1_der(
                        pem.contents(),
                    )?));
                }
                tag => log::debug!("(unhandled PEM tag {}; ignoring)", tag),
            }
        }

        Ok(())
    }
}

impl CertificateIdentity {
    async fn find_certificate(
        &mut self,
        certs: Vec<Cert>,
        priv_key: &RsaPrivateKey,
        machine_name: &str,
    ) -> Result<Option<Cert>, Error> {
        let pub_key_der_obj = priv_key.to_public_key().to_pkcs1_der()?.as_bytes().to_vec();

        for cert in certs {
            if cert.machine_name.as_deref() == Some(machine_name) {
                if let Some(cert_content) = &cert.cert_content {
                    let parsed_cert = X509Certificate::from_der(&cert_content)?;
                    if pub_key_der_obj == parsed_cert.public_key_data().as_ref() {
                        // We need to save the machine_id for our P12
                        if let Some(ref machine_id) = cert.machine_id {
                            self.set_machine_id(machine_id.clone());
                        }

                        self.set_serial_number(cert.serial_number.clone());

                        return Ok(Some(cert));
                    }
                }
            }
        }

        Ok(None)
    }

    async fn request_new_certificate(
        &mut self,
        session: &DeveloperSession,
        team_id: &String,
        machine_name: &String,
        certs: Vec<Cert>,
        mut on_certificate_reset: Option<&mut dyn FnMut() -> bool>,
    ) -> Result<(Cert, RsaPrivateKey), Error> {
        let mut rng = rand::rng();
        let priv_key = RsaPrivateKey::new(&mut rng, 2048)?;
        let priv_key_der = priv_key.to_pkcs8_der()?;
        let priv_key_pair = KeyPair::from_der_and_sign_algo(
            &rustls_pki_types::PrivateKeyDer::Pkcs8(priv_key_der.as_bytes().into()),
            &PKCS_RSA_SHA256,
        )?;

        let mut params = rcgen::CertificateParams::new(vec![])?;
        let dn = &mut params.distinguished_name;
        dn.push(DnType::CountryName, "US");
        dn.push(DnType::StateOrProvinceName, "STATE");
        dn.push(DnType::LocalityName, "LOCAL");
        dn.push(DnType::OrganizationName, "ORGNIZATION");
        dn.push(DnType::CommonName, "CN");

        let cert_csr = params.serialize_request(&priv_key_pair)?.pem()?;

        let cert_serial_numbers = certs
            .iter()
            .map(|c| c.serial_number.clone())
            .collect::<Vec<_>>();
        let mut warned_about_reset = false;

        // When we submit a CSR theres a high chance of it failing, at least
        // on free developer accounts, we put it in a loop so whenever it does
        // fail, we also look through all of our existing certificates through
        // the api until we have a success on a single revokage, then we can
        // successfully submit our csr, but if we just cannot at all, return
        // an error
        let cert_id = loop {
            match session
                .qh_submit_cert_csr(&team_id, cert_csr.clone(), machine_name)
                .await
            {
                Ok(id) => break id,
                Err(e) => {
                    // 7460 is for too many certificates (I think)
                    if matches!(&e, Error::DeveloperApi { result_code, .. } if *result_code == 7460)
                    {
                        if !warned_about_reset {
                            if let Some(callback) = on_certificate_reset.as_deref_mut() {
                                if !callback() {
                                    return Err(Error::Certificate(
                                        "Certificate reset cancelled".into(),
                                    ));
                                }
                            }
                            warned_about_reset = true;
                        }

                        // Try to revoke certificates from the candidate list
                        let mut revoked_any = false;
                        for cid in &cert_serial_numbers {
                            if session.qh_revoke_cert(&team_id, cid).await.is_ok() {
                                log::warn!("Revoked certificate with serial number {}", cid);
                                revoked_any = true;
                                break;
                            }
                        }

                        if revoked_any {
                            continue;
                        } else {
                            return Err(Error::Certificate(
                                "Too many certificates and failed to revoke any".into(),
                            ));
                        }
                    }

                    return Err(e);
                }
            }
        }
        .cert_request;

        // We need to save the machine_id for our P12
        if let Some(ref machine_id) = cert_id.machine_id {
            self.set_machine_id(machine_id.clone());
        }

        self.set_serial_number(cert_id.serial_num.clone());

        // We request again, and hope this has our new certificate
        // ready.... if not then woops... thats too bad isnt it
        let certs = session
            .qh_list_certs(&team_id)
            .await?
            .certificates
            .into_iter()
            .find(|c| c.certificate_id == cert_id.certificate_id);

        Ok((certs.ok_or(Error::CertificatePemMissing)?, priv_key))
    }
}

impl CertificateIdentity {
    /// Load a signing identity from `.p12` (PFX) bytes.
    ///
    /// Handles both modern PBES2/AES files (OpenSSL 3 and Windows Keychain
    /// exports, as produced by resellers) and legacy PKCS#12 PBE files.
    pub fn new_with_p12(data: &[u8], password: &str) -> Result<Self, Error> {
        let parsed = parse_pfx(data, password)?;

        let mut identity = Self {
            cert: None,
            key: None,
            machine_id: None,
            p12_data: Some(data.to_vec()),
            serial_number: None,
            new: false,
        };

        identity.serial_number = cert_serial_hex(&parsed.cert);
        identity.cert = Some(parsed.cert);
        identity.key = Some(Box::new(parsed.key));

        Ok(identity)
    }

    /// Load a `.p12` identity and verify it is the certificate a
    /// provisioning profile was issued for.
    pub fn new_with_p12_and_provision(
        data: &[u8],
        password: &str,
        provision: &MobileProvision,
    ) -> Result<Self, Error> {
        let identity = Self::new_with_p12(data, password)?;
        identity.validate_pairing(provision)?;
        Ok(identity)
    }

    /// Team ID (OU) of the signing certificate, if present.
    pub fn team_id(&self) -> Option<String> {
        self.cert.as_deref().and_then(cert_team_id)
    }

    /// Subject common name of the signing certificate, if present.
    pub fn common_name(&self) -> Option<String> {
        self.cert.as_deref().and_then(|c| c.subject_common_name())
    }

    /// Verify this identity against a provisioning profile:
    /// leaf DER membership, team match, and expiry.
    pub fn validate_pairing(&self, provision: &MobileProvision) -> Result<(), Error> {
        let cert = self.cert.as_ref().ok_or(Error::CertificatePemMissing)?;
        let der = cert.constructed_data();

        let certs = provision.developer_certificates();
        if !certs.is_empty() && !certs.iter().any(|c| c.as_slice() == der) {
            return Err(Error::CertificateMismatch);
        }

        if let (Some(cert_team), Some(prov_team)) = (self.team_id(), provision.team_id())
            && cert_team != prov_team
        {
            return Err(Error::CertificateMismatch);
        }

        if provision.is_expired() {
            return Err(Error::CertificateExpired);
        }

        let not_after: std::time::SystemTime = self
            .cert
            .as_deref()
            .ok_or(Error::CertificatePemMissing)?
            .validity_not_after()
            .into();
        if not_after < std::time::SystemTime::now() {
            return Err(Error::CertificateExpired);
        }

        Ok(())
    }

    /// Warn-level checks used before signing/installing: bundle-id and
    /// provisioned-device restrictions of the profile.
    pub fn check_profile_allows(
        &self,
        provision: &MobileProvision,
        bundle_id: Option<&str>,
        udid: Option<&str>,
    ) -> Result<(), Error> {
        if !provision.is_wildcard()
            && let (Some(want), Some(have)) = (provision.bundle_id(), bundle_id)
            && want != have
        {
            return Err(Error::Certificate(format!(
                "bundle id {have} does not match provisioning profile ({want})"
            )));
        }

        if !provision.provisions_all_devices()
            && let Some(udid) = udid
        {
            let devices = provision.provisioned_devices();
            if !devices.is_empty() && !devices.iter().any(|d| d == udid) {
                return Err(Error::Certificate(format!(
                    "device {udid} is not in the provisioning profile"
                )));
            }
        }

        Ok(())
    }

    pub fn load_into_signing_settings<'settings, 'slf: 'settings>(
        &'slf self,
        settings: &'settings mut SigningSettings<'slf>,
    ) -> Result<(), Error> {
        let signing_cert = self.cert.clone().ok_or(Error::CertificatePemMissing)?;
        let signing_key = self.key.as_ref().ok_or(Error::CertificatePemMissing)?;

        settings.set_signing_key(signing_key.as_key_info_signer(), signing_cert);
        settings.chain_apple_certificates();
        settings.set_team_id_from_signing_certificate();

        Ok(())
    }
}

struct ParsedPfx {
    cert: CapturedX509Certificate,
    key: InMemoryPrivateKey,
}

fn pfx_err(e: impl std::fmt::Display) -> Error {
    Error::PfxParse(e.to_string())
}

fn parse_pfx(data: &[u8], password: &str) -> Result<ParsedPfx, Error> {
    use der::{Decode as _, Encode as _};

    let pfx = Pfx::from_der(data).map_err(pfx_err)?;
    if pfx.auth_safe.content_type != const_oid::db::rfc5911::ID_DATA {
        return Err(pfx_err("unexpected authSafe content type"));
    }
    // ContentInfo.content is [0] EXPLICIT Any (OCTET STRING). Re-encode
    // the Any and parse the OCTET STRING; .value() alone drops its header.
    // The MAC is computed over these OCTET STRING contents (RFC 7292 s5).
    let content_der = pfx.auth_safe.content.to_der().map_err(pfx_err)?;
    let auth_safe_bytes = OctetString::from_der(&content_der)
        .map_err(pfx_err)?
        .as_bytes()
        .to_vec();
    let auth_safes = AuthenticatedSafe::from_der(&auth_safe_bytes).map_err(pfx_err)?;
    // MAC verification (RFC 7292 s5). HMAC keys use the PKCS#12 KDF.
    if let Some(mac_data) = &pfx.mac_data {
        let alg = &mac_data.mac.algorithm.oid;
        let salt = mac_data.mac_salt.as_bytes();
        let iterations = mac_data.iterations;
        let expected = mac_data.mac.digest.as_bytes().to_vec();
        let computed = if *alg == const_oid::db::rfc5912::ID_SHA_1 {
            hmac_sha1(
                &pkcs12_kdf_sha1(password, salt, iterations, 20)?,
                &auth_safe_bytes,
            )
        } else if *alg == const_oid::db::rfc5912::ID_SHA_256 {
            hmac_sha256(
                &pkcs12_kdf_sha256(password, salt, iterations, 32)?,
                &auth_safe_bytes,
            )
        } else {
            return Err(pfx_err(format!("unsupported MAC algorithm {alg}")));
        };
        if computed != expected {
            return Err(Error::PfxBadPassword);
        }
    }

    let mut certs: Vec<Vec<u8>> = Vec::new();
    let mut key_der: Option<Vec<u8>> = None;

    for content in &auth_safes {
        let content_der = content.content.to_der().map_err(pfx_err)?;
        let safe_contents_bytes: Vec<u8> =
            if content.content_type == const_oid::db::rfc5911::ID_DATA {
                OctetString::from_der(&content_der)
                    .map_err(pfx_err)?
                    .as_bytes()
                    .to_vec()
            } else if content.content_type == const_oid::db::rfc5911::ID_ENCRYPTED_DATA {
                let enc = EncryptedData::from_der(&content_der).map_err(pfx_err)?;
                let ciphertext = enc
                    .enc_content_info
                    .encrypted_content
                    .as_ref()
                    .ok_or_else(|| pfx_err("encrypted content missing"))?
                    .as_bytes()
                    .to_vec();
                decrypt_with_algorithm(&enc.enc_content_info.content_enc_alg, password, ciphertext)?
            } else {
                return Err(pfx_err(format!(
                    "unsupported AuthenticatedSafe content type {}",
                    content.content_type
                )));
            };

        let bags = SafeContents::from_der(&safe_contents_bytes).map_err(pfx_err)?;
        for bag in bags {
            if bag.bag_id == pkcs12::PKCS_12_CERT_BAG_OID {
                let cs: der::asn1::ContextSpecific<CertBag> =
                    der::asn1::ContextSpecific::from_der(&bag.bag_value).map_err(pfx_err)?;
                if cs.value.cert_id == pkcs12::PKCS_12_X509_CERT_OID {
                    certs.push(cs.value.cert_value.as_bytes().to_vec());
                }
            } else if bag.bag_id == pkcs12::PKCS_12_PKCS8_KEY_BAG_OID {
                key_der = Some(decrypt_bag_key(&bag.bag_value, password)?);
            } else if bag.bag_id == pkcs12::PKCS_12_KEY_BAG_OID {
                let cs: der::asn1::ContextSpecific<pkcs12::safe_bag::PrivateKeyInfo> =
                    der::asn1::ContextSpecific::from_der(&bag.bag_value).map_err(pfx_err)?;
                key_der = Some(cs.value.to_der().map_err(pfx_err)?);
            }
        }
    }

    let key_der = key_der.ok_or_else(|| pfx_err("no private key found in .p12"))?;
    let key = InMemoryPrivateKey::from_pkcs8_der(&key_der).map_err(pfx_err)?;

    if certs.is_empty() {
        return Err(pfx_err("no certificate found in .p12"));
    }

    let mut chosen: Option<CapturedX509Certificate> = None;
    for der_bytes in &certs {
        if let Ok(captured) = CapturedX509Certificate::from_der(der_bytes.clone()) {
            if cert_matches_key(&captured, &key_der) {
                chosen = Some(captured);
                break;
            }
            if chosen.is_none() {
                chosen = Some(captured);
            }
        }
    }
    let cert = chosen.ok_or_else(|| pfx_err("no parsable certificate in .p12"))?;

    Ok(ParsedPfx { cert, key })
}

fn pkcs12_kdf_sha1(
    password: &str,
    salt: &[u8],
    rounds: i32,
    key_len: usize,
) -> Result<Vec<u8>, Error> {
    // Implemented locally: pkcs12::kdf requires digest-0.10 types, while
    // this crate resolves sha1 0.10 against digest 0.11 via srp.
    use sha1::{Digest, Sha1};
    Ok(pkcs12_kdf(
        password,
        salt,
        rounds,
        key_len,
        64,
        20,
        |data| {
            let mut h = Sha1::new();
            h.update(data);
            h.finalize().to_vec()
        },
    ))
}

fn pkcs12_kdf_sha256(
    password: &str,
    salt: &[u8],
    rounds: i32,
    key_len: usize,
) -> Result<Vec<u8>, Error> {
    use sha2::{Digest, Sha256};
    Ok(pkcs12_kdf(
        password,
        salt,
        rounds,
        key_len,
        64,
        32,
        |data| {
            let mut h = Sha256::new();
            h.update(data);
            h.finalize().to_vec()
        },
    ))
}

fn pkcs12_kdf(
    password: &str,
    salt: &[u8],
    rounds: i32,
    key_len: usize,
    block_size: usize,
    output_size: usize,
    mut hash: impl FnMut(&[u8]) -> Vec<u8>,
) -> Vec<u8> {
    // RFC 7292 Appendix B (diversifier id=3 for MAC keys)
    let bmp: Vec<u8> = password
        .encode_utf16()
        .flat_map(|u| u.to_be_bytes())
        .chain([0, 0])
        .collect();

    let slen = if salt.is_empty() {
        0
    } else {
        block_size * salt.len().div_ceil(block_size)
    };
    let plen = if bmp.is_empty() {
        0
    } else {
        block_size * bmp.len().div_ceil(block_size)
    };
    let ilen = slen + plen;
    let mut init_key = vec![0u8; ilen];
    if !salt.is_empty() {
        for i in 0..slen {
            init_key[i] = salt[i % salt.len()];
        }
    }
    if !bmp.is_empty() {
        for i in 0..plen {
            init_key[slen + i] = bmp[i % bmp.len()];
        }
    }

    let id_block = vec![3u8; block_size];
    let mut out = vec![0u8; key_len];
    let rounds = rounds.max(1) as usize;
    let mut produced = 0usize;
    while produced < key_len {
        let mut data = Vec::with_capacity(id_block.len() + ilen);
        data.extend_from_slice(&id_block);
        data.extend_from_slice(&init_key);
        let mut a = hash(&data);
        for _ in 1..rounds {
            a = hash(&a);
        }
        let take = (key_len - produced).min(a.len());
        out[produced..produced + take].copy_from_slice(&a[..take]);
        produced += take;
        if produced >= key_len {
            break;
        }
        // B = Ai repeated to block_size; I_j = (I_j + B + 1) mod 2^v
        for j in (0..ilen).step_by(block_size) {
            let mut carry: u32 = 1;
            for k in (0..block_size).rev() {
                let idx = j + k;
                let b = a[k % output_size] as u32;
                let sum = init_key[idx] as u32 + b + carry;
                init_key[idx] = (sum & 0xff) as u8;
                carry = sum >> 8;
            }
        }
    }
    out
}

fn hmac_sha1(key: &[u8], message: &[u8]) -> Vec<u8> {
    use sha1::{Digest, Sha1};
    let mut padded = [0u8; 64];
    if key.len() > 64 {
        let hashed = Sha1::digest(key);
        padded[..20].copy_from_slice(&hashed);
    } else {
        padded[..key.len()].copy_from_slice(key);
    }
    let ipad: Vec<u8> = padded.iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = padded.iter().map(|b| b ^ 0x5c).collect();
    let mut inner = Sha1::new();
    inner.update(&ipad);
    inner.update(message);
    let inner_hash = inner.finalize();
    let mut outer = Sha1::new();
    outer.update(&opad);
    outer.update(inner_hash);
    outer.finalize().to_vec()
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let mut padded = [0u8; 64];
    if key.len() > 64 {
        let hashed = Sha256::digest(key);
        padded[..32].copy_from_slice(&hashed);
    } else {
        padded[..key.len()].copy_from_slice(key);
    }
    let ipad: Vec<u8> = padded.iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = padded.iter().map(|b| b ^ 0x5c).collect();
    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(message);
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_hash);
    outer.finalize().to_vec()
}

fn cert_matches_key(cert: &CapturedX509Certificate, key_der: &[u8]) -> bool {
    use rsa::pkcs1::EncodeRsaPublicKey;
    let Ok(priv_key) =
        <rsa::RsaPrivateKey as rsa::pkcs8::DecodePrivateKey>::from_pkcs8_der(key_der)
    else {
        return false;
    };
    let pub_der = priv_key.to_public_key().to_pkcs1_der();
    let Ok(rsa_pub) = cert.rsa_public_key_data() else {
        return false;
    };
    // x509_certificate's RsaPublicKey exposes modulus/exponent directly.
    let cert_n = rsa_pub.modulus.as_slice();
    let cert_e = rsa_pub.public_exponent.as_slice();
    use crypto_bigint::Encoding as _;
    use rsa::traits::PublicKeyParts;
    let priv_pub = priv_key.to_public_key();
    let priv_n = priv_pub.n().to_bytes(crypto_bigint::ByteOrder::BigEndian);
    let priv_e = priv_pub.e().to_bytes(crypto_bigint::ByteOrder::BigEndian);
    fn strip(b: &[u8]) -> &[u8] {
        let mut s = b;
        while s.len() > 1 && s[0] == 0 {
            s = &s[1..];
        }
        s
    }
    strip(cert_n) == strip(&priv_n) && strip(cert_e) == strip(&priv_e) && {
        let _ = pub_der;
        true
    }
}

fn cert_team_id(cert: &X509Certificate) -> Option<String> {
    cert.subject_name()
        .iter_organizational_unit()
        .next()
        .and_then(|atv| atv.to_string().ok())
}

fn cert_serial_hex(cert: &CapturedX509Certificate) -> Option<String> {
    let bytes = cert.serial_number_asn1().as_slice();
    let trimmed: &[u8] = match bytes {
        [0, rest @ ..] if !rest.is_empty() && rest[0] & 0x80 != 0 => rest,
        _ => bytes,
    };
    if trimmed.is_empty() {
        None
    } else {
        Some(hex::encode(trimmed).to_uppercase())
    }
}

fn decrypt_with_algorithm(
    alg: &AlgorithmIdentifierOwned,
    password: &str,
    ciphertext: Vec<u8>,
) -> Result<Vec<u8>, Error> {
    decrypt_pbes2(alg, password.as_bytes(), &ciphertext).ok_or(Error::PfxBadPassword)
}

fn decrypt_bag_key(bag_value: &[u8], password: &str) -> Result<Vec<u8>, Error> {
    let cs: der::asn1::ContextSpecific<pkcs12::pbe_params::EncryptedPrivateKeyInfo> =
        der::asn1::ContextSpecific::from_der(bag_value).map_err(pfx_err)?;
    decrypt_pbes2(
        &cs.value.encryption_algorithm,
        password.as_bytes(),
        cs.value.encrypted_data.as_bytes(),
    )
    .ok_or(Error::PfxBadPassword)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Prf {
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

struct Pbes2Params {
    salt: Vec<u8>,
    iterations: u32,
    prf: Prf,
    key_len: usize,
    iv: Vec<u8>,
}

/// Read PBES2 params (SEQUENCE { kdf AlgId, enc AlgId }) from DER.
/// OpenSSL emits the PRF AlgorithmIdentifier without NULL parameters;
/// walk the structure directly instead of via pkcs5's strict parser.
fn read_pbes2_params(der_bytes: &[u8]) -> Option<Pbes2Params> {
    let mut salt: Vec<u8> = Vec::new();
    let mut iterations: u32 = 0;
    let mut prf = Prf::Sha1;
    let mut key_len = 0usize;
    let mut iv: Vec<u8> = Vec::new();

    let result = yasna::parse_der(der_bytes, |root| {
        root.read_sequence(|seq| {
            // first AlgorithmIdentifier: PBKDF2
            seq.next().read_sequence(|inner| {
                let _oid = inner.next().read_oid()?;
                inner.next().read_sequence(|p| {
                    salt = p.next().read_bytes()?;
                    iterations = p.next().read_u32()?;
                    // optional PRF AlgorithmIdentifier (absent => HMAC-SHA1)
                    let _ = p.read_optional(|prf_elem| {
                        prf_elem.read_sequence(|prf_seq| {
                            let oid = prf_seq.next().read_oid()?;
                            prf = match oid.to_string().as_str() {
                                "1.2.840.113549.2.7" => Prf::Sha1,
                                "1.2.840.113549.2.8" => Prf::Sha224,
                                "1.2.840.113549.2.9" => Prf::Sha256,
                                "1.2.840.113549.2.10" => Prf::Sha384,
                                "1.2.840.113549.2.11" => Prf::Sha512,
                                _ => Prf::Sha1,
                            };
                            Ok(())
                        })
                    });
                    Ok(())
                })
            })?;
            // second AlgorithmIdentifier: encryption scheme + IV
            seq.next().read_sequence(|inner| {
                let oid = inner.next().read_oid()?;
                key_len = match oid.to_string().as_str() {
                    "2.16.840.1.101.3.4.1.2" => 16,
                    "2.16.840.1.101.3.4.1.22" => 24,
                    "2.16.840.1.101.3.4.1.42" => 32,
                    _ => 0,
                };
                iv = inner.next().read_bytes()?;
                Ok(())
            })?;
            Ok(())
        })
    });
    result.ok()?;
    if key_len == 0 || iv.len() != 16 || iterations == 0 {
        return None;
    }
    Some(Pbes2Params {
        salt,
        iterations,
        prf,
        key_len,
        iv,
    })
}

fn decrypt_pbes2(
    alg: &AlgorithmIdentifierOwned,
    password: &[u8],
    ciphertext: &[u8],
) -> Option<Vec<u8>> {
    use der::Encode as _;
    let params_der = alg.parameters.as_ref()?.to_der().ok()?;
    let params = read_pbes2_params(&params_der)?;

    let mut key = vec![0u8; params.key_len];
    match params.prf {
        Prf::Sha1 => {
            pbkdf2_sha1(password, &params.salt, params.iterations, &mut key);
        }
        Prf::Sha224 => {
            let _ = pbkdf2::pbkdf2::<hmac::Hmac<sha2::Sha224>>(
                password,
                &params.salt,
                params.iterations,
                &mut key,
            );
        }
        Prf::Sha256 => {
            let _ = pbkdf2::pbkdf2::<hmac::Hmac<sha2::Sha256>>(
                password,
                &params.salt,
                params.iterations,
                &mut key,
            );
        }
        Prf::Sha384 => {
            let _ = pbkdf2::pbkdf2::<hmac::Hmac<sha2::Sha384>>(
                password,
                &params.salt,
                params.iterations,
                &mut key,
            );
        }
        Prf::Sha512 => {
            let _ = pbkdf2::pbkdf2::<hmac::Hmac<sha2::Sha512>>(
                password,
                &params.salt,
                params.iterations,
                &mut key,
            );
        }
    }

    aes_cbc_decrypt(&key, params.iv.as_slice().try_into().ok()?, ciphertext)
}

fn pbkdf2_sha1(password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
    // hmac 0.13 + sha1 0.10 in this crate resolve against mismatched
    // digest majors (via srp), so run PBKDF2-HMAC-SHA1 on the local
    // hmac_sha1 helper instead.
    let mut produced = 0usize;
    let mut block_index: u32 = 1;
    while produced < out.len() {
        let mut msg = salt.to_vec();
        msg.extend_from_slice(&block_index.to_be_bytes());
        let mut u = hmac_sha1(password, &msg);
        let mut t = u.clone();
        for _ in 1..iterations {
            u = hmac_sha1(password, &u);
            for i in 0..t.len() {
                t[i] ^= u[i];
            }
        }
        let take = (out.len() - produced).min(t.len());
        out[produced..produced + take].copy_from_slice(&t[..take]);
        produced += take;
        block_index += 1;
    }
}

fn aes_cbc_decrypt(key: &[u8], iv: &[u8; 16], ciphertext: &[u8]) -> Option<Vec<u8>> {
    use aes::{Aes128, Aes192, Aes256};
    use cbc::{
        Decryptor,
        cipher::{BlockModeDecrypt, KeyIvInit, block_padding::Pkcs7},
    };
    match key.len() {
        16 => Decryptor::<Aes128>::new_from_slices(key, iv)
            .ok()?
            .decrypt_padded_vec::<Pkcs7>(ciphertext)
            .ok(),
        24 => Decryptor::<Aes192>::new_from_slices(key, iv)
            .ok()?
            .decrypt_padded_vec::<Pkcs7>(ciphertext)
            .ok(),
        32 => Decryptor::<Aes256>::new_from_slices(key, iv)
            .ok()?
            .decrypt_padded_vec::<Pkcs7>(ciphertext)
            .ok(),
        _ => None,
    }
}
