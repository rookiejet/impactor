use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use plume_core::{CertificateIdentity, MobileProvision};

/// A user-imported signing identity: a `.p12` plus its provisioning profile.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct CertificateRecord {
    pub id: String, // uuid
    pub nickname: Option<String>,
    pub password: Option<String>,
    /// Path to the .p12, relative to the data directory.
    pub p12_path: String,
    /// Path to the .mobileprovision, relative to the data directory.
    pub provision_path: String,
    pub provision_name: Option<String>,
    pub provision_uuid: Option<String>,
    pub team_id: Option<String>,
    pub team_name: Option<String>,
    /// Non-wildcard bundle id from the profile; None for wildcard profiles.
    pub bundle_id: Option<String>,
    pub is_wildcard: bool,
    pub get_task_allow: bool,
    pub expiration: Option<DateTime<Utc>>,
    pub provisioned_devices: Vec<String>,
    pub created_at: DateTime<Utc>,
}

impl CertificateRecord {
    pub fn display_name(&self) -> String {
        if let Some(n) = &self.nickname
            && !n.is_empty()
        {
            return n.clone();
        }
        self.provision_name
            .clone()
            .unwrap_or_else(|| "Certificate".to_string())
    }

    pub fn dir(&self, data_path: &Path) -> PathBuf {
        data_path.join("certificates").join(&self.id)
    }

    pub fn p12_file(&self, data_path: &Path) -> PathBuf {
        data_path.join(&self.p12_path)
    }

    pub fn provision_file(&self, data_path: &Path) -> PathBuf {
        data_path.join(&self.provision_path)
    }

    pub fn load_identity(
        &self,
        data_path: &Path,
    ) -> Result<CertificateIdentity, plume_core::Error> {
        let p12 = std::fs::read(self.p12_file(data_path))?;
        let password = self.password.as_deref().unwrap_or("");
        CertificateIdentity::new_with_p12(&p12, password)
    }

    pub fn load_provision(&self, data_path: &Path) -> Result<MobileProvision, plume_core::Error> {
        MobileProvision::load_with_path(self.provision_file(data_path))
    }
}

impl std::fmt::Display for CertificateRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match (&self.team_id, &self.provision_name) {
            (Some(team), Some(name)) => write!(f, "{} ({})", name, team),
            (Some(team), None) => write!(f, "Certificate ({team})"),
            (None, Some(name)) => write!(f, "{name}"),
            _ => write!(f, "Certificate"),
        }
    }
}

/// Import a `.p12` + `.mobileprovision` pair into the data directory.
/// Validates the p12 password and certificate/profile pairing.
pub fn import_certificate_pair(
    data_path: &Path,
    p12_src: &Path,
    provision_src: &Path,
    password: Option<String>,
    nickname: Option<String>,
) -> Result<CertificateRecord, plume_core::Error> {
    let p12_data = std::fs::read(p12_src)?;
    let provision = MobileProvision::load_with_path(provision_src)?;

    let identity = CertificateIdentity::new_with_p12_and_provision(
        &p12_data,
        password.as_deref().unwrap_or(""),
        &provision,
    )?;

    let id = uuid::Uuid::new_v4().to_string();
    let dir = data_path.join("certificates").join(&id);
    std::fs::create_dir_all(&dir)?;

    let p12_path = dir.join("cert.p12");
    let provision_path = dir.join("cert.mobileprovision");
    std::fs::copy(p12_src, &p12_path)?;
    std::fs::copy(provision_src, &provision_path)?;

    let expiration: Option<DateTime<Utc>> = provision
        .expiration_date()
        .to_xml_format()
        .parse::<DateTime<Utc>>()
        .ok();

    let team_id = identity.team_id().or_else(|| provision.team_id());

    Ok(CertificateRecord {
        id: id.clone(),
        nickname: nickname.filter(|n| !n.is_empty()),
        password,
        p12_path: format!("certificates/{id}/cert.p12"),
        provision_path: format!("certificates/{id}/cert.mobileprovision"),
        provision_name: provision.name().map(|s| s.to_string()),
        provision_uuid: provision.uuid().map(|s| s.to_string()),
        team_id,
        team_name: provision.team_name().map(|s| s.to_string()),
        bundle_id: if provision.is_wildcard() {
            None
        } else {
            provision.bundle_id()
        },
        is_wildcard: provision.is_wildcard(),
        get_task_allow: provision.get_task_allow(),
        expiration,
        provisioned_devices: provision.provisioned_devices().to_vec(),
        created_at: Utc::now(),
    })
}
