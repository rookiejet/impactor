use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

struct ParsedProvision {
    entitlements: Dictionary,
    expiration_date: Date,
    metadata: ProvisionMetadata,
}

use crate::Error;
use crate::utils::TEAM_ID_REGEX;
use plist::{Date, Dictionary, Value};

use super::MachO;

#[derive(Clone)]
pub struct MobileProvision {
    pub data: Vec<u8>,
    entitlements: Dictionary,
    expiration_date: Date,
    metadata: ProvisionMetadata,
}

/// Profile-level fields parsed from the provisioning plist.
#[derive(Clone, Default, Debug)]
pub struct ProvisionMetadata {
    pub name: Option<String>,
    pub uuid: Option<String>,
    pub team_name: Option<String>,
    pub team_identifiers: Vec<String>,
    pub application_identifier_prefix: Vec<String>,
    pub provisioned_devices: Vec<String>,
    pub provisions_all_devices: bool,
    pub developer_certificates: Vec<Vec<u8>>,
}

impl MobileProvision {
    pub fn load_with_path<P: AsRef<Path>>(path: P) -> Result<Self, Error> {
        let path = path.as_ref();
        let data = fs::read(path)?;

        Self::load_with_bytes(data)
    }

    pub fn load_with_bytes(data: Vec<u8>) -> Result<Self, Error> {
        let parsed = Self::parse_prov(&data)?;

        Ok(Self {
            data,
            entitlements: parsed.entitlements,
            expiration_date: parsed.expiration_date,
            metadata: parsed.metadata,
        })
    }

    pub fn metadata(&self) -> &ProvisionMetadata {
        &self.metadata
    }

    pub fn team_id(&self) -> Option<String> {
        self.entitlements
            .get("com.apple.developer.team-identifier")
            .and_then(Value::as_string)
            .map(|s| s.to_owned())
            .or_else(|| self.metadata.team_identifiers.first().cloned())
    }

    pub fn team_name(&self) -> Option<&str> {
        self.metadata.team_name.as_deref()
    }

    pub fn name(&self) -> Option<&str> {
        self.metadata.name.as_deref()
    }

    pub fn uuid(&self) -> Option<&str> {
        self.metadata.uuid.as_deref()
    }

    pub fn provisioned_devices(&self) -> &[String] {
        &self.metadata.provisioned_devices
    }

    pub fn provisions_all_devices(&self) -> bool {
        self.metadata.provisions_all_devices
    }

    pub fn developer_certificates(&self) -> &[Vec<u8>] {
        &self.metadata.developer_certificates
    }

    /// True when the profile's application-identifier contains a `*`
    /// wildcard (any bundle id is accepted by installd).
    pub fn is_wildcard(&self) -> bool {
        match self
            .entitlements
            .get("application-identifier")
            .and_then(Value::as_string)
        {
            Some(app_id) => app_id.contains('*'),
            None => true,
        }
    }

    pub fn get_task_allow(&self) -> bool {
        self.entitlements
            .get("get-task-allow")
            .and_then(Value::as_boolean)
            .unwrap_or(false)
    }

    pub fn is_expired(&self) -> bool {
        let expires: SystemTime = self.expiration_date.into();
        expires < SystemTime::now()
    }

    pub fn merge_entitlements(
        &mut self,
        binary_path: PathBuf,
        new_application_id: &str,
    ) -> Result<(), Error> {
        let macho = MachO::new(&binary_path)?;
        let binary_entitlements = macho
            .entitlements()
            .clone()
            .ok_or(Error::ProvisioningEntitlementsUnknown)?;

        let new_team_id = self
            .entitlements
            .get("com.apple.developer.team-identifier")
            .and_then(Value::as_string)
            .map(|s| s.to_owned());

        crate::utils::merge_entitlements(
            &mut self.entitlements,
            &binary_entitlements,
            &new_team_id,
            &Some(new_application_id.to_string()),
        );

        Ok(())
    }

    pub fn entitlements(&self) -> &Dictionary {
        &self.entitlements
    }

    pub fn expiration_date(&self) -> &Date {
        &self.expiration_date
    }

    pub fn entitlements_as_bytes(&self) -> Result<Vec<u8>, Error> {
        let mut buf = Vec::new();
        Value::Dictionary(self.entitlements.clone()).to_writer_xml(&mut buf)?;
        Ok(buf)
    }

    pub fn bundle_id(&self) -> Option<String> {
        let app_id = self
            .entitlements
            .get("application-identifier")?
            .as_string()?;

        let re = regex::Regex::new(TEAM_ID_REGEX).ok()?;
        let bundle_id = re.replace(app_id, "").to_string();

        Some(bundle_id)
    }

    fn parse_prov(data: &[u8]) -> Result<ParsedProvision, Error> {
        let start = data
            .windows(6)
            .position(|w| w == b"<plist")
            .ok_or(Error::ProvisioningEntitlementsUnknown)?;
        let end = data
            .windows(8)
            .rposition(|w| w == b"</plist>")
            .ok_or(Error::ProvisioningEntitlementsUnknown)?
            + 8;
        let plist_data = &data[start..end];
        let plist = plist::Value::from_reader_xml(plist_data)?;
        let dict = plist
            .as_dictionary()
            .ok_or(Error::ProvisioningEntitlementsUnknown)?;

        let expiration_date = dict
            .get("ExpirationDate")
            .and_then(|v| v.as_date())
            .ok_or(Error::ProvisioningEntitlementsUnknown)?;

        let entitlements = dict
            .get("Entitlements")
            .and_then(|v| v.as_dictionary())
            .cloned()
            .ok_or(Error::ProvisioningEntitlementsUnknown)?;

        let str_list = |key: &str| -> Vec<String> {
            dict.get(key)
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_string().map(|s| s.to_owned()))
                        .collect()
                })
                .unwrap_or_default()
        };

        let metadata = ProvisionMetadata {
            name: dict
                .get("Name")
                .and_then(Value::as_string)
                .map(|s| s.to_owned()),
            uuid: dict
                .get("UUID")
                .and_then(Value::as_string)
                .map(|s| s.to_owned()),
            team_name: dict
                .get("TeamName")
                .and_then(Value::as_string)
                .map(|s| s.to_owned()),
            team_identifiers: str_list("TeamIdentifier"),
            application_identifier_prefix: str_list("ApplicationIdentifierPrefix"),
            provisioned_devices: str_list("ProvisionedDevices"),
            provisions_all_devices: dict
                .get("ProvisionsAllDevices")
                .and_then(Value::as_boolean)
                .unwrap_or(false),
            developer_certificates: dict
                .get("DeveloperCertificates")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_data().map(|d| d.to_vec()))
                        .collect()
                })
                .unwrap_or_default(),
        };

        Ok(ParsedProvision {
            entitlements,
            expiration_date,
            metadata,
        })
    }
}
