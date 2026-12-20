use quick_xml::{events::Event, Reader};

use crate::error::VerificationError;

const RESPONSE: &str = "GetCallerIdentityResponse";
const RESULT: &str = "GetCallerIdentityResult";

pub(super) fn parse_identity(body: &[u8]) -> Result<(String, String), VerificationError> {
    let mut reader = Reader::from_reader(body);
    reader.config_mut().trim_text(true);
    let mut document = IdentityDocument::default();
    loop {
        match reader.read_event().map_err(|_| VerificationError::StsXml)? {
            Event::Start(element) => {
                document.start(local_name(element.local_name().as_ref())?)?;
            }
            Event::Empty(element) => {
                let qualified_name = element.local_name();
                let name = local_name(qualified_name.as_ref())?;
                document.start(name)?;
                document.end(name)?;
            }
            Event::End(element) => {
                document.end(local_name(element.local_name().as_ref())?)?;
            }
            Event::Text(text) => {
                let decoded = text.decode().map_err(|_| VerificationError::StsXml)?;
                let value =
                    quick_xml::escape::unescape(&decoded).map_err(|_| VerificationError::StsXml)?;
                document.text(&value)?;
            }
            Event::CData(text) => {
                let value = text.decode().map_err(|_| VerificationError::StsXml)?;
                document.text(&value)?;
            }
            Event::GeneralRef(reference) => {
                let value = reference_text(&reference)?;
                document.text(&value)?;
            }
            Event::Eof => break,
            Event::Decl(_) | Event::PI(_) | Event::Comment(_) => {}
            Event::DocType(_) => return Err(VerificationError::StsXml),
        }
    }
    document.finish()
}

fn local_name(bytes: &[u8]) -> Result<&str, VerificationError> {
    std::str::from_utf8(bytes).map_err(|_| VerificationError::StsXml)
}

fn reference_text(
    reference: &quick_xml::events::BytesRef<'_>,
) -> Result<String, VerificationError> {
    if let Some(character) = reference
        .resolve_char_ref()
        .map_err(|_| VerificationError::StsXml)?
    {
        return Ok(character.to_string());
    }
    let name = reference.decode().map_err(|_| VerificationError::StsXml)?;
    quick_xml::escape::resolve_predefined_entity(&name)
        .map(str::to_owned)
        .ok_or(VerificationError::StsXml)
}

#[derive(Clone, Copy)]
enum IdentityField {
    Account,
    Arn,
    UserId,
}

#[derive(Default, PartialEq, Eq)]
enum RootState {
    #[default]
    NotSeen,
    Open,
    Closed,
}

impl IdentityField {
    fn parse(name: &str) -> Option<Self> {
        match name {
            "Account" => Some(Self::Account),
            "Arn" => Some(Self::Arn),
            "UserId" => Some(Self::UserId),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Account => "Account",
            Self::Arn => "Arn",
            Self::UserId => "UserId",
        }
    }
}

#[derive(Default)]
struct IdentityDocument {
    stack: Vec<String>,
    root_state: RootState,
    result_seen: bool,
    metadata_seen: bool,
    capture: Option<IdentityField>,
    account: Option<String>,
    arn: Option<String>,
    user_id: Option<String>,
}

impl IdentityDocument {
    fn start(&mut self, name: &str) -> Result<(), VerificationError> {
        match self.stack.last().map(String::as_str) {
            None if name == RESPONSE && self.root_state == RootState::NotSeen => {
                self.root_state = RootState::Open;
            }
            Some(RESPONSE) => self.start_response_child(name)?,
            Some(RESULT) => self.start_result_field(name)?,
            Some(_) if self.in_metadata() => {}
            None | Some(_) => return Err(VerificationError::StsXml),
        }
        self.stack.push(name.to_owned());
        Ok(())
    }

    fn start_response_child(&mut self, name: &str) -> Result<(), VerificationError> {
        match name {
            RESULT if !self.result_seen => self.result_seen = true,
            "ResponseMetadata" if !self.metadata_seen => self.metadata_seen = true,
            _ => return Err(VerificationError::StsXml),
        }
        Ok(())
    }

    fn start_result_field(&mut self, name: &str) -> Result<(), VerificationError> {
        let field = IdentityField::parse(name).ok_or(VerificationError::StsXml)?;
        let slot = self.field_slot(field);
        if slot.is_some() {
            return Err(VerificationError::StsXml);
        }
        *slot = Some(String::new());
        self.capture = Some(field);
        Ok(())
    }

    fn end(&mut self, name: &str) -> Result<(), VerificationError> {
        if self.stack.pop().as_deref() != Some(name) {
            return Err(VerificationError::StsXml);
        }
        if self.capture.is_some_and(|field| field.name() == name) {
            self.capture = None;
        }
        if self.stack.is_empty() {
            self.root_state = RootState::Closed;
        }
        Ok(())
    }

    fn text(&mut self, value: &str) -> Result<(), VerificationError> {
        if let Some(field) = self.capture {
            self.field_slot(field)
                .as_mut()
                .ok_or(VerificationError::StsXml)?
                .push_str(value);
            return Ok(());
        }
        if self.in_metadata() || value.trim().is_empty() {
            return Ok(());
        }
        Err(VerificationError::StsXml)
    }

    fn in_metadata(&self) -> bool {
        self.stack.iter().any(|name| name == "ResponseMetadata")
    }

    fn field_slot(&mut self, field: IdentityField) -> &mut Option<String> {
        match field {
            IdentityField::Account => &mut self.account,
            IdentityField::Arn => &mut self.arn,
            IdentityField::UserId => &mut self.user_id,
        }
    }

    fn finish(self) -> Result<(String, String), VerificationError> {
        let account = self.account.ok_or(VerificationError::StsXml)?;
        let arn = self.arn.ok_or(VerificationError::StsXml)?;
        let user_id = self.user_id.ok_or(VerificationError::StsXml)?;
        if self.root_state != RootState::Closed
            || !self.stack.is_empty()
            || !self.result_seen
            || !valid_account_id(&account)
            || user_id.is_empty()
            || !valid_principal_arn(&arn, &account)
        {
            return Err(VerificationError::StsXml);
        }
        Ok((account, arn))
    }
}

pub(crate) fn valid_account_id(account: &str) -> bool {
    account.len() == 12 && account.bytes().all(|byte| byte.is_ascii_digit())
}

fn valid_principal_arn(arn: &str, account: &str) -> bool {
    let mut parts = arn.splitn(6, ':');
    let (
        Some("arn"),
        Some(partition),
        Some(service),
        Some(region),
        Some(arn_account),
        Some(resource),
    ) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    )
    else {
        return false;
    };
    if !valid_partition(partition) || !region.is_empty() || arn_account != account {
        return false;
    }
    match service {
        "iam" => resource == "root" || resource_segments(resource.strip_prefix("user/"), 1),
        "sts" => {
            resource_segments(resource.strip_prefix("assumed-role/"), 2)
                || resource_segments(resource.strip_prefix("federated-user/"), 1)
        }
        _ => false,
    }
}

pub(crate) fn valid_partition(partition: &str) -> bool {
    if partition == "aws" {
        return true;
    }
    partition.strip_prefix("aws-").is_some_and(|suffix| {
        !suffix.is_empty()
            && suffix.split('-').all(|segment| {
                !segment.is_empty()
                    && segment
                        .bytes()
                        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
            })
    })
}

fn resource_segments(resource: Option<&str>, minimum_segments: usize) -> bool {
    resource.is_some_and(|resource| {
        !resource.is_empty()
            && resource.split('/').count() >= minimum_segments
            && resource.split('/').all(|segment| {
                !segment.is_empty()
                    && segment
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"+=,.@_-".contains(&byte))
            })
    })
}
