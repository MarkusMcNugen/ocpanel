//! VPN users' client certificates. A client CA that signs nothing else
//! issues them through certtool: the one in CONFIG_DIR/certs, which the
//! entrypoint or, on a plain host, the helper makes, or the admin's own that
//! CLIENT_CA_CERT and CLIENT_CA_KEY name. The helper keeps a record of each
//! certificate, and revokes one by adding it to the revocation list, which
//! it writes with the CA's key.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::files;

/// How a certificate's private key came to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Method {
    /// The helper made the key and issued it once, in a key file.
    KeyFile,
    /// The user made the key and sent a signing request.
    Request,
}

/// How a key file is encrypted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Cipher {
    /// AES-256 with a SHA-256 MAC, for current systems.
    Aes256,
    /// 3DES with a SHA-1 MAC, the format macOS 14 and earlier, iOS 17 and
    /// earlier and some Android versions import.
    TripleDes,
}

/// When a certificate was revoked, and by which admin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Revocation {
    pub at: u64,
    pub by: String,
}

/// One certificate the panel issued.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Issued {
    /// The serial number in lowercase hexadecimal.
    pub serial: String,
    pub user: String,
    /// The groups it names: the user's when it was issued.
    pub groups: Vec<String>,
    pub method: Method,
    /// How its key file was encrypted, which a renewal repeats; none for a
    /// certificate from a signing request.
    pub cipher: Option<Cipher>,
    /// The admin who issued it, and when.
    pub by: String,
    pub issued: u64,
    pub not_after: u64,
    pub revoked: Option<Revocation>,
    /// The certificate in PEM.
    pub pem: String,
}

impl Issued {
    /// Whether it signs in at `now`: neither revoked nor expired.
    pub fn active(&self, now: u64) -> bool {
        self.revoked.is_none() && now < self.not_after
    }
}

/// The certificates the panel issued, kept in its data directory.
pub struct Records {
    path: PathBuf,
    list: Vec<Issued>,
}

impl Records {
    /// Reads the records at `path`; a missing file means none.
    pub fn open(path: &Path) -> Result<Records, String> {
        let list = match fs::read_to_string(path) {
            Ok(text) => serde_json::from_str(&text)
                .map_err(|error| format!("{}: {error}", path.display()))?,
            Err(error) if error.kind() == ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(format!("{}: {error}", path.display())),
        };
        Ok(Records {
            path: path.to_owned(),
            list,
        })
    }

    /// Every record, the newest first.
    pub fn newest_first(&self) -> impl Iterator<Item = &Issued> {
        self.list.iter().rev()
    }

    pub fn find(&self, serial: &str) -> Option<&Issued> {
        self.list.iter().find(|issued| issued.serial == serial)
    }

    /// Adds `issued` and saves the records.
    pub fn add(&mut self, issued: Issued) -> Result<(), String> {
        if self.find(&issued.serial).is_some() {
            return Err(format!(
                "a certificate with the serial number {} is already recorded",
                issued.serial
            ));
        }
        self.list.push(issued);
        self.save()
    }

    /// Marks the certificate `serial` revoked and saves the records.
    pub fn revoke(&mut self, serial: &str, revocation: Revocation) -> Result<(), String> {
        let Some(found) = self.list.iter_mut().find(|issued| issued.serial == serial) else {
            return Err(format!("no certificate has the serial number {serial}"));
        };
        found.revoked = Some(revocation);
        self.save()
    }

    /// The user's certificates that still sign in at `now`.
    pub fn active_of(&self, user: &str, now: u64) -> Vec<Issued> {
        self.list
            .iter()
            .filter(|issued| issued.user == user && issued.active(now))
            .cloned()
            .collect()
    }

    fn save(&self) -> Result<(), String> {
        let text = serde_json::to_vec_pretty(&self.list)
            .map_err(|error| format!("the certificate records could not be written: {error}"))?;
        files::write_private(&self.path, &text)
    }
}

/// Who a certificate is for: the user it signs in as and the groups it
/// names.
pub struct Subject<'a> {
    pub user: &'a str,
    pub groups: &'a [String],
}

impl Subject<'_> {
    /// The certtool template of a certificate valid for `days` days: the
    /// user as user ID and common name, each group as an organizational
    /// unit, and the TLS client purpose.
    pub fn template(&self, days: u64) -> Result<String, String> {
        for text in std::iter::once(self.user).chain(self.groups.iter().map(String::as_str)) {
            if text.is_empty()
                || text.chars().any(|character| {
                    character == '"' || character == '\\' || character.is_control()
                })
            {
                return Err(format!("'{text}' cannot be written into a certificate"));
            }
        }
        let mut template = format!("uid = \"{0}\"\ncn = \"{0}\"\n", self.user);
        for group in self.groups {
            template.push_str(&format!("unit = \"{group}\"\n"));
        }
        template.push_str(&format!(
            "expiration_days = {days}\nsigning_key\ntls_www_client\n"
        ));
        Ok(template)
    }
}

/// A certificate the client CA signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed {
    pub pem: String,
    pub serial: String,
    pub not_after: u64,
}

/// A new certificate with the PKCS#12 file that contains it and its key.
pub struct KeyFile {
    pub signed: Signed,
    pub p12: Zeroizing<Vec<u8>>,
}

/// Where the client CA's files are: the CA certificate that ocserv.conf's
/// ca-cert names and its key, the certificates it revoked, and the
/// revocation list that ocserv.conf's crl names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaFiles {
    pub certificate: PathBuf,
    pub key: PathBuf,
    /// Whether the CA is the panel's own in certs_dir, made when its files
    /// are missing, rather than the admin's.
    pub own: bool,
    pub revoked: PathBuf,
    pub list: PathBuf,
}

impl CaFiles {
    /// The admin's CA and key in `pair`, else the panel's own in
    /// `certs_dir`; the revoked certificates and the revocation list are in
    /// `certs_dir` either way.
    pub fn of(certs_dir: &Path, pair: Option<&(PathBuf, PathBuf)>) -> CaFiles {
        let (certificate, key, own) = match pair {
            Some((certificate, key)) => (certificate.clone(), key.clone(), false),
            None => (
                certs_dir.join("client-ca.pem"),
                certs_dir.join("client-ca-key.pem"),
                true,
            ),
        };
        CaFiles {
            certificate,
            key,
            own,
            revoked: certs_dir.join("client-revoked"),
            list: certs_dir.join("client-crl.pem"),
        }
    }
}

/// The certtool template of a client CA for `organization`, valid for
/// `days` days, that signs certificates and revocation lists and no CA
/// below it.
pub fn ca_template(organization: &str, days: u64) -> Result<String, String> {
    if organization.contains(['"', '\\', '\n']) {
        return Err(format!(
            "'{organization}' cannot be written into a certificate"
        ));
    }
    Ok(format!(
        "cn = \"VPN client CA\"\norganization = \"{organization}\"\n\
         expiration_days = {days}\nca\npath_len = 0\ncert_signing_key\ncrl_signing_key\n"
    ))
}

/// The certtool template of a revocation list numbered `number`, valid for
/// 365 days. GnuTLS refuses every certificate once the list's next update
/// has passed, so the list must be written again before then.
pub fn revocation_template(number: u64) -> String {
    format!("crl_next_update = 365\ncrl_number = {number}\n")
}

/// The OID of the user ID, which a certificate the client CA issues holds
/// the user's name in.
const USER_ID_OID: &str = "0.9.2342.19200300.100.1.1";

/// The lines ocserv.conf needs to sign VPN users in with the certificates
/// the CA in `ca` issues: the CA, its revocation list, and the field that
/// names the user.
pub fn ocserv_lines(ca: &CaFiles) -> Vec<String> {
    vec![
        format!("ca-cert = {}", ca.certificate.display()),
        format!("crl = {}", ca.list.display()),
        format!("cert-user-oid = {USER_ID_OID}"),
    ]
}

/// The GnuTLS security levels a signing request's key must reach: RSA 2048
/// is Medium, and P-256 and Ed25519 are High.
const STRONG_ENOUGH: &[&str] = &["Medium", "High", "Ultra", "Future"];

/// The client CA, which signs and revokes VPN users' certificates.
pub trait Authority: Send {
    /// A new private key and a certificate for it, packed into a PKCS#12
    /// file under `passphrase` with `cipher`. The key exists nowhere else
    /// once this returns.
    fn key_file(
        &mut self,
        subject: &Subject<'_>,
        days: u64,
        cipher: Cipher,
        passphrase: &str,
    ) -> Result<KeyFile, String>;

    /// A certificate for the key in the PEM signing request `request`, whose
    /// own names are ignored; or, inside, why the request is refused: it is
    /// not one, its signature does not match it, or its key is weaker than
    /// RSA 2048.
    fn sign_request(
        &mut self,
        subject: &Subject<'_>,
        days: u64,
        request: &str,
    ) -> Result<Result<Signed, String>, String>;

    /// A new certificate for the key of the PEM certificate `certificate`.
    fn sign_again(
        &mut self,
        subject: &Subject<'_>,
        days: u64,
        certificate: &str,
    ) -> Result<Signed, String>;

    /// Adds the PEM certificate `certificate`, whose serial number is
    /// `serial`, to the revoked certificates and writes the revocation list
    /// again.
    fn revoke(&mut self, serial: &str, certificate: &str) -> Result<(), String>;

    /// Writes the revocation list again with the certificates revoked so
    /// far, which must happen before the list in place reaches its next
    /// update.
    fn refresh(&mut self) -> Result<(), String>;

    /// The lines ocserv.conf needs to sign VPN users in with this CA's
    /// certificates.
    fn ocserv_lines(&self) -> Vec<String>;
}

/// The word after "Algorithm Security Level:" in certtool's description of
/// a key, such as "Medium".
fn security_level(description: &str) -> Option<&str> {
    description.lines().find_map(|line| {
        line.trim()
            .strip_prefix("Algorithm Security Level:")
            .and_then(|level| level.split_whitespace().next())
    })
}

/// Why a signing request described by `certtool --crq-info` is refused, if
/// it is.
pub fn refusal_of(description: &str) -> Option<String> {
    if !description
        .lines()
        .any(|line| line.trim() == "Self signature: verified")
    {
        return Some("the signing request's signature does not match its contents".to_owned());
    }
    match security_level(description) {
        Some(level) if STRONG_ENOUGH.contains(&level) => None,
        Some(level) => Some(format!(
            "the signing request's key is too weak ({level}); use RSA 2048 or stronger, or an \
             elliptic-curve key"
        )),
        None => Some("certtool did not say how strong the signing request's key is".to_owned()),
    }
}

#[cfg(unix)]
pub use system::System;

#[cfg(unix)]
mod system {
    use std::fs;
    use std::io::ErrorKind;
    use std::path::Path;

    use zeroize::Zeroizing;

    use super::{
        Authority, CaFiles, Cipher, KeyFile, Signed, Subject, ca_template, refusal_of,
        revocation_template,
    };
    use crate::config::KeyType;
    use crate::files::WorkDir;
    use crate::{clock, command, files, kit};

    const CERTTOOL: &str = "certtool";

    /// The client CA that `ca` locates, driven through certtool.
    pub struct System {
        pub ca: CaFiles,
        pub key_type: KeyType,
        /// CA_ORG and CA_DAYS, which the panel's own CA takes when the
        /// helper makes it.
        pub organization: String,
        pub days: u64,
    }

    /// The working files of one certificate.
    fn work() -> Result<WorkDir, String> {
        WorkDir::new("certificate")
    }

    fn text(path: &Path) -> Result<&str, String> {
        path.to_str()
            .ok_or_else(|| format!("{} is not a UTF-8 path", path.display()))
    }

    /// Runs certtool; its standard output when it succeeds.
    fn certtool(args: &[&str]) -> Result<String, String> {
        let ran = command::run(CERTTOOL, args, &[])?;
        if ran.status.success() {
            return Ok(ran.stdout);
        }
        Err(ran.failed("certtool failed"))
    }

    impl System {
        /// Writes a new private key of the configured kind to `path`.
        fn generate_key(&self, path: &Path) -> Result<(), String> {
            let kind: &[&str] = match self.key_type {
                KeyType::Ecdsa => &["--key-type=ecdsa", "--curve=secp256r1"],
                KeyType::Rsa => &["--key-type=rsa", "--bits=3072"],
            };
            let mut args = vec!["--generate-privkey"];
            args.extend_from_slice(kind);
            args.extend_from_slice(&["--outfile", text(path)?]);
            certtool(&args)?;
            Ok(())
        }

        /// Makes the panel's own CA when its certificate or key is missing,
        /// then writes the revocation list again; true when it made the CA.
        /// The admin's CA must exist already.
        pub fn ensure(&self) -> Result<bool, String> {
            let present = self.ca.certificate.is_file() && self.ca.key.is_file();
            let made = match (present, self.ca.own) {
                (true, _) => false,
                (false, true) => {
                    self.make()?;
                    true
                }
                (false, false) => {
                    return Err(format!(
                        "CLIENT_CA_CERT ({}) and CLIENT_CA_KEY ({}) must both exist",
                        self.ca.certificate.display(),
                        self.ca.key.display()
                    ));
                }
            };
            self.write_revocation_list()?;
            Ok(made)
        }

        /// Makes the panel's own CA from `ca_template`: a new key, which only
        /// root reads, and a self-signed certificate. The key is put in
        /// place first, so a CA cut short has no certificate and is made
        /// again.
        fn make(&self) -> Result<(), String> {
            let work = work()?;
            let key = work.file("ca-key.pem");
            self.generate_key(&key)?;
            let template = work.file("ca.tmpl");
            files::write_private(
                &template,
                ca_template(&self.organization, self.days)?.as_bytes(),
            )?;
            let certificate = work.file("ca.pem");
            certtool(&[
                "--generate-self-signed",
                "--load-privkey",
                text(&key)?,
                "--template",
                text(&template)?,
                "--outfile",
                text(&certificate)?,
            ])?;
            if let Some(dir) = self.ca.key.parent() {
                files::create_private_dir(dir)?;
            }
            let key_pem = Zeroizing::new(
                fs::read(&key).map_err(|error| format!("{}: {error}", key.display()))?,
            );
            files::write_private(&self.ca.key, &key_pem)?;
            files::write_readable(&self.ca.certificate, work.text("ca.pem")?.as_bytes())
        }

        /// Writes the revocation list of every certificate in the revoked
        /// directory, numbered by the time and valid for 365 days, and puts
        /// it in place in one rename, so ocserv never reads half of one.
        pub fn write_revocation_list(&self) -> Result<(), String> {
            let mut revoked = Vec::new();
            match fs::read_dir(&self.ca.revoked) {
                Ok(entries) => {
                    for entry in entries {
                        let path = entry
                            .map_err(|error| format!("{}: {error}", self.ca.revoked.display()))?
                            .path();
                        if path.extension().is_some_and(|extension| extension == "pem") {
                            revoked.push(path);
                        }
                    }
                }
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(error) => return Err(format!("{}: {error}", self.ca.revoked.display())),
            }
            revoked.sort();
            let work = work()?;
            let template = work.file("crl.tmpl");
            files::write_private(&template, revocation_template(clock::now()?).as_bytes())?;
            let bundle = work.file("revoked.pem");
            let list = work.file("crl.pem");
            let mut args = vec![
                "--generate-crl",
                "--load-ca-privkey",
                text(&self.ca.key)?,
                "--load-ca-certificate",
                text(&self.ca.certificate)?,
            ];
            if !revoked.is_empty() {
                let mut pems = String::new();
                for path in &revoked {
                    let pem = fs::read_to_string(path)
                        .map_err(|error| format!("{}: {error}", path.display()))?;
                    pems.push_str(pem.trim_end());
                    pems.push('\n');
                }
                files::write_private(&bundle, pems.as_bytes())?;
                args.extend_from_slice(&["--load-certificate", text(&bundle)?]);
            }
            args.extend_from_slice(&["--template", text(&template)?, "--outfile", text(&list)?]);
            certtool(&args)?;
            if let Some(dir) = self.ca.list.parent() {
                files::create_private_dir(dir)?;
            }
            files::write_readable(&self.ca.list, work.text("crl.pem")?.as_bytes())
        }

        /// Signs a certificate for the key that `key_option` loads from
        /// `key`: --load-privkey for a private key, --load-pubkey for a
        /// public one.
        fn sign(
            &self,
            work: &WorkDir,
            subject: &Subject<'_>,
            days: u64,
            key_option: &str,
            key: &Path,
        ) -> Result<Signed, String> {
            let template = work.file("certificate.tmpl");
            files::write_private(&template, subject.template(days)?.as_bytes())?;
            let certificate = work.file("certificate.pem");
            certtool(&[
                "--generate-certificate",
                key_option,
                text(key)?,
                "--load-ca-certificate",
                text(&self.ca.certificate)?,
                "--load-ca-privkey",
                text(&self.ca.key)?,
                "--template",
                text(&template)?,
                "--outfile",
                text(&certificate)?,
            ])?;
            let pem = work.text("certificate.pem")?;
            Ok(Signed {
                serial: kit::certificate_serial(&pem)?,
                not_after: kit::certificate_facts(&pem)?.not_after,
                pem,
            })
        }
    }

    impl Authority for System {
        fn key_file(
            &mut self,
            subject: &Subject<'_>,
            days: u64,
            cipher: Cipher,
            passphrase: &str,
        ) -> Result<KeyFile, String> {
            if passphrase.contains(['"', '\\', '\n', '\r']) {
                return Err("the passphrase cannot be written into a template".to_owned());
            }
            let work = work()?;
            let key = work.file("key.pem");
            self.generate_key(&key)?;
            let signed = self.sign(&work, subject, days, "--load-privkey", &key)?;
            let protection = work.file("p12.tmpl");
            files::write_private(
                &protection,
                Zeroizing::new(format!("password = \"{passphrase}\"\n")).as_bytes(),
            )?;
            let p12 = work.file("key.p12");
            let certificate = work.file("certificate.pem");
            let encryption: &[&str] = match cipher {
                Cipher::Aes256 => &["--pkcs-cipher", "aes-256"],
                Cipher::TripleDes => &["--pkcs-cipher", "3des-pkcs12", "--hash", "SHA1"],
            };
            let mut args = vec![
                "--to-p12",
                "--load-privkey",
                text(&key)?,
                "--load-certificate",
                text(&certificate)?,
                "--p12-name",
                subject.user,
                "--template",
                text(&protection)?,
                "--outder",
                "--outfile",
                text(&p12)?,
            ];
            args.extend_from_slice(encryption);
            certtool(&args)?;
            let p12 = Zeroizing::new(
                fs::read(&p12).map_err(|error| format!("{}: {error}", p12.display()))?,
            );
            Ok(KeyFile { signed, p12 })
        }

        fn sign_request(
            &mut self,
            subject: &Subject<'_>,
            days: u64,
            request: &str,
        ) -> Result<Result<Signed, String>, String> {
            let work = work()?;
            let path = work.file("request.pem");
            files::write_private(&path, request.as_bytes())?;
            let described = command::run(CERTTOOL, &["--crq-info", "--infile", text(&path)?], &[])?;
            if !described.status.success() {
                let reason = described.stderr.lines().next().map_or("", str::trim);
                return Ok(Err(format!(
                    "this is not a certificate signing request: {reason}"
                )));
            }
            if let Some(refusal) = refusal_of(&described.stdout) {
                return Ok(Err(refusal));
            }
            let public = work.file("public.pem");
            certtool(&[
                "--pubkey-info",
                "--load-request",
                text(&path)?,
                "--outfile",
                text(&public)?,
            ])?;
            Ok(Ok(self.sign(
                &work,
                subject,
                days,
                "--load-pubkey",
                &public,
            )?))
        }

        fn sign_again(
            &mut self,
            subject: &Subject<'_>,
            days: u64,
            certificate: &str,
        ) -> Result<Signed, String> {
            let work = work()?;
            let old = work.file("old.pem");
            files::write_private(&old, certificate.as_bytes())?;
            let public = work.file("public.pem");
            certtool(&[
                "--pubkey-info",
                "--load-certificate",
                text(&old)?,
                "--outfile",
                text(&public)?,
            ])?;
            self.sign(&work, subject, days, "--load-pubkey", &public)
        }

        fn revoke(&mut self, serial: &str, certificate: &str) -> Result<(), String> {
            if serial.is_empty() || !serial.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err(format!("'{serial}' is not a serial number"));
            }
            files::create_private_dir(&self.ca.revoked)?;
            files::write_private(
                &self.ca.revoked.join(format!("{serial}.pem")),
                certificate.as_bytes(),
            )?;
            self.write_revocation_list()
        }

        fn refresh(&mut self) -> Result<(), String> {
            self.write_revocation_list()
        }

        fn ocserv_lines(&self) -> Vec<String> {
            super::ocserv_lines(&self.ca)
        }
    }
}

/// A client CA for the tests and the development server: it signs made-up
/// certificates with serial numbers that count up, and records what it
/// revoked.
#[cfg(any(test, debug_assertions))]
pub struct Fake {
    /// The time certificates are valid from.
    pub now: u64,
    pub next_serial: u64,
    pub revoked: Vec<String>,
    /// How many times the revocation list was written again.
    pub refreshed: u32,
}

#[cfg(any(test, debug_assertions))]
impl Fake {
    pub fn new(now: u64) -> Fake {
        Fake {
            now,
            next_serial: 1,
            revoked: Vec::new(),
            refreshed: 0,
        }
    }

    fn signed(&mut self, subject: &Subject<'_>, days: u64) -> Result<Signed, String> {
        subject.template(days)?;
        let serial = format!("{:08x}{}", self.next_serial, "0".repeat(32));
        self.next_serial += 1;
        Ok(Signed {
            pem: format!(
                "-----BEGIN CERTIFICATE-----\n{serial} {}\n-----END CERTIFICATE-----\n",
                subject.user
            ),
            serial,
            not_after: self.now + days * 86_400,
        })
    }
}

#[cfg(any(test, debug_assertions))]
impl Authority for Fake {
    fn key_file(
        &mut self,
        subject: &Subject<'_>,
        days: u64,
        cipher: Cipher,
        passphrase: &str,
    ) -> Result<KeyFile, String> {
        let signed = self.signed(subject, days)?;
        let p12 = Zeroizing::new(format!("{cipher:?} {passphrase} {}", signed.serial).into_bytes());
        Ok(KeyFile { signed, p12 })
    }

    fn sign_request(
        &mut self,
        subject: &Subject<'_>,
        days: u64,
        request: &str,
    ) -> Result<Result<Signed, String>, String> {
        if !request.contains("BEGIN CERTIFICATE REQUEST") {
            return Ok(Err(
                "this is not a certificate signing request: no PEM request found".to_owned(),
            ));
        }
        Ok(Ok(self.signed(subject, days)?))
    }

    fn sign_again(
        &mut self,
        subject: &Subject<'_>,
        days: u64,
        _certificate: &str,
    ) -> Result<Signed, String> {
        self.signed(subject, days)
    }

    fn revoke(&mut self, serial: &str, _certificate: &str) -> Result<(), String> {
        self.revoked.push(serial.to_owned());
        Ok(())
    }

    fn refresh(&mut self) -> Result<(), String> {
        self.refreshed += 1;
        Ok(())
    }

    fn ocserv_lines(&self) -> Vec<String> {
        ocserv_lines(&CaFiles {
            certificate: PathBuf::from("/var/lib/ocpanel/certs/client-ca.pem"),
            key: PathBuf::from("/var/lib/ocpanel/certs/client-ca-key.pem"),
            own: true,
            revoked: PathBuf::from("/var/lib/ocpanel/certs/client-revoked"),
            list: PathBuf::from("/var/lib/ocpanel/certs/client-crl.pem"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdir::TestDir;

    fn issued(serial: &str, user: &str, not_after: u64) -> Issued {
        Issued {
            serial: serial.to_owned(),
            user: user.to_owned(),
            groups: vec!["staff".to_owned()],
            method: Method::KeyFile,
            cipher: Some(Cipher::Aes256),
            by: "admin".to_owned(),
            issued: 100,
            not_after,
            revoked: None,
            pem: "pem".to_owned(),
        }
    }

    #[test]
    fn records_are_kept_across_opens_and_revocations_stick() {
        let dir = TestDir::new();
        let path = dir.path().join("client-certificates.json");
        let mut records = Records::open(&path).unwrap();
        records.add(issued("0a", "alex", 1_000)).unwrap();
        records.add(issued("0b", "alex", 2_000)).unwrap();
        records.add(issued("0c", "sam", 2_000)).unwrap();
        assert!(records.add(issued("0a", "alex", 1_000)).is_err());
        records
            .revoke(
                "0b",
                Revocation {
                    at: 500,
                    by: "admin".to_owned(),
                },
            )
            .unwrap();
        assert!(
            records
                .revoke(
                    "ff",
                    Revocation {
                        at: 1,
                        by: "a".to_owned()
                    }
                )
                .is_err()
        );
        let records = Records::open(&path).unwrap();
        let serials: Vec<&str> = records
            .newest_first()
            .map(|issued| issued.serial.as_str())
            .collect();
        assert_eq!(serials, ["0c", "0b", "0a"]);
        let active: Vec<String> = records
            .active_of("alex", 999)
            .into_iter()
            .map(|issued| issued.serial)
            .collect();
        assert_eq!(active, ["0a"]);
        assert!(records.active_of("alex", 1_000).is_empty());
    }

    #[test]
    fn the_ca_files_are_the_panels_own_unless_the_admin_names_a_pair() {
        let certs = Path::new("/var/lib/ocpanel/certs");
        let own = CaFiles::of(certs, None);
        assert!(own.own);
        assert_eq!(own.certificate, certs.join("client-ca.pem"));
        assert_eq!(own.key, certs.join("client-ca-key.pem"));
        let pair = (
            PathBuf::from("/etc/pki/vpn-ca.pem"),
            PathBuf::from("/etc/pki/vpn-ca.key"),
        );
        let admins = CaFiles::of(certs, Some(&pair));
        assert!(!admins.own);
        assert_eq!(admins.certificate, pair.0);
        assert_eq!(admins.key, pair.1);
        for files in [own, admins] {
            assert_eq!(files.revoked, certs.join("client-revoked"));
            assert_eq!(files.list, certs.join("client-crl.pem"));
        }
    }

    #[test]
    fn ocserv_conf_names_the_ca_its_list_and_the_users_field() {
        let certs = Path::new("/var/lib/ocpanel/certs");
        let pair = (
            PathBuf::from("/etc/pki/vpn-ca.pem"),
            PathBuf::from("/etc/pki/vpn-ca.key"),
        );
        assert_eq!(
            ocserv_lines(&CaFiles::of(certs, Some(&pair))),
            [
                "ca-cert = /etc/pki/vpn-ca.pem".to_owned(),
                format!("crl = {}", certs.join("client-crl.pem").display()),
                "cert-user-oid = 0.9.2342.19200300.100.1.1".to_owned(),
            ]
        );
    }

    #[test]
    fn the_ca_template_signs_certificates_and_lists_only() {
        let template = ca_template("Example Ltd", 3650).unwrap();
        assert_eq!(
            template,
            "cn = \"VPN client CA\"\norganization = \"Example Ltd\"\nexpiration_days = 3650\n\
             ca\npath_len = 0\ncert_signing_key\ncrl_signing_key\n"
        );
        for organization in ["Example \"Ltd\"", "Example\\Ltd", "Example\nLtd"] {
            assert!(
                ca_template(organization, 3650).is_err(),
                "for {organization:?}"
            );
        }
        assert_eq!(
            revocation_template(1_796_322_407),
            "crl_next_update = 365\ncrl_number = 1796322407\n"
        );
    }

    #[test]
    fn the_template_names_the_user_and_each_group() {
        let groups = vec!["staff".to_owned(), "lab".to_owned()];
        let subject = Subject {
            user: "alex",
            groups: &groups,
        };
        assert_eq!(
            subject.template(365).unwrap(),
            "uid = \"alex\"\ncn = \"alex\"\nunit = \"staff\"\nunit = \"lab\"\n\
             expiration_days = 365\nsigning_key\ntls_www_client\n"
        );
        for bad in ["al\"ex", "al\\ex", "al\nex", ""] {
            let subject = Subject {
                user: bad,
                groups: &[],
            };
            assert!(subject.template(1).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_request_must_be_self_signed_with_a_key_of_rsa_2048_or_stronger() {
        let described = |signature: &str, level: &str| {
            format!(
                "\tSubject: UID=root,CN=evil\n\tSubject Public Key Algorithm: RSA\n\t\
                 Algorithm Security Level: {level}\nSelf signature: {signature}\n"
            )
        };
        assert_eq!(
            refusal_of(&described("verified", "Medium (2048 bits)")),
            None
        );
        assert_eq!(refusal_of(&described("verified", "High (256 bits)")), None);
        let weak = refusal_of(&described("verified", "Low (1024 bits)")).unwrap();
        assert!(weak.contains("too weak (Low)"), "{weak}");
        let forged = refusal_of(&described("FAILED", "High (256 bits)")).unwrap();
        assert!(forged.contains("signature does not match"), "{forged}");
        assert!(refusal_of("Self signature: verified\n").is_some());
    }
}
