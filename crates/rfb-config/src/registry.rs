//! Priority-layered `ConfigRegistry` modeled on `RealVNC`'s `ConfigParameter: priority N`.
//!
//! Priority layers (lowest to highest):
//! - `0`: Built-in Default (`ConfigPriority::Default`)
//! - `10`: System Policy (`ConfigPriority::SystemPolicy`)
//! - `20`: User Setting (`ConfigPriority::UserSetting`)
//! - `30`: Connection / `.vnc` File (`ConfigPriority::ConnectionFile`)
//! - `40`: CLI Argument (`ConfigPriority::CliArg`)
//! - `50`: Cloud / Admin Policy (`ConfigPriority::AdminCloud`)

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::ConfigError;

/// Configuration precedence level (higher wins over lower; equal replaces).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum ConfigPriority {
    /// `0` — Embedded application default.
    Default = 0,
    /// `10` — Machine-wide system policy.
    SystemPolicy = 10,
    /// `20` — User `config.toml` preference.
    UserSetting = 20,
    /// `30` — Per-connection `.vnc` profile.
    ConnectionFile = 30,
    /// `40` — Command-line flag override.
    CliArg = 40,
    /// `50` — Enforced enterprise / cloud administrator policy.
    AdminCloud = 50,
}

/// Typed configuration value stored in [`ConfigRegistry`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ConfigValue {
    /// Boolean flag.
    Bool(bool),
    /// Signed 64-bit integer.
    Int(i64),
    /// Floating-point number.
    Float(f64),
    /// UTF-8 string.
    String(String),
    /// Ordered list of UTF-8 strings.
    StringList(Vec<String>),
}

impl ConfigValue {
    /// Returns the value type discriminant.
    #[must_use]
    pub const fn kind(&self) -> ConfigKind {
        match self {
            Self::Bool(_) => ConfigKind::Bool,
            Self::Int(_) => ConfigKind::Int,
            Self::Float(_) => ConfigKind::Float,
            Self::String(_) => ConfigKind::String,
            Self::StringList(_) => ConfigKind::StringList,
        }
    }
}

/// Expected type of a registered configuration parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigKind {
    /// Boolean parameter.
    Bool,
    /// Integer parameter.
    Int,
    /// Floating-point parameter.
    Float,
    /// String parameter.
    String,
    /// String-list parameter.
    StringList,
}

/// Schema specification for a single parameter in [`ConfigRegistry`].
#[derive(Debug, Clone)]
pub struct ParamSpec {
    /// Expected type.
    pub kind: ConfigKind,
    /// Human-readable description.
    pub description: &'static str,
    /// Optional inclusive `(min, max)` integer bounds.
    pub int_range: Option<(i64, i64)>,
    /// Optional case-insensitive allowed string choices.
    pub allowed_strings: Option<&'static [&'static str]>,
}

/// Effective value + provenance record for a parameter.
#[derive(Debug, Clone, PartialEq)]
pub struct ConfigEntry {
    /// Current winning value.
    pub value: ConfigValue,
    /// Priority layer that set `value`.
    pub priority: ConfigPriority,
    /// Human-readable provenance source (e.g., `"default"`, `"config.toml"`, `"cli"`).
    pub source: String,
}

/// Priority-layered, schema-validated configuration registry.
#[derive(Debug, Clone, Default)]
pub struct ConfigRegistry {
    specs: BTreeMap<String, ParamSpec>,
    entries: BTreeMap<String, ConfigEntry>,
}

impl ConfigRegistry {
    /// Creates an empty registry with no pre-registered parameters.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a registry populated with standard `rustvnc` viewer parameters at priority `0`.
    #[must_use]
    #[allow(clippy::too_many_lines)]
    pub fn with_standard_defaults() -> Self {
        let mut reg = Self::new();
        let defaults: &[(&str, ParamSpec, ConfigValue)] = &[
            (
                "Encryption",
                ParamSpec {
                    kind: ConfigKind::String,
                    description: "Security encryption policy",
                    int_range: None,
                    allowed_strings: Some(&["AlwaysMaximum", "PreferOn", "PreferOff", "AlwaysOff"]),
                },
                ConfigValue::String("PreferOn".to_owned()),
            ),
            (
                "ViewOnly",
                ParamSpec {
                    kind: ConfigKind::Bool,
                    description: "Disable sending keyboard and pointer input",
                    int_range: None,
                    allowed_strings: None,
                },
                ConfigValue::Bool(false),
            ),
            (
                "Shared",
                ParamSpec {
                    kind: ConfigKind::Bool,
                    description: "Request shared desktop session",
                    int_range: None,
                    allowed_strings: None,
                },
                ConfigValue::Bool(true),
            ),
            (
                "Encoding",
                ParamSpec {
                    kind: ConfigKind::String,
                    description: "Preferred RFB encoding preset",
                    int_range: None,
                    allowed_strings: Some(&["Auto", "Hextile", "RRE", "CopyRect", "Raw"]),
                },
                ConfigValue::String("Auto".to_owned()),
            ),
            (
                "ProxyServer",
                ParamSpec {
                    kind: ConfigKind::String,
                    description: "Manual proxy URL (http:// or socks5://) or 'system'/'none'",
                    int_range: None,
                    allowed_strings: None,
                },
                ConfigValue::String("system".to_owned()),
            ),
            (
                "ListenMode",
                ParamSpec {
                    kind: ConfigKind::Bool,
                    description: "Accept inbound Reverse VNC connections",
                    int_range: None,
                    allowed_strings: None,
                },
                ConfigValue::Bool(false),
            ),
            (
                "ListenPort",
                ParamSpec {
                    kind: ConfigKind::Int,
                    description: "Reverse VNC listening TCP port",
                    int_range: Some((1, 65_535)),
                    allowed_strings: None,
                },
                ConfigValue::Int(i64::from(rfb_core::branding::DEFAULT_REVERSE_PORT)),
            ),
            (
                "PasswordMasterTimeout",
                ParamSpec {
                    kind: ConfigKind::Int,
                    description: "Master password vault auto-lock timeout in seconds (0 = never)",
                    int_range: Some((0, 86_400)),
                    allowed_strings: None,
                },
                ConfigValue::Int(900),
            ),
            (
                "RememberPasswords",
                ParamSpec {
                    kind: ConfigKind::Bool,
                    description: "Allow storing server credentials in OS Keyring / Master Vault",
                    int_range: None,
                    allowed_strings: None,
                },
                ConfigValue::Bool(true),
            ),
            (
                "RestrictedMode",
                ParamSpec {
                    kind: ConfigKind::Bool,
                    description: "Enable OS process mitigations (Windows SetProcessMitigationPolicy / Linux seccomp)",
                    int_range: None,
                    allowed_strings: None,
                },
                ConfigValue::Bool(true),
            ),
            (
                "FilesystemSandbox",
                ParamSpec {
                    kind: ConfigKind::Bool,
                    description: "Limit file access to the application's own folders (Linux Landlock; needs RestrictedMode)",
                    int_range: None,
                    allowed_strings: None,
                },
                ConfigValue::Bool(false),
            ),
            (
                "CheckUpdatesOnStartup",
                ParamSpec {
                    kind: ConfigKind::Bool,
                    description: "Automatically check GitHub Releases for newer versions on startup",
                    int_range: None,
                    allowed_strings: None,
                },
                ConfigValue::Bool(true),
            ),
            (
                "SecurityTypes",
                ParamSpec {
                    kind: ConfigKind::StringList,
                    description: "Optional explicit security type preference order",
                    int_range: None,
                    allowed_strings: None,
                },
                ConfigValue::StringList(vec![
                    "RA256".to_owned(),
                    "VeNCrypt".to_owned(),
                    "RA2".to_owned(),
                    "VncAuth".to_owned(),
                    "None".to_owned(),
                ]),
            ),
        ];

        for (key, spec, val) in defaults {
            reg.register_param((*key).to_owned(), spec.clone(), val.clone());
        }
        reg
    }

    /// Registers a parameter schema and installs its `Default (0)` value.
    pub fn register_param(
        &mut self,
        key: impl Into<String>,
        spec: ParamSpec,
        default_value: ConfigValue,
    ) {
        let key_str = key.into();
        self.specs.insert(key_str.clone(), spec);
        self.entries.insert(
            key_str,
            ConfigEntry {
                value: default_value,
                priority: ConfigPriority::Default,
                source: "default".to_owned(),
            },
        );
    }

    /// Sets `key` if `priority >= current.priority` and `value` satisfies the parameter's schema.
    ///
    /// Returns `Ok(true)` if the new value took effect, `Ok(false)` if shadowed by a higher priority.
    pub fn set(
        &mut self,
        key: &str,
        value: ConfigValue,
        priority: ConfigPriority,
        source: impl Into<String>,
    ) -> Result<bool, ConfigError> {
        let spec = self
            .specs
            .get(key)
            .ok_or_else(|| ConfigError::UnknownParameter(key.to_owned()))?;
        validate_value(key, spec, &value)?;

        if let Some(existing) = self.entries.get(key)
            && priority < existing.priority
        {
            tracing::debug!(
                target: "ConfigRegistry",
                %key,
                attempted = ?priority,
                current = ?existing.priority,
                "Ignoring lower-priority config override"
            );
            return Ok(false);
        }

        self.entries.insert(
            key.to_owned(),
            ConfigEntry {
                value,
                priority,
                source: source.into(),
            },
        );
        Ok(true)
    }

    /// Returns the effective [`ConfigEntry`] (value + priority + source) for `key`.
    #[must_use]
    pub fn entry(&self, key: &str) -> Option<&ConfigEntry> {
        self.entries.get(key)
    }

    /// Returns the effective [`ConfigValue`] for `key`.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&ConfigValue> {
        self.entries.get(key).map(|e| &e.value)
    }

    /// Convenience accessor for boolean parameters.
    #[must_use]
    pub fn get_bool(&self, key: &str) -> Option<bool> {
        match self.get(key) {
            Some(ConfigValue::Bool(v)) => Some(*v),
            _ => None,
        }
    }

    /// Convenience accessor for integer parameters.
    #[must_use]
    pub fn get_i64(&self, key: &str) -> Option<i64> {
        match self.get(key) {
            Some(ConfigValue::Int(v)) => Some(*v),
            _ => None,
        }
    }

    /// Convenience accessor for string parameters.
    #[must_use]
    pub fn get_str(&self, key: &str) -> Option<&str> {
        match self.get(key) {
            Some(ConfigValue::String(v)) => Some(v.as_str()),
            _ => None,
        }
    }

    /// Returns all entries with provenance for diagnostic inspection.
    #[must_use]
    pub const fn all_entries(&self) -> &BTreeMap<String, ConfigEntry> {
        &self.entries
    }

    /// Parses a TOML document and applies all recognized keys at `priority`.
    pub fn load_toml_str(
        &mut self,
        toml_src: &str,
        priority: ConfigPriority,
        source: &str,
    ) -> Result<usize, ConfigError> {
        let table: toml::Table = toml::from_str(toml_src)
            .map_err(|err| ConfigError::Parse(format!("TOML parse error in {source}: {err}")))?;
        let mut applied = 0usize;
        for (key, val) in table {
            if !self.specs.contains_key(&key) {
                tracing::warn!(target: "ConfigRegistry", %key, %source, "Ignoring unknown TOML key");
                continue;
            }
            let converted = toml_to_config_value(&key, val)?;
            if self.set(&key, converted, priority, source)? {
                applied += 1;
            }
        }
        Ok(applied)
    }

    /// Serializes all entries at or above `UserSetting` priority (excluding `AdminCloud`/`CliArg`)
    /// into a deterministic `config.toml` document.
    pub fn export_user_toml(&self) -> Result<String, ConfigError> {
        let mut table = toml::Table::new();
        for (key, entry) in &self.entries {
            if entry.priority == ConfigPriority::UserSetting
                || entry.priority == ConfigPriority::Default
            {
                table.insert(key.clone(), config_value_to_toml(&entry.value));
            }
        }
        toml::to_string_pretty(&table)
            .map_err(|err| ConfigError::Parse(format!("TOML serialize error: {err}")))
    }
}

fn validate_value(key: &str, spec: &ParamSpec, val: &ConfigValue) -> Result<(), ConfigError> {
    if val.kind() != spec.kind {
        return Err(ConfigError::InvalidValue {
            key: key.to_owned(),
            reason: format!("expected {:?}, got {:?}", spec.kind, val.kind()),
        });
    }
    if let (Some((min, max)), ConfigValue::Int(n)) = (spec.int_range, val)
        && (*n < min || *n > max)
    {
        return Err(ConfigError::InvalidValue {
            key: key.to_owned(),
            reason: format!("{n} is outside allowed range {min}..={max}"),
        });
    }
    if let (Some(allowed), ConfigValue::String(s)) = (spec.allowed_strings, val)
        && !allowed.iter().any(|opt| opt.eq_ignore_ascii_case(s))
    {
        return Err(ConfigError::InvalidValue {
            key: key.to_owned(),
            reason: format!("'{s}' is not one of {allowed:?}"),
        });
    }
    Ok(())
}

fn toml_to_config_value(key: &str, val: toml::Value) -> Result<ConfigValue, ConfigError> {
    match val {
        toml::Value::Boolean(b) => Ok(ConfigValue::Bool(b)),
        toml::Value::Integer(i) => Ok(ConfigValue::Int(i)),
        toml::Value::Float(f) => Ok(ConfigValue::Float(f)),
        toml::Value::String(s) => Ok(ConfigValue::String(s)),
        toml::Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let toml::Value::String(s) = item else {
                    return Err(ConfigError::InvalidValue {
                        key: key.to_owned(),
                        reason: "array config values must contain only strings".to_owned(),
                    });
                };
                out.push(s);
            }
            Ok(ConfigValue::StringList(out))
        }
        other => Err(ConfigError::InvalidValue {
            key: key.to_owned(),
            reason: format!("unsupported TOML type '{}'", other.type_str()),
        }),
    }
}

fn config_value_to_toml(val: &ConfigValue) -> toml::Value {
    match val {
        ConfigValue::Bool(b) => toml::Value::Boolean(*b),
        ConfigValue::Int(i) => toml::Value::Integer(*i),
        ConfigValue::Float(f) => toml::Value::Float(*f),
        ConfigValue::String(s) => toml::Value::String(s.clone()),
        ConfigValue::StringList(list) => {
            toml::Value::Array(list.iter().cloned().map(toml::Value::String).collect())
        }
    }
}
