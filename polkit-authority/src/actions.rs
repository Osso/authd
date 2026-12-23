//! The actions declared by the installed `.policy` files.

use anyhow::{Context, Result, anyhow};
use roxmltree::{Document, Node, ParsingOptions};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;
use tracing::warn;

const ACTION_DIRS: [&str; 4] = [
    "/etc/polkit-1/actions",
    "/run/polkit-1/actions",
    "/usr/local/share/polkit-1/actions",
    "/usr/share/polkit-1/actions",
];

/// What a policy file or a rule says about one action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Implicit {
    No,
    Yes,
    AuthSelf { keep: bool },
    AuthAdmin { keep: bool },
}

impl Implicit {
    fn parse(text: &str) -> Result<Self> {
        Ok(match text {
            "no" => Self::No,
            "yes" => Self::Yes,
            "auth_self" => Self::AuthSelf { keep: false },
            "auth_self_keep" => Self::AuthSelf { keep: true },
            "auth_admin" => Self::AuthAdmin { keep: false },
            "auth_admin_keep" => Self::AuthAdmin { keep: true },
            other => return Err(anyhow!("unknown authorization `{other}`")),
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::No => "no",
            Self::Yes => "yes",
            Self::AuthSelf { keep: false } => "auth_self",
            Self::AuthSelf { keep: true } => "auth_self_keep",
            Self::AuthAdmin { keep: false } => "auth_admin",
            Self::AuthAdmin { keep: true } => "auth_admin_keep",
        }
    }

    pub fn keeps(self) -> bool {
        matches!(
            self,
            Self::AuthSelf { keep: true } | Self::AuthAdmin { keep: true }
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Action {
    pub id: String,
    pub message: String,
    pub any: Implicit,
    pub inactive: Implicit,
    pub active: Implicit,
    /// Users (`unix-user:` names or uids) that may ask about other users.
    pub owners: Vec<String>,
    /// Actions that this action also authorizes.
    pub implies: Vec<String>,
}

pub type Actions = HashMap<String, Action>;

/// The parsed policy files, read again when a policy directory changes.
pub struct ActionPool {
    dirs: Vec<PathBuf>,
    modified: Vec<Option<SystemTime>>,
    actions: Arc<Actions>,
}

impl ActionPool {
    pub fn installed() -> Self {
        Self::new(ACTION_DIRS.iter().map(PathBuf::from).collect())
    }

    fn new(dirs: Vec<PathBuf>) -> Self {
        let modified = modification_times(&dirs);
        let actions = Arc::new(read_dirs(&dirs));
        Self {
            dirs,
            modified,
            actions,
        }
    }

    pub fn current(&mut self) -> Arc<Actions> {
        if modification_times(&self.dirs) != self.modified {
            *self = Self::new(std::mem::take(&mut self.dirs));
        }
        Arc::clone(&self.actions)
    }
}

fn modification_times(dirs: &[PathBuf]) -> Vec<Option<SystemTime>> {
    dirs.iter()
        .map(|dir| fs::metadata(dir).and_then(|meta| meta.modified()).ok())
        .collect()
}

fn read_dirs(dirs: &[PathBuf]) -> Actions {
    let mut actions = Actions::new();
    for path in dirs.iter().flat_map(|dir| policy_files(dir)) {
        match read_file(&path) {
            Ok(parsed) => actions.extend(parsed.into_iter().map(|a| (a.id.clone(), a))),
            Err(error) => warn!("ignoring {}: {error:#}", path.display()),
        }
    }
    actions
}

fn policy_files(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .filter_map(|entry| Some(entry.ok()?.path()))
        .filter(|path| path.extension().is_some_and(|ext| ext == "policy"))
        .collect()
}

fn read_file(path: &Path) -> Result<Vec<Action>> {
    parse_policy(&fs::read_to_string(path)?)
}

fn parse_policy(xml: &str) -> Result<Vec<Action>> {
    let options = ParsingOptions {
        allow_dtd: true,
        ..Default::default()
    };
    let document = Document::parse_with_options(xml, options)?;
    children(document.root_element(), "action")
        .map(parse_action)
        .collect()
}

fn parse_action(node: Node) -> Result<Action> {
    let id = node.attribute("id").context("action without id")?;
    let defaults = children(node, "defaults").next();
    let implicit = |name| match defaults.and_then(|node| child_text(node, name)) {
        Some(text) => Implicit::parse(text).with_context(|| format!("{id}: {name}")),
        None => Ok(Implicit::No),
    };
    Ok(Action {
        id: id.to_string(),
        message: child_text(node, "message").unwrap_or_default().to_string(),
        any: implicit("allow_any")?,
        inactive: implicit("allow_inactive")?,
        active: implicit("allow_active")?,
        owners: annotation(node, "org.freedesktop.policykit.owner"),
        implies: annotation(node, "org.freedesktop.policykit.imply"),
    })
}

fn children<'a, 'input>(
    node: Node<'a, 'input>,
    name: &'static str,
) -> impl Iterator<Item = Node<'a, 'input>> {
    node.children()
        .filter(move |child| child.has_tag_name(name))
}

/// Text of the first `name` child that is not a translation.
fn child_text<'a>(node: Node<'a, '_>, name: &'static str) -> Option<&'a str> {
    children(node, name)
        .find(|child| {
            child
                .attributes()
                .all(|attribute| attribute.name() != "lang")
        })
        .and_then(|child| child.text())
        .map(str::trim)
}

fn annotation(node: Node, key: &str) -> Vec<String> {
    children(node, "annotate")
        .find(|child| child.attribute("key") == Some(key))
        .and_then(|child| child.text())
        .map(|text| text.split_whitespace().map(str::to_string).collect())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd">
<policyconfig>
  <action id="org.example.edit">
    <message xml:lang="fr">Modifier</message>
    <message>Edit it</message>
    <defaults>
      <allow_inactive>auth_self_keep</allow_inactive>
      <allow_active> auth_admin </allow_active>
    </defaults>
    <annotate key="org.freedesktop.policykit.imply">org.example.a org.example.b</annotate>
    <annotate key="org.freedesktop.policykit.owner">unix-user:colord unix-user:0</annotate>
  </action>
</policyconfig>"#;

    #[test]
    fn reads_defaults_annotations_and_the_untranslated_message() {
        let actions = parse_policy(POLICY).unwrap();
        assert_eq!(
            actions,
            [Action {
                id: "org.example.edit".into(),
                message: "Edit it".into(),
                any: Implicit::No,
                inactive: Implicit::AuthSelf { keep: true },
                active: Implicit::AuthAdmin { keep: false },
                owners: vec!["unix-user:colord".into(), "unix-user:0".into()],
                implies: vec!["org.example.a".into(), "org.example.b".into()],
            }]
        );
    }

    #[test]
    fn rejects_an_unknown_default() {
        let error = parse_policy(&POLICY.replace(" auth_admin ", "maybe")).unwrap_err();
        assert_eq!(error.to_string(), "org.example.edit: allow_active");
    }

    #[test]
    fn a_changed_directory_is_read_again_and_a_bad_file_is_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let mut pool = ActionPool::new(vec![dir.path().to_path_buf()]);
        assert!(pool.current().is_empty());

        fs::write(dir.path().join("bad.policy"), "<policyconfig>").unwrap();
        fs::write(dir.path().join("ignored.txt"), POLICY).unwrap();
        fs::write(dir.path().join("good.policy"), POLICY).unwrap();
        fs::File::open(dir.path())
            .unwrap()
            .set_modified(SystemTime::UNIX_EPOCH)
            .unwrap();

        let ids: Vec<_> = pool.current().keys().cloned().collect();
        assert_eq!(ids, ["org.example.edit"]);
    }
}
