//! Command line: `tracelume-server rules import-sigma <path>`.

use std::{io::Write, path::PathBuf};

use anyhow::{Context, Result, bail};

use crate::detect::{
    rules,
    sigma::{self, Item, State},
};

const USAGE: &str = "\
Convert Sigma rules to a Tracelume rule file.

Usage: tracelume-server rules import-sigma <file or folder>... [options]

  --out <file>       Where to write the rules. `-` prints them. Default:
                     $TRACELUME_RULES_DIR/sigma-imported.yaml
  --org <id>         Write to the rules of one organization instead
  --mapping <file>   Extra field mapping file, tried first (repeatable)
  --enable           Turn the rules on (they are imported turned off)
  --dry-run          Only print the report
  --json             Print the report as JSON

Restart Tracelume to load the file.";

const MARK: &str = "# Imported from Sigma by Tracelume.";

pub fn rules(args: &[String]) -> Result<()> {
    if args.is_empty() || args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{USAGE}");
        return Ok(());
    }
    if args[0] != "import-sigma" {
        bail!("unknown command {:?}\n\n{USAGE}", args[0]);
    }
    let (mut paths, mut maps) = (vec![], vec![]);
    let (mut out, mut org, mut enable, mut dry, mut as_json) = (None, None, false, false, false);
    let mut it = args[1..].iter();
    while let Some(a) = it.next() {
        let mut value = || it.next().cloned().with_context(|| format!("{a} needs a value"));
        match a.as_str() {
            "--out" => out = Some(value()?),
            "--org" => org = Some(value()?),
            "--mapping" => maps.push(value()?),
            "--enable" => enable = true,
            "--dry-run" => dry = true,
            "--json" => as_json = true,
            o if o.starts_with("--") => bail!("unknown option {o}\n\n{USAGE}"),
            p => paths.push(PathBuf::from(p)),
        }
    }
    if paths.is_empty() {
        bail!("give a Sigma file or folder\n\n{USAGE}");
    }
    let dir = std::env::var("TRACELUME_RULES_DIR").ok().filter(|s| !s.is_empty()).map(PathBuf::from);
    if org.as_deref().is_some_and(|o| !crate::tenant::valid_org_id(o)) {
        bail!("invalid organization id");
    }

    let read = |p: &PathBuf| std::fs::read_to_string(p).with_context(|| format!("read {}", p.display()));
    let mut custom = vec![];
    for m in maps {
        custom.push((m.clone(), read(&m.into())?));
    }
    if let Some(d) = dir.as_ref().map(|d| d.join("sigma-mappings")).filter(|d| d.is_dir()) {
        for p in sigma::yaml_files(&d)? {
            custom.push((p.display().to_string(), read(&p)?));
        }
    }
    let mut files = vec![];
    for root in &paths {
        for p in sigma::yaml_files(root)? {
            let name = p.strip_prefix(root).ok().filter(|n| !n.as_os_str().is_empty()).map(|n| n.display().to_string());
            let name = name.or_else(|| p.file_name().map(|n| n.to_string_lossy().into_owned())).unwrap_or_default();
            files.push((name, read(&p)?));
        }
    }
    let items = sigma::convert(&files, &sigma::Mappings::new(&custom)?, enable);

    let report = if as_json { serde_json::to_string_pretty(&items)? } else { report(&items) };
    let yaml = rule_file(&items)?;
    if out.as_deref() == Some("-") && !dry {
        eprintln!("{report}");
        std::io::stdout().write_all(yaml.as_bytes())?;
        return Ok(());
    }
    println!("{report}");
    if dry || items.iter().all(|i| i.rule.is_none()) {
        return Ok(());
    }
    let path = match out {
        Some(o) => PathBuf::from(o),
        None => {
            let d = dir.context("set TRACELUME_RULES_DIR or give --out")?;
            org.map_or(d.clone(), |o| d.join("orgs").join(o)).join("sigma-imported.yaml")
        }
    };
    // Replace an earlier import, but never a file someone wrote.
    if path.exists() && !read(&path)?.starts_with(MARK) {
        bail!("{} exists and is not an earlier Sigma import; choose another --out", path.display());
    }
    if let Some(p) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(p)?;
    }
    std::fs::write(&path, yaml).with_context(|| format!("write {}", path.display()))?;
    eprintln!("Wrote {}. Restart Tracelume to load it.", path.display());
    if !enable {
        eprintln!("The rules are turned off: set `enabled: true` on the ones you want, or import again with --enable.");
    }
    Ok(())
}

/// The converted rules as one rule file.
fn rule_file(items: &[Item]) -> Result<String> {
    let mut s = format!("{MARK} Importing again replaces this file.\n# The rules keep their authors' license: {}\nrules:\n", sigma::LICENSE);
    for r in items.iter().filter_map(|i| i.rule.as_ref()) {
        for (n, l) in rules::to_yaml(r)?.lines().enumerate() {
            s += if l.is_empty() { "" } else if n == 0 { "  - " } else { "    " };
            s += l;
            s.push('\n');
        }
    }
    Ok(s)
}

pub fn report(items: &[Item]) -> String {
    let mut s = String::new();
    for (state, label) in [(State::Converted, "Converted"), (State::Partial, "Partly converted"), (State::Skipped, "Skipped")] {
        let of: Vec<&Item> = items.iter().filter(|i| i.state == state).collect();
        s += &format!("{label}: {}\n", of.len());
        for i in of {
            s += &format!("  {}{}\n", i.file, if i.title.is_empty() { String::new() } else { format!(": {}", i.title) });
            for n in &i.notes {
                s += &format!("      {n}\n");
            }
        }
    }
    s.trim_end().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn written_file_loads() {
        let y = "title: 'A: b'\nid: 1\nlevel: high\ndescription: |\n  one\n\n  two\nlogsource: {category: webserver}\ndetection: {s: {sc-status: 500}, condition: s}\n";
        let items = sigma::convert(&[("a.yml".into(), y.into())], &sigma::Mappings::new(&[]).unwrap(), true);
        let dir = std::env::temp_dir().join(format!("tracelume-sigma-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("s.yaml"), rule_file(&items).unwrap()).unwrap();
        let loaded = rules::load(Some(&dir), None);
        std::fs::remove_dir_all(&dir).unwrap();
        let r = loaded.unwrap().rules.into_iter().find(|r| r.spec.id == "sigma.1").unwrap();
        assert!(r.spec.enabled && r.spec.description.starts_with("one\n\ntwo"));
    }
}
