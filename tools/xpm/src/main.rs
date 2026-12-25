use std::env;
use std::ffi::OsStr;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;

const MAGIC: &[u8; 4] = b"XPM\0";
const FORMAT_VERSION: u16 = 1;
const MODE_FILE: u8 = 1;
const MODE_DIR: u8 = 2;
/// Executable regular file: a static x86-64 ELF image the xero loader accepts.
const MODE_EXEC: u8 = 3;
/// The kernel's image ceiling (`MAX_IMAGE_BYTES`, 192 KiB).
const EXECUTABLE_MAX_BYTES: usize = 192 * 1024;
const ELF_HEADER_SIZE: usize = 64;
const ELF_PHDR_SIZE: usize = 56;
const ELF_MAX_PHDRS: usize = 16;
const ELF_MAX_SEGMENTS: usize = 8;
const ELF_MAX_IMAGE_PAGES: usize = 64;
const ELF_MMAP_FLOOR: usize = 0x20_0000;
const ELF_USER_TOP: usize = 0x0000_8000_0000_0000;
const ELF_STACK_TOP: usize = ELF_USER_TOP - 0x1000;
const ELF_LINUX_STACK_BASE: usize = ELF_STACK_TOP - 16 * 0x1000;
pub const MAX_ENTRIES: usize = 4096;
pub const MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
const MAX_MANIFEST_BYTES: usize = 64 * 1024;
const MAX_PATH_BYTES: usize = 4096;
/// Worst-case bytes one record can add on top of its data: path length, mode,
/// data length, and the stored hash.
const MAX_RECORD_OVERHEAD: u64 = 4 + MAX_PATH_BYTES as u64 + 1 + 8 + 32;
/// Upper bound on a bundle file, so decoding cannot be made to read an
/// arbitrarily large input into memory before the record bounds apply.
const MAX_BUNDLE_BYTES: u64 =
    MAX_TOTAL_BYTES + MAX_ENTRIES as u64 * MAX_RECORD_OVERHEAD + MAX_MANIFEST_BYTES as u64 + 16;

#[cfg(target_os = "linux")]
/// Linux `O_DIRECTORY`: fail unless the opened object is a directory.
const O_DIRECTORY: i32 = 0x1_0000;
#[cfg(target_os = "linux")]
/// Linux `O_NOFOLLOW`: fail instead of following a final-component symlink.
const O_NOFOLLOW: i32 = 0x2_0000;

#[derive(Debug, Clone)]
struct XpmError(String);

impl XpmError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for XpmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<io::Error> for XpmError {
    fn from(error: io::Error) -> Self {
        Self::new(error.to_string())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Manifest {
    name: String,
    version: String,
    abi: String,
    entry: String,
    requires: Vec<String>,
    hash: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Record {
    path: String,
    mode: u8,
    data: Vec<u8>,
    hash: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Bundle {
    manifest: Manifest,
    records: Vec<Record>,
}

fn main() {
    if let Err(error) = run(env::args().collect()) {
        eprintln!("xpm: {error}");
        std::process::exit(1);
    }
}

fn run(args: Vec<String>) -> Result<(), XpmError> {
    if args.len() < 2 {
        return Err(XpmError::new(usage()));
    }
    match args[1].as_str() {
        "pack" => pack_command(&args[2..]),
        "inspect" => inspect_command(&args[2..]),
        "verify" => verify_command(&args[2..]),
        "store" => store_command(&args[2..]),
        _ => Err(XpmError::new(usage())),
    }
}

fn usage() -> &'static str {
    "usage: xpm pack <dir> -o <file> | xpm inspect <file> | xpm verify <file> | xpm store <init|import|list|info|activate|rollback|export|gc|verify> ..."
}

fn pack_command(args: &[String]) -> Result<(), XpmError> {
    if args.len() != 3 || args[1] != "-o" {
        return Err(XpmError::new("usage: xpm pack <dir> -o <file>"));
    }
    let source = Path::new(&args[0]);
    let output = Path::new(&args[2]);
    let bundle = collect_bundle(source)?;
    let bytes = encode_bundle(&bundle)?;
    atomic_pack_write(output, &bytes)?;
    println!(
        "packed {} (root {})",
        output.display(),
        hex(&bundle.manifest.hash)
    );
    Ok(())
}

fn inspect_command(args: &[String]) -> Result<(), XpmError> {
    if args.len() != 1 {
        return Err(XpmError::new("usage: xpm inspect <file>"));
    }
    let bundle = decode_bundle(Path::new(&args[0]))?;
    println!("name: {}", bundle.manifest.name);
    println!("version: {}", bundle.manifest.version);
    println!("abi: {}", bundle.manifest.abi);
    println!("entry: {}", bundle.manifest.entry);
    println!("root: {}", hex(&bundle.manifest.hash));
    for requirement in &bundle.manifest.requires {
        println!("requires: {requirement}");
    }
    println!("files:");
    for record in &bundle.records {
        let kind = match record.mode {
            MODE_DIR => "dir",
            MODE_EXEC => "exec",
            _ => "file",
        };
        println!("  {kind} {} ({})", record.path, record.data.len());
    }
    Ok(())
}

fn verify_command(args: &[String]) -> Result<(), XpmError> {
    if args.len() != 1 {
        return Err(XpmError::new("usage: xpm verify <file>"));
    }
    let bundle = decode_bundle(Path::new(&args[0]))?;
    for record in &bundle.records {
        let actual = sha256(&record.data);
        if actual != record.hash {
            return Err(XpmError::new(format!(
                "data hash mismatch: {}",
                record.path
            )));
        }
    }
    let actual_root = root_hash(&bundle.records)?;
    if actual_root != bundle.manifest.hash {
        return Err(XpmError::new(format!(
            "root hash mismatch: manifest {}, computed {}",
            hex(&bundle.manifest.hash),
            hex(&actual_root)
        )));
    }
    println!("root: {}", hex(&actual_root));
    println!("verified: {} records", bundle.records.len());
    Ok(())
}

const STORE_MARKER: &[u8] = b"xero-store = 1\n";

fn store_command(args: &[String]) -> Result<(), XpmError> {
    if args.is_empty() { return Err(XpmError::new(usage())); }
    let command = args[0].as_str();
    let store = store_arg(args)?;
    match command {
        "init" => store_init(&store),
        "import" => { let b = args.get(1).filter(|x| x.as_str() != "--store").ok_or_else(|| XpmError::new("usage: xpm store import <bundle.xpm> --store <dir>"))?; store_import(Path::new(b), &store) },
        "list" => store_list(&store),
        "info" => { let n=args.get(1).ok_or_else(|| XpmError::new("usage: xpm store info <name> --store <dir>"))?; validate_component(n,"package name")?; store_info(n,&store) },
        "activate" => { let n=args.get(1).ok_or_else(|| XpmError::new("missing name"))?; let v=args.get(2).ok_or_else(|| XpmError::new("missing version"))?; validate_component(n,"package name")?; validate_component(v,"package version")?; store_activate(n,v,&store) },
        "rollback" => { let n=args.get(1).ok_or_else(|| XpmError::new("missing name"))?; validate_component(n,"package name")?; store_rollback(n,&store) },
        "export" => { let n=args.get(1).ok_or_else(|| XpmError::new("missing name"))?; let d=args.get(2).ok_or_else(|| XpmError::new("missing destination"))?; validate_component(n,"package name")?; store_export(n,Path::new(d),&store) },
        "gc" => store_gc(&store),
        "verify" => store_verify(&store),
        _ => Err(XpmError::new(usage())),
    }
}
fn store_arg(args: &[String]) -> Result<PathBuf, XpmError> {
    let index = args
        .iter()
        .position(|arg| arg == "--store")
        .ok_or_else(|| XpmError::new("missing --store"))?;
    args.get(index + 1)
        .map(PathBuf::from)
        .ok_or_else(|| XpmError::new("missing store directory"))
}

fn store_init(root: &Path) -> Result<(), XpmError> {
    if root.exists() {
        let meta = fs::symlink_metadata(root)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(XpmError::new("store is not a directory"));
        }
        let marker = root.join("xero.store");
        match read_meta(&marker) {
            Ok(bytes) if bytes == STORE_MARKER => {
                for entry in fs::read_dir(root)? {
                    let name = entry?.file_name();
                    let known = name == "xero.store"
                        || name == "objects"
                        || name == "bundles"
                        || name == "names"
                        || name == "active";
                    if !known {
                        return Err(XpmError::new("store contains unrelated entries"));
                    }
                }
            }
            Ok(_) => return Err(XpmError::new("store marker is incorrect")),
            Err(_) if fs::read_dir(root)?.next().is_none() => {
                atomic_write(&marker, STORE_MARKER)?;
            }
            Err(_) => return Err(XpmError::new("store marker missing or incorrect")),
        }
    } else {
        fs::create_dir_all(root)?;
        atomic_write(&root.join("xero.store"), STORE_MARKER)?;
    }
    for dir in ["objects", "bundles", "names", "active"] {
        fs::create_dir_all(root.join(dir))?;
    }
    ensure_store(root)?;
    println!("initialized {}", root.display());
    Ok(())
}

fn ensure_store(root: &Path) -> Result<(), XpmError> {
    validate_directory(root, "store root")?;
    let marker = root.join("xero.store");
    validate_store_file(&marker, "store marker")?;
    if read_meta(&marker)? != STORE_MARKER {
        return Err(XpmError::new("invalid store marker"));
    }
    validate_store_layout(root)
}

fn temporary_path(path: &Path) -> Result<PathBuf, XpmError> {
    let parent = path
        .parent()
        .ok_or_else(|| XpmError::new("path has no parent"))?;
    let name = path
        .file_name()
        .ok_or_else(|| XpmError::new("path has no file name"))?;
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    Ok(parent.join(format!(
        ".{}.tmp-{}-{}",
        name.to_string_lossy(),
        std::process::id(),
        stamp
    )))
}

fn atomic_write(path: &Path, data: &[u8]) -> Result<(), XpmError> {
    let parent = path
        .parent()
        .ok_or_else(|| XpmError::new("path has no parent"))?;
    fs::create_dir_all(parent)?;
    let tmp = temporary_path(path)?;
    let result = (|| {
        let mut file = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        file.write_all(data)?;
        file.sync_all()?;
        fs::rename(&tmp, path)?;
        Ok::<(), io::Error>(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result.map_err(XpmError::from)
}

fn atomic_pack_write(path: &Path, data: &[u8]) -> Result<(), XpmError> {
    if let Ok(metadata) = fs::symlink_metadata(path) {
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(XpmError::new(format!(
                "output is not a regular file: {}",
                path.display()
            )));
        }
    }
    let tmp = temporary_path(path)?;
    let result = (|| {
        let mut file = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        file.write_all(data)?;
        file.sync_all()?;
        // rename replaces a destination symlink itself rather than following it.
        fs::rename(&tmp, path)?;
        Ok::<(), io::Error>(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result.map_err(XpmError::from)
}

fn open_regular(path: &Path, label: &str, reject_hardlinks: bool) -> Result<File, XpmError> {
    let before = fs::symlink_metadata(path)?;
    validate_regular_metadata(&before, path, label, reject_hardlinks)?;
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(target_os = "linux")]
    options.custom_flags(O_NOFOLLOW);
    let file = options.open(path)?;
    let after = file.metadata()?;
    validate_regular_metadata(&after, path, label, reject_hardlinks)?;
    Ok(file)
}

fn validate_regular_metadata(
    metadata: &fs::Metadata,
    path: &Path,
    label: &str,
    reject_hardlinks: bool,
) -> Result<(), XpmError> {
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(XpmError::new(format!("{label} is not a regular file: {}", path.display())));
    }
    #[cfg(unix)]
    if reject_hardlinks && metadata.nlink() != 1 {
        return Err(XpmError::new(format!("{label} has multiple hard links: {}", path.display())));
    }
    Ok(())
}

fn validate_store_file(path: &Path, label: &str) -> Result<(), XpmError> {
    let metadata = fs::symlink_metadata(path)?;
    validate_regular_metadata(&metadata, path, label, true)
}

fn validate_directory(path: &Path, label: &str) -> Result<(), XpmError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(XpmError::new(format!("{label} is not a real directory: {}", path.display())));
    }
    Ok(())
}

fn read_limited(path: &Path, limit: u64, label: &str, reject_hardlinks: bool) -> Result<Vec<u8>, XpmError> {
    read_limited_with_metadata(path, limit, label, reject_hardlinks).map(|(bytes, _)| bytes)
}

/// Read a bounded regular file and return the descriptor's metadata too, so a
/// caller that classifies the file (for executable mode) cannot be raced by a
/// path swap between the metadata check and the open.
fn read_limited_with_metadata(
    path: &Path,
    limit: u64,
    label: &str,
    reject_hardlinks: bool,
) -> Result<(Vec<u8>, fs::Metadata), XpmError> {
    let mut file = open_regular(path, label, reject_hardlinks)?;
    let metadata = file.metadata()?;
    validate_regular_metadata(&metadata, path, label, reject_hardlinks)?;
    let mut bytes = Vec::new();
    (&mut file).take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(XpmError::new(format!("{label} exceeds size limit of {limit} bytes")));
    }
    Ok((bytes, metadata))
}

fn read_bounded(path: &Path) -> Result<Vec<u8>, XpmError> {
    read_limited(path, MAX_BUNDLE_BYTES, "file", false)
}

/// A pointer or name mapping is one hash. Bound its read so a planted file
/// cannot make the tool allocate without limit.
const MAX_METADATA_BYTES: u64 = 256;

fn read_meta(path: &Path) -> Result<Vec<u8>, XpmError> {
    read_limited(path, MAX_METADATA_BYTES, "metadata file", true)
}

fn is_atomic_temp_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix('.') else {
        return false;
    };
    let Some((target, suffix)) = rest.rsplit_once(".tmp-") else {
        return false;
    };
    let Some((pid, stamp)) = suffix.split_once('-') else {
        return false;
    };
    !target.is_empty()
        && !target.contains('/')
        && !pid.is_empty()
        && !stamp.is_empty()
        && pid.bytes().all(|byte| byte.is_ascii_digit())
        && stamp.bytes().all(|byte| byte.is_ascii_digit())
}

fn validate_store_layout(root: &Path) -> Result<(), XpmError> {
    for component in ["objects", "bundles", "names", "active"] {
        validate_directory(&root.join(component), "store component")?;
    }
    for entry in fs::read_dir(root.join("objects"))? {
        let entry = entry?;
        validate_store_file(&entry.path(), "object")?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !is_atomic_temp_name(&name) {
            parse_hash(&name)?;
        }
    }
    for entry in fs::read_dir(root.join("bundles"))? {
        let entry = entry?;
        validate_store_file(&entry.path(), "bundle")?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !is_atomic_temp_name(&name) {
            let hash = name.strip_suffix(".xpm").ok_or_else(|| XpmError::new("invalid bundle filename"))?;
            parse_hash(hash)?;
        }
    }
    for entry in fs::read_dir(root.join("names"))? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        validate_component(&name, "package name")?;
        validate_directory(&entry.path(), "name mapping directory")?;
        for mapping in fs::read_dir(entry.path())? {
            let mapping = mapping?;
            let version = mapping.file_name().to_string_lossy().into_owned();
            validate_store_file(&mapping.path(), "name mapping")?;
            if !is_atomic_temp_name(&version) {
                validate_component(&version, "package version")?;
                read_meta(&mapping.path())?;
            }
        }
    }
    for entry in fs::read_dir(root.join("active"))? {
        let entry = entry?;
        validate_store_file(&entry.path(), "active pointer")?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !is_atomic_temp_name(&name) {
            let base = name.strip_suffix(".prev").unwrap_or(&name);
            validate_component(base, "active name")?;
            read_meta(&entry.path())?;
        }
    }
    Ok(())
}

fn checked_object(root: &Path, hash: &[u8; 32]) -> Result<Vec<u8>, XpmError> {
    let path = root.join("objects").join(hex(hash));
    let data = read_bounded(&path)?;
    if sha256(&data) != *hash {
        return Err(XpmError::new(format!("corrupt object {}", hex(hash))));
    }
    Ok(data)
}

fn verify_bundle(bundle: &Bundle) -> Result<(), XpmError> {
    for record in &bundle.records {
        if sha256(&record.data) != record.hash {
            return Err(XpmError::new(format!(
                "data hash mismatch: {}",
                record.path
            )));
        }
    }
    if root_hash(&bundle.records)? != bundle.manifest.hash {
        return Err(XpmError::new("root hash mismatch"));
    }
    Ok(())
}

fn stored_bundle(root: &Path, hash: &[u8; 32]) -> Result<Bundle, XpmError> {
    let path = root.join("bundles").join(format!("{}.xpm", hex(hash)));
    let bundle = decode_bundle(&path)?;
    if bundle.manifest.hash != *hash {
        return Err(XpmError::new("bundle filename/root mismatch"));
    }
    verify_bundle(&bundle)?;
    for record in &bundle.records {
        if is_file_mode(record.mode) {
            checked_object(root, &record.hash)?;
        }
    }
    Ok(bundle)
}

fn store_import(bundle_path: &Path, root: &Path) -> Result<(), XpmError> {
    ensure_store(root)?;
    let bytes = read_bounded(bundle_path)?;
    let bundle = decode_bundle(bundle_path)?;
    verify_bundle(&bundle)?;
    let hash = hex(&bundle.manifest.hash);

    for record in &bundle.records {
        if !is_file_mode(record.mode) {
            continue;
        }
        let path = root.join("objects").join(hex(&record.hash));
        if path.exists() {
            if checked_object(root, &record.hash)? != record.data {
                return Err(XpmError::new("existing object has wrong bytes"));
            }
        } else {
            atomic_write(&path, &record.data)?;
        }
    }

    let bundle_dest = root.join("bundles").join(format!("{hash}.xpm"));
    if bundle_dest.exists() {
        if read_bounded(&bundle_dest)? != bytes {
            return Err(XpmError::new("existing bundle differs"));
        }
    } else {
        atomic_write(&bundle_dest, &bytes)?;
    }

    let mapping = root
        .join("names")
        .join(&bundle.manifest.name)
        .join(&bundle.manifest.version);
    if mapping.exists() {
        if read_meta(&mapping)? != hash.as_bytes() {
            return Err(XpmError::new("same version has a different root"));
        }
    } else {
        atomic_write(&mapping, hash.as_bytes())?;
    }
    println!(
        "imported {} {} {}",
        bundle.manifest.name, bundle.manifest.version, hash
    );
    Ok(())
}

fn read_ptr(path: &Path) -> Result<Option<[u8; 32]>, XpmError> {
    if !path.exists() {
        return Ok(None);
    }
    let text =
        String::from_utf8(read_meta(path)?).map_err(|_| XpmError::new("pointer is not UTF-8"))?;
    Ok(Some(parse_hash(text.trim())?))
}

fn store_list(root: &Path) -> Result<(), XpmError> {
    ensure_store(root)?;
    for entry in fs::read_dir(root.join("names"))? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        for version_entry in fs::read_dir(entry.path())? {
            let version_entry = version_entry?;
            let version = version_entry.file_name().to_string_lossy().into_owned();
            if is_atomic_temp_name(&version) {
                continue;
            }
            let text = String::from_utf8(read_meta(&version_entry.path())?)
                .map_err(|_| XpmError::new("mapping is not UTF-8"))?;
            let active = read_ptr(&root.join("active").join(&name))?
                .map(|hash| hex(&hash) == text.trim())
                .unwrap_or(false);
            println!(
                "{} {} {} {}",
                name,
                version,
                text.trim(),
                if active { "active" } else { "inactive" }
            );
        }
    }
    Ok(())
}

fn store_info(name: &str, root: &Path) -> Result<(), XpmError> {
    ensure_store(root)?;
    println!("package: {name}");
    let mut roots = Vec::new();
    let dir = root.join("names").join(name);
    if dir.exists() {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let version = entry.file_name().to_string_lossy().into_owned();
            if is_atomic_temp_name(&version) {
                continue;
            }
            let text = String::from_utf8(read_meta(&entry.path())?)
                .map_err(|_| XpmError::new("mapping is not UTF-8"))?;
            println!("version: {} root: {}", version, text.trim());
            roots.push(parse_hash(text.trim())?);
        }
    }
    println!(
        "active: {}",
        read_ptr(&root.join("active").join(name))?
            .map(|hash| hex(&hash))
            .unwrap_or_else(|| "none".into())
    );
    println!(
        "rollback: {}",
        read_ptr(&root.join("active").join(format!("{name}.prev")))?
            .map(|hash| hex(&hash))
            .unwrap_or_else(|| "none".into())
    );
    for hash in roots {
        let bundle = stored_bundle(root, &hash)?;
        println!("bundle {} entry {}", hex(&hash), bundle.manifest.entry);
        for requirement in bundle.manifest.requires {
            println!("requires: {requirement}");
        }
    }
    Ok(())
}

fn resolve(root: &Path, name: &str, version: &str) -> Result<[u8; 32], XpmError> {
    validate_component(name, "package name")?;
    validate_component(version, "package version")?;
    let text = String::from_utf8(read_meta(&root.join("names").join(name).join(version))?)
        .map_err(|_| XpmError::new("mapping is not UTF-8"))?;
    parse_hash(text.trim())
}

fn store_activate(name: &str, version: &str, root: &Path) -> Result<(), XpmError> {
    ensure_store(root)?;
    let hash = resolve(root, name, version)?;
    stored_bundle(root, &hash)?;
    let active = root.join("active").join(name);
    if read_ptr(&active)? == Some(hash) {
        println!("already active");
        return Ok(());
    }
    if let Some(old) = read_ptr(&active)? {
        atomic_write(
            &root.join("active").join(format!("{name}.prev")),
            hex(&old).as_bytes(),
        )?;
    }
    atomic_write(&active, hex(&hash).as_bytes())?;
    println!("activated {name} {version}");
    Ok(())
}

fn store_rollback(name: &str, root: &Path) -> Result<(), XpmError> {
    ensure_store(root)?;
    let active = root.join("active").join(name);
    let previous = root.join("active").join(format!("{name}.prev"));
    let old = read_ptr(&active)?.ok_or_else(|| XpmError::new("no active root"))?;
    let prev = read_ptr(&previous)?.ok_or_else(|| XpmError::new("no rollback root"))?;
    stored_bundle(root, &prev)?;
    atomic_write(&active, hex(&prev).as_bytes())?;
    atomic_write(&previous, hex(&old).as_bytes())?;
    println!("rolled back {name}");
    Ok(())
}

/// Ensure every component of `relative` exists under the already-opened
/// export root, creating missing directories through bound handles. Returns
/// the index in `dirs` of the opened directory for `relative`.
fn ensure_export_dir(
    dirs: &mut Vec<(String, DirHandle)>,
    relative: &str,
) -> Result<usize, XpmError> {
    if relative.is_empty() {
        return Ok(0);
    }
    let mut parent_index = 0usize;
    let mut prefix = String::new();
    for component in relative.split('/') {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(component);
        if let Some(index) = dirs.iter().position(|(path, _)| path == &prefix) {
            parent_index = index;
            continue;
        }
        let child = dirs[parent_index]
            .1
            .create_child(OsStr::new(component), "export subdirectory")?;
        dirs.push((prefix.clone(), child));
        parent_index = dirs.len() - 1;
    }
    Ok(parent_index)
}

fn store_export(name: &str, dest: &Path, root: &Path) -> Result<(), XpmError> {
    ensure_store(root)?;
    let hash = read_ptr(&root.join("active").join(name))?
        .ok_or_else(|| XpmError::new("package is not active"))?;
    let bundle = stored_bundle(root, &hash)?;
    let destination = match fs::symlink_metadata(dest) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(XpmError::new("export destination is not a directory"));
            }
            DirHandle::open(dest, "export destination")?
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(dest)?;
            DirHandle::open(dest, "export destination")?
        }
        Err(error) => return Err(error.into()),
    };
    if destination.read_dir()?.next().is_some() {
        return Err(XpmError::new("export destination is not empty"));
    }
    // Every record is written through directory handles opened from the bound
    // destination handle, creating each missing directory component with
    // `O_DIRECTORY | O_NOFOLLOW` rather than checking-and-then-writing a path.
    let mut dirs = vec![(String::new(), destination)];
    for record in &bundle.records {
        validate_rel_path(&record.path, "record path")?;
        let (parent_path, leaf) = match record.path.rsplit_once('/') {
            Some((parent, leaf)) => (parent, leaf),
            None => ("", record.path.as_str()),
        };
        let parent_index = ensure_export_dir(&mut dirs, parent_path)?;
        if record.mode == MODE_DIR {
            let child = dirs[parent_index]
                .1
                .create_child(OsStr::new(leaf), "export directory")?;
            dirs.push((record.path.clone(), child));
        } else {
            let data = checked_object(root, &record.hash)?;
            dirs[parent_index].1.create_file(
                OsStr::new(leaf),
                &data,
                record.mode == MODE_EXEC,
            )?;
        }
    }
    println!("exported {name}");
    Ok(())
}

fn collect_reachable(
    root: &Path,
) -> Result<(std::collections::HashSet<String>, std::collections::HashSet<String>), XpmError> {
    let mut objects = std::collections::HashSet::new();
    let mut bundles = std::collections::HashSet::new();
    let mut visit = |hash: [u8; 32]| -> Result<(), XpmError> {
        let bundle = stored_bundle(root, &hash)?;
        bundles.insert(hex(&hash));
        for record in bundle.records {
            if is_file_mode(record.mode) {
                checked_object(root, &record.hash)?;
                objects.insert(hex(&record.hash));
            }
        }
        Ok(())
    };
    for entry in fs::read_dir(root.join("names"))? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        for version in fs::read_dir(entry.path())? {
            let version = version?;
            if is_atomic_temp_name(&version.file_name().to_string_lossy()) {
                continue;
            }
            let text = String::from_utf8(read_meta(&version.path())?)
                .map_err(|_| XpmError::new("bad mapping"))?;
            visit(parse_hash(text.trim())?)?;
        }
    }
    for entry in fs::read_dir(root.join("active"))? {
        let entry = entry?;
        if is_atomic_temp_name(&entry.file_name().to_string_lossy()) {
            continue;
        }
        if let Some(hash) = read_ptr(&entry.path())? {
            visit(hash)?;
        }
    }
    Ok((objects, bundles))
}

fn remove_atomic_temps(directory: &Path) -> Result<(), XpmError> {
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if is_atomic_temp_name(&name) {
            validate_store_file(&entry.path(), "atomic temporary file")?;
            fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

fn clean_store_temps(root: &Path) -> Result<(), XpmError> {
    for component in ["objects", "bundles", "active"] {
        remove_atomic_temps(&root.join(component))?;
    }
    for name in fs::read_dir(root.join("names"))? {
        let name = name?;
        remove_atomic_temps(&name.path())?;
    }
    Ok(())
}

fn store_gc(root: &Path) -> Result<(), XpmError> {
    ensure_store(root)?;
    let (objects, bundles) = collect_reachable(root)?;
    // Only the exact create_new temp naming scheme is removable. Reachability is
    // validated before cleaning so unrelated/corrupt metadata still blocks GC.
    clean_store_temps(root)?;
    let mut removed_objects = 0;
    for entry in fs::read_dir(root.join("objects"))? {
        let entry = entry?;
        if entry.file_type()?.is_file()
            && !objects.contains(&entry.file_name().to_string_lossy().into_owned())
        {
            fs::remove_file(entry.path())?;
            removed_objects += 1;
        }
    }
    let mut removed_bundles = 0;
    for entry in fs::read_dir(root.join("bundles"))? {
        let entry = entry?;
        let name = entry
            .file_name()
            .to_string_lossy()
            .trim_end_matches(".xpm")
            .to_string();
        if !bundles.contains(&name) {
            fs::remove_file(entry.path())?;
            removed_bundles += 1;
        }
    }
    println!("removed {removed_objects} objects and {removed_bundles} bundles");
    Ok(())
}

fn store_verify(root: &Path) -> Result<(), XpmError> {
    ensure_store(root)?;
    let mut bundles = 0;
    for entry in fs::read_dir(root.join("bundles"))? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        if is_atomic_temp_name(&name) {
            continue;
        }
        if !name.ends_with(".xpm") || name.len() != 68 {
            return Err(XpmError::new("invalid bundle filename"));
        }
        let hash = parse_hash(&name[..64])?;
        stored_bundle(root, &hash)?;
        bundles += 1;
    }
    let mut mappings = 0;
    for entry in fs::read_dir(root.join("names"))? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            return Err(XpmError::new("invalid names entry"));
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        validate_component(&name, "package name")?;
        for version in fs::read_dir(entry.path())? {
            let version = version?;
            let label = version.file_name().to_string_lossy().into_owned();
            if is_atomic_temp_name(&label) {
                continue;
            }
            validate_component(&label, "package version")?;
            let text = String::from_utf8(read_meta(&version.path())?)
                .map_err(|_| XpmError::new("bad mapping"))?;
            let hash = parse_hash(text.trim())?;
            let bundle = stored_bundle(root, &hash)?;
            if bundle.manifest.name != name || bundle.manifest.version != label {
                return Err(XpmError::new(
                    "name mapping does not match bundle manifest",
                ));
            }
            mappings += 1;
        }
    }
    for entry in fs::read_dir(root.join("active"))? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        if is_atomic_temp_name(&name) {
            continue;
        }
        let base = name.strip_suffix(".prev").unwrap_or(&name);
        validate_component(base, "active name")?;
        if let Some(hash) = read_ptr(&root.join("active").join(&name))? {
            stored_bundle(root, &hash)?;
        }
    }
    let mut objects = 0;
    for entry in fs::read_dir(root.join("objects"))? {
        let entry = entry?;
        if !is_atomic_temp_name(&entry.file_name().to_string_lossy()) {
            objects += 1;
        }
    }
    println!("verified {bundles} bundles, {mappings} mappings, {objects} objects");
    Ok(())
}

/// An open directory that a pack traversal is bound to.
///
/// On Linux a child is named by `/proc/self/fd/N/name`, which the kernel
/// resolves to this open file rather than to a fresh pathname lookup. A
/// concurrent rename or symlink substitution of the package directory therefore
/// cannot redirect the walk outside the checked inode. Directory children are
/// opened with `O_NOFOLLOW | O_DIRECTORY`, so the handle that is recursed into
/// is the same object whose type was validated, and a symlink is refused at
/// that open. Other Unix hosts fall back to path traversal and keep the
/// check-then-open window; Linux is the host the packer is tested on.
struct DirHandle {
    /// Kept open for the lifetime of the walk. On Linux this is what
    /// `/proc/self/fd/N` resolves to, so it is the binding.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    file: File,
    #[cfg(not(target_os = "linux"))]
    path: PathBuf,
}

impl DirHandle {
    fn open(path: &Path, label: &str) -> Result<Self, XpmError> {
        let before = fs::symlink_metadata(path)?;
        if before.file_type().is_symlink() || !before.is_dir() {
            return Err(XpmError::new(format!(
                "{label} is not a real directory: {}",
                path.display()
            )));
        }
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(target_os = "linux")]
        options.custom_flags(O_DIRECTORY | O_NOFOLLOW);
        let file = options.open(path)?;
        if !file.metadata()?.is_dir() {
            return Err(XpmError::new(format!(
                "{label} is not a directory: {}",
                path.display()
            )));
        }
        Ok(Self {
            file,
            #[cfg(not(target_os = "linux"))]
            path: path.to_path_buf(),
        })
    }

    /// The path that names this handle itself.
    #[cfg(target_os = "linux")]
    fn handle_path(&self) -> PathBuf {
        let mut path = PathBuf::from("/proc/self/fd");
        path.push(self.file.as_raw_fd().to_string());
        path
    }

    /// A child path resolved through this handle.
    fn child(&self, name: &OsStr) -> PathBuf {
        #[cfg(target_os = "linux")]
        {
            let mut path = self.handle_path();
            path.push(name);
            path
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.path.join(name)
        }
    }

    fn read_dir(&self) -> Result<fs::ReadDir, XpmError> {
        #[cfg(target_os = "linux")]
        let path = self.handle_path();
        #[cfg(not(target_os = "linux"))]
        let path = self.path.clone();
        Ok(fs::read_dir(path)?)
    }

    /// Create a child directory beneath this bound handle and open it. The
    /// `create_dir` call and the returned handle both go through the same
    /// bound directory, so a path swap at the parent can never redirect them.
    fn create_child(&self, name: &OsStr, label: &str) -> Result<Self, XpmError> {
        let path = self.child(name);
        fs::create_dir(&path)?;
        Self::open(&path, label)
    }

    /// Create a new regular file beneath this bound handle, refusing any
    /// pre-existing entry and following no final-component symlink.
    fn create_file(&self, name: &OsStr, data: &[u8], executable: bool) -> Result<(), XpmError> {
        let path = self.child(name);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(target_os = "linux")]
        options.custom_flags(O_NOFOLLOW);
        #[cfg(unix)]
        options.mode(if executable { 0o755 } else { 0o644 });
        let mut file = options.open(&path)?;
        file.write_all(data)?;
        #[cfg(unix)]
        file.set_permissions(fs::Permissions::from_mode(if executable {
            0o755
        } else {
            0o644
        }))?;
        file.sync_all()?;
        Ok(())
    }
}

fn collect_bundle(source: &Path) -> Result<Bundle, XpmError> {
    let source_dir = DirHandle::open(source, "package source")?;
    // The manifest is read through the bound root handle too, so replacing the
    // package path with a symlink cannot pull in an outside manifest.
    let manifest_path = source_dir.child(OsStr::new("xero.pkg"));
    let manifest_bytes = read_limited(
        &manifest_path,
        MAX_MANIFEST_BYTES as u64,
        "manifest",
        false,
    )?;
    let manifest_text = std::str::from_utf8(&manifest_bytes)
        .map_err(|_| XpmError::new("manifest is not UTF-8"))?;
    let mut manifest = parse_manifest(manifest_text)?;
    validate_rel_path(&manifest.entry, "manifest entry")?;

    let mut records = Vec::new();
    let mut total_bytes = 0u64;
    collect_tree(&source_dir, "", &mut records, &mut total_bytes)?;
    records.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
    if records.len() > MAX_ENTRIES {
        return Err(XpmError::new(format!(
            "entry count exceeds limit of {MAX_ENTRIES}"
        )));
    }
    let entry = records.iter().find(|record| record.path == manifest.entry);
    match entry {
        Some(record) if is_file_mode(record.mode) => {}
        Some(_) => return Err(XpmError::new("manifest entry must name a regular file")),
        None => {
            return Err(XpmError::new(format!(
                "manifest entry is not packaged: {}",
                manifest.entry
            )))
        }
    }
    let root = root_hash(&records)?;
    manifest.hash = root;
    Ok(Bundle { manifest, records })
}

fn collect_tree(
    directory: &DirHandle,
    prefix: &str,
    records: &mut Vec<Record>,
    total_bytes: &mut u64,
) -> Result<(), XpmError> {
    let mut names = Vec::new();
    for item in directory.read_dir()? {
        let name = item?.file_name();
        let name = name
            .into_string()
            .map_err(|_| XpmError::new("package path is not UTF-8"))?;
        names.push(name);
    }
    names.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    for name in names {
        let relative = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        validate_rel_path(&relative, "package path")?;
        if relative == "xero.pkg" {
            continue;
        }
        let path = directory.child(OsStr::new(&name));
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() {
            return Err(XpmError::new(format!("symlink is not allowed: {relative}")));
        }
        if metadata.is_dir() {
            // Bind the recursion to the opened directory, not to `path`.
            let child = DirHandle::open(&path, "package subdirectory")?;
            records.push(Record {
                path: relative.clone(),
                mode: MODE_DIR,
                data: Vec::new(),
                hash: sha256(&[]),
            });
            collect_tree(&child, &relative, records, total_bytes)?;
        } else if metadata.is_file() {
            let remaining = MAX_TOTAL_BYTES
                .checked_sub(*total_bytes)
                .ok_or_else(|| XpmError::new("total data size overflow"))?;
            let (data, file_metadata) =
                read_limited_with_metadata(&path, remaining, "package file", false)?;
            let mode = package_file_mode(&file_metadata, &data, &relative)?;
            *total_bytes = (*total_bytes)
                .checked_add(data.len() as u64)
                .ok_or_else(|| XpmError::new("total data size overflow"))?;
            records.push(Record {
                path: relative,
                mode,
                hash: sha256(&data),
                data,
            });
        } else {
            return Err(XpmError::new(format!(
                "unsupported non-regular entry: {relative}"
            )));
        }
        if records.len() > MAX_ENTRIES {
            return Err(XpmError::new(format!(
                "entry count exceeds limit of {MAX_ENTRIES}"
            )));
        }
    }
    Ok(())
}

fn parse_manifest(text: &str) -> Result<Manifest, XpmError> {
    if text.len() > MAX_MANIFEST_BYTES {
        return Err(XpmError::new("manifest exceeds size limit"));
    }
    let mut name = None;
    let mut version = None;
    let mut abi = None;
    let mut entry = None;
    let mut hash = None;
    let mut requires = Vec::new();
    for (line_number, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line.split_once('=').ok_or_else(|| {
            XpmError::new(format!(
                "manifest line {} is not key = value",
                line_number + 1
            ))
        })?;
        let key = key.trim();
        let value = value.trim();
        if key.is_empty() || value.is_empty() || value.contains('\0') {
            return Err(XpmError::new(format!(
                "manifest line {} has an empty key or value",
                line_number + 1
            )));
        }
        match key {
            "name" => { set_once(&mut name, value, "name")?; validate_component(value, "manifest name")?; }
            "version" => { set_once(&mut version, value, "version")?; validate_component(value, "manifest version")?; }
            "abi" => set_once(&mut abi, value, "abi")?,
            "entry" => set_once(&mut entry, value, "entry")?,
            "hash" => {
                if hash.is_some() {
                    return Err(XpmError::new("manifest key repeated: hash"));
                }
                hash = Some(parse_hash(value)?);
            }
            "requires" => requires.push(value.to_string()),
            _ => return Err(XpmError::new(format!("unknown manifest key: {key}"))),
        }
    }
    let name = name.ok_or_else(|| XpmError::new("manifest missing key: name"))?;
    let version = version.ok_or_else(|| XpmError::new("manifest missing key: version"))?;
    let abi = abi.ok_or_else(|| XpmError::new("manifest missing key: abi"))?;
    if abi != "xero-1" {
        return Err(XpmError::new(format!("unsupported ABI: {abi}")));
    }
    let entry = entry.ok_or_else(|| XpmError::new("manifest missing key: entry"))?;
    validate_rel_path(&entry, "manifest entry")?;
    let hash = hash.ok_or_else(|| XpmError::new("manifest missing key: hash"))?;
    Ok(Manifest {
        name,
        version,
        abi,
        entry,
        requires,
        hash,
    })
}

fn set_once(slot: &mut Option<String>, value: &str, key: &str) -> Result<(), XpmError> {
    if slot.is_some() {
        return Err(XpmError::new(format!("manifest key repeated: {key}")));
    }
    *slot = Some(value.to_string());
    Ok(())
}

fn validate_component(value: &str, label: &str) -> Result<(), XpmError> {
    if value.is_empty() || value.len() > 128 || value == "." || value == ".." {
        return Err(XpmError::new(format!("invalid {label}: {value}")));
    }
    if value.bytes().any(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'.'|b'_'|b'+'|b'-'))) {
        return Err(XpmError::new(format!("invalid {label}: {value}")));
    }
    Ok(())
}

fn validate_rel_path(path: &str, label: &str) -> Result<(), XpmError> {
    if path.is_empty() || path.len() > MAX_PATH_BYTES {
        return Err(XpmError::new(format!("{label} is empty or too long")));
    }
    if path.contains('\0')
        || path.contains('\\')
        || path.starts_with('/')
        || Path::new(path).is_absolute()
    {
        return Err(XpmError::new(format!("invalid {label}: {path}")));
    }
    for component in path.split('/') {
        if component.is_empty() || component == "." || component == ".." {
            return Err(XpmError::new(format!("invalid {label}: {path}")));
        }
    }
    Ok(())
}

fn is_file_mode(mode: u8) -> bool {
    matches!(mode, MODE_FILE | MODE_EXEC)
}

/// Classify one regular file read from a package. On Unix the execute bit is
/// the signal: an executable package entry must be a static x86-64 ELF the
/// kernel loader accepts, so an exported executable is never a script or a
/// host-specific binary the xero loader would refuse. Non-executable files
/// keep the original mode-1 encoding for compatibility.
#[cfg(unix)]
fn package_file_mode(
    metadata: &fs::Metadata,
    data: &[u8],
    relative: &str,
) -> Result<u8, XpmError> {
    if metadata.permissions().mode() & 0o111 != 0 {
        validate_executable_data(relative, data)?;
        Ok(MODE_EXEC)
    } else {
        Ok(MODE_FILE)
    }
}

#[cfg(not(unix))]
fn package_file_mode(
    _metadata: &fs::Metadata,
    _data: &[u8],
    _relative: &str,
) -> Result<u8, XpmError> {
    Ok(MODE_FILE)
}

fn validate_record(record: &Record) -> Result<(), XpmError> {
    validate_rel_path(&record.path, "record path")?;
    if !matches!(record.mode, MODE_FILE | MODE_DIR | MODE_EXEC) {
        return Err(XpmError::new(format!("invalid record mode: {}", record.mode)));
    }
    validate_record_data(&record.path, record.mode, &record.data)
}

fn validate_record_data(path: &str, mode: u8, data: &[u8]) -> Result<(), XpmError> {
    match mode {
        MODE_FILE => Ok(()),
        MODE_DIR => {
            if !data.is_empty() {
                return Err(XpmError::new(format!(
                    "directory record has data: {path}"
                )));
            }
            Ok(())
        }
        MODE_EXEC => validate_executable_data(path, data),
        _ => Err(XpmError::new(format!("invalid record mode: {mode}"))),
    }
}

fn read_elf_u16(image: &[u8], at: usize) -> Option<u16> {
    let bytes = image.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_elf_u32(image: &[u8], at: usize) -> Option<u32> {
    let bytes = image.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_elf_u64(image: &[u8], at: usize) -> Option<u64> {
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(image.get(at..at.checked_add(8)?)?);
    Some(u64::from_le_bytes(bytes))
}

fn elf_usize(value: u64) -> Result<usize, XpmError> {
    usize::try_from(value).map_err(|_| XpmError::new("executable ELF field exceeds host size"))
}

/// Validate the same static ET_EXEC x86-64 ELF64 shape the xero loader parses:
/// bounded file size, bounded program headers/segments/pages, read-only or
/// writable mappings but never W^X, page congruence, the image floor, and no
/// overlap with the Linux stack region.
fn validate_executable_data(path: &str, data: &[u8]) -> Result<(), XpmError> {
    let reject = |reason: &str| {
        XpmError::new(format!("executable record is not a valid static x86-64 ELF: {path}: {reason}"))
    };
    if data.len() < ELF_HEADER_SIZE || data.len() > EXECUTABLE_MAX_BYTES {
        return Err(reject("size is outside the kernel image ceiling"));
    }
    if data[0..4] != [0x7F, b'E', b'L', b'F'] {
        return Err(reject("missing ELF magic"));
    }
    if data[4] != 2 || data[5] != 1 || data[6] != 1 || data[7] != 0 {
        return Err(reject("not ELF64 little-endian System V"));
    }
    if read_elf_u16(data, 16) != Some(2)
        || read_elf_u16(data, 18) != Some(62)
        || read_elf_u32(data, 20) != Some(1)
        || read_elf_u16(data, 52) != Some(ELF_HEADER_SIZE as u16)
        || read_elf_u16(data, 54) != Some(ELF_PHDR_SIZE as u16)
    {
        return Err(reject("unsupported header fields"));
    }
    let entry = elf_usize(read_elf_u64(data, 24).ok_or_else(|| reject("truncated entry"))?)?;
    let phoff = elf_usize(read_elf_u64(data, 32).ok_or_else(|| reject("truncated phoff"))?)?;
    let phnum = read_elf_u16(data, 56).ok_or_else(|| reject("truncated phnum"))? as usize;
    if phnum == 0 || phnum > ELF_MAX_PHDRS || phoff < ELF_HEADER_SIZE {
        return Err(reject("program header table out of bounds"));
    }
    let ph_end = phoff
        .checked_add(phnum.checked_mul(ELF_PHDR_SIZE).ok_or_else(|| reject("phdr overflow"))?)
        .ok_or_else(|| reject("phdr overflow"))?;
    if ph_end > data.len() {
        return Err(reject("program header table beyond file"));
    }

    let mut segments: Vec<(usize, usize)> = Vec::new();
    let mut executable_ranges: Vec<(usize, usize)> = Vec::new();
    let mut mapped_pages = 0usize;
    for index in 0..phnum {
        let header = phoff + index * ELF_PHDR_SIZE;
        if read_elf_u32(data, header) != Some(1) {
            continue;
        }
        if segments.len() == ELF_MAX_SEGMENTS {
            return Err(reject("too many load segments"));
        }
        let flags = read_elf_u32(data, header + 4).ok_or_else(|| reject("truncated segment"))?;
        let offset = elf_usize(read_elf_u64(data, header + 8).ok_or_else(|| reject("truncated segment"))?)?;
        let vaddr = elf_usize(read_elf_u64(data, header + 16).ok_or_else(|| reject("truncated segment"))?)?;
        let filesz = elf_usize(read_elf_u64(data, header + 32).ok_or_else(|| reject("truncated segment"))?)?;
        let memsz = elf_usize(read_elf_u64(data, header + 40).ok_or_else(|| reject("truncated segment"))?)?;
        let align = elf_usize(read_elf_u64(data, header + 48).ok_or_else(|| reject("truncated segment"))?)?;
        if flags & 4 == 0 {
            return Err(reject("load segment is not readable"));
        }
        if flags & 1 != 0 && flags & 2 != 0 {
            return Err(reject("writable and executable segment violates W^X"));
        }
        if memsz == 0 || filesz > memsz {
            return Err(reject("invalid segment sizes"));
        }
        if align > 1 && !align.is_power_of_two() {
            return Err(reject("segment alignment is not a power of two"));
        }
        if align > 1 && vaddr % align != offset % align {
            return Err(reject("segment alignment congruence violated"));
        }
        if vaddr & 0xFFF != offset & 0xFFF || offset < (vaddr & 0xFFF) {
            return Err(reject("segment file and virtual offsets disagree"));
        }
        if offset.checked_add(filesz).ok_or_else(|| reject("segment overflow"))? > data.len() {
            return Err(reject("segment data beyond file"));
        }
        let in_page = vaddr & 0xFFF;
        let pages = in_page
            .checked_add(memsz)
            .ok_or_else(|| reject("segment page overflow"))?
            .div_ceil(0x1000);
        if pages > ELF_MAX_IMAGE_PAGES {
            return Err(reject("segment exceeds image page cap"));
        }
        let start = vaddr & !0xFFF;
        let end = start
            .checked_add(pages.checked_mul(0x1000).ok_or_else(|| reject("segment overflow"))?)
            .ok_or_else(|| reject("segment overflow"))?;
        if start < ELF_MMAP_FLOOR || end > ELF_USER_TOP {
            return Err(reject("segment is outside the user image range"));
        }
        if start < ELF_STACK_TOP && end > ELF_LINUX_STACK_BASE {
            return Err(reject("segment overlaps the Linux stack region"));
        }
        if segments.iter().any(|&(s, e)| start < e && s < end) {
            return Err(reject("load segments overlap"));
        }
        mapped_pages = mapped_pages
            .checked_add(pages)
            .ok_or_else(|| reject("image page overflow"))?;
        if mapped_pages > ELF_MAX_IMAGE_PAGES {
            return Err(reject("image exceeds page cap"));
        }
        if flags & 1 != 0 {
            let exec_end = vaddr
                .checked_add(memsz)
                .ok_or_else(|| reject("segment entry range overflow"))?;
            executable_ranges.push((vaddr, exec_end));
        }
        segments.push((start, end));
    }
    if segments.is_empty() {
        return Err(reject("no loadable segments"));
    }
    if !executable_ranges
        .iter()
        .any(|&(start, end)| entry >= start && entry < end)
    {
        return Err(reject("entry point is outside an executable segment"));
    }
    Ok(())
}

fn encode_bundle(bundle: &Bundle) -> Result<Vec<u8>, XpmError> {
    for record in &bundle.records {
        validate_record(record)?;
    }
    let manifest = encode_manifest(&bundle.manifest);
    if manifest.len() > MAX_MANIFEST_BYTES {
        return Err(XpmError::new("manifest exceeds size limit"));
    }
    let mut output = Vec::new();
    output.extend_from_slice(MAGIC);
    put_u16(&mut output, FORMAT_VERSION);
    put_u16(&mut output, 0);
    put_u32(&mut output, manifest.len() as u32);
    output.extend_from_slice(manifest.as_bytes());
    put_u32(&mut output, bundle.records.len() as u32);
    for record in &bundle.records {
        encode_record(record, &mut output)?;
    }
    Ok(output)
}

fn encode_manifest(manifest: &Manifest) -> String {
    let mut output = format!(
        "name = {}\nversion = {}\nabi = {}\nentry = {}\nhash = {}\n",
        manifest.name,
        manifest.version,
        manifest.abi,
        manifest.entry,
        hex(&manifest.hash)
    );
    for requirement in &manifest.requires {
        output.push_str("requires = ");
        output.push_str(requirement);
        output.push('\n');
    }
    output
}

fn encode_record(record: &Record, output: &mut Vec<u8>) -> Result<(), XpmError> {
    let path = record.path.as_bytes();
    if path.len() > MAX_PATH_BYTES {
        return Err(XpmError::new("record path exceeds size limit"));
    }
    put_u32(output, path.len() as u32);
    output.extend_from_slice(path);
    output.push(record.mode);
    put_u64(output, record.data.len() as u64);
    output.extend_from_slice(&record.data);
    output.extend_from_slice(&record.hash);
    Ok(())
}

fn root_hash(records: &[Record]) -> Result<[u8; 32], XpmError> {
    let mut stream = Vec::new();
    for record in records {
        encode_record(record, &mut stream)?;
    }
    Ok(sha256(&stream))
}

fn decode_bundle(path: &Path) -> Result<Bundle, XpmError> {
    let bytes = read_bounded(path)?;
    let mut cursor = Cursor::new(&bytes);
    if cursor.take(4)? != MAGIC {
        return Err(XpmError::new("invalid xpm magic"));
    }
    if cursor.u16()? != FORMAT_VERSION {
        return Err(XpmError::new("unsupported xpm version"));
    }
    if cursor.u16()? != 0 {
        return Err(XpmError::new("nonzero reserved header"));
    }
    let manifest_len = cursor.u32()? as usize;
    if manifest_len > MAX_MANIFEST_BYTES {
        return Err(XpmError::new("manifest exceeds size limit"));
    }
    let manifest_text = std::str::from_utf8(cursor.take(manifest_len)?)
        .map_err(|_| XpmError::new("manifest is not UTF-8"))?;
    let manifest = parse_manifest(manifest_text)?;
    validate_rel_path(&manifest.entry, "manifest entry")?;
    let count = cursor.u32()? as usize;
    if count > MAX_ENTRIES {
        return Err(XpmError::new(format!(
            "entry count exceeds limit of {MAX_ENTRIES}"
        )));
    }
    let mut records = Vec::with_capacity(count);
    let mut total = 0u64;
    for _ in 0..count {
        let path_len = cursor.u32()? as usize;
        if path_len == 0 || path_len > MAX_PATH_BYTES {
            return Err(XpmError::new("record path is empty or too long"));
        }
        let path = std::str::from_utf8(cursor.take(path_len)?)
            .map_err(|_| XpmError::new("record path is not UTF-8"))?
            .to_string();
        validate_rel_path(&path, "record path")?;
        let mode = cursor.byte()?;
        if !matches!(mode, MODE_FILE | MODE_DIR | MODE_EXEC) {
            return Err(XpmError::new("invalid record mode"));
        }
        let data_len = cursor.u64()?;
        if data_len > MAX_TOTAL_BYTES {
            return Err(XpmError::new("record data exceeds size limit"));
        }
        total = total
            .checked_add(data_len)
            .ok_or_else(|| XpmError::new("total data size overflow"))?;
        if total > MAX_TOTAL_BYTES {
            return Err(XpmError::new(format!(
                "total data exceeds limit of {MAX_TOTAL_BYTES} bytes"
            )));
        }
        if mode == MODE_DIR && data_len != 0 {
            return Err(XpmError::new("directory record has data"));
        }
        let data = cursor.take(data_len as usize)?.to_vec();
        let hash = cursor.array32()?;
        validate_record_data(&path, mode, &data)?;
        records.push(Record {
            path,
            mode,
            data,
            hash,
        });
    }
    if cursor.remaining() != 0 {
        return Err(XpmError::new("trailing bytes after xpm records"));
    }
    for pair in records.windows(2) {
        if pair[0].path.as_bytes() >= pair[1].path.as_bytes() {
            return Err(XpmError::new(
                "records are not strictly sorted or are duplicated",
            ));
        }
    }
    let entry = records.iter().find(|record| record.path == manifest.entry);
    if !matches!(entry, Some(record) if is_file_mode(record.mode)) {
        return Err(XpmError::new(
            "manifest entry is not a packaged regular file",
        ));
    }
    Ok(Bundle { manifest, records })
}

struct Cursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}
impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }
    fn take(&mut self, length: usize) -> Result<&'a [u8], XpmError> {
        let end = self
            .offset
            .checked_add(length)
            .ok_or_else(|| XpmError::new("bundle length overflow"))?;
        if end > self.bytes.len() {
            return Err(XpmError::new("truncated xpm bundle"));
        }
        let result = &self.bytes[self.offset..end];
        self.offset = end;
        Ok(result)
    }
    fn byte(&mut self) -> Result<u8, XpmError> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, XpmError> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Result<u32, XpmError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u64(&mut self) -> Result<u64, XpmError> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }
    fn array32(&mut self) -> Result<[u8; 32], XpmError> {
        let b = self.take(32)?;
        let mut result = [0; 32];
        result.copy_from_slice(b);
        Ok(result)
    }
    fn remaining(&self) -> usize {
        self.bytes.len() - self.offset
    }
}

fn put_u16(output: &mut Vec<u8>, value: u16) {
    output.extend_from_slice(&value.to_le_bytes());
}
fn put_u32(output: &mut Vec<u8>, value: u32) {
    output.extend_from_slice(&value.to_le_bytes());
}
fn put_u64(output: &mut Vec<u8>, value: u64) {
    output.extend_from_slice(&value.to_le_bytes());
}

fn parse_hash(value: &str) -> Result<[u8; 32], XpmError> {
    if value.len() != 64 {
        return Err(XpmError::new(
            "manifest hash must be 64 hexadecimal characters",
        ));
    }
    let mut result = [0; 32];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        result[index] = (hex_digit(pair[0])? << 4) | hex_digit(pair[1])?;
    }
    Ok(result)
}
fn hex_digit(byte: u8) -> Result<u8, XpmError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(XpmError::new("manifest hash is not hexadecimal")),
    }
}
fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        output.push(DIGITS[(byte >> 4) as usize] as char);
        output.push(DIGITS[(byte & 0xf) as usize] as char);
    }
    output
}

fn sha256(input: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut padded = input.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word) in chunk.chunks_exact(4).take(16).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut output = [0; 32];
    for (i, word) in h.iter().enumerate() {
        output[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    output
}

/// A minimal structurally valid static ELF64 x86-64 image for tests.
#[cfg(test)]
fn test_static_elf(size: usize) -> Vec<u8> {
    assert!(size >= ELF_HEADER_SIZE + ELF_PHDR_SIZE);
    let mut image = vec![0u8; size];
    image[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    image[4] = 2;
    image[5] = 1;
    image[6] = 1;
    image[7] = 0;
    image[16..18].copy_from_slice(&2u16.to_le_bytes());
    image[18..20].copy_from_slice(&62u16.to_le_bytes());
    image[20..24].copy_from_slice(&1u32.to_le_bytes());
    image[24..32].copy_from_slice(&0x40_0000u64.to_le_bytes());
    image[32..40].copy_from_slice(&(ELF_HEADER_SIZE as u64).to_le_bytes());
    image[52..54].copy_from_slice(&(ELF_HEADER_SIZE as u16).to_le_bytes());
    image[54..56].copy_from_slice(&(ELF_PHDR_SIZE as u16).to_le_bytes());
    image[56..58].copy_from_slice(&1u16.to_le_bytes());
    let ph = ELF_HEADER_SIZE;
    image[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes());
    image[ph + 4..ph + 8].copy_from_slice(&5u32.to_le_bytes());
    image[ph + 8..ph + 16].copy_from_slice(&0u64.to_le_bytes());
    image[ph + 16..ph + 24].copy_from_slice(&0x40_0000u64.to_le_bytes());
    image[ph + 24..ph + 32].copy_from_slice(&0x40_0000u64.to_le_bytes());
    image[ph + 32..ph + 40].copy_from_slice(&(size as u64).to_le_bytes());
    image[ph + 40..ph + 48].copy_from_slice(&(size as u64).to_le_bytes());
    image[ph + 48..ph + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    image
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(label: &str) -> PathBuf {
        let path = env::temp_dir().join(format!(
            "xpm-{label}-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&path).unwrap();
        path
    }
    fn fixture(label: &str) -> (PathBuf, PathBuf) {
        let dir = temp_dir(label);
        fs::create_dir(dir.join("bin")).unwrap();
        fs::write(dir.join("xero.pkg"), "# package\nname = demo\nversion = 1\nabi = xero-1\nentry = bin/start\nhash = 0000000000000000000000000000000000000000000000000000000000000000\nrequires = console.read\n").unwrap();
        fs::write(dir.join("bin/start"), b"hello\n").unwrap();
        fs::write(dir.join("readme"), b"documentation\n").unwrap();
        let out = dir.with_extension("xpm");
        (dir, out)
    }
    fn cleanup(dir: &Path, out: &Path) {
        let _ = fs::remove_dir_all(dir);
        let _ = fs::remove_file(out);
    }

    #[test]
    fn sha256_known_vector() {
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
    #[test]
    fn round_trip_and_deterministic() {
        let (dir, out) = fixture("round");
        let bundle = collect_bundle(&dir).unwrap();
        let bytes = encode_bundle(&bundle).unwrap();
        fs::write(&out, &bytes).unwrap();
        let decoded = decode_bundle(&out).unwrap();
        assert_eq!(decoded, bundle);
        assert_eq!(
            bytes,
            encode_bundle(&collect_bundle(&dir).unwrap()).unwrap()
        );
        cleanup(&dir, &out);
    }
    #[test]
    fn corruption_detected() {
        let (dir, out) = fixture("corrupt");
        let bytes = encode_bundle(&collect_bundle(&dir).unwrap()).unwrap();
        let mut data_corrupt = bytes.clone();
        let index = data_corrupt.len() - 33;
        data_corrupt[index] ^= 1;
        fs::write(&out, &data_corrupt).unwrap();
        let decoded = decode_bundle(&out).unwrap();
        assert!(verify_records(&decoded).is_err());
        let mut hash_corrupt = bytes;
        let index = hash_corrupt.len() - 1;
        hash_corrupt[index] ^= 1;
        fs::write(&out, &hash_corrupt).unwrap();
        let decoded = decode_bundle(&out).unwrap();
        assert!(verify_records(&decoded).is_err());
        cleanup(&dir, &out);
    }
    #[test]
    fn duplicate_record_refused() {
        let (dir, out) = fixture("duplicate");
        let mut bundle = collect_bundle(&dir).unwrap();
        let file = bundle
            .records
            .iter()
            .find(|record| record.mode == MODE_FILE)
            .unwrap()
            .clone();
        bundle.records.push(file);
        let bytes = encode_bundle(&bundle).unwrap();
        fs::write(&out, &bytes).unwrap();
        assert!(decode_bundle(&out).is_err());
        cleanup(&dir, &out);
    }
    #[test]
    fn manifest_refusals() {
        assert!(parse_manifest("name = n\nversion = 1\nabi = xero-1\nentry = ../x\nhash = 0000000000000000000000000000000000000000000000000000000000000000\n").is_err());
        assert!(validate_rel_path("../escape", "path").is_err());
        assert!(validate_rel_path("/absolute", "path").is_err());
        assert!(parse_manifest("name = n\nversion = 1\nabi = linux-x86_64\nentry = x\nhash = 0000000000000000000000000000000000000000000000000000000000000000\n").is_err());
        assert!(parse_manifest("name = n\nversion = 1\nabi = xero-1\nentry = x\nhash = 0000000000000000000000000000000000000000000000000000000000000000\nwat = no\n").is_err());
    }
    #[cfg(unix)]
    #[test]
    fn symlink_refused() {
        use std::os::unix::fs::symlink;
        let (dir, out) = fixture("symlink");
        symlink("readme", dir.join("link")).unwrap();
        assert!(collect_bundle(&dir).is_err());
        cleanup(&dir, &out);
    }

    #[cfg(unix)]
    #[test]
    fn executable_entry_roundtrips_at_busybox_size() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, out) = fixture("executable");
        let image = test_static_elf(165_664);
        let start = dir.join("bin/start");
        fs::write(&start, &image).unwrap();
        let mut permissions = fs::metadata(&start).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&start, permissions).unwrap();

        let bundle = collect_bundle(&dir).unwrap();
        let record = bundle
            .records
            .iter()
            .find(|record| record.path == "bin/start")
            .unwrap();
        assert_eq!(record.mode, MODE_EXEC);
        assert_eq!(record.data.len(), 165_664);
        let bytes = encode_bundle(&bundle).unwrap();
        fs::write(&out, &bytes).unwrap();
        let decoded = decode_bundle(&out).unwrap();
        assert_eq!(decoded, bundle);
        cleanup(&dir, &out);
    }

    #[cfg(unix)]
    #[test]
    fn executable_mode_requires_a_valid_static_elf() {
        use std::os::unix::fs::PermissionsExt;
        assert!(validate_record_data("bin/tool", MODE_EXEC, b"#!/bin/sh\n").is_err());
        assert!(validate_record_data("bin/tool", MODE_EXEC, &test_static_elf(165_664)).is_ok());
        assert!(validate_record_data("dir", MODE_DIR, b"x").is_err());
        assert!(validate_record_data("file", MODE_FILE, b"any bytes").is_ok());

        let (dir, out) = fixture("bad-exec");
        let start = dir.join("bin/start");
        fs::write(&start, b"#!/bin/sh\necho not-elf\n").unwrap();
        let mut permissions = fs::metadata(&start).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&start, permissions).unwrap();
        assert!(collect_bundle(&dir).is_err());
        cleanup(&dir, &out);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn export_directory_handle_survives_path_swap_without_escaping() {
        use std::ffi::OsStr;
        use std::os::unix::fs::symlink;
        let dir = temp_dir("bound-handle");
        let actual = dir.join("dest");
        let moved = dir.join("moved");
        let outside = dir.join("outside");
        fs::create_dir(&actual).unwrap();
        fs::create_dir(&outside).unwrap();
        let handle = DirHandle::open(&actual, "export destination").unwrap();
        fs::rename(&actual, &moved).unwrap();
        symlink(&outside, &actual).unwrap();

        handle.create_file(OsStr::new("safe"), b"inside", false).unwrap();
        handle.create_child(OsStr::new("sub"), "export subdirectory").unwrap();
        assert_eq!(fs::read(moved.join("safe")).unwrap(), b"inside");
        assert!(moved.join("sub").is_dir());
        assert!(!outside.join("safe").exists());
        assert!(!outside.join("sub").exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bound_file_creation_refuses_symlinks_and_existing_entries() {
        use std::ffi::OsStr;
        use std::os::unix::fs::symlink;
        let dir = temp_dir("bound-file");
        let target = dir.join("target");
        fs::write(&target, b"original").unwrap();
        let dest = dir.join("dest");
        fs::create_dir(&dest).unwrap();
        let handle = DirHandle::open(&dest, "export destination").unwrap();
        symlink(&target, dest.join("link")).unwrap();
        assert!(handle.create_file(OsStr::new("link"), b"new", false).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"original");
        fs::write(dest.join("existing"), b"old").unwrap();
        assert!(handle.create_file(OsStr::new("existing"), b"new", false).is_err());
        assert_eq!(fs::read(dest.join("existing")).unwrap(), b"old");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn pack_rejects_oversized_manifest_before_full_read() {
        let (dir, out) = fixture("large-manifest");
        let file = File::create(dir.join("xero.pkg")).unwrap();
        file.set_len(MAX_MANIFEST_BYTES as u64 + 1).unwrap();
        assert!(collect_bundle(&dir).is_err());
        cleanup(&dir, &out);
    }

    #[test]
    fn pack_rejects_oversized_file_during_bounded_read() {
        let (dir, out) = fixture("large-file");
        let file = File::create(dir.join("bin/start")).unwrap();
        file.set_len(MAX_TOTAL_BYTES + 1).unwrap();
        assert!(collect_bundle(&dir).is_err());
        cleanup(&dir, &out);
    }

    #[test]
    fn pack_rejects_aggregate_overflow_during_bounded_reads() {
        let (dir, out) = fixture("aggregate-overflow");
        let file_a = File::create(dir.join("bin/start")).unwrap();
        file_a.set_len(MAX_TOTAL_BYTES / 2 + 1).unwrap();
        let file_b = File::create(dir.join("readme")).unwrap();
        file_b.set_len(MAX_TOTAL_BYTES / 2 + 1).unwrap();
        assert!(collect_bundle(&dir).is_err());
        cleanup(&dir, &out);
    }

    #[cfg(unix)]
    #[test]
    fn pack_refuses_live_and_dangling_output_symlinks() {
        use std::os::unix::fs::symlink;
        let dir = temp_dir("output-symlink");
        let payload = b"bundle bytes";
        let target = dir.join("target");
        fs::write(&target, b"preserve me").unwrap();
        let live_link = dir.join("live-link");
        symlink(&target, &live_link).unwrap();
        assert!(atomic_pack_write(&live_link, payload).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"preserve me");

        let dangling_target = dir.join("not-created");
        let dangling_link = dir.join("dangling-link");
        symlink(&dangling_target, &dangling_link).unwrap();
        assert!(atomic_pack_write(&dangling_link, payload).is_err());
        assert!(!dangling_target.exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn open_regular_checks_the_opened_object_not_the_path() {
        use std::os::unix::fs::symlink;
        let dir = temp_dir("open-regular");
        let file = dir.join("file");
        fs::write(&file, b"bytes").unwrap();
        assert!(open_regular(&file, "input", true).is_ok());

        // A directory opens read-only, so only the metadata of the descriptor
        // can refuse it. This is the re-check that closes the swap race: a
        // path that passed the pre-check cannot be substituted for a directory
        // or a special file between that check and the open.
        let subdir = dir.join("dir");
        fs::create_dir(&subdir).unwrap();
        assert!(open_regular(&subdir, "input", true).is_err());

        // The final component is opened with O_NOFOLLOW, so a symlink is
        // refused even when its target is an acceptable regular file.
        let link = dir.join("link");
        symlink(&file, &link).unwrap();
        assert!(open_regular(&link, "input", true).is_err());

        // A second hard link means the path is not uniquely owned; the
        // descriptor's link count is what refuses it.
        let hard = dir.join("hard");
        fs::hard_link(&file, &hard).unwrap();
        assert!(open_regular(&file, "input", true).is_err());
        let _ = fs::remove_dir_all(dir);
    }
}


#[cfg(test)]
mod store_tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};
    fn td(label:&str)->PathBuf{let p=env::temp_dir().join(format!("xpm-store-{label}-{}",SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()));fs::create_dir_all(&p).unwrap();p}
    fn bundle_file(dir:&Path,version:&str,content:&[u8])->PathBuf{let data=content.to_vec();let record=Record{path:"bin/app".into(),mode:MODE_FILE,hash:sha256(&data),data};let mut m=Manifest{name:"demo".into(),version:version.into(),abi:"xero-1".into(),entry:"bin/app".into(),requires:vec!["console.read".into()],hash:[0;32]};m.hash=root_hash(std::slice::from_ref(&record)).unwrap();let out=dir.join(format!("{}-{}.xpm",version,hex(&m.hash)));fs::write(&out,encode_bundle(&Bundle{manifest:m,records:vec![record]}).unwrap()).unwrap();out}
    #[test] fn store_round_trip_and_rollback(){let d=td("round");let store=d.join("store");store_init(&store).unwrap();let b1=bundle_file(&d,"1",b"one");let b2=bundle_file(&d,"2",b"two");store_import(&b1,&store).unwrap();store_import(&b2,&store).unwrap();store_activate("demo","1",&store).unwrap();store_activate("demo","2",&store).unwrap();let prev=fs::read_to_string(store.join("active/demo.prev")).unwrap();let active=fs::read_to_string(store.join("active/demo")).unwrap();store_activate("demo","2",&store).unwrap();assert_eq!(fs::read_to_string(store.join("active/demo.prev")).unwrap(),prev);store_rollback("demo",&store).unwrap();assert_eq!(fs::read_to_string(store.join("active/demo")).unwrap(),prev);assert_eq!(fs::read_to_string(store.join("active/demo.prev")).unwrap(),active);let out=d.join("out");store_export("demo",&out,&store).unwrap();assert_eq!(fs::read(out.join("bin/app")).unwrap(),b"one");let _=fs::remove_dir_all(d);}
    #[test] fn store_gc_and_corruption_refusal(){let d=td("gc");let store=d.join("store");store_init(&store).unwrap();let b=bundle_file(&d,"1",b"bytes");store_import(&b,&store).unwrap();let orphan=store.join("objects").join(hex(&sha256(b"orphan")));fs::write(&orphan,b"orphan").unwrap();store_activate("demo","1",&store).unwrap();store_gc(&store).unwrap();assert!(!orphan.exists());let h=sha256(b"bytes");fs::write(store.join("objects").join(hex(&h)),b"bad").unwrap();assert!(store_verify(&store).is_err());assert!(store_gc(&store).is_err());let _=fs::remove_dir_all(d);}
    #[test] fn store_rejects_unsafe_components_and_nonempty_export(){for bad in ["../x","a/b",".",""]{assert!(validate_component(bad,"component").is_err());}let d=td("safety");let store=d.join("store");store_init(&store).unwrap();let b=bundle_file(&d,"1",b"x");store_import(&b,&store).unwrap();store_activate("demo","1",&store).unwrap();let out=d.join("out");fs::create_dir(&out).unwrap();fs::write(out.join("occupied"),b"x").unwrap();assert!(store_export("demo",&out,&store).is_err());let _=fs::remove_dir_all(d);}
    #[test] fn store_rejects_conflicting_version_and_wrong_object(){let d=td("conflict");let store=d.join("store");store_init(&store).unwrap();let b1=bundle_file(&d,"1",b"one");let b2=bundle_file(&d,"1",b"two");store_import(&b1,&store).unwrap();assert!(store_import(&b2,&store).is_err());let h=sha256(b"one");fs::write(store.join("objects").join(hex(&h)),b"tampered").unwrap();assert!(store_import(&b1,&store).is_err());assert!(store_verify(&store).is_err());let _=fs::remove_dir_all(d);}

    #[test]
    fn store_init_accepts_an_empty_existing_directory() {
        let root = td("init");
        let store = root.join("store");
        fs::create_dir_all(&store).unwrap();
        store_init(&store).unwrap();
        assert_eq!(fs::read(store.join("xero.store")).unwrap(), STORE_MARKER);
        fs::write(store.join("junk"), b"x").unwrap();
        assert!(store_init(&store).is_err());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn store_refuses_oversized_metadata_without_sweeping() {
        let root = td("metadata");
        let store = root.join("store");
        store_init(&store).unwrap();
        let bundle = bundle_file(&root, "1", b"bytes");
        store_import(&bundle, &store).unwrap();
        store_activate("demo", "1", &store).unwrap();
        fs::write(
            store.join("active/demo"),
            vec![b'0'; MAX_METADATA_BYTES as usize + 1],
        )
        .unwrap();
        assert!(store_verify(&store).is_err());
        assert!(store_gc(&store).is_err());
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn every_store_operation_refuses_symlinked_internal_directories() {
        use std::os::unix::fs::symlink;
        for component in ["objects", "bundles", "names", "active"] {
            let root = td(component);
            let store = root.join("store");
            store_init(&store).unwrap();
            let external = root.join("external");
            fs::create_dir(&external).unwrap();
            let protected = external.join("keep");
            fs::write(&protected, b"outside data").unwrap();
            let real = store.join(component);
            let backup = store.join(format!("{component}.real"));
            fs::rename(&real, &backup).unwrap();
            symlink(&external, &real).unwrap();

            assert!(ensure_store(&store).is_err(), "{component}");
            assert!(store_gc(&store).is_err(), "{component}");
            assert_eq!(fs::read(&protected).unwrap(), b"outside data");

            fs::remove_file(&real).unwrap();
            fs::rename(&backup, &real).unwrap();
            let _ = fs::remove_dir_all(root);
        }
    }

    #[cfg(unix)]
    #[test]
    fn store_refuses_hardlinked_internal_files() {
        let root = td("hardlink");
        let store = root.join("store");
        store_init(&store).unwrap();
        let bundle = bundle_file(&root, "1", b"linked object");
        store_import(&bundle, &store).unwrap();
        let object = store.join("objects").join(hex(&sha256(b"linked object")));
        let outside_link = root.join("outside-link");
        fs::hard_link(&object, &outside_link).unwrap();
        assert!(ensure_store(&store).is_err());
        assert!(store_gc(&store).is_err());
        assert_eq!(fs::read(&outside_link).unwrap(), b"linked object");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn store_export_restores_executable_mode_at_busybox_size() {
        let root = td("exec-export");
        let store = root.join("store");
        store_init(&store).unwrap();
        let image = test_static_elf(165_664);
        let record = Record {
            path: "bin/busybox".into(),
            mode: MODE_EXEC,
            hash: sha256(&image),
            data: image.clone(),
        };
        let mut manifest = Manifest {
            name: "demo".into(),
            version: "1".into(),
            abi: "xero-1".into(),
            entry: "bin/busybox".into(),
            requires: vec!["console.read".into()],
            hash: [0; 32],
        };
        manifest.hash = root_hash(std::slice::from_ref(&record)).unwrap();
        let bundle_path = root.join("executable.xpm");
        fs::write(
            &bundle_path,
            encode_bundle(&Bundle {
                manifest,
                records: vec![record],
            })
            .unwrap(),
        )
        .unwrap();
        store_import(&bundle_path, &store).unwrap();
        store_activate("demo", "1", &store).unwrap();

        let out = root.join("out");
        store_export("demo", &out, &store).unwrap();
        let exported = out.join("bin/busybox");
        assert_eq!(fs::read(&exported).unwrap(), image);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&exported).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755);
        }
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn store_export_refuses_symlinked_destinations() {
        use std::os::unix::fs::symlink;
        let root = td("export-symlink");
        let store = root.join("store");
        store_init(&store).unwrap();
        let bundle = bundle_file(&root, "1", b"bytes");
        store_import(&bundle, &store).unwrap();
        store_activate("demo", "1", &store).unwrap();

        let outside = root.join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("keep"), b"outside data").unwrap();
        let link = root.join("out-link");
        symlink(&outside, &link).unwrap();
        assert!(store_export("demo", &link, &store).is_err());
        assert_eq!(fs::read(outside.join("keep")).unwrap(), b"outside data");

        let nonempty = root.join("nonempty");
        fs::create_dir(&nonempty).unwrap();
        symlink(&outside, nonempty.join("sneaky")).unwrap();
        assert!(store_export("demo", &nonempty, &store).is_err());
        assert_eq!(fs::read(outside.join("keep")).unwrap(), b"outside data");
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn gc_cleans_only_generated_stale_temporary_files() {
        let root = td("stale-temp");
        let store = root.join("store");
        store_init(&store).unwrap();
        let bundle = bundle_file(&root, "1", b"kept object");
        store_import(&bundle, &store).unwrap();
        store_activate("demo", "1", &store).unwrap();

        let object_temp = store.join("objects/.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.tmp-123-456");
        let bundle_temp = store.join("bundles/.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.xpm.tmp-123-456");
        let mapping_temp = store.join("names/demo/.1.tmp-123-456");
        let active_temp = store.join("active/.demo.tmp-123-456");
        for path in [&object_temp, &bundle_temp, &mapping_temp, &active_temp] {
            fs::write(path, b"partial publication").unwrap();
        }

        assert!(ensure_store(&store).is_ok());
        store_gc(&store).unwrap();
        for path in [&object_temp, &bundle_temp, &mapping_temp, &active_temp] {
            assert!(!path.exists(), "stale temp remained: {}", path.display());
        }
        assert_eq!(
            fs::read(store.join("objects").join(hex(&sha256(b"kept object")))).unwrap(),
            b"kept object"
        );
        let _ = fs::remove_dir_all(root);
    }
}

#[cfg(test)]
fn verify_records(bundle: &Bundle) -> Result<(), XpmError> {
    for record in &bundle.records {
        if sha256(&record.data) != record.hash {
            return Err(XpmError::new("data hash mismatch"));
        }
    }
    let computed = root_hash(&bundle.records)?;
    if computed != bundle.manifest.hash {
        return Err(XpmError::new("root hash mismatch"));
    }
    Ok(())
}
