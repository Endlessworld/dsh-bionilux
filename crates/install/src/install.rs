//! 安装：下载 → 校验 → 解包到暂存 → 自检 → 原子换入 → 状态。
//!
//! 暂存 + rename 的意义是「失败不留半装」：任何一步出错只删暂存目录，已安装的旧 runtime 原封不动。
//! GNU 式的 `rename(staging, slot)` 要求目标不存在，所以换入是先 `slot → .old-*`、再 `staging → slot`、
//! 最后删 `.old-*`；中间任何一步失败都能从 `.old-*` 手工恢复。

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use super::assets::{AssetKind, AssetSpec, download_verified};
use super::extract::extract_tar_xz;
use super::manifest::Runtime;
use super::{env_root, runtime_dir};

/// 单个 runtime 槽位的固定子路径（与 dsh `instances/<id>/{backend,rootfs}` 同构）。
#[derive(Debug, Clone)]
pub struct Slot {
    pub root: PathBuf,
    pub backend: PathBuf,
    pub rootfs: PathBuf,
    pub node: PathBuf,
}

impl Slot {
    pub fn new(files_dir: &Path, runtime_id: &str) -> Slot {
        let root = runtime_dir(files_dir, runtime_id);
        Slot {
            backend: root.join("backend"),
            rootfs: root.join("rootfs"),
            node: root.join("node"),
            root,
        }
    }

    /// `nativeLibraryDir` 里的 loader 才是 glibc loader 的发布形态（app 数据目录里的不能被 execve）。
    pub fn launcher(&self) -> PathBuf {
        self.backend.join("bin/bionilux")
    }

    pub fn preload(&self) -> PathBuf {
        self.backend.join("lib/libbionilux_preload.so")
    }

    pub fn record_path(&self) -> PathBuf {
        self.root.join("install.json")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Record {
    pub runtime_id: String,
    pub release_version: String,
    pub architecture: String,
    pub installed_at: u64,
    /// 资产名 → sha256（升级时用于判断能不能只换部分资产）
    pub assets: Vec<(String, String)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Downloading,
    Extracting,
    Verifying,
    Activating,
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// 安装一个 runtime 槽位。`progress(phase, asset_name, done, total)`。
pub fn install<F, C>(
    files_dir: &Path,
    runtime: &Runtime,
    release_version: &str,
    progress: F,
    cancelled: C,
) -> Result<Record, String>
where
    F: Fn(Phase, &str, u64, Option<u64>),
    C: Fn() -> bool,
{
    let specs = runtime.asset_specs()?;
    let slot = Slot::new(files_dir, &runtime.id);
    let staging = env_root(files_dir).join(format!(".staging-{}", runtime.id));
    remove_dir(&staging)?;
    fs::create_dir_all(&staging).map_err(|e| format!("创建暂存目录失败: {e}"))?;

    let cache = env_root(files_dir).join("downloads");
    let mut archives: Vec<(AssetSpec, PathBuf)> = Vec::new();
    for spec in specs {
        if cancelled() {
            remove_dir(&staging)?;
            return Err("已取消".into());
        }
        let archive = cache.join(&spec.name);
        if !archive_matches(&archive, &spec) {
            progress(Phase::Downloading, &spec.name, 0, Some(spec.size));
            let name = spec.name.clone();
            download_verified(
                &spec,
                &cache,
                |done, total| progress(Phase::Downloading, &name, done, total),
                &cancelled,
            )
            .map_err(|e| {
                let _ = remove_dir(&staging);
                format!("下载 {} 失败: {e}", spec.name)
            })?;
        }
        archives.push((spec, archive));
    }

    // 先解压后自检：自检看的是真实布局，不是清单里写的名字。
    let targets = [
        (&slot.backend, AssetKind::Backend),
        (&slot.rootfs, AssetKind::Rootfs),
        (&slot.node, AssetKind::Node),
    ];
    for ((spec, archive), (target, kind)) in archives.iter().zip(targets) {
        if cancelled() {
            remove_dir(&staging)?;
            return Err("已取消".into());
        }
        progress(Phase::Extracting, &spec.name, 0, None);
        let in_staging = staging.join(target.file_name().unwrap_or_default());
        extract_tar_xz(archive, &in_staging, kind).map_err(|e| {
            let _ = remove_dir(&staging);
            format!("解包 {} 失败: {e}", spec.name)
        })?;
    }

    progress(Phase::Verifying, "", 0, None);
    if let Err(error) = verify_layout(&staging, runtime) {
        let _ = remove_dir(&staging);
        return Err(error);
    }

    let record = Record {
        runtime_id: runtime.id.clone(),
        release_version: release_version.to_string(),
        architecture: runtime.architecture.clone(),
        installed_at: now_secs(),
        assets: archives
            .iter()
            .map(|(spec, _)| (spec.name.clone(), spec.sha256.clone()))
            .collect(),
    };
    let text = serde_json::to_string_pretty(&record).map_err(|e| format!("写安装记录失败: {e}"))?;
    fs::write(staging.join("install.json"), text).map_err(|e| format!("写安装记录失败: {e}"))?;

    // 旧槽位存在 = 升级。guest 的 /root 与 /home 是用户数据，新解出的 rootfs 让位给旧内容。
    if let Err(error) = preserve_guest_home(&slot.root, &staging) {
        let _ = remove_dir(&staging);
        return Err(error);
    }

    progress(Phase::Activating, "", 0, None);
    if let Err(error) = activate(staging.clone(), &slot.root) {
        let _ = remove_dir(&staging);
        return Err(error);
    }
    Ok(record)
}

/// guest 家目录：升级时要跨 rootfs 版本保留的用户数据。
/// 升级时从旧 rootfs 搬走的目录。
///
/// `root`/`home` 是用户环境；`opt`、`usr/local` 是「用户自己装的东西」的常规落点；
/// `etc/apt` 保存用户配的软件源（官方/镜像选择）。不搬 `/var`、`/usr`（除 local）、
/// 其余 `/etc`——那些是 rootfs 自己的内容，混进来只会把新版本弄脏。
const GUEST_HOME_DIRS: [&str; 5] = ["root", "home", "opt", "usr/local", "etc/apt"];

/// 把旧槽位的 guest 家目录并进暂存 rootfs。
///
/// 同名条目以旧内容为准，新 rootfs 独有的文件保留。符号链接原样搬（不解析，避免顺着链接
/// 把宿主路径写进来），FIFO/socket/设备文件跳过：那些是 guest 里可以重建的产品。
fn preserve_guest_home(slot: &Path, staging: &Path) -> Result<(), String> {
    let old_rootfs = slot.join("rootfs");
    if !old_rootfs.is_dir() {
        return Ok(());
    }
    for name in GUEST_HOME_DIRS {
        let from = old_rootfs.join(name);
        match fs::symlink_metadata(&from) {
            Ok(meta) if meta.is_dir() => {}
            // 旧家目录本身是链接或普通文件：说不清边界，宁可让安装失败也别静默丢数据。
            Ok(_) => {
                return Err(format!(
                    "旧 runtime 的 /{name} 不是目录，拒绝保留: {}",
                    from.display()
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(format!("检查 {} 失败: {error}", from.display())),
        }
        merge_entry(&from, &staging.join("rootfs").join(name))?;
    }
    Ok(())
}

/// 递归合并，`dst` 已有同名条目时以 `src` 为准。
fn merge_entry(src: &Path, dst: &Path) -> Result<(), String> {
    let meta =
        fs::symlink_metadata(src).map_err(|e| format!("读取 {} 失败: {e}", src.display()))?;
    if meta.file_type().is_symlink() {
        let target =
            fs::read_link(src).map_err(|e| format!("读取链接 {} 失败: {e}", src.display()))?;
        remove_entry(dst)?;
        return copy_symlink(&target, dst);
    }
    if meta.is_dir() {
        if let Ok(existing) = fs::symlink_metadata(dst)
            && (!existing.is_dir() || existing.file_type().is_symlink())
        {
            remove_entry(dst)?;
        }
        fs::create_dir_all(dst).map_err(|e| format!("创建 {} 失败: {e}", dst.display()))?;
        let entries =
            fs::read_dir(src).map_err(|e| format!("读取目录 {} 失败: {e}", src.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("读取目录 {} 失败: {e}", src.display()))?;
            merge_entry(&entry.path(), &dst.join(entry.file_name()))?;
        }
        return Ok(());
    }
    if meta.is_file() {
        if let Ok(existing) = fs::symlink_metadata(dst) {
            if existing.file_type().is_symlink() {
                // 不删掉链接，`fs::copy` 会跟着它写到 rootfs 外面去。
                fs::remove_file(dst)
                    .map_err(|e| format!("删除同名链接 {} 失败: {e}", dst.display()))?;
            } else if existing.is_dir() {
                remove_dir(dst)?;
            }
        }
        fs::copy(src, dst).map_err(|e| format!("复制 {} 失败: {e}", src.display()))?;
    }
    Ok(())
}

/// 删一条路径：目录递归删，链接和文件只删自己那一层。
fn remove_entry(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => remove_dir(path),
        Ok(_) => fs::remove_file(path).map_err(|e| format!("删除 {} 失败: {e}", path.display())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("检查 {} 失败: {error}", path.display())),
    }
}

#[cfg(unix)]
fn copy_symlink(target: &Path, at: &Path) -> Result<(), String> {
    std::os::unix::fs::symlink(target, at).map_err(|e| format!("创建符号链接失败: {e}"))
}

#[cfg(not(unix))]
fn copy_symlink(_target: &Path, at: &Path) -> Result<(), String> {
    Err(format!("宿主不支持符号链接: {}", at.display()))
}

/// 暂存目录 → 槽位目录（保留旧目录直到新目录就位）。
fn activate(staging: PathBuf, slot: &Path) -> Result<(), String> {
    let name = slot
        .file_name()
        .ok_or_else(|| format!("槽位路径没有文件名: {}", slot.display()))?
        .to_string_lossy()
        .into_owned();
    // 固定名字（不用时间戳）：同一槽位同时只会有一个待删的旧目录，重装前先清掉即可。
    let old = slot.with_file_name(format!("{name}.old"));
    if slot.exists() {
        remove_dir(&old)?;
        fs::rename(slot, &old).map_err(|e| format!("移走旧 runtime 失败: {e}"))?;
    }
    if let Err(error) = fs::rename(&staging, slot) {
        // 新目录没就位：把旧目录换回去，别留下一个空槽位。
        if old.exists()
            && let Err(restore) = fs::rename(&old, slot)
        {
            // 回滚也失败：磁盘上现在是「旧目录叫 <slot>.old、槽位不存在」。
            // 只在内存里报错的话，下次启动就没人知道东西在哪。
            record_rollback_failure(
                slot,
                &format!("restore {} -> {}: {restore}", old.display(), slot.display()),
            );
        }
        return Err(format!("启用新 runtime 失败: {error}"));
    }
    remove_dir(&old)?;
    // Debian minimal rootfs 不带 /etc/resolv.conf（或只留一个指向 systemd-resolved 的坏链），
    // guest 里 apt/dpkg 会因为无法解析仓库域名而失败。装完补一份公网解析器。
    let resolv = slot.join("rootfs/etc/resolv.conf");
    if let Some(parent) = resolv.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::remove_file(&resolv);
    let _ = fs::write(&resolv, "nameserver 8.8.8.8\nnameserver 1.1.1.1\n");
    Ok(())
}

/// 回滚失败必须留痕：日志追加到环境根目录的 `.rollback-failures.log`。
///
/// 它只用于事后排障，**不改变控制流**：写日志失败就静默（原始错误照旧抛给调用方）。
fn record_rollback_failure(slot: &Path, detail: &str) {
    let Some(root) = slot.parent() else {
        return;
    };
    let at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let line = format!("{at}\t{detail}\n");
    if let Ok(mut file) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(root.join(".rollback-failures.log"))
    {
        let _ = std::io::Write::write_all(&mut file, line.as_bytes());
    }
}

/// 自检只看真实文件：启动器、preload、bash、glibc 解释器、共享 node。
fn verify_layout(root: &Path, runtime: &Runtime) -> Result<(), String> {
    let backend = root.join("backend");
    expect_file(&backend.join("bin/bionilux"), "backend/bin/bionilux")?;
    expect_file(
        &backend.join("lib/libbionilux_preload.so"),
        "backend/lib/libbionilux_preload.so",
    )?;
    let rootfs = root.join("rootfs");
    expect_file(&rootfs.join("bin/bash"), "rootfs/bin/bash")?;
    let loaders = runtime.glibc_loader_candidates();
    if !loaders.iter().any(|rel| rootfs.join(rel).exists()) {
        return Err(format!(
            "rootfs 缺少 glibc 解释器，尝试过: {}",
            loaders.join(", ")
        ));
    }
    if resolve_node_root(&root.join("node"), runtime.node_binary()).is_none() {
        return Err(format!("共享 node 缺少 {}", runtime.node_binary()));
    }
    Ok(())
}

fn expect_file(path: &Path, label: &str) -> Result<(), String> {
    match fs::metadata(path) {
        Ok(meta) if meta.is_file() => Ok(()),
        Ok(_) => Err(format!("{label} 不是普通文件: {}", path.display())),
        Err(_) => Err(format!("缺少 {label}: {}", path.display())),
    }
}

/// node 归档可能是扁平的（`bin/node`）也可能带一层版本目录
/// （`node-v24.22.0-linux-arm64/bin/node`）；两种都认，多一层就报错。
pub fn resolve_node_root(dir: &Path, node_binary: &str) -> Option<PathBuf> {
    if dir.join(node_binary).is_file() {
        return Some(dir.to_path_buf());
    }
    let mut candidates = Vec::new();
    for entry in fs::read_dir(dir).ok()? {
        let entry = entry.ok()?;
        if entry.file_type().ok()?.is_dir() && entry.path().join(node_binary).is_file() {
            candidates.push(entry.path());
        }
    }
    if candidates.len() == 1 {
        return candidates.pop();
    }
    None
}

/// 缓存命中：名称一致、字节数一致，且摘要仍匹配清单。
fn archive_matches(archive: &Path, spec: &AssetSpec) -> bool {
    let Ok(meta) = fs::metadata(archive) else {
        return false;
    };
    if !meta.is_file() || meta.len() != spec.size {
        return false;
    }
    use sha2::{Digest, Sha256};
    let Ok(mut file) = fs::File::open(archive) else {
        return false;
    };
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 256 * 1024];
    loop {
        match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => hasher.update(&buffer[..read]),
            Err(_) => return false,
        }
    }
    let actual: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    actual == spec.sha256
}

/// 兜底清理：进程被杀在解包半途时留下的暂存/旧目录（否则每次中断都会漏几百 MB）。
pub fn cleanup_staging(files_dir: &Path) {
    let env = env_root(files_dir);
    let Ok(entries) = fs::read_dir(&env) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy().into_owned();
        if name.starts_with(".staging-") {
            let _ = fs::remove_dir_all(entry.path());
            continue;
        }
        // `<id>.old` 是换入过程的中转备份：只有 `<id>` 已经就位它才是多余的。
        // 槽位缺失时它可能是唯一副本（上次在 slot→.old 与 staging→slot 之间被杀），
        // 删了旧环境就再也回不来。
        if let Some(id) = name.strip_suffix(".old")
            && !env.join(id).exists()
        {
            continue;
        }
        if name.ends_with(".old") {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

/// 删目录：不存在算成功（幂等，调用方不必先判断）。
pub fn remove_dir(path: &Path) -> Result<(), String> {
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("删除 {} 失败: {error}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::Release;
    use std::cell::RefCell;

    const REAL: &str = include_str!("../tests/fixtures/linux-release.json");
    const BACKEND_OLD: &[u8] = include_bytes!("../tests/fixtures/backend-old.tar.xz");
    const BACKEND_NEW: &[u8] = include_bytes!("../tests/fixtures/backend-new.tar.xz");
    const ROOTFS: &[u8] = include_bytes!("../tests/fixtures/rootfs.tar.xz");
    const NODE: &[u8] = include_bytes!("../tests/fixtures/node.tar.xz");
    const NODE_BROKEN: &[u8] = include_bytes!("../tests/fixtures/node-broken.tar.xz");

    /// 清单里的资产 URL 决定缓存文件名，所以夹具名必须与 URL 尾段一致。
    fn asset_entry(name: &str, bytes: &[u8]) -> String {
        format!(
            r#"{{"url":"https://github.com/Endlessworld/dsh-bionilux/releases/download/v0.11.0/{name}","sha256":"{}","size":{},"unpackedSize":1024}}"#,
            sha256_hex(bytes),
            bytes.len()
        )
    }

    fn release_for(backend: (&str, &[u8]), rootfs: (&str, &[u8]), node: (&str, &[u8])) -> Release {
        let json = format!(
            r#"{{"schemaVersion":1,"version":"0.11.0","runtimes":[{{"id":"test","label":"Test","architecture":"arm64","backend":"bionilux","backendAsset":{},"rootfsAsset":{},"nodeAsset":{}}}]}}"#,
            asset_entry(backend.0, backend.1),
            asset_entry(rootfs.0, rootfs.1),
            asset_entry(node.0, node.1)
        );
        Release::parse(json.as_bytes()).unwrap()
    }

    /// 预置下载缓存：摘要命中后 `install` 不会碰网络。
    fn seed_cache(files_dir: &Path, assets: &[(&str, &[u8])]) {
        let cache = env_root(files_dir).join("downloads");
        fs::create_dir_all(&cache).unwrap();
        for (name, bytes) in assets {
            fs::write(cache.join(name), bytes).unwrap();
        }
    }

    fn install_with(
        files_dir: &Path,
        backend: (&str, &[u8]),
        rootfs: (&str, &[u8]),
        node: (&str, &[u8]),
    ) -> Result<Record, String> {
        seed_cache(files_dir, &[backend, rootfs, node]);
        let release = release_for(backend, rootfs, node);
        let runtime = release.runtime_for("aarch64").unwrap();
        install(files_dir, runtime, "0.11.0", |_, _, _, _| {}, || false)
    }

    fn put(path: &Path, content: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "linux-runtime-install-{name}-{}-{}",
            std::process::id(),
            now_secs()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn touch(path: &Path) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, b"x").unwrap();
    }

    #[test]
    fn node_root_accepts_flat_and_single_version_directory() {
        let dir = scratch("node-root");
        assert!(resolve_node_root(&dir, "bin/node").is_none());
        touch(&dir.join("bin/node"));
        assert_eq!(resolve_node_root(&dir, "bin/node"), Some(dir.clone()));

        let nested = scratch("node-nested");
        touch(&nested.join("node-v24.22.0-linux-arm64/bin/node"));
        assert_eq!(
            resolve_node_root(&nested, "bin/node"),
            Some(nested.join("node-v24.22.0-linux-arm64"))
        );

        // 两个版本目录并存 = 说不清用哪个，宁可报错
        touch(&nested.join("node-v24.22.1-linux-arm64/bin/node"));
        assert!(resolve_node_root(&nested, "bin/node").is_none());
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&nested);
    }

    #[test]
    fn verify_layout_lists_the_missing_piece() {
        let release = Release::parse(REAL.as_bytes()).unwrap();
        let runtime = release.runtime_for("aarch64").unwrap();
        let root = scratch("verify");
        touch(&root.join("backend/bin/bionilux"));
        touch(&root.join("backend/lib/libbionilux_preload.so"));
        touch(&root.join("rootfs/bin/bash"));
        touch(&root.join("rootfs/usr/lib/ld-linux-aarch64.so.1"));
        touch(&root.join("node/bin/node"));
        // 解释器在 usr/lib（merged-usr）时也要认
        assert!(verify_layout(&root, runtime).is_ok());
        fs::remove_dir_all(root.join("node")).unwrap();
        let error = verify_layout(&root, runtime).unwrap_err();
        assert!(error.contains("node"), "{error}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn install_writes_the_slot_and_the_record() {
        let files_dir = scratch("install-ok");
        let record = install_with(
            &files_dir,
            ("backend-new.tar.xz", BACKEND_NEW),
            ("rootfs.tar.xz", ROOTFS),
            ("node.tar.xz", NODE),
        )
        .unwrap();

        let slot = Slot::new(&files_dir, "test");
        assert_eq!(fs::read_to_string(slot.launcher()).unwrap(), "new");
        assert!(slot.preload().is_file());
        assert!(slot.rootfs.join("bin/bash").is_file());
        assert!(slot.node.join("bin/node").is_file());
        // 装完要补上解析器配置：缺了它 apt 在 guest 里解析不了仓库域名
        assert!(slot.rootfs.join("etc/resolv.conf").is_file());

        let saved: Record =
            serde_json::from_str(&fs::read_to_string(slot.record_path()).unwrap()).unwrap();
        assert_eq!(saved.runtime_id, "test");
        assert_eq!(saved.release_version, "0.11.0");
        assert_eq!(saved.architecture, "arm64");
        assert_eq!(saved.assets.len(), 3);
        assert_eq!(record.assets, saved.assets);
        let _ = fs::remove_dir_all(&files_dir);
    }

    #[test]
    fn a_failed_self_check_keeps_the_previous_runtime() {
        let files_dir = scratch("verify-fail");
        install_with(
            &files_dir,
            ("backend-old.tar.xz", BACKEND_OLD),
            ("rootfs.tar.xz", ROOTFS),
            ("node.tar.xz", NODE),
        )
        .unwrap();
        let slot = Slot::new(&files_dir, "test");

        let error = install_with(
            &files_dir,
            ("backend-new.tar.xz", BACKEND_NEW),
            ("rootfs.tar.xz", ROOTFS),
            ("node-broken.tar.xz", NODE_BROKEN),
        )
        .unwrap_err();

        assert!(error.contains("node"), "{error}");
        // 旧 runtime 一个字节都没动
        assert_eq!(fs::read_to_string(slot.launcher()).unwrap(), "old");
        assert!(slot.rootfs.join("bin/bash").is_file());
        // 失败只丢暂存目录
        assert!(!env_root(&files_dir).join(".staging-test").exists());
        let _ = fs::remove_dir_all(&files_dir);
    }

    #[test]
    fn cleanup_staging_removes_leftovers_but_keeps_the_slot() {
        let files_dir = scratch("cleanup");
        let env = env_root(&files_dir);
        put(&env.join(".staging-test/backend/bin/bionilux"), "x");
        put(&env.join("test.old/bin/bionilux"), "x");
        put(&env.join("test/bin/bionilux"), "old");
        put(&env.join("downloads/backend-old.tar.xz"), "x");

        cleanup_staging(&files_dir);

        assert!(!env.join(".staging-test").exists());
        assert!(!env.join("test.old").exists());
        assert!(env.join("test/bin/bionilux").is_file());
        assert!(env.join("downloads/backend-old.tar.xz").is_file());
        let _ = fs::remove_dir_all(&files_dir);
    }

    #[test]
    fn cleanup_staging_keeps_the_only_surviving_slot() {
        let files_dir = scratch("cleanup-crash");
        let env = env_root(&files_dir);
        // 上次在 slot→.old 与 staging→slot 之间被杀：槽位还没就位，`.old` 是唯一副本
        put(&env.join("test.old/bin/bionilux"), "old");

        cleanup_staging(&files_dir);

        assert!(env.join("test.old/bin/bionilux").is_file());
        let _ = fs::remove_dir_all(&files_dir);
    }

    #[test]
    fn a_matching_download_is_reused_instead_of_refetched() {
        let files_dir = scratch("cache-hit");
        let assets = [
            ("backend-new.tar.xz", BACKEND_NEW),
            ("rootfs.tar.xz", ROOTFS),
            ("node.tar.xz", NODE),
        ];
        seed_cache(&files_dir, &assets);
        let release = release_for(assets[0], assets[1], assets[2]);
        let runtime = release.runtime_for("aarch64").unwrap();
        let phases = RefCell::new(Vec::new());

        install(
            &files_dir,
            runtime,
            "0.11.0",
            |phase, _, _, _| phases.borrow_mut().push(phase),
            || false,
        )
        .unwrap();

        // 摘要命中就不该再走下载（真走下载会去打 github.com）
        assert_eq!(
            *phases.borrow(),
            vec![
                Phase::Extracting,
                Phase::Extracting,
                Phase::Extracting,
                Phase::Verifying,
                Phase::Activating
            ]
        );
        let _ = fs::remove_dir_all(&files_dir);
    }

    #[test]
    fn activate_failure_reports_an_error_and_restores_the_old_slot() {
        let files_dir = scratch("activate-fail");
        let slot = Slot::new(&files_dir, "test");
        put(&slot.launcher(), "old");
        let missing_staging = env_root(&files_dir).join(".staging-test");
        assert!(!missing_staging.exists());

        let error = activate(missing_staging, &slot.root).unwrap_err();

        assert!(error.contains("启用新 runtime 失败"), "{error}");
        // 旧目录被换回原位，而不是留下一个空槽位
        assert_eq!(fs::read_to_string(slot.launcher()).unwrap(), "old");
        assert!(!slot.root.with_file_name("test.old").exists());
        let _ = fs::remove_dir_all(&files_dir);
    }

    #[test]
    fn reinstalling_the_same_slot_replaces_the_old_tree() {
        let files_dir = scratch("reinstall");
        install_with(
            &files_dir,
            ("backend-old.tar.xz", BACKEND_OLD),
            ("rootfs.tar.xz", ROOTFS),
            ("node.tar.xz", NODE),
        )
        .unwrap();
        let slot = Slot::new(&files_dir, "test");
        assert_eq!(fs::read_to_string(slot.launcher()).unwrap(), "old");

        install_with(
            &files_dir,
            ("backend-new.tar.xz", BACKEND_NEW),
            ("rootfs.tar.xz", ROOTFS),
            ("node.tar.xz", NODE),
        )
        .unwrap();

        assert_eq!(fs::read_to_string(slot.launcher()).unwrap(), "new");
        // 不叠加：备份目录已清掉，环境目录下只剩缓存和当前槽位
        let env = env_root(&files_dir);
        assert!(!env.join("test.old").exists());
        let mut names: Vec<String> = fs::read_dir(&env)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, vec!["downloads", "test"]);
        let _ = fs::remove_dir_all(&files_dir);
    }

    #[test]
    fn upgrade_keeps_guest_home_and_new_rootfs_files() {
        let files_dir = scratch("upgrade-home");
        install_with(
            &files_dir,
            ("backend-old.tar.xz", BACKEND_OLD),
            ("rootfs.tar.xz", ROOTFS),
            ("node.tar.xz", NODE),
        )
        .unwrap();
        let slot = Slot::new(&files_dir, "test");
        put(&slot.rootfs.join("root/.bash_history"), "apt update\n");
        put(&slot.rootfs.join("home/dev/notes.txt"), "keep me");

        install_with(
            &files_dir,
            ("backend-new.tar.xz", BACKEND_NEW),
            ("rootfs.tar.xz", ROOTFS),
            ("node.tar.xz", NODE),
        )
        .unwrap();

        assert_eq!(fs::read_to_string(slot.launcher()).unwrap(), "new");
        assert_eq!(
            fs::read_to_string(slot.rootfs.join("root/.bash_history")).unwrap(),
            "apt update\n"
        );
        assert_eq!(
            fs::read_to_string(slot.rootfs.join("home/dev/notes.txt")).unwrap(),
            "keep me"
        );
        // 新 rootfs 自己带的系统文件不能因为保留家目录而消失
        assert!(slot.rootfs.join("bin/bash").is_file());
        let _ = fs::remove_dir_all(&files_dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_home_root_fails_the_install_instead_of_dropping_data() {
        let files_dir = scratch("upgrade-home-link");
        install_with(
            &files_dir,
            ("backend-old.tar.xz", BACKEND_OLD),
            ("rootfs.tar.xz", ROOTFS),
            ("node.tar.xz", NODE),
        )
        .unwrap();
        let slot = Slot::new(&files_dir, "test");
        let outside = scratch("upgrade-home-link-outside");
        let home = slot.rootfs.join("home");
        let _ = fs::remove_dir_all(&home);
        fs::remove_file(&home).ok();
        std::os::unix::fs::symlink(&outside, &home).unwrap();

        let error = install_with(
            &files_dir,
            ("backend-new.tar.xz", BACKEND_NEW),
            ("rootfs.tar.xz", ROOTFS),
            ("node.tar.xz", NODE),
        )
        .unwrap_err();

        assert!(error.contains("不是目录"), "{error}");
        // 拒绝就拒绝到底：旧 runtime 一个字节都没动
        assert_eq!(fs::read_to_string(slot.launcher()).unwrap(), "old");
        let _ = fs::remove_dir_all(&files_dir);
        let _ = fs::remove_dir_all(&outside);
    }

    #[cfg(unix)]
    #[test]
    fn preserved_symlinks_are_recreated_not_followed() {
        let files_dir = scratch("upgrade-home-symlink");
        install_with(
            &files_dir,
            ("backend-old.tar.xz", BACKEND_OLD),
            ("rootfs.tar.xz", ROOTFS),
            ("node.tar.xz", NODE),
        )
        .unwrap();
        let slot = Slot::new(&files_dir, "test");
        put(&slot.rootfs.join("home/dev/data/real.txt"), "payload");
        std::os::unix::fs::symlink("data/real.txt", slot.rootfs.join("home/dev/link.txt")).unwrap();

        install_with(
            &files_dir,
            ("backend-new.tar.xz", BACKEND_NEW),
            ("rootfs.tar.xz", ROOTFS),
            ("node.tar.xz", NODE),
        )
        .unwrap();

        let link = slot.rootfs.join("home/dev/link.txt");
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read_link(&link).unwrap(), Path::new("data/real.txt"));
        let _ = fs::remove_dir_all(&files_dir);
    }
}
