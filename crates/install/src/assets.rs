//! 资产规格校验与带校验的下载。
//!
//! 三条硬规则（缺一条就不是「失败关闭」）：
//! 1. 只接受 https，且首跳必须落在固定发布仓的 `/releases/download/` 下；跳转逐跳校验主机；
//! 2. 边下边算 sha256，落盘字节数必须同时等于清单的 `size`；任一不符即删除，不留半装；
//! 3. 先写 `.<sha>.part`，校验通过才 rename 成最终名字——中断只会留下可清理的临时文件。

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{ALLOWED_HOSTS, MAX_ASSET_BYTES, RELEASE_PATH_PREFIX};

/// 资产种类决定解包上限与符号链接策略（见 `extract`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AssetKind {
    Plugin,
    Runtime,
    Backend,
    Rootfs,
    Node,
}

impl AssetKind {
    pub fn as_str(self) -> &'static str {
        match self {
            AssetKind::Plugin => "plugin",
            AssetKind::Runtime => "runtime",
            AssetKind::Backend => "backend",
            AssetKind::Rootfs => "rootfs",
            AssetKind::Node => "node",
        }
    }
}

/// 清单里的一条资产（`{kind, name, sha256, size, url}`）。
#[derive(Debug, Clone)]
pub struct AssetSpec {
    pub kind: AssetKind,
    pub name: String,
    pub sha256: String,
    pub size: u64,
    pub url: String,
}

/// 规格自检：不合法就不该发起下载（省一次失败的网络往返，也让错误指向清单而不是网络）。
pub fn spec_verdict(spec: &AssetSpec) -> Result<(), String> {
    if !is_lower_hex_sha256(&spec.sha256) {
        return Err(format!(
            "sha256 必须是 64 位小写十六进制（实际 {} 字符）",
            spec.sha256.len()
        ));
    }
    if spec.size == 0 || spec.size > MAX_ASSET_BYTES {
        return Err(format!(
            "size 必须落在 1..={MAX_ASSET_BYTES}（实际 {}）",
            spec.size
        ));
    }
    if !is_plain_file_name(&spec.name) {
        return Err(format!("资产名只能是单段文件名（实际 {:?}）", spec.name));
    }
    url_verdict(&spec.url)?;
    Ok(())
}

/// 首跳 URL 判定：https + 白名单主机 + 固定发布仓路径前缀。
pub fn url_verdict(url: &str) -> Result<(), String> {
    let (host, path) = split_https(url)?;
    if !host_allowed(&host) {
        return Err(format!("资产主机不在白名单: {host}"));
    }
    if !path.starts_with(RELEASE_PATH_PREFIX) {
        return Err(format!("资产路径不在发布仓目录下: {path}"));
    }
    Ok(())
}

/// 跳转跳点判定：只允许白名单主机（GitHub 会跳到 `objects.githubusercontent.com` 之类的 CDN）。
pub fn hop_verdict(url: &str) -> Result<(), String> {
    let (host, _) = split_https(url)?;
    if !host_allowed(&host) {
        return Err(format!("跳转主机不在白名单: {host}"));
    }
    Ok(())
}

fn host_allowed(host: &str) -> bool {
    ALLOWED_HOSTS
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(host))
}

/// 拆出 `https://host[:port]/path`；拒绝 userinfo、非 https、无路径。
fn split_https(url: &str) -> Result<(String, String), String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| format!("只接受 https 资产地址: {url}"))?;
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => return Err(format!("资产地址缺少路径: {url}")),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(format!("资产地址主机非法: {url}"));
    }
    let host = match authority.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => host,
        Some(_) => return Err(format!("资产地址端口非法: {url}")),
        None => authority,
    };
    if host.is_empty() {
        return Err(format!("资产地址主机非法: {url}"));
    }
    Ok((host.to_string(), path.to_string()))
}

fn is_lower_hex_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_plain_file_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
}

const DOWNLOAD_ATTEMPTS: usize = 4;

/// 单趟传输的失败分类：网络/IO、408、429、5xx 值得再试；其它 4xx 重试也不会变。
enum TransferError {
    Retry(String),
    Fatal(String),
}

impl TransferError {
    /// 状态码决定能否重试；文案带上状态码，不让「已尝试 N 次」盖掉真正原因。
    fn from_status(code: u16, message: String) -> Self {
        if code == 408 || code == 429 || (500..600).contains(&code) {
            Self::Retry(message)
        } else {
            Self::Fatal(message)
        }
    }

    fn message(self) -> String {
        match self {
            Self::Retry(message) | Self::Fatal(message) => message,
        }
    }
}

/// 下载 + 校验（断点续传 + 重试）；返回最终落盘路径。
///
/// 网络中断不再等于安装失败：`.part` 临时文件跨尝试保留，用 `Range` 接着下；
/// 4xx（除 408/429）不可能成功，立即失败；内容校验失败也不再重下——字节已坏，再下也是白费。
///
/// `progress` 每约 1 MiB 回调一次；`cancelled` 返回 true 时中止并丢掉临时文件。
pub fn download_verified<P, C>(
    spec: &AssetSpec,
    dest_dir: &Path,
    progress: P,
    cancelled: C,
) -> Result<PathBuf, String>
where
    P: Fn(u64, Option<u64>),
    C: Fn() -> bool,
{
    spec_verdict(spec)?;
    fs::create_dir_all(dest_dir).map_err(|e| format!("创建资产目录失败: {e}"))?;

    let part = dest_dir.join(format!(".{}.part", spec.sha256));
    let final_path = dest_dir.join(&spec.name);
    download_attempts(
        &part,
        &final_path,
        spec,
        || download_part(spec, &part, &progress, &cancelled),
        &cancelled,
    )?;
    Ok(final_path)
}

/// 重试循环：网络类错误保留 `.part` 供下次续传；不可重试的错误与校验失败直接返回。
fn download_attempts<D, C>(
    part: &Path,
    final_path: &Path,
    spec: &AssetSpec,
    transfer: D,
    cancelled: &C,
) -> Result<(), String>
where
    D: Fn() -> Result<(), TransferError>,
    C: Fn() -> bool,
{
    let mut last = String::new();

    for attempt in 0..DOWNLOAD_ATTEMPTS {
        if attempt > 0 {
            // 退避期间也能取消：分片睡，避免用户点取消后还要等满一轮
            for _ in 0..attempt * 2 {
                if cancelled() {
                    let _ = fs::remove_file(part);
                    return Err("下载已取消".into());
                }
                std::thread::sleep(Duration::from_millis(1500));
            }
        }
        match transfer() {
            Ok(()) => match verify_part(part, spec) {
                Ok(()) => {
                    fs::remove_file(final_path).ok();
                    fs::rename(part, final_path).map_err(|e| format!("资产落位失败: {e}"))?;
                    return Ok(());
                }
                Err(error) => {
                    // 字节已坏，续传或重下都只会得到同一份坏字节：直接失败，坏 part 不留
                    let _ = fs::remove_file(part);
                    return Err(error);
                }
            },
            Err(TransferError::Fatal(error)) => {
                if error == "下载已取消" {
                    let _ = fs::remove_file(part);
                }
                return Err(error);
            }
            Err(TransferError::Retry(error)) => last = error,
        }
    }

    // 临时文件是不是真的留下了，决定这句话该不该说：连阶段断开的失败
    // 一行字节都没写过，声称「重试会续传」只会把人带到错的方向。
    let kept = part.is_file();
    Err(format!(
        "{last}（已尝试 {DOWNLOAD_ATTEMPTS} 次；{}）",
        if kept {
            "临时文件已保留，重试会续传"
        } else {
            "没有留下可续传的临时文件"
        }
    ))
}

/// 单趟下载：已有的 `part` 字节数用 `Range` 请求续传。
fn download_part<P, C>(
    spec: &AssetSpec,
    part: &Path,
    progress: &P,
    cancelled: &C,
) -> Result<(), TransferError>
where
    P: Fn(u64, Option<u64>),
    C: Fn() -> bool,
{
    let mut have = fs::metadata(part).map(|meta| meta.len()).unwrap_or(0);
    if have > spec.size {
        let _ = fs::remove_file(part);
        have = 0;
    }
    if have == spec.size {
        progress(have, Some(spec.size));
        return Ok(());
    }

    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(20))
        .timeout_read(Duration::from_secs(60))
        .redirects(0)
        .build();

    let range = (have > 0).then_some(have);
    let mut response = fetch_following_redirects(&agent, &spec.url, cancelled, range)?;
    // 只有 206 才算续传，且 Content-Range 必须正好接在本地已有字节之后；错位的字节不能 append。
    let mut resuming = range.is_some() && response.status() == 206;
    if resuming
        && let Err(reason) = resume_verdict(response.header("content-range"), have, spec.size)
    {
        eprintln!("续传不可用（{reason}）；改为从头下载");
        drop(response);
        response = fetch_following_redirects(&agent, &spec.url, cancelled, None)?;
        resuming = false;
    }
    // 服务端不认 Range（回 200 而不是 206）时只能从头覆盖写
    if !resuming {
        have = 0;
    }

    let mut reader = response.into_reader();
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .append(resuming)
        .truncate(!resuming)
        .open(part)
        .map_err(|e| TransferError::Retry(format!("创建临时文件失败: {e}")))?;
    let mut buffer = vec![0u8; 128 * 1024];
    let mut received = have;
    let mut last_report = have;

    loop {
        if cancelled() {
            return Err(TransferError::Fatal("下载已取消".into()));
        }
        let read = reader
            .read(&mut buffer)
            .map_err(|e| TransferError::Retry(format!("读取下载流失败: {e}")))?;
        if read == 0 {
            break;
        }
        received += read as u64;
        if received > spec.size {
            let _ = fs::remove_file(part);
            return Err(TransferError::Fatal(format!(
                "下载体量超过清单声明（>{}）",
                spec.size
            )));
        }
        file.write_all(&buffer[..read])
            .map_err(|e| TransferError::Retry(format!("写入临时文件失败: {e}")))?;
        if received - last_report >= 1024 * 1024 {
            last_report = received;
            progress(received, Some(spec.size));
        }
    }
    drop(file);
    progress(received, Some(spec.size));

    if received != spec.size {
        return Err(TransferError::Retry(format!(
            "字节数不符：清单 {}，实际 {received}",
            spec.size
        )));
    }
    Ok(())
}

/// 续传判定：`Content-Range: bytes <start>-<end>/<total>` 必须从 `have` 开始、总量等于清单。
/// 对不上（含头缺失/无法解析）就不能 append，否则错位的字节永久留在临时文件里。
fn resume_verdict(header: Option<&str>, have: u64, total: u64) -> Result<(), String> {
    let Some(value) = header else {
        return Err("服务端回 206 但缺少 Content-Range".into());
    };
    let Some((start, end, length)) = parse_content_range(value) else {
        return Err(format!("无法解析 Content-Range: {value}"));
    };
    if start != have {
        return Err(format!("服务端从第 {start} 字节续传，本地只有 {have} 字节"));
    }
    if length != total {
        return Err(format!("服务端总量 {length}，清单 {total}"));
    }
    if end < start {
        return Err(format!("Content-Range 区间倒置: {value}"));
    }
    Ok(())
}

fn parse_content_range(value: &str) -> Option<(u64, u64, u64)> {
    let rest = value.trim().strip_prefix("bytes ")?;
    let (range, length) = rest.split_once('/')?;
    let (start, end) = range.split_once('-')?;
    Some((
        start.trim().parse().ok()?,
        end.trim().parse().ok()?,
        length.trim().parse().ok()?,
    ))
}

/// 从磁盘整份重算 sha256（续传跨了多次请求，无法边下边算），返回错误时调用方丢弃临时文件。
fn verify_part(part: &Path, spec: &AssetSpec) -> Result<(), String> {
    let meta = fs::metadata(part).map_err(|e| format!("读取临时文件失败: {e}"))?;
    if meta.len() != spec.size {
        return Err(format!(
            "字节数不符：清单 {}，实际 {}",
            spec.size,
            meta.len()
        ));
    }
    let mut file = File::open(part).map_err(|e| format!("读取临时文件失败: {e}"))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 128 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|e| format!("校验读取失败: {e}"))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    let actual: String = hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    if actual != spec.sha256 {
        return Err(format!("SHA-256 不符：清单 {}，实际 {actual}", spec.sha256));
    }
    Ok(())
}

/// 拉取一个小文件（清单）：走同一套首跳/跳转校验，带字节上限。
pub fn fetch_bytes(url: &str, max: u64) -> Result<Vec<u8>, String> {
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(20))
        .timeout_read(Duration::from_secs(60))
        .redirects(0)
        .build();
    let response =
        fetch_following_redirects(&agent, url, &|| false, None).map_err(TransferError::message)?;
    let status = response.status();
    let mut reader = response.into_reader();
    let mut body = Vec::new();
    let mut buffer = vec![0u8; 16 * 1024];
    loop {
        let read = reader
            .read(&mut buffer)
            .map_err(|e| format!("读取内容失败: {e}"))?;
        if read == 0 {
            break;
        }
        body.extend_from_slice(&buffer[..read]);
        if body.len() as u64 > max {
            return Err(format!("内容超过 {max} 字节上限"));
        }
    }
    if body.is_empty() {
        return Err(format!("响应为空（HTTP {status}）: {url}"));
    }
    Ok(body)
}

fn fetch_following_redirects<C>(
    agent: &ureq::Agent,
    url: &str,
    cancelled: &C,
    range: Option<u64>,
) -> Result<ureq::Response, TransferError>
where
    C: Fn() -> bool,
{
    url_verdict(url).map_err(TransferError::Fatal)?;
    let mut current = url.to_string();
    for _ in 0..=MAX_REDIRECTS {
        if cancelled() {
            return Err(TransferError::Fatal("下载已取消".into()));
        }
        let request = agent.get(&current);
        let request = match range {
            Some(offset) => request.set("Range", &format!("bytes={offset}-")),
            None => request,
        };
        match request.call() {
            Ok(response) => {
                // ureq 在 `redirects(0)` 时把 3xx 当正常响应返回（unit.rs: `redirects == 0` → `Ok(resp)`），
                // 不自己跟就会把空的 302 body 当正文读出来。
                if (300..400).contains(&response.status()) {
                    let location = response
                        .header("location")
                        .ok_or_else(|| format!("跳转 {} 缺少 location", response.status()))
                        .map_err(TransferError::Fatal)?;
                    current = resolve_location(&current, location).map_err(TransferError::Fatal)?;
                    hop_verdict(&current).map_err(TransferError::Fatal)?;
                    continue;
                }
                return Ok(response);
            }
            Err(ureq::Error::Status(code, response)) if (300..400).contains(&code) => {
                let location = response
                    .header("location")
                    .ok_or_else(|| format!("跳转 {code} 缺少 location"))
                    .map_err(TransferError::Fatal)?;
                current = resolve_location(&current, location).map_err(TransferError::Fatal)?;
                hop_verdict(&current).map_err(TransferError::Fatal)?;
            }
            // 状态码要单独留痕：404 这类重试没有任何意义，别被「已尝试 N 次」盖掉
            Err(ureq::Error::Status(code, _)) => {
                return Err(TransferError::from_status(
                    code,
                    format!("下载失败: HTTP {code}（{current}）"),
                ));
            }
            // 网络类错误要把当时的跳地址带上：资产经过 GitHub → CDN 多跳，
            // 只说「Network Error」就无法判断是哪个 host 断了。
            Err(error) => {
                return Err(TransferError::Retry(format!(
                    "下载失败（{current}）: {error}"
                )));
            }
        }
    }
    Err(TransferError::Fatal(format!(
        "跳转次数超过 {MAX_REDIRECTS} 次"
    )))
}

const MAX_REDIRECTS: usize = 5;

/// `Location` 可能是绝对地址、绝对路径，或相对地址（后者一并拒绝——GitHub 只回前两种）。
fn resolve_location(base: &str, location: &str) -> Result<String, String> {
    if location.starts_with("https://") {
        return Ok(location.to_string());
    }
    if location.starts_with("http://") {
        return Err(format!("拒绝降级到 http 的跳转: {location}"));
    }
    if let Some(rest) = location.strip_prefix('/') {
        let (host, _) = split_https(base)?;
        return Ok(format!("https://{host}/{rest}"));
    }
    Err(format!("不支持的跳转地址: {location}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(url: &str, sha: &str, size: u64, name: &str) -> AssetSpec {
        AssetSpec {
            kind: AssetKind::Rootfs,
            name: name.into(),
            sha256: sha.into(),
            size,
            url: url.into(),
        }
    }

    const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const URL: &str =
        "https://github.com/Endlessworld/dsh-bionilux/releases/download/v1.0.0/rootfs-arm64.tar.xz";

    #[test]
    fn accepts_release_url() {
        assert!(spec_verdict(&spec(URL, SHA, 1024, "rootfs-arm64.tar.xz")).is_ok());
    }

    #[test]
    fn rejects_non_https_and_foreign_hosts() {
        assert!(spec_verdict(&spec(&URL.replace("https://", "http://"), SHA, 1, "a")).is_err());
        assert!(
            spec_verdict(&spec(
                "https://evil.example.com/Endlessworld/dsh-bionilux/releases/download/v1/a.tar.xz",
                SHA,
                1,
                "a"
            ))
            .is_err()
        );
        // 前缀对了但主机错：仍然拒绝
        assert!(spec_verdict(&spec(
            "https://raw.githubusercontent.com/Endlessworld/dsh-bionilux/releases/download/v1/a.tar.xz",
            SHA,
            1,
            "a"
        ))
        .is_err());
    }

    #[test]
    fn rejects_path_outside_release_dir() {
        assert!(
            spec_verdict(&spec(
                "https://github.com/Endlessworld/dsh-bionilux/archive/v1.0.0.tar.gz",
                SHA,
                1,
                "a"
            ))
            .is_err()
        );
    }

    #[test]
    fn rejects_userinfo_and_bad_ports() {
        assert!(
            url_verdict(
                "https://github.com@evil.com/Endlessworld/dsh-bionilux/releases/download/v1/a"
            )
            .is_err()
        );
        assert!(
            url_verdict("https://github.com:abc/Endlessworld/dsh-bionilux/releases/download/v1/a")
                .is_err()
        );
        assert!(
            url_verdict("https://github.com:443/Endlessworld/dsh-bionilux/releases/download/v1/a")
                .is_ok()
        );
    }

    #[test]
    fn rejects_uppercase_or_short_digest() {
        assert!(spec_verdict(&spec(URL, &SHA.to_uppercase(), 1, "a")).is_err());
        assert!(spec_verdict(&spec(URL, "abc", 1, "a")).is_err());
    }

    #[test]
    fn rejects_bad_size_and_names() {
        assert!(spec_verdict(&spec(URL, SHA, 0, "a")).is_err());
        assert!(spec_verdict(&spec(URL, SHA, MAX_ASSET_BYTES + 1, "a")).is_err());
        assert!(spec_verdict(&spec(URL, SHA, 1, "../a")).is_err());
        assert!(spec_verdict(&spec(URL, SHA, 1, "dir/a")).is_err());
        assert!(spec_verdict(&spec(URL, SHA, 1, "")).is_err());
    }

    #[test]
    fn hop_allows_only_allowlisted_hosts() {
        assert!(hop_verdict("https://objects.githubusercontent.com/x/y").is_ok());
        assert!(hop_verdict("https://evil.example.com/x/y").is_err());
        assert!(hop_verdict("http://objects.githubusercontent.com/x").is_err());
    }

    #[test]
    fn resolves_absolute_path_location() {
        assert_eq!(
            resolve_location(URL, "/Endlessworld/dsh-bionilux/releases/download/v1/b").unwrap(),
            "https://github.com/Endlessworld/dsh-bionilux/releases/download/v1/b"
        );
        assert!(resolve_location(URL, "relative/path").is_err());
        assert!(resolve_location(URL, "http://github.com/x").is_err());
    }

    #[test]
    #[ignore = "needs network: real GitHub release manifest (302 -> objects.githubusercontent.com)"]
    fn fetches_real_manifest_through_redirects() {
        let url = "https://github.com/Endlessworld/dsh-bionilux/releases/download/v0.10.0/linux-release.json";
        let body = fetch_bytes(url, 64 * 1024).expect("real manifest fetch");
        let text = String::from_utf8(body).expect("utf8");
        assert!(
            text.contains("schemaVersion"),
            "body: {}",
            &text[..text.len().min(200)]
        );
    }

    #[test]
    fn resumes_only_on_matching_content_range() {
        // 正常续传：区间从本地已有字节开始，总量等于清单
        assert!(resume_verdict(Some("bytes 100-1023/1024"), 100, 1024).is_ok());
        // 偏移不符：错位的字节 append 进去只会得到永远校验不过的 part
        assert!(resume_verdict(Some("bytes 0-1023/1024"), 100, 1024).is_err());
        assert!(resume_verdict(Some("bytes 200-1023/1024"), 100, 1024).is_err());
        // 总量不符：清单和响应不是同一份资产
        assert!(resume_verdict(Some("bytes 100-2047/2048"), 100, 1024).is_err());
        // 头缺失或无法解析：一律按不可续传处理
        assert!(resume_verdict(None, 100, 1024).is_err());
        assert!(resume_verdict(Some("bytes */1024"), 100, 1024).is_err());
        assert!(resume_verdict(Some("bytes 100-1023/*"), 100, 1024).is_err());
        assert!(resume_verdict(Some("items 100-1023/1024"), 100, 1024).is_err());
    }

    #[test]
    fn retries_only_transient_statuses() {
        for code in [408, 429, 500, 503, 599] {
            assert!(
                matches!(
                    TransferError::from_status(code, String::new()),
                    TransferError::Retry(_)
                ),
                "{code} 应该可重试"
            );
        }
        for code in [400, 401, 403, 404, 410] {
            assert!(
                matches!(
                    TransferError::from_status(code, String::new()),
                    TransferError::Fatal(_)
                ),
                "{code} 不该重试"
            );
        }
    }

    /// 测试用的临时目录（不引入 tempfile 依赖）。
    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("bionilux-assets-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn gives_up_after_one_request_on_404() {
        let dir = temp_dir("404");
        let part = dir.join(".part");
        let final_path = dir.join("rootfs-arm64.tar.xz");
        let target = spec(URL, SHA, 1024, "rootfs-arm64.tar.xz");
        let calls = std::cell::Cell::new(0);

        let error = download_attempts(
            &part,
            &final_path,
            &target,
            || {
                calls.set(calls.get() + 1);
                Err(TransferError::from_status(
                    404,
                    format!("下载失败: HTTP 404（{URL}）"),
                ))
            },
            &|| false,
        )
        .unwrap_err();

        assert_eq!(calls.get(), 1, "404 只该请求一次");
        assert!(error.contains("404"), "文案要点明状态码: {error}");
        assert!(
            !error.contains("已尝试"),
            "状态码不该被重试次数盖掉: {error}"
        );
        assert!(!final_path.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn drops_part_when_checksum_fails() {
        let dir = temp_dir("bad-sha");
        let part = dir.join(".part");
        // 长度对上了但内容不是清单里的那份：重下没有意义，坏 part 必须删掉
        fs::write(&part, [0u8; 8]).expect("write part");
        let target = spec(URL, SHA, 8, "rootfs-arm64.tar.xz");
        let calls = std::cell::Cell::new(0);

        let error = download_attempts(
            &part,
            &dir.join("rootfs-arm64.tar.xz"),
            &target,
            || {
                calls.set(calls.get() + 1);
                Ok(())
            },
            &|| false,
        )
        .unwrap_err();

        assert!(error.contains("SHA-256"), "{error}");
        assert_eq!(calls.get(), 1, "校验失败不该整包重下");
        assert!(!part.exists(), "坏 part 应该被删掉");
        let _ = fs::remove_dir_all(&dir);
    }
}
