//! 在 glibc loader 的入口打 4 字节热补丁，装上 SIGSYS handler。
//!
//! Android app 域的 seccomp 会把非 bionic libc 启动期的某些 syscall 变成 SIGSYS，
//! 进程在 `main()` 之前就被打死；`run_traced()` 的 ptrace 只覆盖 launcher 自己的
//! 进程树，直接 exec 的 glibc 程序完全裸奔。把 stub 打进 loader 后，任何
//! `<loader> <prog>` 的启动都先装好 handler，下游（acp-agent-ui 的 jniLibs）零改动。
//!
//! ## 为什么 `e_entry` 字段必须保持原值
//!
//! 上一版把 `e_entry` 指到 stub。实测生产路径直接 SIGSEGV：`exec_path` 就是
//! loader 本身，argv 形如 `[loader, --library-path, …, --argv0, prog, args]`，
//! 改 `e_entry` 后这条唯一在用的形态 `rc=-11`。追加 `PT_LOAD` 更糟：glibc 的
//! `elf_get_dynamic_info` 按 `AT_PHDR` 重解析自己的 phdr 表，多出一项就让
//! `l_info[]` 出现野指针（`rax=0x800000000`）。
//!
//! 所以不动 ELF 元数据：只把 `e_entry` 处的 4 字节覆盖成 `b stub`，stub 装完
//! handler 跳到 `replay` 区块，原样执行被覆盖的那条指令，再跳回 `e_entry+4`。
//!
//! ## 落点
//!
//! stub 写进**可执行段自身的页内空隙**：`p_offset+p_filesz` 之后、下一段
//! `p_offset` 之前是文件填充，既落在同一个可执行页里，又不属于任何 section。
//! phdr 条目数、类型和每项的 offset/vaddr 都不变；只是为了让 loader 读到 stub，
//! 把**那一个**可执行段的 `p_filesz/p_memsz` 推到覆盖 stub。
//!
//! ## stub
//!
//! 入口处先保存入参寄存器与 `sp`，用裸 `rt_sigaction` 装 SA_SIGINFO handler，
//! 然后跳回原入口；handler 只在 `si_code == SYS_SECCOMP` 时吞掉（把返回值置
//! `-ENOSYS`，让 libc 自己降级），其它 SIGSYS 恢复 `SIG_DFL` 后重新投递。
//! 代码全部 PC 相对，位置无关。
//!
//! 下面的字节由对应汇编汇编后取 `.text` 得到（aarch64 用
//! `aarch64-linux-gnu-gcc -c` + `objcopy -O binary`），逐条反汇编见注释。
//! 入口块末尾的分支是占位，注入时改写成跳往 replay 区块；stub 内部字节的
//! 相对偏移必须保持不变（`adr` 依赖它），replay 区块只能追加在末尾。

use std::fs;
use std::path::Path;

const PT_LOAD: u32 = 1;
const PF_X: u32 = 1;
const EM_AARCH64: u16 = 183;
const EM_X86_64: u16 = 62;
const EHDR: usize = 64;
const PHDR: usize = 56;

// x86_64 的 stub 字节由 `xtask/stub/x86_64_stub.S` 汇编生成（见该文件头部命令）。
include!("x86_64_stub_bytes.rs");

/// aarch64 入口块起点（`e_entry`），最后一条 `b` 是占位。
///
/// ```text
/// bti jc                      ; 进程带 BTI 属性，直接入口也补上
/// sub sp, sp, #192            ; 24 字节 kernel_sigaction + 保存区
/// stp x0, x1, [sp, #32] ... stp x29, x30, [sp, #112]
/// adr x9, handler ; str x9, [sp]        ; sa_handler
/// mov x9, #4 ; movk x9, #0x1000, lsl #16 ; SA_SIGINFO|SA_RESTART
/// str x9, [sp, #8]
/// adr x9, restorer ; str x9, [sp, #16]  ; aarch64 必须给 restorer
/// str xzr, [sp, #24]                    ; 空 sigmask
/// mov x0, #31 ; mov x1, sp ; mov x2, #0 ; mov x3, #8
/// mov x8, #134 ; svc #0                 ; rt_sigaction(SIGSYS, &act, NULL, 8)
/// ldp ... ; add sp, sp, #192
/// b <original entry>                    ; 占位，注入时改写
/// ```
const AARCH64_STUB: &[u8] = &[
    0xdf, 0x24, 0x03, 0xd5, 0xff, 0x03, 0x03, 0xd1, 0xe0, 0x07, 0x02, 0xa9, 0xe2, 0x0f, 0x03, 0xa9,
    0xe4, 0x17, 0x04, 0xa9, 0xe6, 0x1f, 0x05, 0xa9, 0xe8, 0x27, 0x06, 0xa9, 0xfd, 0x7b, 0x07, 0xa9,
    0xc9, 0x02, 0x00, 0x10, 0xe9, 0x03, 0x00, 0xf9, 0x89, 0x00, 0x80, 0xd2, 0x09, 0x00, 0xa2, 0xf2,
    0xe9, 0x07, 0x00, 0xf9, 0xe9, 0x05, 0x00, 0x10, 0xe9, 0x0b, 0x00, 0xf9, 0xff, 0x0f, 0x00, 0xf9,
    0xe0, 0x03, 0x80, 0xd2, 0xe1, 0x03, 0x00, 0x91, 0x02, 0x00, 0x80, 0xd2, 0x03, 0x01, 0x80, 0xd2,
    0xc8, 0x10, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4, 0xe0, 0x07, 0x42, 0xa9, 0xe2, 0x0f, 0x43, 0xa9,
    0xe4, 0x17, 0x44, 0xa9, 0xe6, 0x1f, 0x45, 0xa9, 0xe8, 0x27, 0x46, 0xa9, 0xfd, 0x7b, 0x47, 0xa9,
    0xff, 0x03, 0x03, 0x91, 0x00, 0x00, 0x00, 0x14, 0x5f, 0x24, 0x03, 0xd5, 0x23, 0x08, 0x40, 0xb9,
    0x7f, 0x04, 0x00, 0x71, 0x81, 0x00, 0x00, 0x54, 0xa3, 0x04, 0x80, 0x92, 0x43, 0x5c, 0x00, 0xf9,
    0xc0, 0x03, 0x5f, 0xd6, 0xff, 0x03, 0x01, 0xd1, 0xff, 0x03, 0x00, 0xf9, 0xff, 0x07, 0x00, 0xf9,
    0xff, 0x0b, 0x00, 0xf9, 0xff, 0x0f, 0x00, 0xf9, 0xe0, 0x03, 0x80, 0xd2, 0xe1, 0x03, 0x00, 0x91,
    0x02, 0x00, 0x80, 0xd2, 0x03, 0x01, 0x80, 0xd2, 0xc8, 0x10, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4,
    0xff, 0x03, 0x01, 0x91, 0x88, 0x15, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4, 0xf3, 0x03, 0x00, 0xaa,
    0x48, 0x16, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4, 0xe1, 0x03, 0x00, 0xaa, 0xe0, 0x03, 0x13, 0xaa,
    0xe2, 0x03, 0x80, 0xd2, 0x68, 0x10, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4, 0xc0, 0x03, 0x5f, 0xd6,
    0xdf, 0x24, 0x03, 0xd5, 0x68, 0x11, 0x80, 0xd2, 0x01, 0x00, 0x00, 0xd4,
];
/// aarch64 入口块末尾 `b` 的位置（占位字 `0x14000000`）。
const AARCH64_PATCH: usize = 0x74;

/// 注入结果的读数，供 `xtask loader` 打印与测试断言。
pub struct Injection {
    /// 原 `e_entry`；注入后 ELF 头里这个字段逐字节不变。
    pub original_entry: u64,
    /// `e_entry` 处被覆盖掉的 4 字节原指令（x86_64 只作信息展示）。
    pub orig: [u8; 4],
    /// 指令集：`aarch64` 或 `x86_64`。
    pub kind: &'static str,
    /// `e_entry` 处被覆盖的字节数（aarch64 是 4，x86_64 是整条指令序列）。
    pub consumed: u64,
    /// stub 的文件偏移、虚拟地址与总长度（含 replay 尾巴）。
    pub offset: u64,
    pub stub_start: u64,
    pub size: u64,
    /// 追加区：`orig` 后跟一条 `b e_entry+4`。
    pub replay_start: u64,
    pub replay_branch: u64,
    /// 可执行段 `p_filesz` 的（原值, 新值）；两者相等说明没扩段。
    pub filesz: (u64, u64),
}

pub fn copy_and_inject(source: &Path, target: &Path) -> Result<Injection, String> {
    let image = fs::read(source).map_err(|e| format!("read {}: {e}", source.display()))?;
    let (patched, injection) = inject(&image)?;
    fs::write(target, patched).map_err(|e| format!("write {}: {e}", target.display()))?;
    Ok(injection)
}

/// 把 `e_entry` 处 4 字节换成 `b stub`；stub 和原指令都写进可执行段的页内空隙，
/// `e_entry` 字段本身与其它 phdr 一律不动。
pub fn inject(image: &[u8]) -> Result<(Vec<u8>, Injection), String> {
    if image.len() < EHDR || &image[..4] != b"\x7fELF" {
        return Err("not an ELF file".into());
    }
    if image[4] != 2 || image[5] != 1 {
        return Err(format!(
            "need ELF64 little-endian, got class {} data {}",
            image[4], image[5]
        ));
    }
    let machine = u16_at(image, 18);
    if machine == EM_X86_64 {
        return inject_x86_64(image);
    }
    if machine != EM_AARCH64 {
        return Err(format!(
            "entry hot-patch supports aarch64 and x86_64 only (e_machine {machine})"
        ));
    }

    let original_entry = u64_at(image, 24);
    let phoff = u64_at(image, 32) as usize;
    let shoff = u64_at(image, 40);
    if u16_at(image, 54) as usize != PHDR || u16_at(image, 56) == 0 {
        return Err("unexpected program header size".into());
    }
    let phnum = u16_at(image, 56) as usize;
    if phoff + phnum * PHDR > image.len() {
        return Err("truncated program header table".into());
    }

    let phdrs: Vec<Phdr> = (0..phnum)
        .map(|index| Phdr::read(image, phoff + index * PHDR))
        .collect();
    // `e_entry` 必须落在某个可执行段的文件映射部分里，才能找到要覆盖的那条指令。
    let (index, host) = phdrs
        .iter()
        .enumerate()
        .find(|(_, p)| {
            p.kind == PT_LOAD
                && p.flags & PF_X != 0
                && original_entry >= p.vaddr
                && original_entry < p.vaddr + p.filesz
        })
        .ok_or("e_entry is not inside a file-backed executable PT_LOAD")?;

    if !original_entry.is_multiple_of(4) {
        return Err(format!("e_entry {original_entry:#x} is not 4-byte aligned"));
    }
    let entry_off = (host.offset + (original_entry - host.vaddr)) as usize;
    let orig: [u8; 4] = image
        .get(entry_off..entry_off + 4)
        .ok_or("e_entry points past the end of the file")?
        .try_into()
        .expect("slice is 4 bytes");
    if u32_at(image, entry_off) & 0xfc00_0000 == 0x1400_0000 {
        return Err(format!(
            "e_entry {original_entry:#x} already starts with a `b` (already injected?)"
        ));
    }

    // 空隙终点：下一个 PT_LOAD 的文件起点 / section 头表 / 文件尾，取最近者。
    let gap_end = phdrs
        .iter()
        .filter(|p| p.kind == PT_LOAD && p.offset > host.offset)
        .map(|p| p.offset)
        .chain(std::iter::once(image.len() as u64))
        .chain(std::iter::once(shoff).filter(|shoff| *shoff > host.offset))
        .min()
        .expect("chain always has the file length");

    // stub 原样平移 + replay 尾巴（原指令 + 跳回 `e_entry+4`）。
    let total = AARCH64_STUB.len() as u64 + 8;
    let slack = gap_end.saturating_sub(host.offset + host.filesz);
    if slack < total {
        return Err(format!(
            "executable segment leaves only {slack:#x} padding bytes, stub needs {total:#x}"
        ));
    }

    let offset = align_up(host.offset + host.filesz, 4);
    let stub_start = host.vaddr + (offset - host.offset);
    let replay_start = stub_start + AARCH64_STUB.len() as u64;
    let replay_branch = replay_start + 4;
    let end = offset + total;
    // 扩出来的尾巴不能压到后面某个段的 vaddr
    let grown_end = host.vaddr + (end - host.offset);
    if let Some(next) = phdrs
        .iter()
        .find(|p| p.kind == PT_LOAD && p.vaddr > host.vaddr && p.vaddr < grown_end)
    {
        return Err(format!(
            "stub overlaps a segment at vaddr {:#x}",
            next.vaddr
        ));
    }

    let mut body = AARCH64_STUB.to_vec();
    body[AARCH64_PATCH..AARCH64_PATCH + 4]
        .copy_from_slice(&aarch64_b(stub_start + AARCH64_PATCH as u64, replay_start)?);
    body.extend_from_slice(&orig);
    body.extend_from_slice(&aarch64_b(replay_branch, original_entry + 4)?);

    let mut out = image.to_vec();
    if end as usize > out.len() {
        out.resize(end as usize, 0);
    }
    out[offset as usize..end as usize].copy_from_slice(&body);
    out[entry_off..entry_off + 4].copy_from_slice(&aarch64_b(original_entry, stub_start)?);

    // 只推那一个可执行段，其余 phdr 字节保持原样。
    let filesz = end - host.offset;
    if filesz > host.filesz {
        let at = phoff + index * PHDR;
        out[at + 32..at + 40].copy_from_slice(&filesz.to_le_bytes());
        if filesz > host.memsz {
            out[at + 40..at + 48].copy_from_slice(&filesz.to_le_bytes());
        }
    }

    Ok((
        out,
        Injection {
            original_entry,
            orig,
            kind: "aarch64",
            consumed: 4,
            offset,
            stub_start,
            size: total,
            replay_start,
            replay_branch,
            filesz: (host.filesz, host.filesz.max(filesz)),
        },
    ))
}

/// 从 `pc` 跳到 `target` 的 aarch64 `b` 编码（范围 ±128 MB）。
fn aarch64_b(pc: u64, target: u64) -> Result<[u8; 4], String> {
    let delta = target as i64 - pc as i64;
    if delta % 4 != 0 || !(-(1 << 27)..(1 << 27)).contains(&delta) {
        return Err(format!(
            "aarch64 branch {pc:#x} -> {target:#x} out of range ({delta})"
        ));
    }
    Ok((0x1400_0000u32 | ((delta >> 2) as u32 & 0x03ff_ffff)).to_le_bytes())
}

fn align_up(value: u64, align: u64) -> u64 {
    (value + align - 1) & !(align - 1)
}

fn u16_at(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(bytes[offset..offset + 2].try_into().expect("in range"))
}

fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().expect("in range"))
}

fn u64_at(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().expect("in range"))
}

struct Phdr {
    kind: u32,
    flags: u32,
    offset: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
}

impl Phdr {
    fn read(image: &[u8], at: usize) -> Self {
        Self {
            kind: u32_at(image, at),
            flags: u32_at(image, at + 4),
            offset: u64_at(image, at + 8),
            vaddr: u64_at(image, at + 16),
            filesz: u64_at(image, at + 32),
            memsz: u64_at(image, at + 40),
        }
    }
}

/// x86_64：把 `e_entry` 处的整条指令序列搬进 replay 区，入口换成 `e9 rel32`，
/// 剩余字节用 `nop` 补齐。搬走的 `call rel32` 要按新地址重算位移。
fn inject_x86_64(image: &[u8]) -> Result<(Vec<u8>, Injection), String> {
    let original_entry = u64_at(image, 24);
    let phoff = u64_at(image, 32) as usize;
    let shoff = u64_at(image, 40);
    if u16_at(image, 54) as usize != PHDR || u16_at(image, 56) == 0 {
        return Err("unexpected program header size".into());
    }
    let phnum = u16_at(image, 56) as usize;
    if phoff + phnum * PHDR > image.len() {
        return Err("truncated program header table".into());
    }
    let phdrs: Vec<Phdr> = (0..phnum)
        .map(|index| Phdr::read(image, phoff + index * PHDR))
        .collect();
    let (index, host) = phdrs
        .iter()
        .enumerate()
        .find(|(_, p)| {
            p.kind == PT_LOAD
                && p.flags & PF_X != 0
                && original_entry >= p.vaddr
                && original_entry < p.vaddr + p.filesz
        })
        .ok_or("e_entry is not inside a file-backed executable PT_LOAD")?;
    let entry_off = (host.offset + (original_entry - host.vaddr)) as usize;
    let orig: [u8; 4] = image
        .get(entry_off..entry_off + 4)
        .ok_or("e_entry points past the end of the file")?
        .try_into()
        .expect("slice is 4 bytes");
    if orig[0] == 0xe9 {
        return Err(format!(
            "e_entry {original_entry:#x} already starts with a jmp (already injected?)"
        ));
    }

    let (consumed, mut relocated, call_at) = x86_prologue(image, entry_off)?;

    let gap_end = phdrs
        .iter()
        .filter(|p| p.kind == PT_LOAD && p.offset > host.offset)
        .map(|p| p.offset)
        .chain(std::iter::once(image.len() as u64))
        .chain(std::iter::once(shoff).filter(|shoff| *shoff > host.offset))
        .min()
        .expect("chain always has the file length");

    let total = X86_64_STUB.len() as u64 + consumed as u64 + 5;
    let slack = gap_end.saturating_sub(host.offset + host.filesz);
    if slack < total {
        return Err(format!(
            "executable segment leaves only {slack:#x} padding bytes, stub needs {total:#x}"
        ));
    }

    let offset = host.offset + host.filesz;
    let stub_start = host.vaddr + (offset - host.offset);
    let replay_start = stub_start + X86_64_STUB.len() as u64;
    let tail = replay_start + consumed as u64;
    let end = offset + total;
    let grown_end = host.vaddr + (end - host.offset);
    if let Some(next) = phdrs
        .iter()
        .find(|p| p.kind == PT_LOAD && p.vaddr > host.vaddr && p.vaddr < grown_end)
    {
        return Err(format!(
            "stub overlaps a segment at vaddr {:#x}",
            next.vaddr
        ));
    }

    // 整块平移：rel32 的修正量就是「原入口 - 新位置」，对同一块内的指令相同。
    if let Some(call_at) = call_at {
        let old = i32::from_le_bytes(
            relocated[call_at + 1..call_at + 5]
                .try_into()
                .expect("4 bytes"),
        );
        let new = old as i64 + (original_entry as i64 - replay_start as i64);
        if new < i32::MIN as i64 || new > i32::MAX as i64 {
            return Err("relocated call leaves the rel32 range".into());
        }
        relocated[call_at + 1..call_at + 5].copy_from_slice(&(new as i32).to_le_bytes());
    }

    let mut body = X86_64_STUB.to_vec();
    let patch = X86_64_REPLAY_PATCH;
    body[patch + 1..patch + 5]
        .copy_from_slice(&rel32_after(stub_start + patch as u64 + 5, replay_start)?);
    body.extend_from_slice(&relocated);
    body.push(0xe9);
    body.extend_from_slice(&rel32_after(tail + 5, original_entry + consumed as u64)?);

    let mut out = image.to_vec();
    if end as usize > out.len() {
        out.resize(end as usize, 0);
    }
    out[offset as usize..end as usize].copy_from_slice(&body);

    out[entry_off] = 0xe9;
    out[entry_off + 1..entry_off + 5]
        .copy_from_slice(&rel32_after(original_entry + 5, stub_start)?);
    for byte in out.iter_mut().skip(entry_off + 5).take(consumed - 5) {
        *byte = 0x90;
    }

    let filesz = end - host.offset;
    if filesz > host.filesz {
        let at = phoff + index * PHDR;
        out[at + 32..at + 40].copy_from_slice(&filesz.to_le_bytes());
        if filesz > host.memsz {
            out[at + 40..at + 48].copy_from_slice(&filesz.to_le_bytes());
        }
    }

    Ok((
        out,
        Injection {
            original_entry,
            orig,
            kind: "x86_64",
            consumed: consumed as u64,
            offset,
            stub_start,
            size: total,
            replay_start,
            replay_branch: tail,
            filesz: (host.filesz, host.filesz.max(filesz)),
        },
    ))
}

/// 解码 `e_entry` 处的指令直到覆盖 ≥5 字节（`jmp rel32` 的长度）。
/// 只接受可整条搬移的形态；遇到内存操作数/相对跳转就拒绝（失败关闭）。
fn x86_prologue(image: &[u8], at: usize) -> Result<(usize, Vec<u8>, Option<usize>), String> {
    let stop = image.len().min(at + 32);
    let bytes = &image[at..stop];
    let mut used = 0usize;
    let mut call_at = None;
    while used < 5 {
        let rest = &bytes[used..];
        if rest.len() < 2 {
            return Err("e_entry prologue runs past the end of the file".into());
        }
        let len = if rest[0] == 0x48 && rest[1] == 0x89 && rest.len() >= 3 && is_reg_modrm(rest[2])
        {
            3
        } else if rest[0] == 0xe8 {
            call_at = Some(used);
            5
        } else if (0x50..=0x57).contains(&rest[0])
            || (0x58..=0x5f).contains(&rest[0])
            || rest[0] == 0x90
        {
            1
        } else if rest[0] == 0x31 && is_reg_modrm(rest[1]) {
            2
        } else if rest[0] == 0x48 && rest[1] == 0x83 && rest.len() >= 4 && is_reg_modrm(rest[2]) {
            4
        } else {
            return Err(format!(
                "cannot relocate the instruction at e_entry+{used} (byte {:#04x})",
                rest[0]
            ));
        };
        if used + len > bytes.len() {
            return Err("truncated instruction at e_entry".into());
        }
        used += len;
    }
    Ok((used, bytes[..used].to_vec(), call_at))
}

fn is_reg_modrm(byte: u8) -> bool {
    byte >> 6 == 0b11
}

/// `rel32` 相对位移；`after` 是这条跳转之后那条指令的地址。
fn rel32_after(after: u64, target: u64) -> Result<[u8; 4], String> {
    let delta = target as i64 - after as i64;
    if delta < i32::MIN as i64 || delta > i32::MAX as i64 {
        return Err(format!(
            "x86_64 jmp {after:#x} -> {target:#x} out of rel32 range ({delta})"
        ));
    }
    Ok((delta as i32).to_le_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put16(image: &mut [u8], at: usize, value: u16) {
        image[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put32(image: &mut [u8], at: usize, value: u32) {
        image[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put64(image: &mut [u8], at: usize, value: u64) {
        image[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }

    /// 最小 aarch64 骨架：可执行段后留 0xc00 字节文件填充，入口首条是 `bti c`。
    fn synthetic() -> Vec<u8> {
        let mut image = vec![0u8; 0x1100];
        image[..4].copy_from_slice(b"\x7fELF");
        image[4] = 2;
        image[5] = 1;
        image[6] = 1;
        put16(&mut image, 16, 3); // ET_DYN
        put16(&mut image, 18, EM_AARCH64);
        put32(&mut image, 20, 1);
        put64(&mut image, 24, 0x200); // e_entry
        put64(&mut image, 32, EHDR as u64);
        put16(&mut image, 52, EHDR as u16);
        put16(&mut image, 54, PHDR as u16);
        put16(&mut image, 56, 2); // phnum
        // LOAD R|E: file [0, 0x400) @ vaddr 0
        put32(&mut image, 64, PT_LOAD);
        put32(&mut image, 68, 4 | PF_X);
        put64(&mut image, 96, 0x400);
        put64(&mut image, 104, 0x400);
        put64(&mut image, 112, 0x10000);
        // LOAD RW: file [0x1000, 0x1100) @ vaddr 0x11000
        let second = EHDR + PHDR;
        put32(&mut image, second, PT_LOAD);
        put32(&mut image, second + 4, 6);
        put64(&mut image, second + 8, 0x1000);
        put64(&mut image, second + 16, 0x11000);
        put64(&mut image, second + 32, 0x100);
        put64(&mut image, second + 40, 0x100);
        put64(&mut image, second + 48, 0x10000);
        put32(&mut image, 0x200, 0xd503_245f); // bti c
        image
    }

    /// 最小 x86_64 骨架：可执行段后留 0xc00 字节文件填充，
    /// 入口是 `mov rdi, rsp; call rel32`（Debian glibc loader 的真实形状）。
    fn synthetic_x86_64() -> Vec<u8> {
        let mut image = vec![0u8; 0x1100];
        image[..4].copy_from_slice(b"\x7fELF");
        image[4] = 2;
        image[5] = 1;
        image[6] = 1;
        put16(&mut image, 16, 3); // ET_DYN
        put16(&mut image, 18, 62); // EM_X86_64
        put32(&mut image, 20, 1);
        put64(&mut image, 24, 0x200); // e_entry
        put64(&mut image, 32, EHDR as u64);
        put16(&mut image, 52, EHDR as u16);
        put16(&mut image, 54, PHDR as u16);
        put16(&mut image, 56, 2); // phnum
        // LOAD R|E: file [0, 0x400) @ vaddr 0
        put32(&mut image, 64, PT_LOAD);
        put32(&mut image, 68, 4 | PF_X);
        put64(&mut image, 96, 0x400);
        put64(&mut image, 104, 0x400);
        put64(&mut image, 112, 0x10000);
        // LOAD RW: file [0x1000, 0x1100) @ vaddr 0x11000
        let second = EHDR + PHDR;
        put32(&mut image, second, PT_LOAD);
        put32(&mut image, second + 4, 6);
        put64(&mut image, second + 8, 0x1000);
        put64(&mut image, second + 16, 0x11000);
        put64(&mut image, second + 32, 0x100);
        put64(&mut image, second + 40, 0x100);
        put64(&mut image, second + 48, 0x10000);
        image[0x200..0x208].copy_from_slice(&[0x48, 0x89, 0xe7, 0xe8, 0, 0, 0, 0]);
        image
    }

    /// `e9 rel32` 指令的目标地址。
    fn jump_target(out: &[u8], at: usize) -> u64 {
        assert_eq!(out[at], 0xe9, "expected a rel32 jump at {at:#x}");
        let rel = i32::from_le_bytes(out[at + 1..at + 5].try_into().unwrap());
        (at as i64 + 5 + rel as i64) as u64
    }

    /// `b` 指令的目标地址。
    fn branch_target(word: u32, pc: u64) -> u64 {
        let delta = ((word & 0x03ff_ffff) as i32) << 6 >> 6;
        pc.wrapping_add_signed(delta as i64 * 4)
    }

    #[test]
    fn entry_field_is_untouched_and_gets_a_branch() {
        let image = synthetic();
        let (out, inj) = inject(&image).unwrap();
        assert_eq!(&out[24..32], &image[24..32], "e_entry 字段必须逐字节不变");
        assert_eq!(inj.original_entry, 0x200);
        assert_eq!(inj.orig, [0x5f, 0x24, 0x03, 0xd5]);
        assert_eq!(u32_at(&out, 0x200) & 0xfc00_0000, 0x1400_0000);
        assert_eq!(branch_target(u32_at(&out, 0x200), 0x200), inj.stub_start);
        // 除可执行段 filesz/memsz 外，phdr 字节不动
        assert_eq!(&out[64..64 + 32], &image[64..64 + 32]);
        assert_eq!(
            &out[64 + PHDR..64 + 2 * PHDR],
            &image[64 + PHDR..64 + 2 * PHDR]
        );
        assert_eq!(inj.filesz, (0x400, 0x504));
    }

    #[test]
    fn replay_tail_replays_original_instruction() {
        let image = synthetic();
        let (out, inj) = inject(&image).unwrap();
        let at = inj.offset as usize;
        let stub_len = AARCH64_STUB.len();
        // stub 内部字节只平移，不改相对偏移；入口块末尾的 `b` 改指 replay
        assert_eq!(&out[at..at + AARCH64_PATCH], &AARCH64_STUB[..AARCH64_PATCH]);
        assert_eq!(
            &out[at + AARCH64_PATCH + 4..at + stub_len],
            &AARCH64_STUB[AARCH64_PATCH + 4..]
        );
        let entry_branch = u32_at(&out, at + AARCH64_PATCH);
        assert_eq!(
            branch_target(entry_branch, inj.stub_start + 0x74),
            inj.replay_start
        );
        // 追加区：原指令 + `b e_entry+4`
        assert_eq!(&out[at + stub_len..at + stub_len + 4], &inj.orig);
        assert_eq!(inj.replay_branch, inj.replay_start + 4);
        assert_eq!(
            branch_target(u32_at(&out, at + stub_len + 4), inj.replay_branch),
            0x204
        );
    }

    #[test]
    fn second_injection_is_rejected() {
        let (once, _) = inject(&synthetic()).unwrap();
        assert!(inject(&once).is_err());
    }

    #[test]
    fn x86_64_entry_becomes_a_jump_and_grows_only_the_exec_segment() {
        let image = synthetic_x86_64();
        let (out, inj) = inject(&image).unwrap();
        assert_eq!(inj.kind, "x86_64");
        assert_eq!(inj.consumed, 8);
        assert_eq!(inj.original_entry, 0x200);
        assert_eq!(&out[24..32], &image[24..32], "e_entry 字段必须逐字节不变");
        assert_eq!(jump_target(&out, 0x200), inj.stub_start);
        // 被覆盖的 8 字节里，`e9 rel32` 之外全部补成 `nop`
        assert_eq!(&out[0x205..0x208], &[0x90, 0x90, 0x90]);
        // 只推可执行段的 filesz/memsz，其余 phdr 字节不动
        assert_eq!(&out[64..64 + 32], &image[64..64 + 32]);
        assert_eq!(
            &out[64 + PHDR..64 + 2 * PHDR],
            &image[64 + PHDR..64 + 2 * PHDR]
        );
        let exec_filesz = u64_at(&out, 64 + 32);
        assert_eq!(inj.filesz, (0x400, exec_filesz));
        assert_eq!(exec_filesz, inj.stub_start + inj.size);
        assert!(exec_filesz > 0x400);
    }

    #[test]
    fn x86_64_replay_keeps_the_moved_call_in_range() {
        let image = synthetic_x86_64();
        let (out, inj) = inject(&image).unwrap();
        let replay = inj.replay_start as usize;
        // 搬移的 `mov rdi, rsp` 原样保留，`call rel32` 按「原入口 - 新位置」平移。
        assert_eq!(&out[replay..replay + 4], &[0x48, 0x89, 0xe7, 0xe8]);
        let want = 0x200i64 - inj.replay_start as i64;
        let got = i32::from_le_bytes(out[replay + 4..replay + 8].try_into().unwrap());
        assert_eq!(i64::from(got), want);
        // 尾巴：`jmp e_entry + consumed`
        assert_eq!(jump_target(&out, replay + 8), 0x208);
        // stub 内的 replay 跳点被改成指向搬移区
        let patch = inj.stub_start as usize + X86_64_REPLAY_PATCH;
        assert_eq!(jump_target(&out, patch), inj.replay_start);
    }

    #[test]
    fn x86_64_second_injection_is_rejected() {
        let (once, _) = inject(&synthetic_x86_64()).unwrap();
        assert!(inject(&once).is_err());
    }
}
