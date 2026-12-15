// SPDX-License-Identifier: MIT OR Apache-2.0
//! Reads the names of the DLLs a Windows executable imports, from its PE import and delay-import
//! tables, so the harness can check that a binary for the VM links the C runtime statically.
//!
//! Only what that needs is parsed. Every offset is checked, so a truncated or malformed file is
//! an error, never a panic.

use std::fmt;

/// Why the import table could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PeError(pub(crate) String);

impl fmt::Display for PeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "not a readable PE file: {}", self.0)
    }
}

impl std::error::Error for PeError {}

/// The most descriptors read from one table; a real executable has a few dozen.
const MAX_DESCRIPTORS: usize = 4096;

/// The most bytes of one DLL name.
const MAX_NAME: usize = 260;

fn error(what: &str) -> PeError {
    PeError(what.to_owned())
}

fn u16_at(bytes: &[u8], offset: usize) -> Result<u16, PeError> {
    let end = offset.checked_add(2).ok_or_else(|| error("offset overflow"))?;
    let slice = bytes.get(offset..end).ok_or_else(|| error("truncated"))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn u32_at(bytes: &[u8], offset: usize) -> Result<u32, PeError> {
    let end = offset.checked_add(4).ok_or_else(|| error("offset overflow"))?;
    let slice = bytes.get(offset..end).ok_or_else(|| error("truncated"))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn add(a: usize, b: usize) -> Result<usize, PeError> {
    a.checked_add(b).ok_or_else(|| error("offset overflow"))
}

fn to_usize(value: u32) -> Result<usize, PeError> {
    usize::try_from(value).map_err(|_| error("offset does not fit"))
}

/// One section: where its data is in the image and in the file.
struct Section {
    virtual_address: u32,
    virtual_size: u32,
    raw_offset: u32,
    raw_size: u32,
}

/// The file offset of the relative virtual address `rva`.
fn file_offset(sections: &[Section], rva: u32) -> Result<usize, PeError> {
    for section in sections {
        let size = section.virtual_size.max(section.raw_size);
        let end =
            section.virtual_address.checked_add(size).ok_or_else(|| error("section overflow"))?;
        if rva >= section.virtual_address && rva < end {
            let delta = rva - section.virtual_address;
            if delta >= section.raw_size {
                return Err(error("address points past a section's data"));
            }
            return add(to_usize(section.raw_offset)?, to_usize(delta)?);
        }
    }
    Err(error("address in no section"))
}

/// The NUL-terminated ASCII name at `offset`.
fn name_at(bytes: &[u8], offset: usize) -> Result<String, PeError> {
    let rest = bytes.get(offset..).ok_or_else(|| error("name past the end"))?;
    let length = rest
        .iter()
        .take(MAX_NAME)
        .position(|&byte| byte == 0)
        .ok_or_else(|| error("name without an end"))?;
    let name = &rest[..length];
    if !name.iter().all(|byte| byte.is_ascii_graphic()) {
        return Err(error("name is not printable ASCII"));
    }
    Ok(String::from_utf8_lossy(name).into_owned())
}

/// The names of the DLLs `bytes`, a PE executable, imports, directly or delay-loaded, in table
/// order.
pub(crate) fn imported_dlls(bytes: &[u8]) -> Result<Vec<String>, PeError> {
    if bytes.get(..2) != Some(b"MZ") {
        return Err(error("no MZ header"));
    }
    let pe = to_usize(u32_at(bytes, 0x3c)?)?;
    if bytes.get(pe..add(pe, 4)?) != Some(b"PE\0\0") {
        return Err(error("no PE signature"));
    }
    let coff = add(pe, 4)?;
    let section_count = usize::from(u16_at(bytes, add(coff, 2)?)?);
    let optional_size = usize::from(u16_at(bytes, add(coff, 16)?)?);
    let optional = add(coff, 20)?;
    let (count_offset, directories) = match u16_at(bytes, optional)? {
        0x10b => (92, 96),
        0x20b => (108, 112),
        _ => return Err(error("unknown optional header")),
    };
    let directory_count = to_usize(u32_at(bytes, add(optional, count_offset)?)?)?;
    let directory = |index: usize| -> Result<Option<u32>, PeError> {
        if index >= directory_count {
            return Ok(None);
        }
        let offset = add(
            add(optional, directories)?,
            index.checked_mul(8).ok_or_else(|| error("overflow"))?,
        )?;
        let rva = u32_at(bytes, offset)?;
        Ok((rva != 0).then_some(rva))
    };

    let table = add(optional, optional_size)?;
    let mut sections = Vec::with_capacity(section_count);
    for index in 0..section_count {
        let header = add(table, index.checked_mul(40).ok_or_else(|| error("overflow"))?)?;
        sections.push(Section {
            virtual_size: u32_at(bytes, add(header, 8)?)?,
            virtual_address: u32_at(bytes, add(header, 12)?)?,
            raw_size: u32_at(bytes, add(header, 16)?)?,
            raw_offset: u32_at(bytes, add(header, 20)?)?,
        });
    }

    let mut names = Vec::new();
    // Import directory (1): 20-byte descriptors, the name's address at offset 12.
    // Delay-import directory (13): 32-byte descriptors, the name's address at offset 4.
    for (index, size, name_field) in [(1, 20, 12), (13, 32, 4)] {
        let Some(rva) = directory(index)? else { continue };
        let start = file_offset(&sections, rva)?;
        for number in 0..=MAX_DESCRIPTORS {
            if number == MAX_DESCRIPTORS {
                return Err(error("import table without an end"));
            }
            let descriptor = add(start, number * size)?;
            let entry = bytes
                .get(descriptor..add(descriptor, size)?)
                .ok_or_else(|| error("import table truncated"))?;
            if entry.iter().all(|&byte| byte == 0) {
                break;
            }
            let name_rva = u32_at(bytes, add(descriptor, name_field)?)?;
            names.push(name_at(bytes, file_offset(&sections, name_rva)?)?);
        }
    }
    Ok(names)
}

/// True for a DLL of the Visual C++ or Universal C runtime, which the VM does not have.
pub(crate) fn is_c_runtime(dll: &str) -> bool {
    let dll = dll.to_ascii_lowercase();
    ["vcruntime", "msvcp", "msvcr", "ucrtbase", "api-ms-win-crt-", "concrt", "vccorlib"]
        .iter()
        .any(|prefix| dll.starts_with(prefix))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal PE32+ file with one section holding an import table that names `dlls`.
    fn synthetic(dlls: &[&str]) -> Vec<u8> {
        let mut bytes = vec![0_u8; 0x400];
        bytes[0..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        let coff = 0x84;
        bytes[coff + 2..coff + 4].copy_from_slice(&1_u16.to_le_bytes());
        bytes[coff + 16..coff + 18].copy_from_slice(&240_u16.to_le_bytes());
        let optional = coff + 20;
        bytes[optional..optional + 2].copy_from_slice(&0x20b_u16.to_le_bytes());
        bytes[optional + 108..optional + 112].copy_from_slice(&16_u32.to_le_bytes());
        // Import directory: RVA 0x1000.
        bytes[optional + 120..optional + 124].copy_from_slice(&0x1000_u32.to_le_bytes());
        let section = optional + 240;
        bytes[section..section + 6].copy_from_slice(b".idata");
        bytes[section + 8..section + 12].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[section + 12..section + 16].copy_from_slice(&0x1000_u32.to_le_bytes());
        bytes[section + 16..section + 20].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[section + 20..section + 24].copy_from_slice(&0x200_u32.to_le_bytes());
        // Descriptors at file 0x200, names from file 0x300 (RVA 0x1100).
        let mut name_offset = 0x300;
        for (index, dll) in dlls.iter().enumerate() {
            let descriptor = 0x200 + index * 20;
            let rva = u32::try_from(name_offset - 0x200 + 0x1000).unwrap();
            bytes[descriptor + 12..descriptor + 16].copy_from_slice(&rva.to_le_bytes());
            bytes[name_offset..name_offset + dll.len()].copy_from_slice(dll.as_bytes());
            name_offset += dll.len() + 1;
        }
        bytes
    }

    #[test]
    fn a_synthetic_import_table_is_read() {
        let bytes = synthetic(&["KERNEL32.dll", "VCRUNTIME140.dll"]);
        assert_eq!(imported_dlls(&bytes).unwrap(), ["KERNEL32.dll", "VCRUNTIME140.dll"]);
    }

    #[test]
    fn every_truncation_is_an_error_not_a_panic() {
        let bytes = synthetic(&["KERNEL32.dll"]);
        for length in 0..bytes.len() {
            let _ = imported_dlls(&bytes[..length]);
        }
        assert!(imported_dlls(b"MZ").is_err());
        assert!(imported_dlls(b"not a pe").is_err());
        let mut no_end = synthetic(&["A.dll"]);
        no_end[0x300 + 5] = b'x';
        for byte in &mut no_end[0x306..0x400] {
            *byte = b'y';
        }
        assert!(imported_dlls(&no_end).is_err());
    }

    #[test]
    fn c_runtime_dlls_are_recognised() {
        for dll in [
            "VCRUNTIME140.dll",
            "vcruntime140_1.dll",
            "MSVCP140.dll",
            "ucrtbase.dll",
            "api-ms-win-crt-runtime-l1-1-0.dll",
            "MSVCR120.dll",
        ] {
            assert!(is_c_runtime(dll), "{dll}");
        }
        for dll in [
            "KERNEL32.dll",
            "ntdll.dll",
            "ws2_32.dll",
            "api-ms-win-core-synch-l1-2-0.dll",
            "bcryptprimitives.dll",
        ] {
            assert!(!is_c_runtime(dll), "{dll}");
        }
    }

    /// The test binary itself links the C runtime dynamically, as every default build does.
    #[cfg(windows)]
    #[test]
    fn this_test_binary_imports_the_c_runtime() {
        let bytes = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        let dlls = imported_dlls(&bytes).unwrap();
        assert!(dlls.iter().any(|dll| dll.eq_ignore_ascii_case("kernel32.dll")), "{dlls:?}");
        assert!(dlls.iter().any(|dll| is_c_runtime(dll)), "{dlls:?}");
    }
}
