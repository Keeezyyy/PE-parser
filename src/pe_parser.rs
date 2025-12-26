use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    mem,
};

#[repr(C, packed)]
#[derive(Debug, Clone, Copy)]
pub struct ImageDosHeader {
    pub e_magic: u16,
    pub e_cblp: u16,
    pub e_cp: u16,
    pub e_crlc: u16,
    pub e_cparhdr: u16,
    pub e_minalloc: u16,
    pub e_maxalloc: u16,
    pub e_ss: u16,
    pub e_sp: u16,
    pub e_csum: u16,
    pub e_ip: u16,
    pub e_cs: u16,
    pub e_lfarlc: u16,
    pub e_ovno: u16,
    pub e_res: [u16; 4],
    pub e_oemid: u16,
    pub e_oeminfo: u16,
    pub e_res2: [u16; 10],
    pub e_lfanew: u32,
}

#[repr(C, packed)]
#[derive(Debug, Clone, Copy)]
pub struct ImageFileHeader {
    pub Machine: u16,
    pub NumberOfSections: u16,
    pub TimeDateStamp: u32,
    pub PointerToSymbolTable: u32,
    pub NumberOfSymbols: u32,
    pub SizeOfOptionalHeader: u16,
    pub Characteristics: u16,
}

#[repr(C, packed)]
#[derive(Debug, Clone, Copy)]
pub struct ImageDataDirectory {
    pub VirtualAddress: u32,
    pub Size: u32,
}

#[repr(C, packed)]
#[derive(Debug, Clone, Copy)]
pub struct ImageOptionalHeader64 {
    pub Magic: u16,
    pub MajorLinkerVersion: u8,
    pub MinorLinkerVersion: u8,
    pub SizeOfCode: u32,
    pub SizeOfInitializedData: u32,
    pub SizeOfUninitializedData: u32,
    pub AddressOfEntryPoint: u32,
    pub BaseOfCode: u32,
    pub ImageBase: u64,
    pub SectionAlignment: u32,
    pub FileAlignment: u32,
    pub MajorOperatingSystemVersion: u16,
    pub MinorOperatingSystemVersion: u16,
    pub MajorImageVersion: u16,
    pub MinorImageVersion: u16,
    pub MajorSubsystemVersion: u16,
    pub MinorSubsystemVersion: u16,
    pub Win32VersionValue: u32,
    pub SizeOfImage: u32,
    pub SizeOfHeaders: u32,
    pub CheckSum: u32,
    pub Subsystem: u16,
    pub DllCharacteristics: u16,
    pub SizeOfStackReserve: u64,
    pub SizeOfStackCommit: u64,
    pub SizeOfHeapReserve: u64,
    pub SizeOfHeapCommit: u64,
    pub LoaderFlags: u32,
    pub NumberOfRvaAndSizes: u32, // sollte 16 sein
    pub DataDirectory: [ImageDataDirectory; 16],
}

#[repr(C, packed)]
pub struct ImageNtHeaders64 {
    pub Signature: u32,
    pub FileHeader: ImageFileHeader,
    pub OptionalHeader: ImageOptionalHeader64,
}

#[repr(C, packed)]
pub struct ImageSectionHeader {
    pub Name: [u8; 8], // char[8] → u8[8]
    pub Misc: MiscUnion,
    pub VirtualAddress: u32,
    pub SizeOfRawData: u32,
    pub PointerToRawData: u32,
    pub PointerToRelocations: u32,
    pub PointerToLinenumbers: u32,
    pub NumberOfRelocations: u16,
    pub NumberOfLinenumbers: u16,
    pub Characteristics: u32,
}

#[repr(C)]
pub union MiscUnion {
    pub PhysicalAddress: u32,
    pub VirtualSize: u32,
}

fn get_pe_header_offset(file: &mut File) -> Result<u32, String> {
    let mut buffer = [0u8; std::mem::size_of::<ImageDosHeader>()];

    file.read_exact(&mut buffer)
        .map_err(|e| format!("Error reading file: {}", e))?;

    let header: ImageDosHeader = unsafe { std::ptr::read_unaligned(buffer.as_ptr() as *const _) };

    let e_lfanew = header.e_lfanew;
    let e_magic_numbers = header.e_magic;

    if e_magic_numbers != 0x5A4D {
        return Err(format!(
            "The provided file is not a portable executable! signature [{:#X}]",
            e_magic_numbers
        )
        .into());
    }

    file.seek(SeekFrom::Start(e_lfanew.into()))
        .map_err(|e| format!("Error resetting the file : {}", e))?;

    //reading the PE signature and checking it
    let mut sig = [0u8; 4];

    file.read_exact(&mut sig)
        .map_err(|e| format!("Error reading file: {}", e))?;

    if &sig != b"PE\0\0" {
        return Err(format!("Invalid PE signature: {:02X?}", sig));
    }
    Ok(e_lfanew)
}

fn parse_coff_header(file: &mut File, pe_offset: u32) -> Result<ImageFileHeader, String> {
    let mut buffer = [0u8; std::mem::size_of::<ImageFileHeader>()];

    let global_offset: u64 = u64::from(pe_offset) + std::mem::size_of::<u32>() as u64;

    file.seek(SeekFrom::Start(global_offset))
        .map_err(|error| format!("Error moving the file cursor : {}", error))?;

    file.read_exact(&mut buffer)
        .map_err(|error| format!("Error reading the coff header : {}", error))?;

    let coff_header: ImageFileHeader = unsafe { std::ptr::read(buffer.as_ptr() as *const _) };

    Ok(coff_header)
}

fn parse_image_optional_header(
    file: &mut File,
    pe_offset: u32,
) -> Result<ImageOptionalHeader64, String> {
    let mut buffer = [0u8; std::mem::size_of::<ImageOptionalHeader64>()];

    let global_offset: u64 = u64::from(pe_offset)
        + std::mem::size_of::<u32>() as u64
        + std::mem::size_of::<ImageFileHeader>() as u64;

    file.seek(SeekFrom::Start(global_offset))
        .map_err(|error| format!("Error moving the file cursor : {}", error))?;

    file.read_exact(&mut buffer)
        .map_err(|error| format!("Error reading the coff header : {}", error))?;

    let optional_header: ImageOptionalHeader64 =
        unsafe { std::ptr::read(buffer.as_ptr() as *const _) };

    Ok(optional_header)
}

pub fn parse_pe(file: &mut File) {
    let pe_header_offset = get_pe_header_offset(file).unwrap();

    let img_file_header = parse_coff_header(file, pe_header_offset).unwrap();

    let opt_header = parse_image_optional_header(file, pe_header_offset).unwrap();
}
