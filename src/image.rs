use std::ffi::c_void;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::error::{ReaderError, Result};

const K_CC_DECRYPT: u32 = 1;
const K_CC_ALG_AES: u32 = 0;
const K_CC_OPTION_PKCS7_PADDING: u32 = 1;
const K_CC_OPTION_ECB_MODE: u32 = 2;
const K_CC_MODE_CTR: u32 = 4;
const K_CC_NO_PADDING: u32 = 0;
const K_CC_MODE_OPTION_CTR_BE: u32 = 2;
const K_CC_HMAC_ALG_SHA256: u32 = 2;

const IMAGE_KEY_SUFFIX: &str = "mse";
const FILE_ENCRYPTION_INFO: &[u8] = b"FileEncryption";

unsafe extern "C" {
    fn CC_MD5(data: *const c_void, len: u32, md: *mut u8) -> *mut u8;
    fn CCCrypt(
        op: u32,
        alg: u32,
        options: u32,
        key: *const c_void,
        key_length: usize,
        iv: *const c_void,
        data_in: *const c_void,
        data_in_length: usize,
        data_out: *mut c_void,
        data_out_available: usize,
        data_out_moved: *mut usize,
    ) -> i32;
    fn CCHmac(
        algorithm: u32,
        key: *const c_void,
        key_length: usize,
        data: *const c_void,
        data_length: usize,
        mac_out: *mut c_void,
    );
    fn CCCryptorCreateWithMode(
        op: u32,
        mode: u32,
        alg: u32,
        padding: u32,
        iv: *const c_void,
        key: *const c_void,
        key_length: usize,
        tweak: *const c_void,
        tweak_length: usize,
        num_rounds: i32,
        options: u32,
        cryptor_ref: *mut *mut c_void,
    ) -> i32;
    fn CCCryptorUpdate(
        cryptor_ref: *mut c_void,
        data_in: *const c_void,
        data_in_length: usize,
        data_out: *mut c_void,
        data_out_available: usize,
        data_out_moved: *mut usize,
    ) -> i32;
    fn CCCryptorRelease(cryptor_ref: *mut c_void) -> i32;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageKind {
    Original,
    Thumbnail,
}

impl ImageKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Original => "original",
            Self::Thumbnail => "thumbnail",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImageCandidate {
    pub path: PathBuf,
    pub kind: ImageKind,
    pub source: &'static str,
}

#[derive(Clone, Debug)]
pub struct ImageContentInfo {
    pub candidate: Option<ImageCandidate>,
    pub key_material: Option<Zeroizing<String>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImageMetadata {
    pub format: &'static str,
    pub extension: &'static str,
    pub width: Option<u32>,
    pub height: Option<u32>,
}

pub struct DecryptedImage {
    pub bytes: Vec<u8>,
    pub metadata: ImageMetadata,
    pub encrypted: bool,
}

pub fn parse_content_info(raw: Option<&str>, prefer_thumbnail: bool) -> ImageContentInfo {
    let Some(raw) = raw.filter(|s| !s.is_empty()) else {
        return ImageContentInfo {
            candidate: None,
            key_material: None,
        };
    };
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(raw) else {
        return ImageContentInfo {
            candidate: None,
            key_material: None,
        };
    };

    let key_material = map
        .get("keyMaterial")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(|s| Zeroizing::new(s.to_owned()));

    let order: &[(&str, ImageKind)] = if prefer_thumbnail {
        &[
            ("thumbPath", ImageKind::Thumbnail),
            ("downloadedPath", ImageKind::Original),
            ("originalPath", ImageKind::Original),
            ("rawImgPath", ImageKind::Original),
        ]
    } else {
        &[
            ("downloadedPath", ImageKind::Original),
            ("originalPath", ImageKind::Original),
            ("rawImgPath", ImageKind::Original),
            ("thumbPath", ImageKind::Thumbnail),
        ]
    };

    let candidate = order.iter().find_map(|&(field, kind)| {
        let path_str = map.get(field).and_then(Value::as_str)?;
        if path_str.is_empty() {
            return None;
        }
        let path = PathBuf::from(path_str);
        path.is_file().then_some(ImageCandidate {
            path,
            kind,
            source: field,
        })
    });

    ImageContentInfo {
        candidate,
        key_material,
    }
}

pub fn image_status_json(content_info: Option<&str>) -> Value {
    let parsed = parse_content_info(content_info, false);
    match parsed.candidate {
        Some(candidate) => json!({
            "available": true,
            "kind": candidate.kind.as_str(),
        }),
        None => json!({
            "available": false,
            "kind": null,
        }),
    }
}

fn clone_readonly_copy(source: &Path, destination: &Path) -> Result<()> {
    let status = Command::new("/bin/cp")
        .arg("-c")
        .arg(source)
        .arg(destination)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if !status.success() {
        let fallback = Command::new("/bin/cp")
            .arg(source)
            .arg(destination)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if !fallback.success() {
            return Err(ReaderError::message("Could not copy LINE cached image"));
        }
    }
    let mut permissions = fs::metadata(destination)?.permissions();
    permissions.set_mode(0o600);
    fs::set_permissions(destination, permissions)?;
    Ok(())
}

fn md5(data: &[u8]) -> Zeroizing<[u8; 16]> {
    let mut out = Zeroizing::new([0u8; 16]);
    let len = u32::try_from(data.len()).unwrap_or(u32::MAX);
    unsafe {
        CC_MD5(data.as_ptr().cast(), len, out.as_mut_ptr());
    }
    out
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    unsafe {
        CCHmac(
            K_CC_HMAC_ALG_SHA256,
            key.as_ptr().cast(),
            key.len(),
            data.as_ptr().cast(),
            data.len(),
            out.as_mut_ptr().cast(),
        );
    }
    out
}

fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8], len: usize) -> Zeroizing<Vec<u8>> {
    let zero_salt = [0u8; 32];
    let actual_salt = if salt.is_empty() {
        &zero_salt[..]
    } else {
        salt
    };
    let prk = hmac_sha256(actual_salt, ikm);
    let mut okm = Zeroizing::new(Vec::with_capacity(len));
    let mut previous: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while okm.len() < len {
        let mut input = Vec::with_capacity(previous.len() + info.len() + 1);
        input.extend_from_slice(&previous);
        input.extend_from_slice(info);
        input.push(counter);
        let block = hmac_sha256(&*prk, &input);
        previous = block.to_vec();
        okm.extend_from_slice(&*block);
        counter = counter.saturating_add(1);
    }
    okm.truncate(len);
    okm
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn base64_decode(input: &str) -> Result<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::with_capacity(input.len() * 3 / 4));
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for byte in input.bytes() {
        let value = match byte {
            b'A'..=b'Z' => u32::from(byte - b'A'),
            b'a'..=b'z' => u32::from(byte - b'a' + 26),
            b'0'..=b'9' => u32::from(byte - b'0' + 52),
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' | b'\r' | b'\n' | b' ' | b'\t' => continue,
            _ => return Err(ReaderError::message("Invalid base64 key material")),
        };
        buffer = (buffer << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    if out.is_empty() {
        return Err(ReaderError::message("Empty key material"));
    }
    Ok(out)
}

fn aes128_ecb_decrypt(key: &[u8; 16], ciphertext: &[u8]) -> Result<Vec<u8>> {
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return Err(ReaderError::message(
            "Ciphertext length is not a multiple of 16 bytes",
        ));
    }
    let mut out = vec![0u8; ciphertext.len() + 16];
    let mut moved = 0usize;
    let status = unsafe {
        CCCrypt(
            K_CC_DECRYPT,
            K_CC_ALG_AES,
            K_CC_OPTION_PKCS7_PADDING | K_CC_OPTION_ECB_MODE,
            key.as_ptr().cast(),
            key.len(),
            std::ptr::null(),
            ciphertext.as_ptr().cast(),
            ciphertext.len(),
            out.as_mut_ptr().cast(),
            out.len(),
            &mut moved,
        )
    };
    if status != 0 {
        return Err(ReaderError::message(format!(
            "Could not decrypt cached image (AES-ECB status {status})"
        )));
    }
    out.truncate(moved);
    Ok(out)
}

fn aes256_ctr_decrypt(key: &[u8], iv16: &[u8; 16], ciphertext: &[u8]) -> Result<Vec<u8>> {
    let mut cryptor: *mut c_void = std::ptr::null_mut();
    let status = unsafe {
        CCCryptorCreateWithMode(
            K_CC_DECRYPT,
            K_CC_MODE_CTR,
            K_CC_ALG_AES,
            K_CC_NO_PADDING,
            iv16.as_ptr().cast(),
            key.as_ptr().cast(),
            key.len(),
            std::ptr::null(),
            0,
            0,
            K_CC_MODE_OPTION_CTR_BE,
            &mut cryptor,
        )
    };
    if status != 0 || cryptor.is_null() {
        return Err(ReaderError::message(format!(
            "Could not initialize E2EE image cipher (status {status})"
        )));
    }
    let mut out = vec![0u8; ciphertext.len()];
    let mut moved = 0usize;
    let update_status = unsafe {
        CCCryptorUpdate(
            cryptor,
            ciphertext.as_ptr().cast(),
            ciphertext.len(),
            out.as_mut_ptr().cast(),
            out.len(),
            &mut moved,
        )
    };
    unsafe {
        CCCryptorRelease(cryptor);
    }
    if update_status != 0 {
        return Err(ReaderError::message(format!(
            "Could not decrypt E2EE image (status {update_status})"
        )));
    }
    out.truncate(moved);
    Ok(out)
}

fn decrypt_mode0(db_key: &str, ciphertext: &[u8]) -> Result<Vec<u8>> {
    let seed = Zeroizing::new(format!("{db_key}{IMAGE_KEY_SUFFIX}"));
    let key = md5(seed.as_bytes());
    aes128_ecb_decrypt(&key, ciphertext)
}

fn decrypt_mode1(key_material_b64: &str, ciphertext: &[u8]) -> Result<Vec<u8>> {
    let km_raw = base64_decode(key_material_b64)?;
    let okm = hkdf_sha256(b"", &km_raw, FILE_ENCRYPTION_INFO, 76);
    let enc_key = &okm[0..32];
    let hmac_key = &okm[32..64];
    let mut iv = Zeroizing::new([0u8; 16]);
    iv[0..12].copy_from_slice(&okm[64..76]);

    let payload = if ciphertext.len() > 32 {
        let (body, tag) = ciphertext.split_at(ciphertext.len() - 32);
        let expected = hmac_sha256(hmac_key, body);
        if constant_time_eq(&*expected, tag) {
            body
        } else {
            ciphertext
        }
    } else {
        ciphertext
    };

    aes256_ctr_decrypt(enc_key, &iv, payload)
}

pub fn decrypt_image_file(
    source: &Path,
    db_key: &str,
    key_material: Option<&str>,
) -> Result<DecryptedImage> {
    let temp = tempfile::tempdir()?;
    let copy_path = temp.path().join("cached.img");
    clone_readonly_copy(source, &copy_path)?;
    let raw = fs::read(&copy_path)?;
    if raw.is_empty() {
        return Err(ReaderError::message("Cached image file is empty"));
    }

    if let Some(metadata) = detect_image(&raw) {
        return Ok(DecryptedImage {
            bytes: raw,
            metadata,
            encrypted: false,
        });
    }

    if let Some(km) = key_material.filter(|s| !s.is_empty())
        && let Ok(plaintext) = decrypt_mode1(km, &raw)
        && let Some(metadata) = detect_image(&plaintext)
    {
        return Ok(DecryptedImage {
            bytes: plaintext,
            metadata,
            encrypted: true,
        });
    }

    if raw.len().is_multiple_of(16)
        && let Ok(plaintext) = decrypt_mode0(db_key, &raw)
        && let Some(metadata) = detect_image(&plaintext)
    {
        return Ok(DecryptedImage {
            bytes: plaintext,
            metadata,
            encrypted: true,
        });
    }

    Err(ReaderError::message(
        "Could not decrypt cached image or recognize its image format",
    ))
}

pub fn detect_image(bytes: &[u8]) -> Option<ImageMetadata> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        let (width, height) = if bytes.len() >= 24 && &bytes[12..16] == b"IHDR" {
            let w = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
            let h = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
            (Some(w), Some(h))
        } else {
            (None, None)
        };
        return Some(ImageMetadata {
            format: "png",
            extension: "png",
            width,
            height,
        });
    }

    if bytes.starts_with(b"\xff\xd8\xff") {
        let (width, height) = parse_jpeg_dimensions(bytes);
        return Some(ImageMetadata {
            format: "jpeg",
            extension: "jpg",
            width,
            height,
        });
    }

    if bytes.len() >= 10 && (&bytes[0..6] == b"GIF87a" || &bytes[0..6] == b"GIF89a") {
        let w = u32::from(u16::from_le_bytes([bytes[6], bytes[7]]));
        let h = u32::from(u16::from_le_bytes([bytes[8], bytes[9]]));
        return Some(ImageMetadata {
            format: "gif",
            extension: "gif",
            width: Some(w),
            height: Some(h),
        });
    }

    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        let (width, height) = parse_webp_dimensions(bytes);
        return Some(ImageMetadata {
            format: "webp",
            extension: "webp",
            width,
            height,
        });
    }

    if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
        let brand = &bytes[8..12];
        if matches!(brand, b"heic" | b"heix" | b"mif1" | b"msf1") {
            return Some(ImageMetadata {
                format: "heic",
                extension: "heic",
                width: None,
                height: None,
            });
        }
        if brand == b"avif" {
            return Some(ImageMetadata {
                format: "avif",
                extension: "avif",
                width: None,
                height: None,
            });
        }
    }

    None
}

fn parse_jpeg_dimensions(bytes: &[u8]) -> (Option<u32>, Option<u32>) {
    let mut i = 2;
    while i + 4 <= bytes.len() {
        if bytes[i] != 0xff {
            i += 1;
            continue;
        }
        while i < bytes.len() && bytes[i] == 0xff {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let marker = bytes[i];
        i += 1;
        if marker == 0xd9 || marker == 0xda {
            break;
        }
        if marker == 0x01 || (0xd0..=0xd8).contains(&marker) {
            continue;
        }
        if i + 2 > bytes.len() {
            break;
        }
        let seg_len = usize::from(u16::from_be_bytes([bytes[i], bytes[i + 1]]));
        if seg_len < 2 || i + seg_len > bytes.len() {
            break;
        }
        let is_sof = (0xc0..=0xcf).contains(&marker) && !matches!(marker, 0xc4 | 0xc8 | 0xcc);
        if is_sof && seg_len >= 7 {
            let h = u32::from(u16::from_be_bytes([bytes[i + 3], bytes[i + 4]]));
            let w = u32::from(u16::from_be_bytes([bytes[i + 5], bytes[i + 6]]));
            return (Some(w), Some(h));
        }
        i += seg_len;
    }
    (None, None)
}

fn parse_webp_dimensions(bytes: &[u8]) -> (Option<u32>, Option<u32>) {
    if bytes.len() < 30 {
        return (None, None);
    }
    match &bytes[12..16] {
        b"VP8X" if bytes.len() >= 30 => {
            let w = 1
                + (u32::from(bytes[24])
                    | (u32::from(bytes[25]) << 8)
                    | (u32::from(bytes[26]) << 16));
            let h = 1
                + (u32::from(bytes[27])
                    | (u32::from(bytes[28]) << 8)
                    | (u32::from(bytes[29]) << 16));
            (Some(w), Some(h))
        }
        b"VP8 " if bytes.len() >= 30 && bytes[23..26] == [0x9d, 0x01, 0x2a] => {
            let w = u32::from(u16::from_le_bytes([bytes[26], bytes[27]]) & 0x3fff);
            let h = u32::from(u16::from_le_bytes([bytes[28], bytes[29]]) & 0x3fff);
            (Some(w), Some(h))
        }
        b"VP8L" if bytes.len() >= 25 && bytes[20] == 0x2f => {
            let bits = u32::from_le_bytes([bytes[21], bytes[22], bytes[23], bytes[24]]);
            let w = (bits & 0x3fff) + 1;
            let h = ((bits >> 14) & 0x3fff) + 1;
            (Some(w), Some(h))
        }
        _ => (None, None),
    }
}

fn sanitize_filename_component(value: &str) -> String {
    let cleaned: String = value
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(64)
        .collect();
    if cleaned.is_empty() {
        "image".to_owned()
    } else {
        cleaned
    }
}

pub fn write_output_image(
    message_id: &str,
    extension: &str,
    bytes: &[u8],
    out: Option<&Path>,
) -> Result<(PathBuf, bool)> {
    let safe_id = sanitize_filename_component(message_id);
    if let Some(target) = out {
        let final_path = if target.is_dir() {
            target.join(format!("{safe_id}.{extension}"))
        } else {
            target.to_path_buf()
        };
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&final_path)?;
        file.write_all(bytes)?;
        return Ok((final_path, false));
    }

    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    for attempt in 0..16u32 {
        let candidate = std::env::temp_dir().join(format!(
            "line-reader-{safe_id}-{pid}-{nanos}-{attempt}.{extension}"
        ));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&candidate)
        {
            Ok(mut file) => {
                file.write_all(bytes)?;
                return Ok((candidate, true));
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        }
    }
    Err(ReaderError::message(
        "Could not allocate a temporary file for the decrypted image",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const K_CC_ENCRYPT: u32 = 0;

    fn aes128_ecb_encrypt(key: &[u8; 16], plaintext: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; plaintext.len() + 16];
        let mut moved = 0usize;
        let status = unsafe {
            CCCrypt(
                K_CC_ENCRYPT,
                K_CC_ALG_AES,
                K_CC_OPTION_PKCS7_PADDING | K_CC_OPTION_ECB_MODE,
                key.as_ptr().cast(),
                key.len(),
                std::ptr::null(),
                plaintext.as_ptr().cast(),
                plaintext.len(),
                out.as_mut_ptr().cast(),
                out.len(),
                &mut moved,
            )
        };
        assert_eq!(status, 0);
        out.truncate(moved);
        out
    }

    fn synthetic_png_bytes(width: u32, height: u32) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        bytes.extend_from_slice(&13u32.to_be_bytes());
        bytes.extend_from_slice(b"IHDR");
        bytes.extend_from_slice(&width.to_be_bytes());
        bytes.extend_from_slice(&height.to_be_bytes());
        bytes.extend_from_slice(&[8, 2, 0, 0, 0, 0, 0, 0, 0]);
        bytes
    }

    #[test]
    fn round_trip_mode0_decrypts_synthetic_png() {
        let db_key = "0123456789abcdef0123456789abcdef";
        let png = synthetic_png_bytes(320, 240);
        let key = md5(format!("{db_key}{IMAGE_KEY_SUFFIX}").as_bytes());
        let ciphertext = aes128_ecb_encrypt(&key, &png);

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("sample.eimg");
        fs::write(&path, &ciphertext).expect("write ciphertext");

        let decrypted = decrypt_image_file(&path, db_key, None).expect("decrypt mode 0");
        assert!(decrypted.encrypted);
        assert_eq!(decrypted.bytes, png);
        assert_eq!(decrypted.metadata.format, "png");
        assert_eq!(decrypted.metadata.width, Some(320));
        assert_eq!(decrypted.metadata.height, Some(240));
    }

    #[test]
    fn round_trip_mode1_decrypts_synthetic_png_with_hmac() {
        let png = synthetic_png_bytes(640, 480);
        // 32-byte synthetic key material encoded as standard base64
        let km_b64 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
        let km_raw = base64_decode(km_b64).expect("decode synthetic base64");
        let okm = hkdf_sha256(b"", &km_raw, FILE_ENCRYPTION_INFO, 76);
        let enc_key = &okm[0..32];
        let hmac_key = &okm[32..64];
        let mut iv = [0u8; 16];
        iv[0..12].copy_from_slice(&okm[64..76]);

        // CTR encryption is identical to CTR decryption
        let mut ciphertext = aes256_ctr_decrypt(enc_key, &iv, &png).expect("ctr encrypt");
        let mac = hmac_sha256(hmac_key, &ciphertext);
        ciphertext.extend_from_slice(&*mac);

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("e2ee.eimg");
        fs::write(&path, &ciphertext).expect("write e2ee ciphertext");

        let decrypted = decrypt_image_file(&path, "0123456789abcdef0123456789abcdef", Some(km_b64))
            .expect("decrypt mode 1");
        assert!(decrypted.encrypted);
        assert_eq!(decrypted.bytes, png);
        assert_eq!(decrypted.metadata.format, "png");
        assert_eq!(decrypted.metadata.width, Some(640));
        assert_eq!(decrypted.metadata.height, Some(480));
    }

    #[test]
    fn plaintext_image_passes_through_without_decryption() {
        let png = synthetic_png_bytes(100, 50);
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("plain.png");
        fs::write(&path, &png).expect("write plain png");

        let decrypted = decrypt_image_file(&path, "0123456789abcdef0123456789abcdef", None)
            .expect("read plaintext");
        assert!(!decrypted.encrypted);
        assert_eq!(decrypted.bytes, png);
        assert_eq!(decrypted.metadata.width, Some(100));
        assert_eq!(decrypted.metadata.height, Some(50));
    }

    #[test]
    fn candidate_priority_prefers_original_over_thumbnail() {
        let dir = tempfile::tempdir().expect("tempdir");
        let thumb = dir.path().join("thumb.eimg");
        let raw = dir.path().join("raw.eimg");
        fs::write(&thumb, b"t").expect("write thumb");
        fs::write(&raw, b"r").expect("write raw");
        let info = json!({
            "thumbPath": thumb.to_str().unwrap(),
            "rawImgPath": raw.to_str().unwrap(),
        })
        .to_string();

        let parsed = parse_content_info(Some(&info), false);
        let candidate = parsed.candidate.expect("candidate");
        assert_eq!(candidate.kind, ImageKind::Original);
        assert_eq!(candidate.source, "rawImgPath");

        let parsed_thumb = parse_content_info(Some(&info), true);
        let thumb_candidate = parsed_thumb.candidate.expect("thumb candidate");
        assert_eq!(thumb_candidate.kind, ImageKind::Thumbnail);
        assert_eq!(thumb_candidate.source, "thumbPath");
    }
}
