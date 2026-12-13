use crate::crypto::formats::{decrypt_file_content, encrypt_file_content, generate_aes_key, generate_nonce, EncryptedFile, FileHeader, HEADER_SIZE, KEY_LENGTH_SIZE, MAGIC, NONCE_SIZE, VERSION};
use crate::crypto::keys::{PrivateKey, PublicKey};
use crate::error::{Result, XyrisError};
use aes_gcm::aead::Aead;
use aes_gcm::KeyInit;
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;

pub fn encrypt_file(
    src: &Path,
    dst: &Path,
    public_key: &PublicKey,
) -> Result<()> {
    let plaintext = std::fs::read(src)?;

    let aes_key = generate_aes_key();
    let nonce = generate_nonce();

    let ciphertext = encrypt_file_content(&plaintext, &aes_key, &nonce)?;
    let wrapped_key = public_key.encrypt_oaep(&aes_key)?;

    let header = FileHeader {
        version: VERSION,
        wrapped_key_len: wrapped_key.len() as u16,
    };

    let mut file = BufWriter::new(File::create(dst)?);
    header.write(&mut file)?;
    file.write_all(&wrapped_key)?;
    file.write_all(&nonce)?;
    file.write_all(&ciphertext)?;
    file.flush()?;

    Ok(())
}

pub fn decrypt_file(
    src: &Path,
    dst: &Path,
    private_key: &PrivateKey,
) -> Result<()> {
    let mut file = BufReader::new(File::open(src)?);
    let encrypted = EncryptedFile::read(&mut file)?;

    let aes_key = private_key.decrypt_oaep(&encrypted.wrapped_key)?;
    let plaintext = decrypt_file_content(&encrypted.ciphertext, &aes_key, &encrypted.nonce)?;

    std::fs::write(dst, plaintext)?;

    Ok(())
}

pub fn encrypt_file_streaming<F>(
    src: &Path,
    dst: &Path,
    public_key: &PublicKey,
    mut progress: F,
) -> Result<()>
where
    F: FnMut(u64, u64),
{
    let file_size = std::fs::metadata(src)?.len();
    let mut src_file = BufReader::new(File::open(src)?);
    let mut dst_file = BufWriter::new(File::create(dst)?);

    let aes_key = generate_aes_key();
    let base_nonce = generate_nonce();
    let wrapped_key = public_key.encrypt_oaep(&aes_key)?;

    let header = FileHeader {
        version: VERSION,
        wrapped_key_len: wrapped_key.len() as u16,
    };

    header.write(&mut dst_file)?;
    dst_file.write_all(&wrapped_key)?;
    dst_file.write_all(&base_nonce)?;

    let cipher = aes_gcm::Aes256Gcm::new_from_slice(&aes_key)
        .map_err(|_| XyrisError::Crypto("Invalid key size".into()))?;

    let mut buffer = [0u8; 64 * 1024];
    let mut total_read = 0u64;
    let mut chunk_index = 0u32;

    loop {
        let n = src_file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        total_read += n as u64;

        // Create unique nonce for each chunk: base_nonce + chunk_index
        // Create unique nonce for each chunk: base_nonce + chunk_index
        let mut chunk_nonce = base_nonce;
        chunk_nonce[8..12].copy_from_slice(&chunk_index.to_le_bytes());
        let nonce_ref = aes_gcm::Nonce::from_slice(&chunk_nonce);

        let ciphertext = cipher
            .encrypt(nonce_ref, &buffer[..n])
            .map_err(|_| XyrisError::Crypto("Encryption failed".into()))?;

        dst_file.write_all(&ciphertext)?;
        total_read += n as u64;
        progress(total_read, file_size);
        chunk_index += 1;
    }

    dst_file.flush()?;
    Ok(())
}

pub fn decrypt_file_streaming<F>(
    src: &Path,
    dst: &Path,
    private_key: &PrivateKey,
    mut progress: F,
) -> Result<()>
where
    F: FnMut(u64, u64),
{
    let file_size = std::fs::metadata(src)?.len();
    let mut src_file = BufReader::new(File::open(src)?);

    let mut header_buf = [0u8; HEADER_SIZE];
    src_file.read_exact(&mut header_buf)?;
    let header = FileHeader::parse(&header_buf)?;

    let mut wrapped_key = vec![0u8; header.wrapped_key_len as usize];
    src_file.read_exact(&mut wrapped_key)?;

    let mut base_nonce = [0u8; NONCE_SIZE];
    src_file.read_exact(&mut base_nonce)?;

    let aes_key = private_key.decrypt_oaep(&wrapped_key)?;
    let cipher = aes_gcm::Aes256Gcm::new_from_slice(&aes_key)
        .map_err(|_| XyrisError::Crypto("Invalid key size".into()))?;

    let mut dst_file = BufWriter::new(File::create(dst)?);
    let mut total_read = HEADER_SIZE as u64 + header.wrapped_key_len as u64 + NONCE_SIZE as u64;
    let mut chunk_index = 0u32;
    const CHUNK_CIPHERTEXT_SIZE: usize = 64 * 1024 + 16; // 64KB plaintext + 16 byte GCM tag

    loop {
        // Read exactly one chunk of ciphertext (64KB + 16 bytes for GCM tag)
        let mut chunk_buffer = [0u8; CHUNK_CIPHERTEXT_SIZE];
        let mut bytes_read = 0;
        while bytes_read < CHUNK_CIPHERTEXT_SIZE {
            let n = src_file.read(&mut chunk_buffer[bytes_read..])?;
            if n == 0 {
                if bytes_read == 0 {
                    break; // EOF
                } else {
                    break;
                }
            }
            bytes_read += n;
        }
        
        if bytes_read == 0 {
            break; // EOF
        }
        
        total_read += bytes_read as u64;

        // Create unique nonce for each chunk: base_nonce + chunk_index (create fresh copy)
        let mut chunk_nonce = base_nonce;
        chunk_nonce[8..12].copy_from_slice(&chunk_index.to_le_bytes());
        let nonce_ref = aes_gcm::Nonce::from_slice(&chunk_nonce);

        let plaintext = cipher
            .decrypt(nonce_ref, &chunk_buffer[..bytes_read])
            .map_err(|_| XyrisError::Crypto("Decryption failed (auth tag mismatch)".into()))?;

        dst_file.write_all(&plaintext)?;
        total_read += bytes_read as u64;
        progress(total_read, file_size);
        chunk_index += 1;
    }

    dst_file.flush()?;
    Ok(())
}

pub fn is_xyris_file(path: &Path) -> bool {
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(_) => return false,
    };
    let mut magic = [0u8; 7];
    file.read_exact(&mut magic).is_ok() && magic == *MAGIC
}