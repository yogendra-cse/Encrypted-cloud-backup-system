/**
 * Crypto utility for End-to-End Encryption (E2EE)
 * Standards: AES-256-GCM, PBKDF2 with SHA-256
 */

// Helper to convert ArrayBuffer to Base64
export const bufferToBase64 = (buf) => {
    return btoa(String.fromCharCode(...new Uint8Array(buf)));
};

// Helper to convert Base64 to ArrayBuffer
export const base64ToBuffer = (base64) => {
    const binary = atob(base64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
    }
    return bytes.buffer;
};

// 1. Derive Keys from Password
export async function deriveKeys(password, salt) {
    const enc = new TextEncoder();
    const baseKey = await crypto.subtle.importKey(
        "raw",
        enc.encode(password),
        "PBKDF2",
        false,
        ["deriveKey"]
    );

    const saltBuffer = salt ? base64ToBuffer(salt) : crypto.getRandomValues(new Uint8Array(16));

    // Master Key for further derivation
    const masterKey = await crypto.subtle.deriveKey(
        {
            name: "PBKDF2",
            salt: saltBuffer,
            iterations: 100000,
            hash: "SHA-256",
        },
        baseKey,
        { name: "AES-GCM", length: 256 },
        true,
        ["encrypt", "decrypt"]
    );

    // Export Master Key as Auth Key (to be hashed on server)
    const rawKey = await crypto.subtle.exportKey("raw", masterKey);
    const authKey = bufferToBase64(rawKey);

    return { authKey, encryptionKey: masterKey, salt: bufferToBase64(saltBuffer) };
}

// 2. Encrypt File
export async function encryptFile(file, encryptionKey) {
    const fileData = await file.arrayBuffer();
    
    // Generate a random file key for AES-GCM
    const fileKey = await crypto.subtle.generateKey(
        { name: "AES-GCM", length: 256 },
        true,
        ["encrypt", "decrypt"]
    );

    // Generate random IV
    const iv = crypto.getRandomValues(new Uint8Array(12));

    // Encrypt the file data
    const encryptedContent = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv },
        fileKey,
        fileData
    );

    // Encrypt the file key using the user's master encryption Key
    const rawFileKey = await crypto.subtle.exportKey("raw", fileKey);
    const encryptedKey = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv: new Uint8Array(12) }, // Simplified IV for key encryption
        encryptionKey,
        rawFileKey
    );

    // Integrity Hash (SHA-256)
    const fileHashBuffer = await crypto.subtle.digest("SHA-256", fileData);

    return {
        encryptedData: bufferToBase64(encryptedContent),
        encryptedKey: bufferToBase64(encryptedKey),
        iv: bufferToBase64(iv),
        authTag: "", // AES-GCM includes tag in encryptedContent by default in Web Crypto API
        fileHash: bufferToBase64(fileHashBuffer)
    };
}

// 3. Decrypt File
export async function decryptFile(encryptedDataB64, encryptedKeyB64, ivB64, encryptionKey) {
    const encryptedData = base64ToBuffer(encryptedDataB64);
    const encryptedKey = base64ToBuffer(encryptedKeyB64);
    const iv = base64ToBuffer(ivB64);

    // Decrypt the file key
    const rawFileKey = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: new Uint8Array(12) },
        encryptionKey,
        encryptedKey
    );

    const fileKey = await crypto.subtle.importKey(
        "raw",
        rawFileKey,
        "AES-GCM",
        true,
        ["decrypt"]
    );

    // Decrypt the file data
    const decryptedData = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv },
        fileKey,
        encryptedData
    );

    return decryptedData; // ArrayBuffer
}
