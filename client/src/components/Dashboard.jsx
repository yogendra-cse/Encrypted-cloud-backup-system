import React, { useState, useEffect } from 'react';
import { encryptFile, decryptFile } from '../lib/crypto';

export default function Dashboard({ user, encryptionKey, onLogout }) {
    const [files, setFiles] = useState([]);
    const [uploading, setUploading] = useState(false);
    const [message, setMessage] = useState('');

    useEffect(() => {
        fetchFiles();
    }, []);

    const fetchFiles = async () => {
        try {
            const res = await fetch('http://localhost:5000/api/files/list', {
                credentials: 'include'
            });
            const data = await res.json();
            if (res.ok) setFiles(data);
        } catch (err) {
            console.error('Fetch error:', err);
        }
    };

    const handleUpload = async (e) => {
        const file = e.target.files[0];
        if (!file) return;

        setUploading(true);
        setMessage('Encrypting file locally...');

        try {
            // 1. Encrypt file locally
            const encryptedPackage = await encryptFile(file, encryptionKey);

            // 2. Upload to server
            const res = await fetch('http://localhost:5000/api/files/upload', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                credentials: 'include',
                body: JSON.stringify({
                    filename: file.name,
                    ...encryptedPackage
                })
            });

            if (!res.ok) throw new Error('Upload failed');

            setMessage('✅ File encrypted and uploaded successfully!');
            fetchFiles();
        } catch (err) {
            setMessage('❌ Error: ' + err.message);
        } finally {
            setUploading(false);
        }
    };

    const handleDownload = async (fileId, filename) => {
        setMessage('Downloading encrypted blob...');
        try {
            const res = await fetch(`http://localhost:5000/api/files/download/${fileId}`, {
                credentials: 'include'
            });
            const data = await res.json();
            if (!res.ok) throw new Error('Download failed');

            setMessage('Decrypting and verifying integrity...');
            // Decrypt localy
            const decryptedBuffer = await decryptFile(
                data.encrypted_data,
                data.encrypted_key,
                data.iv,
                encryptionKey
            );

            // Create download link
            const blob = new Blob([decryptedBuffer]);
            const url = window.URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = filename;
            a.click();
            setMessage('✅ File decrypted and downloaded!');
        } catch (err) {
            setMessage('❌ Decryption failed! (Potentially wrong key or tampered file)');
        }
    };

    return (
        <div className="card">
            <div className="nav">
                <h1>Secure Cloud Vault</h1>
                <div className="nav-user">
                    <span>👤 {user.username}</span>
                    <button onClick={onLogout} style={{ width: 'auto', marginLeft: '1rem', padding: '0.5rem 1rem' }} className="secondary">Logout</button>
                </div>
            </div>

            <div className="upload-section">
                <div className="upload-area" onClick={() => document.getElementById('fileInput').click()}>
                    <p>{uploading ? '🔒 Processing...' : 'Click or Drag to Upload & Encrypt'}</p>
                    <input
                        id="fileInput"
                        type="file"
                        style={{ display: 'none' }}
                        onChange={handleUpload}
                        disabled={uploading}
                    />
                </div>
                {message && <p className={message.startsWith('✅') ? 'success-msg' : 'error-msg'}>{message}</p>}
            </div>

            <div className="file-list">
                <h3>Your Encrypted Backups</h3>
                {files.length === 0 ? (
                    <p style={{ color: 'var(--text-muted)', marginTop: '1rem' }}>No files found. Securely backup your first file above.</p>
                ) : (
                    files.map(f => (
                        <div key={f.id} className="file-item">
                            <div>
                                <strong>{f.filename}</strong>
                                <p style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                                    Uploaded: {new Date(f.upload_date).toLocaleString()}
                                </p>
                            </div>
                            <div>
                                <span className="badge">Encrypted (AES-256)</span>
                                <button
                                    onClick={() => handleDownload(f.id, f.filename)}
                                    style={{ width: 'auto', padding: '0.4rem 1rem', marginLeft: '1rem' }}
                                >
                                    Download & Decrypt
                                </button>
                            </div>
                        </div>
                    ))
                )}
            </div>

            <div style={{ marginTop: '2rem', padding: '1rem', background: 'rgba(0,0,0,0.2)', borderRadius: '0.5rem', fontSize: '0.8rem' }}>
                <p>🛡️ <strong>Security Status:</strong> Active</p>
                <p>• Data is encrypted with AES-256-GCM before transport.</p>
                <p>• Server cannot read your files (End-to-End Encrypted).</p>
                <p>• HMAC Integrity Check performed on download.</p>
            </div>
        </div>
    );
}
