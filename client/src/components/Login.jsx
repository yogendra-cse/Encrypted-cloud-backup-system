import React, { useState } from 'react';
import { deriveKeys } from '../lib/crypto';

export default function Login({ onLogin }) {
    const [isRegister, setIsRegister] = useState(false);
    const [username, setUsername] = useState('');
    const [password, setPassword] = useState('');
    const [error, setError] = useState('');
    const [loading, setLoading] = useState(false);

    const handleSubmit = async (e) => {
        e.preventDefault();
        setError('');
        setLoading(true);

        try {
            if (isRegister) {
                // 1. Derive keys locally
                const { authKey, encryptionKey, salt } = await deriveKeys(password);

                // 2. Register on server (send authKey and salt)
                const res = await fetch('http://localhost:5000/api/auth/register', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    credentials: 'include',
                    body: JSON.stringify({ username, authKey, salt })
                });

                const data = await res.json();
                if (!res.ok) throw new Error(data.error);

                // Auto login after register
                onLogin({ username }, encryptionKey);
            } else {
                // 1. Get salt from server for this username
                const saltRes = await fetch(`http://localhost:5000/api/auth/salt/${username}`);
                if (!saltRes.ok) throw new Error('User not found');
                const { salt } = await saltRes.json();

                // 2. Derive keys locally using the correct salt
                const { authKey, encryptionKey } = await deriveKeys(password, salt);

                // 3. Login on server
                const res = await fetch('http://localhost:5000/api/auth/login', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    credentials: 'include',
                    body: JSON.stringify({ username, authKey })
                });

                const data = await res.json();
                if (!res.ok) throw new Error(data.error);

                onLogin({ username }, encryptionKey);
            }
        } catch (err) {
            setError(err.message);
        } finally {
            setLoading(false);
        }
    };

    return (
        <div className="card" style={{ maxWidth: '400px', margin: 'auto' }}>
            <h1>{isRegister ? 'Create Secure Account' : 'Welcome Back'}</h1>
            <p style={{ color: 'var(--text-muted)', marginBottom: '1.5rem' }}>
                {isRegister
                    ? 'Security Starts Here. Your data is encrypted before it leaves this browser.'
                    : 'Access your encrypted cloud vault securely.'}
            </p>

            <form onSubmit={handleSubmit}>
                <div className="input-group">
                    <label>Username</label>
                    <input
                        type="text"
                        value={username}
                        onChange={(e) => setUsername(e.target.value)}
                        required
                        placeholder="e.g. cyber_ninja"
                    />
                </div>
                <div className="input-group">
                    <label>Master Password</label>
                    <input
                        type="password"
                        value={password}
                        onChange={(e) => setPassword(e.target.value)}
                        required
                        placeholder="Strong password required"
                    />
                </div>

                {error && <p className="error-msg">⚠️ {error}</p>}

                <button type="submit" disabled={loading}>
                    {loading ? 'Processing Crypto...' : (isRegister ? 'Register & Setup Vault' : 'Unlock Vault')}
                </button>
            </form>

            <button className="secondary" onClick={() => setIsRegister(!isRegister)}>
                {isRegister ? 'Already have an account? Login' : 'New here? Register'}
            </button>

            <div style={{ marginTop: '1rem', fontSize: '0.75rem', color: 'var(--text-muted)' }}>
                <p>🔒 Zero-Knowledge Architecture</p>
                <p>🔑 AES-256 + PBKDF2</p>
            </div>
        </div>
    );
}
