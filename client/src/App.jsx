import React, { useState, useEffect } from 'react';
import Login from './components/Login';
import Dashboard from './components/Dashboard';

function App() {
  const [user, setUser] = useState(null);
  const [encryptionKey, setEncryptionKey] = useState(null);

  // Logout function
  const handleLogout = async () => {
    await fetch('http://localhost:5000/api/auth/logout', { 
      method: 'POST',
      credentials: 'include'
    });
    setUser(null);
    setEncryptionKey(null);
    localStorage.removeItem('username');
  };

  return (
    <div className="container">
      {!user ? (
        <Login onLogin={(user, key) => {
          setUser(user);
          setEncryptionKey(key);
        }} />
      ) : (
        <Dashboard 
          user={user} 
          encryptionKey={encryptionKey} 
          onLogout={handleLogout} 
        />
      )}
    </div>
  );
}

export default App;
