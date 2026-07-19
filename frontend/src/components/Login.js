import React, { useState } from 'react';

import authApi from '../services/auth';

import './Login.css';

function Login({ onLogin }) {
  const [form, setForm] = useState({
    username: 'admin',
    password: 'admin123'
  });

  const [showPassword, setShowPassword] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const updateForm = (key, value) => {
    setForm(prev => ({
      ...prev,
      [key]: value
    }));
  };

  const handleSubmit = async (event) => {
    event.preventDefault();

    if (!form.username.trim() || !form.password.trim()) {
      setError('Please enter your username and password.');
      return;
    }

    try {
      setLoading(true);
      setError('');

      const authState = await authApi.login(form.username.trim(), form.password);

      onLogin(authState);
    } catch (requestError) {
      setError(
        requestError.response?.data?.message ||
        requestError.message ||
        'Login failed.'
      );
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="login18-page">
      <div className="login18-shell">
        <section className="login18-brand-panel">
          <div className="login18-logo">
            <span>SW</span>
          </div>

          <span className="login18-eyebrow">SecureWatch Console</span>

          <h1>Application Security Monitoring</h1>

          <p>
            Monitor incidents, review alerts, manage blocked IPs, inspect attack
            signatures, and control request protection from one private console.
          </p>

          <div className="login18-feature-grid">
            <div>
              <strong>Real-time</strong>
              <span>Live attack and alert stream</span>
            </div>

            <div>
              <strong>Protected</strong>
              <span>Authentication required</span>
            </div>

            <div>
              <strong>Actionable</strong>
              <span>Block, trust, review, export</span>
            </div>
          </div>
        </section>

        <section className="login18-card">
          <div className="login18-card-header">
            <span className="login18-eyebrow">Sign In</span>
            <h2>Security Console Login</h2>
            <p>Use an administrator or analyst account to continue.</p>
          </div>

          {error && (
            <div className="login18-error">
              {error}
            </div>
          )}

          <form className="login18-form" onSubmit={handleSubmit}>
            <label>
              Username
              <input
                value={form.username}
                onChange={(event) => updateForm('username', event.target.value)}
                placeholder="admin"
                autoComplete="username"
              />
            </label>

            <label>
              Password
              <div className="login18-password-field">
                <input
                  type={showPassword ? 'text' : 'password'}
                  value={form.password}
                  onChange={(event) => updateForm('password', event.target.value)}
                  placeholder="admin123"
                  autoComplete="current-password"
                />

                <button
                  type="button"
                  onClick={() => setShowPassword(prev => !prev)}
                >
                  {showPassword ? 'Hide' : 'Show'}
                </button>
              </div>
            </label>

            <button
              type="submit"
              className="login18-submit"
              disabled={loading}
            >
              {loading ? 'Signing in...' : 'Sign In'}
            </button>
          </form>

          <div className="login18-note">
            <strong>Default local account</strong>
            <span>Initial local admin: admin / admin123</span>
          </div>
        </section>
      </div>
    </div>
  );
}

export default Login;


