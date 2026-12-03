import React, { useEffect, useMemo, useState } from 'react';

import { apiClient } from '../services/api';

import './UserManagement.css';

function formatDate(value) {
  if (!value) {
    return 'Never';
  }

  try {
    return new Intl.DateTimeFormat('en-GB', {
      day: '2-digit',
      month: 'short',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit'
    }).format(new Date(value));
  } catch (error) {
    return String(value);
  }
}

function getRoleLabel(role) {
  if (role === 'admin') {
    return 'Admin';
  }

  if (role === 'analyst') {
    return 'Security Analyst';
  }

  return 'Read-only Viewer';
}

function getRoleDescription(role) {
  if (role === 'admin') {
    return 'Full access to users, policy, audit trail, incidents, alerts, and security data.';
  }

  if (role === 'analyst') {
    return 'Can review security data, update incident workflows, acknowledge alerts, and run validation tests.';
  }

  return 'Can view dashboards and security records without making operational changes.';
}

function StatCard({ label, value, subtext, tone = 'cyan' }) {
  return (
    <div className={`users23-stat-card tone-${tone}`}>
      <span>{label}</span>
      <strong>{value}</strong>
      {subtext ? <p>{subtext}</p> : null}
    </div>
  );
}

function Pill({ children, className = '' }) {
  return (
    <span className={`users23-pill ${className}`}>
      {children}
    </span>
  );
}

function UserManagement() {
  const [users, setUsers] = useState([]);
  const [selectedUsername, setSelectedUsername] = useState('');
  const [search, setSearch] = useState('');

  const [form, setForm] = useState({
    username: '',
    name: '',
    role: 'viewer',
    password: '',
    isActive: true
  });

  const [editForm, setEditForm] = useState({
    name: '',
    role: 'viewer',
    isActive: true
  });

  const [passwordReset, setPasswordReset] = useState('');

  const [loading, setLoading] = useState(true);
  const [savingCreate, setSavingCreate] = useState(false);
  const [savingEdit, setSavingEdit] = useState(false);
  const [savingPassword, setSavingPassword] = useState(false);
  const [message, setMessage] = useState('');
  const [error, setError] = useState('');

  const selectedUser = useMemo(() => {
    return users.find(user => user.username === selectedUsername) || null;
  }, [users, selectedUsername]);

  const loadUsers = async () => {
    try {
      setLoading(true);
      setError('');

      const response = await apiClient.get('/users');
      const loadedUsers = Array.isArray(response.data?.users)
        ? response.data.users
        : [];

      setUsers(loadedUsers);

      if (!selectedUsername && loadedUsers.length > 0) {
        setSelectedUsername(loadedUsers[0].username);
      }
    } catch (requestError) {
      console.error('Could not load users:', requestError);
      setError(
        requestError.response?.data?.message ||
        requestError.message ||
        'Could not load users.'
      );
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadUsers();
  }, []);

  useEffect(() => {
    if (!selectedUser) {
      return;
    }

    setEditForm({
      name: selectedUser.name || selectedUser.username,
      role: selectedUser.role || 'viewer',
      isActive: Boolean(selectedUser.isActive)
    });

    setPasswordReset('');
  }, [selectedUser]);

  const filteredUsers = useMemo(() => {
    const query = search.trim().toLowerCase();

    if (!query) {
      return users;
    }

    return users.filter(user => {
      const haystack = [
        user.username,
        user.name,
        user.role,
        user.isActive ? 'active' : 'disabled'
      ]
        .filter(Boolean)
        .join(' ')
        .toLowerCase();

      return haystack.includes(query);
    });
  }, [users, search]);

  const stats = useMemo(() => {
    return {
      total: users.length,
      active: users.filter(user => user.isActive).length,
      disabled: users.filter(user => !user.isActive).length,
      admins: users.filter(user => user.role === 'admin').length,
      analysts: users.filter(user => user.role === 'analyst').length,
      viewers: users.filter(user => user.role === 'viewer').length
    };
  }, [users]);

  const updateCreateForm = (key, value) => {
    setForm(prev => ({
      ...prev,
      [key]: value
    }));
  };

  const updateEditForm = (key, value) => {
    setEditForm(prev => ({
      ...prev,
      [key]: value
    }));
  };

  const createNewUser = async (event) => {
    event.preventDefault();

    if (!form.username.trim() || !form.password.trim()) {
      setError('Username and password are required.');
      return;
    }

    if (form.password.length < 12) {
      setError('Passwords must contain at least 12 characters.');
      return;
    }

    try {
      setSavingCreate(true);
      setMessage('');
      setError('');

      const response = await apiClient.post('/users', {
        username: form.username.trim(),
        name: form.name.trim() || form.username.trim(),
        role: form.role,
        password: form.password,
        isActive: form.isActive
      });

      setMessage(response.data?.message || 'User created successfully.');

      setForm({
        username: '',
        name: '',
        role: 'viewer',
        password: '',
        isActive: true
      });

      await loadUsers();

      if (response.data?.user?.username) {
        setSelectedUsername(response.data.user.username);
      }
    } catch (requestError) {
      console.error('Could not create user:', requestError);
      setError(
        requestError.response?.data?.message ||
        requestError.message ||
        'Could not create user.'
      );
    } finally {
      setSavingCreate(false);
    }
  };

  const saveSelectedUser = async () => {
    if (!selectedUser) {
      return;
    }

    try {
      setSavingEdit(true);
      setMessage('');
      setError('');

      const response = await apiClient.put(`/users/${encodeURIComponent(selectedUser.username)}`, {
        name: editForm.name,
        role: editForm.role,
        isActive: editForm.isActive
      });

      setMessage(response.data?.message || 'User updated successfully.');
      await loadUsers();
    } catch (requestError) {
      console.error('Could not update user:', requestError);
      setError(
        requestError.response?.data?.message ||
        requestError.message ||
        'Could not update user.'
      );
    } finally {
      setSavingEdit(false);
    }
  };

  const toggleSelectedUserActive = async () => {
    if (!selectedUser) {
      return;
    }

    const nextAction = selectedUser.isActive ? 'disable' : 'enable';
    const confirmed = window.confirm(`${nextAction === 'disable' ? 'Disable' : 'Enable'} ${selectedUser.username}?`);

    if (!confirmed) {
      return;
    }

    try {
      setSavingEdit(true);
      setMessage('');
      setError('');

      const response = await apiClient.put(`/users/${encodeURIComponent(selectedUser.username)}`, {
        isActive: nextAction === 'enable'
      });

      setMessage(response.data?.message || 'User status changed.');
      await loadUsers();
    } catch (requestError) {
      console.error('Could not change user status:', requestError);
      setError(
        requestError.response?.data?.message ||
        requestError.message ||
        'Could not change user status.'
      );
    } finally {
      setSavingEdit(false);
    }
  };

  const resetSelectedPassword = async () => {
    if (!selectedUser || !passwordReset.trim()) {
      setError('Enter a new password first.');
      return;
    }

    if (passwordReset.length < 12) {
      setError('Passwords must contain at least 12 characters.');
      return;
    }

    const confirmed = window.confirm(`Reset password for ${selectedUser.username}?`);

    if (!confirmed) {
      return;
    }

    try {
      setSavingPassword(true);
      setMessage('');
      setError('');

      const response = await apiClient.post(`/users/${encodeURIComponent(selectedUser.username)}/password`, {
        password: passwordReset
      });

      setMessage(response.data?.message || 'Password reset successfully.');
      setPasswordReset('');
      await loadUsers();
    } catch (requestError) {
      console.error('Could not reset password:', requestError);
      setError(
        requestError.response?.data?.message ||
        requestError.message ||
        'Could not reset password.'
      );
    } finally {
      setSavingPassword(false);
    }
  };

  if (loading) {
    return (
      <div className="users23-page">
        <div className="users23-loading">
          <div className="users23-spinner" />
          <h2>Loading users...</h2>
          <p>Fetching SecureWatch user accounts and roles.</p>
        </div>
      </div>
    );
  }

  return (
    <div className="users23-page">
      <section className="users23-hero">
        <div>
          <span className="users23-eyebrow">Access Administration</span>
          <h2>User Management</h2>
          <p>
            Manage SecureWatch administrators, security analysts, and read-only
            viewers. Control roles, account status, and password resets from one console.
          </p>
        </div>

        <div className="users23-hero-actions">
          <button type="button" className="users23-secondary-btn" onClick={loadUsers}>
            Refresh
          </button>
        </div>
      </section>

      {message ? <div className="users23-message">{message}</div> : null}
      {error ? <div className="users23-error">{error}</div> : null}

      <section className="users23-stat-grid">
        <StatCard label="Total Users" value={stats.total} subtext="configured accounts" tone="cyan" />
        <StatCard label="Active" value={stats.active} subtext="can sign in" tone="green" />
        <StatCard label="Disabled" value={stats.disabled} subtext="blocked accounts" tone="red" />
        <StatCard label="Admins" value={stats.admins} subtext="full access" tone="purple" />
        <StatCard label="Analysts" value={stats.analysts} subtext="workflow access" tone="orange" />
      </section>

      <div className="users23-layout">
        <section className="users23-left-column">
          <section className="users23-panel">
            <div className="users23-panel-header">
              <div>
                <h3>Create User</h3>
                <p>Add a new account and assign its access role.</p>
              </div>
            </div>

            <form className="users23-form" onSubmit={createNewUser}>
              <div className="users23-form-grid">
                <label>
                  Username
                  <input
                    value={form.username}
                    onChange={(event) => updateCreateForm('username', event.target.value)}
                    placeholder="security.analyst"
                  />
                </label>

                <label>
                  Display Name
                  <input
                    value={form.name}
                    onChange={(event) => updateCreateForm('name', event.target.value)}
                    placeholder="Security Analyst"
                  />
                </label>

                <label>
                  Role
                  <select
                    value={form.role}
                    onChange={(event) => updateCreateForm('role', event.target.value)}
                  >
                    <option value="viewer">Read-only Viewer</option>
                    <option value="analyst">Security Analyst</option>
                    <option value="admin">Admin</option>
                  </select>
                </label>

                <label>
                  Password
                  <input
                    type="password"
                    minLength={12}
                    required
                    value={form.password}
                    onChange={(event) => updateCreateForm('password', event.target.value)}
                    placeholder="at least 12 characters"
                  />
                </label>
              </div>

              <label className="users23-checkbox-row">
                <input
                  type="checkbox"
                  checked={form.isActive}
                  onChange={(event) => updateCreateForm('isActive', event.target.checked)}
                />
                Account active
              </label>

              <button type="submit" className="users23-primary-btn" disabled={savingCreate}>
                {savingCreate ? 'Creating...' : 'Create User'}
              </button>
            </form>
          </section>

          <section className="users23-panel">
            <div className="users23-panel-header users23-list-header">
              <div>
                <h3>User Directory</h3>
                <p>{filteredUsers.length} visible account{filteredUsers.length === 1 ? '' : 's'}</p>
              </div>

              <input
                className="users23-search"
                value={search}
                onChange={(event) => setSearch(event.target.value)}
                placeholder="Search user, name, role..."
              />
            </div>

            <div className="users23-table-wrap">
              <table className="users23-table">
                <thead>
                  <tr>
                    <th>User</th>
                    <th>Role</th>
                    <th>Status</th>
                    <th>Last Login</th>
                    <th>Failed</th>
                  </tr>
                </thead>

                <tbody>
                  {filteredUsers.map(user => (
                    <tr
                      key={user.username}
                      className={selectedUsername === user.username ? 'selected' : ''}
                      onClick={() => setSelectedUsername(user.username)}
                    >
                      <td>
                        <strong>{user.username}</strong>
                        <span>{user.name}</span>
                      </td>

                      <td>
                        <Pill className={`role-${user.role}`}>
                          {getRoleLabel(user.role)}
                        </Pill>
                      </td>

                      <td>
                        <Pill className={user.isActive ? 'status-active' : 'status-disabled'}>
                          {user.isActive ? 'Active' : 'Disabled'}
                        </Pill>
                      </td>

                      <td>{formatDate(user.lastLoginAt)}</td>
                      <td>{user.failedLoginCount || 0}</td>
                    </tr>
                  ))}
                </tbody>
              </table>

              {filteredUsers.length === 0 ? (
                <div className="users23-empty">
                  No users match your search.
                </div>
              ) : null}
            </div>
          </section>
        </section>

        <aside className="users23-panel users23-detail-panel">
          {!selectedUser ? (
            <div className="users23-empty">
              Select a user to manage account details.
            </div>
          ) : (
            <>
              <div className="users23-detail-header">
                <div>
                  <span className="users23-eyebrow">Selected User</span>
                  <h3>{selectedUser.username}</h3>
                  <p>{selectedUser.name}</p>
                </div>

                <Pill className={selectedUser.isActive ? 'status-active' : 'status-disabled'}>
                  {selectedUser.isActive ? 'Active' : 'Disabled'}
                </Pill>
              </div>

              <div className="users23-role-box">
                <Pill className={`role-${selectedUser.role}`}>
                  {getRoleLabel(selectedUser.role)}
                </Pill>
                <p>{getRoleDescription(selectedUser.role)}</p>
              </div>

              <div className="users23-detail-grid">
                <div>
                  <span>Created</span>
                  <strong>{formatDate(selectedUser.createdAt)}</strong>
                </div>

                <div>
                  <span>Updated</span>
                  <strong>{formatDate(selectedUser.updatedAt)}</strong>
                </div>

                <div>
                  <span>Last Login</span>
                  <strong>{formatDate(selectedUser.lastLoginAt)}</strong>
                </div>

                <div>
                  <span>Password Changed</span>
                  <strong>{formatDate(selectedUser.passwordChangedAt)}</strong>
                </div>
              </div>

              <section className="users23-section">
                <h4>Edit Account</h4>

                <div className="users23-form">
                  <label>
                    Display Name
                    <input
                      value={editForm.name}
                      onChange={(event) => updateEditForm('name', event.target.value)}
                    />
                  </label>

                  <label>
                    Role
                    <select
                      value={editForm.role}
                      onChange={(event) => updateEditForm('role', event.target.value)}
                    >
                      <option value="viewer">Read-only Viewer</option>
                      <option value="analyst">Security Analyst</option>
                      <option value="admin">Admin</option>
                    </select>
                  </label>

                  <label className="users23-checkbox-row">
                    <input
                      type="checkbox"
                      checked={editForm.isActive}
                      onChange={(event) => updateEditForm('isActive', event.target.checked)}
                    />
                    Account active
                  </label>

                  <div className="users23-button-row">
                    <button
                      type="button"
                      className="users23-primary-btn"
                      onClick={saveSelectedUser}
                      disabled={savingEdit}
                    >
                      {savingEdit ? 'Saving...' : 'Save Changes'}
                    </button>

                    <button
                      type="button"
                      className={selectedUser.isActive ? 'users23-danger-btn' : 'users23-secondary-btn'}
                      onClick={toggleSelectedUserActive}
                      disabled={savingEdit}
                    >
                      {selectedUser.isActive ? 'Disable User' : 'Enable User'}
                    </button>
                  </div>
                </div>
              </section>

              <section className="users23-section">
                <h4>Reset Password</h4>

                <div className="users23-form">
                  <label>
                    New Password
                    <input
                      type="password"
                      minLength={12}
                      required
                      value={passwordReset}
                      onChange={(event) => setPasswordReset(event.target.value)}
                      placeholder="at least 12 characters"
                    />
                  </label>

                  <button
                    type="button"
                    className="users23-danger-btn"
                    onClick={resetSelectedPassword}
                    disabled={savingPassword || passwordReset.length < 12}
                  >
                    {savingPassword ? 'Resetting...' : 'Reset Password'}
                  </button>
                </div>
              </section>
            </>
          )}
        </aside>
      </div>
    </div>
  );
}

export default UserManagement;
