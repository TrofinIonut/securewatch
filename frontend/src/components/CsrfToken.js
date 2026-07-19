import React, { useMemo, useState } from 'react';

import api, { apiClient } from '../services/api';

import './CsrfToken.css';

function formatDate(value) {
  if (!value) {
    return 'N/A';
  }

  try {
    return new Intl.DateTimeFormat('en-GB', {
      day: '2-digit',
      month: 'short',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit'
    }).format(new Date(value));
  } catch (error) {
    return value;
  }
}

function maskToken(token) {
  if (!token) {
    return 'No token loaded';
  }

  if (token.length <= 18) {
    return token;
  }

  return `${token.slice(0, 12)}...${token.slice(-8)}`;
}

function safeJson(value) {
  try {
    return JSON.stringify(value, null, 2);
  } catch (error) {
    return String(value || '');
  }
}

function getStatusClass(status) {
  const code = Number(status || 0);

  if (code >= 200 && code < 300) return 'success';
  if (code >= 400) return 'danger';

  return 'neutral';
}

function StepCard({ number, title, text, active }) {
  return (
    <div className={`csrf15-step-card ${active ? 'active' : ''}`}>
      <span>{number}</span>
      <div>
        <strong>{title}</strong>
        <p>{text}</p>
      </div>
    </div>
  );
}

function ResultCard({ title, result }) {
  if (!result) {
    return (
      <div className="csrf15-result-card empty">
        <h4>{title}</h4>
        <p>No validation run yet.</p>
      </div>
    );
  }

  const statusClass = getStatusClass(result.status);

  return (
    <div className={`csrf15-result-card ${statusClass}`}>
      <div className="csrf15-result-head">
        <h4>{title}</h4>
        <span>{result.status || 'N/A'}</span>
      </div>

      <p>{result.message}</p>

      <pre>{safeJson(result.data || result.error || result)}</pre>
    </div>
  );
}

function InfoCard({ label, value, subtext, tone = 'cyan' }) {
  return (
    <div className={`csrf15-info-card tone-${tone}`}>
      <span>{label}</span>
      <strong>{value}</strong>
      {subtext && <p>{subtext}</p>}
    </div>
  );
}

function CsrfToken() {
  const [tokenData, setTokenData] = useState(null);
  const [profileForm, setProfileForm] = useState({
    displayName: 'SecureWatch User',
    email: 'user@securewatch.local',
    role: 'Security Analyst'
  });

  const [tokenResult, setTokenResult] = useState(null);
  const [validResult, setValidResult] = useState(null);
  const [invalidResult, setInvalidResult] = useState(null);
  const [protectedResult, setProtectedResult] = useState(null);

  const [loadingToken, setLoadingToken] = useState(false);
  const [runningValid, setRunningValid] = useState(false);
  const [runningInvalid, setRunningInvalid] = useState(false);
  const [runningProtected, setRunningProtected] = useState(false);
  const [copied, setCopied] = useState(false);

  const token = tokenData?.csrfToken || tokenData?.token || tokenData?.data?.csrfToken || '';

  const tokenLoaded = Boolean(token);

  const activeStep = useMemo(() => {
    if (validResult || invalidResult) return 4;
    if (protectedResult) return 3;
    if (tokenLoaded) return 2;
    return 1;
  }, [tokenLoaded, protectedResult, validResult, invalidResult]);

  const requestToken = async () => {
    try {
      setLoadingToken(true);
      setCopied(false);

      const response = await api.security.getCsrfToken();

      setTokenData(response);
      setTokenResult({
        status: 200,
        message: 'CSRF token retrieved successfully.',
        data: response
      });
    } catch (requestError) {
      setTokenResult({
        status: requestError.response?.status || 500,
        message: requestError.message || 'Could not retrieve CSRF token.',
        error: requestError.response?.data || requestError.message
      });
    } finally {
      setLoadingToken(false);
    }
  };

  const testProtectedRead = async () => {
    try {
      setRunningProtected(true);

      let responseData;

      if (api.site?.getProtectedPage) {
        responseData = await api.site.getProtectedPage();
      } else {
        const response = await apiClient.get('/site/page');
        responseData = response.data;
      }

      setProtectedResult({
        status: 200,
        message: 'Protected read endpoint responded successfully.',
        data: responseData
      });
    } catch (requestError) {
      setProtectedResult({
        status: requestError.response?.status || 500,
        message: requestError.message || 'Protected read request failed.',
        error: requestError.response?.data || requestError.message
      });
    } finally {
      setRunningProtected(false);
    }
  };

  const runValidCsrfTest = async () => {
    if (!token) {
      setValidResult({
        status: 0,
        message: 'Load a CSRF token first.',
        error: 'Missing CSRF token.'
      });
      return;
    }

    try {
      setRunningValid(true);

      let responseData;

      if (api.site?.updateProfile) {
        responseData = await api.site.updateProfile(profileForm, token);
      } else {
        const response = await apiClient.post('/site/update-profile', { name: profileForm.displayName, email: profileForm.email }, {
          headers: {
            'x-csrf-token': token
          }
        });

        responseData = response.data;
      }

      setValidResult({
        status: 200,
        message: 'Request with a valid CSRF token succeeded.',
        data: responseData
      });
    } catch (requestError) {
      setValidResult({
        status: requestError.response?.status || 500,
        message: requestError.message || 'Request with valid CSRF token failed.',
        error: requestError.response?.data || requestError.message
      });
    } finally {
      setRunningValid(false);
    }
  };

  const runInvalidCsrfTest = async () => {
    try {
      setRunningInvalid(true);

      const response = await apiClient.post('/site/update-profile', { name: profileForm.displayName, email: profileForm.email }, {
        headers: {
          'x-csrf-token': ''
        }
      });

      setInvalidResult({
        status: response.status,
        message: 'Unexpected result: request without token succeeded.',
        data: response.data
      });
    } catch (requestError) {
      setInvalidResult({
        status: requestError.response?.status || 500,
        message: 'Expected result: request without CSRF token was rejected.',
        error: requestError.response?.data || requestError.message
      });
    } finally {
      setRunningInvalid(false);
    }
  };

  const copyToken = async () => {
    if (!token) {
      return;
    }

    try {
      await navigator.clipboard.writeText(token);
      setCopied(true);
    } catch (error) {
      setCopied(false);
    }
  };

  const clearResults = () => {
    setTokenResult(null);
    setValidResult(null);
    setInvalidResult(null);
    setProtectedResult(null);
    setCopied(false);
  };

  return (
    <div className="csrf15-page">
      <div className="csrf15-hero">
        <div>
          <span className="csrf15-eyebrow">Request Protection</span>
          <h2>Request Protection</h2>
          <p>
            Demonstrate how SecureWatch issues CSRF tokens and validates protected
            state-changing requests before allowing them to reach application logic.
          </p>
        </div>

        <div className="csrf15-hero-actions">
          <button
            type="button"
            className="csrf15-primary-btn"
            onClick={requestToken}
            disabled={loadingToken}
          >
            {loadingToken ? 'Loading Token...' : 'Get CSRF Token'}
          </button>

          <button
            type="button"
            className="csrf15-secondary-btn"
            onClick={clearResults}
          >
            Clear Results
          </button>
        </div>
      </div>

      <div className="csrf15-info-grid">
        <InfoCard
          label="Token Status"
          value={tokenLoaded ? 'Loaded' : 'Missing'}
          subtext={tokenLoaded ? 'ready for protected requests' : 'request token first'}
          tone={tokenLoaded ? 'green' : 'orange'}
        />

        <InfoCard
          label="Token Preview"
          value={maskToken(token)}
          subtext="masked for display"
          tone="cyan"
        />

        <InfoCard
          label="Issued"
          value={formatDate(tokenData?.issuedAt || tokenData?.timestamp)}
          subtext="backend token timestamp"
          tone="purple"
        />

        <InfoCard
          label="Validation"
          value={invalidResult?.status >= 400 ? 'Working' : 'Not tested'}
          subtext="request without token should fail"
          tone={invalidResult?.status >= 400 ? 'green' : 'blue'}
        />
      </div>

      <div className="csrf15-layout">
        <section className="csrf15-panel">
          <div className="csrf15-panel-header">
            <div>
              <h3>Protection Workflow</h3>
              <p>Use this workflow to request a CSRF token, attach it to protected requests, and verify that forged requests are rejected.</p>
            </div>
          </div>

          <div className="csrf15-steps">
            <StepCard
              number="1"
              title="Request Token"
              text="The frontend asks the backend for a temporary CSRF token."
              active={activeStep >= 1}
            />

            <StepCard
              number="2"
              title="Attach Token"
              text="The token is attached to a protected POST request header."
              active={activeStep >= 2}
            />

            <StepCard
              number="3"
              title="Validate Request"
              text="The backend checks whether the token is present and valid."
              active={activeStep >= 3}
            />

            <StepCard
              number="4"
              title="Block Forgery"
              text="A request without a valid token should be rejected."
              active={activeStep >= 4}
            />
          </div>
        </section>

        <section className="csrf15-panel">
          <div className="csrf15-panel-header">
            <div>
              <h3>Current Token</h3>
              <p>Token used for protected request testing.</p>
            </div>

            <button
              type="button"
              className="csrf15-secondary-btn"
              onClick={copyToken}
              disabled={!token}
            >
              {copied ? 'Copied' : 'Copy Token'}
            </button>
          </div>

          <div className="csrf15-token-box">
            <span>CSRF Token</span>
            <code>{token || 'No token loaded yet'}</code>
          </div>

          <div className="csrf15-token-meta">
            <div>
              <span>Header Name</span>
              <strong>x-csrf-token</strong>
            </div>

            <div>
              <span>Purpose</span>
              <strong>Protect state-changing requests</strong>
            </div>
          </div>
        </section>
      </div>

      <div className="csrf15-layout">
        <section className="csrf15-panel">
          <div className="csrf15-panel-header">
            <div>
              <h3>Protected Request Payload</h3>
              <p>This payload is sent to the protected profile endpoint.</p>
            </div>
          </div>

          <form className="csrf15-form">
            <label>
              Display Name
              <input
                value={profileForm.displayName}
                onChange={(event) => setProfileForm(prev => ({
                  ...prev,
                  displayName: event.target.value
                }))}
              />
            </label>

            <label>
              Email
              <input
                value={profileForm.email}
                onChange={(event) => setProfileForm(prev => ({
                  ...prev,
                  email: event.target.value
                }))}
              />
            </label>

            <label>
              Role
              <input
                value={profileForm.role}
                onChange={(event) => setProfileForm(prev => ({
                  ...prev,
                  role: event.target.value
                }))}
              />
            </label>
          </form>
        </section>

        <section className="csrf15-panel">
          <div className="csrf15-panel-header">
            <div>
              <h3>Run Validation</h3>
              <p>Compare valid and invalid CSRF behavior.</p>
            </div>
          </div>

          <div className="csrf15-test-actions">
            <button
              type="button"
              className="csrf15-secondary-btn"
              onClick={testProtectedRead}
              disabled={runningProtected}
            >
              {runningProtected ? 'Running...' : 'Validate Protected Read'}
            </button>

            <button
              type="button"
              className="csrf15-primary-btn"
              onClick={runValidCsrfTest}
              disabled={runningValid || !token}
            >
              {runningValid ? 'Sending...' : 'Submit With Token'}
            </button>

            <button
              type="button"
              className="csrf15-danger-btn"
              onClick={runInvalidCsrfTest}
              disabled={runningInvalid}
            >
              {runningInvalid ? 'Running...' : 'Submit Without Token'}
            </button>
          </div>

          <div className="csrf15-explanation">
            <h4>Expected result</h4>
            <p>
              The request with the CSRF token should succeed. The request without
              the token should be rejected by the backend middleware.
            </p>
          </div>
        </section>
      </div>

      <section className="csrf15-panel">
        <div className="csrf15-panel-header">
          <div>
            <h3>Validation Results</h3>
            <p>Backend responses from request protection checks.</p>
          </div>
        </div>

        <div className="csrf15-results-grid">
          <ResultCard title="Token Request" result={tokenResult} />
          <ResultCard title="Protected Read" result={protectedResult} />
          <ResultCard title="Submit With Token" result={validResult} />
          <ResultCard title="Submit Without Token" result={invalidResult} />
        </div>
      </section>
    </div>
  );
}

export default CsrfToken;


