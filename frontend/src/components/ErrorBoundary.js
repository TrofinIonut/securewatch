import React from 'react';

import './ErrorBoundary.css';

class ErrorBoundary extends React.Component {
  constructor(props) {
    super(props);

    this.state = {
      hasError: false,
      error: null,
      info: null,
      copied: false
    };
  }

  static getDerivedStateFromError(error) {
    return {
      hasError: true,
      error
    };
  }

  componentDidCatch(error, info) {
    console.error('SecureWatch page crashed:', error, info);

    this.setState({
      info
    });
  }

  retryPage = () => {
    this.setState({
      hasError: false,
      error: null,
      info: null,
      copied: false
    });
  };

  resetToDashboard = () => {
    this.setState({
      hasError: false,
      error: null,
      info: null,
      copied: false
    });

    if (typeof this.props.onReset === 'function') {
      this.props.onReset();
    }
  };

  copyError = async () => {
    const { error, info } = this.state;

    const text = [
      `Page: ${this.props.pageName || 'Unknown page'}`,
      '',
      `Error: ${error?.message || String(error || 'Unknown error')}`,
      '',
      'Stack:',
      error?.stack || 'No stack trace available.',
      '',
      'Component stack:',
      info?.componentStack || 'No component stack available.'
    ].join('\n');

    try {
      await navigator.clipboard.writeText(text);

      this.setState({
        copied: true
      });
    } catch (copyError) {
      console.error('Could not copy error details:', copyError);
    }
  };

  render() {
    if (!this.state.hasError) {
      return this.props.children;
    }

    const errorMessage =
      this.state.error?.message ||
      'A frontend component failed to render.';

    return (
      <div className="error22-page">
        <section className="error22-card">
          <div className="error22-icon">⚠️</div>

          <div>
            <span className="error22-eyebrow">Frontend Safety Mode</span>
            <h2>{this.props.pageName || 'This page'} could not load</h2>

            <p>
              SecureWatch caught a frontend rendering error before it could break
              the entire application. You can retry the page or return to the dashboard.
            </p>
          </div>

          <div className="error22-message">
            {errorMessage}
          </div>

          <div className="error22-actions">
            <button type="button" onClick={this.retryPage}>
              Retry Page
            </button>

            <button type="button" onClick={this.resetToDashboard}>
              Go to Dashboard
            </button>

            <button type="button" onClick={this.copyError}>
              {this.state.copied ? 'Copied' : 'Copy Error'}
            </button>
          </div>
        </section>
      </div>
    );
  }
}

export default ErrorBoundary;