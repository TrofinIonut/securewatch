const AUTH_USER_KEY = 'securewatch-auth-user';

const ROLE_LEVELS = {
  viewer: 1,
  analyst: 2,
  admin: 3
};

const PAGE_RULES = [
  {
    requiredRole: 'admin',
    labels: [
      'Security Policy',
      'Users',
      'Integrations',
      'Audit Trail',
      'Diagnostics'
    ]
  },
  {
    requiredRole: 'analyst',
    labels: [
      'Simulator',
      'Attack Simulator',
      'Security Validation',
      'Alerts'
    ]
  }
];

const ACTION_RULES = [
  {
    requiredRole: 'analyst',
    labels: [
      'Run',
      'Run Selected',
      'Run Full Validation',
      'Run Scenario',
      'Run Attack',
      'Block IP',
      'Unblock IP',
      'Send Alert',
      'Acknowledge',
      'Resolve',
      'Investigate',
      'Mark Investigating',
      'Mark Resolved',
      'False Positive',
      'Ignore',
      'Submit Feedback',
      'Confirm Attack',
      'Mark Benign'
    ]
  },
  {
    requiredRole: 'admin',
    labels: [
      'Save Policy',
      'Save Settings',
      'Update Policy',
      'Create User',
      'Delete User',
      'Disable User',
      'Enable User',
      'Reset Password',
      'Create Integration',
      'Delete Integration',
      'Rotate Key',
      'Generate Key',
      'Whitelist IP',
      'Unwhitelist IP',
      'Trust IP',
      'Remove Trusted IP',
      'Train Model',
      'Reset Test Data',
      'Save Data',
      'Create API Key'
    ]
  }
];

function safeJsonParse(value, fallback = null) {
  try {
    return JSON.parse(value);
  } catch (error) {
    return fallback;
  }
}

function normalizeRole(role) {
  const normalized = String(role || '').toLowerCase();

  if (ROLE_LEVELS[normalized]) {
    return normalized;
  }

  return 'viewer';
}

function getCurrentRole() {
  if (typeof window === 'undefined' || !window.localStorage) {
    return 'viewer';
  }

  const rawUser = window.localStorage.getItem(AUTH_USER_KEY);
  const user = safeJsonParse(rawUser, null);

  return normalizeRole(user?.role || 'viewer');
}

function hasRole(currentRole, requiredRole) {
  const currentLevel = ROLE_LEVELS[normalizeRole(currentRole)] || ROLE_LEVELS.viewer;
  const requiredLevel = ROLE_LEVELS[normalizeRole(requiredRole)] || ROLE_LEVELS.viewer;

  return currentLevel >= requiredLevel;
}

function normalizeText(value) {
  return String(value || '')
    .replace(/\s+/g, ' ')
    .trim()
    .toLowerCase();
}

function getElementText(element) {
  if (!element) {
    return '';
  }

  const textParts = [
    element.innerText,
    element.textContent,
    element.getAttribute('aria-label'),
    element.getAttribute('title'),
    element.getAttribute('data-label')
  ];

  return normalizeText(textParts.filter(Boolean).join(' '));
}

function textMatchesAnyLabel(text, labels) {
  const normalizedText = normalizeText(text);

  return labels.some(label => {
    const normalizedLabel = normalizeText(label);

    return normalizedText === normalizedLabel || normalizedText.includes(normalizedLabel);
  });
}

function markElementAllowed(element) {
  if (!element || !element.dataset) {
    return;
  }

  if (element.dataset.securewatchRoleGuardTouched === 'true') {
    element.classList.remove('securewatch-role-hidden');
    element.classList.remove('securewatch-role-disabled');
    element.removeAttribute('aria-disabled');
    element.removeAttribute('data-securewatch-denied');
    element.removeAttribute('title');

    if ('disabled' in element) {
      element.disabled = false;
    }
  }
}

function hideElement(element, requiredRole) {
  if (!element || !element.dataset) {
    return;
  }

  element.dataset.securewatchRoleGuardTouched = 'true';
  element.dataset.securewatchRequiredRole = requiredRole;
  element.classList.add('securewatch-role-hidden');
}

function disableElement(element, requiredRole) {
  if (!element || !element.dataset) {
    return;
  }

  element.dataset.securewatchRoleGuardTouched = 'true';
  element.dataset.securewatchRequiredRole = requiredRole;
  element.dataset.securewatchDenied = 'true';
  element.classList.add('securewatch-role-disabled');
  element.setAttribute('aria-disabled', 'true');
  element.setAttribute('title', `Requires ${requiredRole} permissions`);

  if ('disabled' in element) {
    element.disabled = true;
  }
}

function findClickableElements() {
  return Array.from(document.querySelectorAll([
    'button',
    'a',
    '[role="button"]',
    '.btn',
    '.button',
    '.nav-link',
    '.tab',
    '.action-button',
    '.toolbar-button'
  ].join(',')));
}

function applyPageRules(currentRole, elements) {
  elements.forEach(element => {
    const text = getElementText(element);
    const matchingRule = PAGE_RULES.find(rule => textMatchesAnyLabel(text, rule.labels));

    if (!matchingRule) {
      return;
    }

    if (!hasRole(currentRole, matchingRule.requiredRole)) {
      hideElement(element, matchingRule.requiredRole);
    } else {
      markElementAllowed(element);
    }
  });
}

function applyActionRules(currentRole, elements) {
  elements.forEach(element => {
    const text = getElementText(element);
    const matchingRule = ACTION_RULES.find(rule => textMatchesAnyLabel(text, rule.labels));

    if (!matchingRule) {
      return;
    }

    if (!hasRole(currentRole, matchingRule.requiredRole)) {
      disableElement(element, matchingRule.requiredRole);
    } else {
      markElementAllowed(element);
    }
  });
}

function blockDeniedClicks(event) {
  const target = event.target?.closest?.('[data-securewatch-denied="true"]');

  if (!target) {
    return;
  }

  event.preventDefault();
  event.stopPropagation();

  const requiredRole = target.dataset.securewatchRequiredRole || 'higher role';

  if (typeof window !== 'undefined') {
    window.dispatchEvent(new CustomEvent('securewatch-role-denied', {
      detail: {
        requiredRole,
        message: `This action requires ${requiredRole} permissions.`
      }
    }));
  }
}

function injectRoleGuardStyles() {
  if (typeof document === 'undefined') {
    return;
  }

  if (document.getElementById('securewatch-role-ui-guard-styles')) {
    return;
  }

  const style = document.createElement('style');
  style.id = 'securewatch-role-ui-guard-styles';
  style.textContent = `
    .securewatch-role-hidden {
      display: none !important;
    }

    .securewatch-role-disabled {
      opacity: 0.45 !important;
      cursor: not-allowed !important;
      filter: grayscale(0.4);
    }

    .securewatch-role-disabled * {
      pointer-events: none !important;
    }
  `;

  document.head.appendChild(style);
}

function applyRoleGuard() {
  if (typeof document === 'undefined') {
    return;
  }

  const currentRole = getCurrentRole();
  const elements = findClickableElements();

  elements.forEach(markElementAllowed);

  applyPageRules(currentRole, elements);
  applyActionRules(currentRole, elements);
}

export function installRoleUiGuard() {
  if (typeof window === 'undefined' || typeof document === 'undefined') {
    return;
  }

  if (window.__securewatchRoleUiGuardInstalled) {
    return;
  }

  window.__securewatchRoleUiGuardInstalled = true;

  injectRoleGuardStyles();

  document.addEventListener('click', blockDeniedClicks, true);

  window.addEventListener('storage', event => {
    if (event.key === AUTH_USER_KEY) {
      window.setTimeout(applyRoleGuard, 50);
    }
  });

  window.addEventListener('securewatch-auth-changed', () => {
    window.setTimeout(applyRoleGuard, 50);
  });

  const observer = new MutationObserver(() => {
    window.clearTimeout(window.__securewatchRoleGuardTimer);
    window.__securewatchRoleGuardTimer = window.setTimeout(applyRoleGuard, 80);
  });

  observer.observe(document.body, {
    childList: true,
    subtree: true
  });

  window.setTimeout(applyRoleGuard, 100);
  window.setTimeout(applyRoleGuard, 500);
  window.setTimeout(applyRoleGuard, 1200);
}

export function refreshRoleUiGuard() {
  applyRoleGuard();
}

const roleUiGuard = {
  installRoleUiGuard,
  refreshRoleUiGuard
};

export default roleUiGuard;