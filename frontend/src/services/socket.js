import { io } from 'socket.io-client';

function getSameOriginUrl() {
  if (typeof window !== 'undefined' && window.location?.origin) {
    return window.location.origin;
  }

  return 'http://localhost:5000';
}

function resolveSocketUrl() {
  const configuredUrl =
    process.env.REACT_APP_SOCKET_URL ||
    process.env.REACT_APP_BACKEND_URL ||
    '';

  if (
    !configuredUrl ||
    configuredUrl === 'same-origin' ||
    configuredUrl === 'self' ||
    configuredUrl === '/'
  ) {
    return getSameOriginUrl();
  }

  return configuredUrl;
}

const SOCKET_URL = resolveSocketUrl();

export const socket = io(SOCKET_URL, {
  transports: ['websocket', 'polling'],
  withCredentials: true,
  autoConnect: true,
  reconnection: true,
  reconnectionAttempts: Infinity,
  reconnectionDelay: 500,
  reconnectionDelayMax: 5000,
  timeout: 10000
});

export const SOCKET_EVENTS = {
  CONNECT: 'connect',
  DISCONNECT: 'disconnect',
  CONNECT_ERROR: 'connect_error',
  SYSTEM_STATUS: 'system-status',
  ATTACK_DETECTED: 'attack-detected',
  IP_BLOCKED: 'ip-blocked',
  NEW_ALERT: 'new-alert'
};

export function connectSocket() {
  if (!socket.connected) {
    socket.connect();
  }

  return socket;
}

export function disconnectSocket() {
  if (socket.connected) {
    socket.disconnect();
  }

  return socket;
}

export function getSocketStatus() {
  return {
    connected: socket.connected,
    id: socket.id || null,
    url: SOCKET_URL
  };
}

const socketService = {
  socket,
  SOCKET_URL,
  SOCKET_EVENTS,
  connectSocket,
  disconnectSocket,
  getSocketStatus
};

export default socketService;