import React from 'react';
import ReactDOM from 'react-dom/client';
import axios from 'axios';

import './App.css';
import App from './App';

import api, { apiClient } from './services/api';
import socketService, { socket } from './services/socket';
import { installRoleUiGuard } from './services/roleUiGuard';

axios.defaults.withCredentials = true;

installRoleUiGuard();

export {
  api,
  apiClient,
  socket,
  socketService
};

const root = ReactDOM.createRoot(document.getElementById('root'));

root.render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);