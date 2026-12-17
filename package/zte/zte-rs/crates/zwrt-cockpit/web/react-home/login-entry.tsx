// SPDX-License-Identifier: GPL-2.0-only
import { createRoot } from 'react-dom/client';
import { atPageReady } from './browser';
import { Login } from './Login';
import { isLoginPath } from './navigation';

atPageReady(() => {
  const root = document.getElementById('react-login-root');
  if (!root || !isLoginPath(location.pathname)) return;
  createRoot(root).render(<Login />);
});
